// SPDX-License-Identifier: GPL-3.0-only

//! The offline breach index (ADR 0024).
//!
//! The Pwned Passwords list is read line by line, and either the most
//! common hashes go into a Bloom filter or every hash goes into a sorted
//! table. The index file holds only public data, but it is still parsed
//! as hostile input: every size is checked against the file before use.

use std::collections::BTreeMap;
use std::fmt;

use sha1::{Digest, Sha1};
use zeroize::Zeroizing;

/// A SHA-1 hash from the list.
pub type Hash = [u8; 20];

/// The index file's first bytes.
pub const MAGIC: &[u8; 8] = b"AURUMBRX";
/// The index format version this code writes and reads.
pub const INDEX_VERSION: u8 = 1;
/// Bytes before the filter or table.
pub const HEADER_LEN: usize = 8 + 1 + 1 + 6 * 8 + 4;
/// The largest Bloom filter accepted: 2 GiB.
pub const MAX_FILTER_BYTES: u64 = 1 << 31;
/// The most hash functions accepted.
pub const MAX_HASHES_K: u32 = 64;

/// Why a line of the list was refused.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct BadLine(pub &'static str);

impl fmt::Display for BadLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Reads one line of the list: `HASH:COUNT` when `prefix` is `None`, or
/// `SUFFIX:COUNT` from the range file for `prefix` (five hex digits).
/// A trailing CR is allowed. Returns `None` for a padding line (count 0).
pub fn parse_line(line: &[u8], prefix: Option<&[u8; 5]>) -> Result<Option<(Hash, u64)>, BadLine> {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let (hex, count) = match line.iter().position(|&b| b == b':') {
        Some(i) => (
            line.get(..i).unwrap_or_default(),
            line.get(i + 1..).unwrap_or_default(),
        ),
        None => return Err(BadLine("no colon")),
    };
    let want = if prefix.is_some() { 35 } else { 40 };
    if hex.len() != want {
        return Err(BadLine(if hex.len() == 32 || hex.len() == 27 {
            "this looks like an NTLM list; only the SHA-1 list is supported"
        } else {
            "the hash is not SHA-1 hexadecimal"
        }));
    }
    let mut nibbles = [0u8; 40];
    let digits = prefix
        .map(|p| p.as_slice())
        .unwrap_or_default()
        .iter()
        .chain(hex);
    for (slot, &c) in nibbles.iter_mut().zip(digits) {
        *slot = hex_digit(c).ok_or(BadLine("the hash is not SHA-1 hexadecimal"))?;
    }
    let mut hash = [0u8; 20];
    for (out, [hi, lo]) in hash.iter_mut().zip(nibbles.as_chunks::<2>().0) {
        *out = hi << 4 | lo;
    }
    if count.is_empty() || count.len() > 19 || !count.iter().all(u8::is_ascii_digit) {
        return Err(BadLine("the count is not a number"));
    }
    let count = count.iter().fold(0u64, |n, d| n * 10 + u64::from(d - b'0'));
    Ok((count > 0).then_some((hash, count)))
}

/// Counts how many hashes have each prevalence, to choose a threshold.
#[derive(Default)]
pub struct Histogram {
    counts: BTreeMap<u64, u64>,
    total: u64,
}

impl Histogram {
    pub fn add(&mut self, count: u64) {
        *self.counts.entry(count).or_default() += 1;
        self.total += 1;
    }

    /// Hashes seen.
    pub fn total(&self) -> u64 {
        self.total
    }

    /// The smallest prevalence such that the hashes seen at least that
    /// often number at most `n`, and how many they are. Ties are kept or
    /// dropped together, so the result can fall short of `n`.
    pub fn threshold(&self, n: u64) -> (u64, u64) {
        let mut kept = 0u64;
        let mut threshold = u64::MAX;
        for (&count, &hashes) in self.counts.iter().rev() {
            if kept + hashes > n {
                break;
            }
            kept += hashes;
            threshold = count;
        }
        (threshold, kept)
    }
}

/// A Bloom filter over SHA-1 hashes.
pub struct Bloom {
    bits: Vec<u8>,
    m: u64,
    k: u32,
}

impl Bloom {
    /// A filter for `n` hashes with false-positive rate `p`, using
    /// m = -n ln p / (ln 2)^2 bits and k = (m / n) ln 2 hash functions.
    pub fn for_capacity(n: u64, p: f64) -> Option<Self> {
        if !(p > 0.0 && p < 1.0) {
            return None;
        }
        let ln2 = std::f64::consts::LN_2;
        let n = n.max(1) as f64;
        let m = (-n * p.ln() / (ln2 * ln2)).ceil().max(64.0);
        let k = ((m / n) * ln2).round().clamp(1.0, f64::from(MAX_HASHES_K));
        // Both are finite and in range: m is capped below, k clamped above.
        let m = m as u64;
        if m.div_ceil(8) > MAX_FILTER_BYTES {
            return None;
        }
        Some(Self {
            bits: vec![0; usize::try_from(m.div_ceil(8)).ok()?],
            m,
            k: k as u32,
        })
    }

    /// The k bit positions for `hash`, by double hashing: SHA-1 output is
    /// already uniform, so two of its words serve as the two base hashes.
    fn positions(&self, hash: &Hash) -> impl Iterator<Item = u64> {
        let word = |r: core::ops::Range<usize>| {
            let mut b = [0u8; 8];
            b.copy_from_slice(hash.get(r).unwrap_or(&[0; 8]));
            u64::from_le_bytes(b)
        };
        let h1 = word(0..8);
        let h2 = word(8..16) | 1;
        let m = self.m;
        (0..u64::from(self.k)).map(move |i| h1.wrapping_add(i.wrapping_mul(h2)) % m)
    }

    pub fn insert(&mut self, hash: &Hash) {
        let at: Vec<u64> = self.positions(hash).collect();
        for p in at {
            if let Some(byte) = usize::try_from(p / 8)
                .ok()
                .and_then(|i| self.bits.get_mut(i))
            {
                *byte |= 1 << (p % 8);
            }
        }
    }

    pub fn contains(&self, hash: &Hash) -> bool {
        self.positions(hash).all(|p| {
            usize::try_from(p / 8)
                .ok()
                .and_then(|i| self.bits.get(i))
                .is_some_and(|byte| byte & (1 << (p % 8)) != 0)
        })
    }

    pub fn bits(&self) -> u64 {
        self.m
    }

    pub fn hash_functions(&self) -> u32 {
        self.k
    }
}

/// How the index holds its hashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A Bloom filter of the most common hashes: a hit is probable.
    Filter,
    /// Every hash, sorted: a hit is certain.
    Full,
}

/// The facts recorded about an index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub kind: Kind,
    /// Hashes in the index.
    pub hashes: u64,
    /// Smallest prevalence kept.
    pub threshold: u64,
    /// Target false-positive rate, in parts per million (filter only).
    pub fp_ppm: u64,
    /// When the index was made, Unix seconds.
    pub imported: u64,
    /// Bits in the filter (filter only).
    pub bits: u64,
    /// Hash functions (filter only).
    pub k: u32,
}

impl Header {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        let mut parts: Vec<u8> = Vec::with_capacity(HEADER_LEN);
        parts.extend_from_slice(MAGIC);
        parts.push(INDEX_VERSION);
        parts.push(match self.kind {
            Kind::Filter => 1,
            Kind::Full => 2,
        });
        for v in [
            self.hashes,
            self.threshold,
            self.fp_ppm,
            self.imported,
            self.bits,
            0,
        ] {
            parts.extend_from_slice(&v.to_le_bytes());
        }
        parts.extend_from_slice(&self.k.to_le_bytes());
        out.copy_from_slice(&parts);
        out
    }

    /// Reads a header and checks it against the length of the whole file.
    pub fn decode(bytes: &[u8], file_len: u64) -> Result<Self, BadLine> {
        let bad = |w| Err(BadLine(w));
        if bytes.len() < HEADER_LEN || !bytes.starts_with(MAGIC) {
            return bad("not an Aurum breach index");
        }
        let u64_at = |i: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(bytes.get(i..i + 8).unwrap_or(&[0; 8]));
            u64::from_le_bytes(b)
        };
        if bytes.get(8) != Some(&INDEX_VERSION) {
            return bad("the breach index was made by a different version; import the list again");
        }
        let kind = match bytes.get(9) {
            Some(1) => Kind::Filter,
            Some(2) => Kind::Full,
            _ => return bad("unknown breach index kind"),
        };
        let mut k = [0u8; 4];
        k.copy_from_slice(bytes.get(58..62).unwrap_or(&[0; 4]));
        let h = Self {
            kind,
            hashes: u64_at(10),
            threshold: u64_at(18),
            fp_ppm: u64_at(26),
            imported: u64_at(34),
            bits: u64_at(42),
            k: u32::from_le_bytes(k),
        };
        if u64_at(50) != 0 {
            return bad("unknown flags in the breach index");
        }
        let body = file_len.checked_sub(HEADER_LEN as u64);
        let ok = match kind {
            Kind::Filter => {
                h.bits >= 64
                    && h.bits.div_ceil(8) <= MAX_FILTER_BYTES
                    && (1..=MAX_HASHES_K).contains(&h.k)
                    && body == Some(h.bits.div_ceil(8))
            }
            Kind::Full => h.hashes.checked_mul(20) == body,
        };
        if !ok {
            return bad("the breach index is damaged or cut short");
        }
        Ok(h)
    }
}

impl Bloom {
    /// The filter's bytes, to write after the header.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bits
    }

    /// A filter from an index header and its body.
    pub fn from_parts(header: &Header, bits: Vec<u8>) -> Option<Self> {
        (header.kind == Kind::Filter
            && u64::try_from(bits.len()).ok() == Some(header.bits.div_ceil(8)))
        .then_some(Self {
            bits,
            m: header.bits,
            k: header.k,
        })
    }
}

/// The SHA-1 of a password, in wiped memory.
pub fn password_hash(password: &[u8]) -> Zeroizing<Hash> {
    let mut h = Sha1::new();
    h.update(password);
    let mut out = Zeroizing::new([0u8; 20]);
    out.copy_from_slice(&h.finalize());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // SHA-1("password"), as the list writes it.
    const PASSWORD_HEX: &str = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8";

    fn unhex(s: &str) -> Hash {
        let mut h = [0u8; 20];
        for (o, i) in h.iter_mut().zip((0..40).step_by(2)) {
            *o = u8::from_str_radix(&s[i..i + 2], 16).unwrap();
        }
        h
    }

    #[test]
    fn password_hash_is_sha1() {
        assert_eq!(*password_hash(b"password"), unhex(PASSWORD_HEX));
    }

    #[test]
    fn lines_of_both_formats_parse() {
        let full = format!("{PASSWORD_HEX}:10434004");
        assert_eq!(
            parse_line(full.as_bytes(), None),
            Ok(Some((unhex(PASSWORD_HEX), 10_434_004)))
        );
        let lower = format!("{}:3\r", PASSWORD_HEX.to_lowercase());
        assert_eq!(
            parse_line(lower.as_bytes(), None),
            Ok(Some((unhex(PASSWORD_HEX), 3)))
        );
        let suffix = format!("{}:7", &PASSWORD_HEX[5..]);
        assert_eq!(
            parse_line(suffix.as_bytes(), Some(b"5BAA6")),
            Ok(Some((unhex(PASSWORD_HEX), 7)))
        );
        // Padding lines have count 0.
        let pad = format!("{}:0", &PASSWORD_HEX[5..]);
        assert_eq!(parse_line(pad.as_bytes(), Some(b"5BAA6")), Ok(None));
    }

    #[test]
    fn bad_lines_are_refused() {
        let cases: [(&str, Option<&[u8; 5]>, &str); 6] = [
            ("", None, "no colon"),
            ("5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8", None, "no colon"),
            (
                "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FDX:1",
                None,
                "the hash is not SHA-1 hexadecimal",
            ),
            (
                "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8:",
                None,
                "the count is not a number",
            ),
            (
                "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8:-1",
                None,
                "the count is not a number",
            ),
            (
                "8846F7EAEE8FB117AD06BDD830B7586C:12",
                None,
                "this looks like an NTLM list; only the SHA-1 list is supported",
            ),
        ];
        for (line, prefix, why) in cases {
            assert_eq!(
                parse_line(line.as_bytes(), prefix),
                Err(BadLine(why)),
                "{line}"
            );
        }
        // A full hash in a range file is the wrong length.
        assert!(parse_line(format!("{PASSWORD_HEX}:1").as_bytes(), Some(b"5BAA6")).is_err());
        // Counts that do not fit in 64 bits.
        assert!(
            parse_line(
                format!("{PASSWORD_HEX}:99999999999999999999").as_bytes(),
                None
            )
            .is_err()
        );
    }

    #[test]
    fn the_threshold_keeps_at_most_n() {
        let mut h = Histogram::default();
        for c in [1, 1, 1, 2, 2, 5, 9, 9] {
            h.add(c);
        }
        assert_eq!(h.total(), 8);
        assert_eq!(h.threshold(100), (1, 8));
        assert_eq!(h.threshold(3), (5, 3));
        // The two 2s do not both fit after 9, 9 and 5.
        assert_eq!(h.threshold(4), (5, 3));
        assert_eq!(h.threshold(5), (2, 5));
        assert_eq!(h.threshold(0), (u64::MAX, 0));
    }

    #[test]
    fn bloom_sizing_follows_the_formula() {
        // 10 million at 0.1%: about 143.8 million bits, 10 functions.
        let b = Bloom::for_capacity(10_000_000, 0.001).unwrap();
        assert!(
            (143_700_000..143_800_000).contains(&b.bits()),
            "{}",
            b.bits()
        );
        assert_eq!(b.hash_functions(), 10);
        assert!(Bloom::for_capacity(10, 0.0).is_none());
        assert!(Bloom::for_capacity(10, 1.0).is_none());
        // Far beyond the 2 GiB cap.
        assert!(Bloom::for_capacity(u64::MAX / 4, 0.001).is_none());
    }

    #[test]
    fn bloom_has_no_false_negatives_and_few_false_positives() {
        let n = 20_000u32;
        let mut b = Bloom::for_capacity(u64::from(n), 0.001).unwrap();
        for i in 0..n {
            b.insert(&password_hash(&i.to_le_bytes()));
        }
        for i in 0..n {
            assert!(b.contains(&password_hash(&i.to_le_bytes())));
        }
        let false_hits = (n..n * 6)
            .filter(|i| b.contains(&password_hash(&i.to_le_bytes())))
            .count();
        // 100,000 probes at 0.1% expect about 100.
        assert!(false_hits < 200, "{false_hits}");
    }

    #[test]
    fn headers_round_trip_and_are_checked() {
        let b = Bloom::for_capacity(1000, 0.01).unwrap();
        let h = Header {
            kind: Kind::Filter,
            hashes: 1000,
            threshold: 3,
            fp_ppm: 10_000,
            imported: 1_700_000_000,
            bits: b.bits(),
            k: b.hash_functions(),
        };
        let bytes = h.encode();
        let len = (HEADER_LEN + b.as_bytes().len()) as u64;
        assert_eq!(Header::decode(&bytes, len), Ok(h.clone()));
        assert!(Header::decode(&bytes, len - 1).is_err());
        assert!(Header::decode(&bytes[..HEADER_LEN - 1], len).is_err());
        let mut v = bytes;
        v[8] = 2;
        assert!(Header::decode(&v, len).is_err());
        let mut f = bytes;
        f[50] = 1;
        assert!(Header::decode(&f, len).is_err());
        let mut k = bytes;
        k[58..62].copy_from_slice(&0u32.to_le_bytes());
        assert!(Header::decode(&k, len).is_err());

        let full = Header {
            kind: Kind::Full,
            hashes: 3,
            bits: 0,
            k: 0,
            fp_ppm: 0,
            ..h
        };
        let fb = full.encode();
        assert!(Header::decode(&fb, HEADER_LEN as u64 + 60).is_ok());
        assert!(Header::decode(&fb, HEADER_LEN as u64 + 59).is_err());
        let huge = Header {
            hashes: u64::MAX,
            ..full
        };
        assert!(Header::decode(&huge.encode(), u64::MAX).is_err());
    }
}
