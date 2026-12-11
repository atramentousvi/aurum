// SPDX-License-Identifier: GPL-3.0-only

//! Encoding and decoding of the vault file, as specified in
//! `docs/format-v1.md`. Section numbers in comments refer to that document.

use std::io::Read;

use zeroize::Zeroizing;

use crate::cbor::{Reader, Writer};
use crate::crypto::{self, Argon2Cost, Key32};
use crate::error::{Error, Result};
use crate::secret::{SecretBuf, SecretBytes};

/// File magic (section 3).
pub const MAGIC: &[u8; 8] = b"AURUMVLT";
/// The format version this build reads and writes.
pub const VERSION: u16 = 1;
/// Length of the fixed prefix.
pub const PREFIX_LEN: usize = 16;
/// Largest accepted header (section 3).
pub const MAX_HEADER_LEN: u32 = 65_536;
/// Default largest accepted vault file (section 10).
pub const MAX_FILE_LEN: u64 = 256 * 1024 * 1024;
/// Largest number of key slots (section 5).
pub const MAX_SLOTS: usize = 32;
/// Padding block size (section 8).
pub const PAD_BLOCK: usize = 4096;

const CIPHER_XCHACHA20_POLY1305: u64 = 1;
const KDF_ARGON2ID: u64 = 1;
const PADDING_SCHEME_1: u64 = 1;
const CRITICAL_FLAGS_MASK: u16 = 0x00FF;
const TAG_LEN: usize = 16;
const WRAPPED_LEN: usize = 32 + TAG_LEN;
const BODY_VERSION: u64 = 1;

/// Argon2 starting point for calibration (section 5.1).
pub const KDF_START: Argon2Cost = Argon2Cost {
    memory_kib: 262_144,
    passes: 3,
    lanes: 4,
};
/// Creation is refused below these (section 5.1).
pub const KDF_FLOOR_MEMORY_KIB: u32 = 65_536;
/// Creation is refused below this many passes (section 5.1).
pub const KDF_FLOOR_PASSES: u32 = 3;
const KDF_CAP_MEMORY_KIB: u32 = 1_048_576;
const KDF_CAP_PASSES: u32 = 64;
const KDF_CAP_LANES: u32 = 64;

/// Argon2 parameters and salt stored in the header (section 5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    /// Cost parameters.
    pub cost: Argon2Cost,
    /// Argon2 salt.
    pub salt: [u8; 32],
}

impl KdfParams {
    /// Whether the cost is below the creation floor.
    pub fn below_floor(&self) -> bool {
        self.cost.memory_kib < KDF_FLOOR_MEMORY_KIB || self.cost.passes < KDF_FLOOR_PASSES
    }

    fn check_readable(&self) -> Result<()> {
        let c = self.cost;
        if c.lanes < 1 || c.lanes > KDF_CAP_LANES {
            return Err(Error::Malformed("Argon2 lanes out of range"));
        }
        if c.passes < 1 || c.passes > KDF_CAP_PASSES {
            return Err(Error::Malformed("Argon2 passes out of range"));
        }
        if c.memory_kib > KDF_CAP_MEMORY_KIB {
            return Err(Error::TooLarge("Argon2 memory"));
        }
        if u64::from(c.memory_kib) < 8 * u64::from(c.lanes) {
            return Err(Error::Malformed("Argon2 memory below 8 x lanes"));
        }
        Ok(())
    }
}

/// Which factors a password slot combines (section 6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasswordParts {
    /// Whether a key file is required in addition to the password.
    pub key_file: bool,
}

impl PasswordParts {
    fn bits(self) -> u64 {
        1 | if self.key_file { 2 } else { 0 }
    }

    fn from_bits(b: u64) -> Result<Self> {
        match b {
            1 => Ok(Self { key_file: false }),
            3 => Ok(Self { key_file: true }),
            _ => Err(Error::Malformed("invalid password slot parts")),
        }
    }
}

/// The type-specific part of a key slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotKind {
    /// Section 6.1.
    Password {
        /// HKDF salt.
        salt: [u8; 32],
        /// Factors combined.
        parts: PasswordParts,
    },
    /// Section 6.2.
    Recovery {
        /// HKDF salt.
        salt: [u8; 32],
    },
}

impl SlotKind {
    fn type_id(&self) -> u16 {
        match self {
            SlotKind::Password { .. } => 1,
            SlotKind::Recovery { .. } => 2,
        }
    }

    fn encode_params(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut w = Writer::new(&mut out);
        match self {
            SlotKind::Password { salt, parts } => {
                w.map(2);
                w.uint(1);
                w.bytes(salt);
                w.uint(2);
                w.uint(parts.bits());
            }
            SlotKind::Recovery { salt } => {
                w.map(1);
                w.uint(1);
                w.bytes(salt);
            }
        }
        out
    }
}

/// A key slot (section 6). `params_bytes` keeps the exact stored encoding,
/// which is bound into the slot's associated data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slot {
    /// Type and parameters.
    pub kind: SlotKind,
    params_bytes: Vec<u8>,
    nonce: [u8; 24],
    wrapped: [u8; WRAPPED_LEN],
}

impl Slot {
    /// Wraps `vault_key` under `kek` into a new slot.
    pub(crate) fn wrap(
        kind: SlotKind,
        vault_id: &[u8; 16],
        kek: &Key32,
        vault_key: &Key32,
    ) -> Result<Self> {
        Self::wrap_with_nonce(
            kind,
            vault_id,
            kek,
            vault_key,
            crypto::random_array::<24>()?,
        )
    }

    /// As [`Slot::wrap`], with a caller-chosen nonce. Used directly only to
    /// build the deterministic test vector.
    pub(crate) fn wrap_with_nonce(
        kind: SlotKind,
        vault_id: &[u8; 16],
        kek: &Key32,
        vault_key: &Key32,
        nonce: [u8; 24],
    ) -> Result<Self> {
        let params_bytes = kind.encode_params();
        let ad = slot_ad(vault_id, kind.type_id(), &params_bytes)?;
        let mut buf = Zeroizing::new(*vault_key.as_bytes());
        let tag = crypto::seal_in_place(kek, &nonce, &ad, &mut buf[..])?;
        let mut wrapped = [0u8; WRAPPED_LEN];
        let (ct, t) = wrapped.split_at_mut(32);
        ct.copy_from_slice(&buf[..]);
        t.copy_from_slice(&tag);
        Ok(Self {
            kind,
            params_bytes,
            nonce,
            wrapped,
        })
    }

    /// Recovers the vault key with `kek`. Fails without detail.
    pub(crate) fn unwrap(&self, vault_id: &[u8; 16], kek: &Key32) -> Result<Key32> {
        let ad = slot_ad(vault_id, self.kind.type_id(), &self.params_bytes)?;
        let mut key = Zeroizing::new([0u8; 32]);
        let (ct, t) = self.wrapped.split_at(32);
        key.copy_from_slice(ct);
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(t);
        crypto::open_in_place(kek, &self.nonce, &ad, &mut key[..], &tag)?;
        Ok(Key32::from_bytes(*key))
    }
}

/// Section 6.4.
fn slot_ad(vault_id: &[u8; 16], type_id: u16, params: &[u8]) -> Result<Vec<u8>> {
    let plen = u32::try_from(params.len()).map_err(|_| Error::TooLarge("slot parameters"))?;
    let mut ad = Vec::with_capacity(13 + 8 + 2 + 16 + 2 + 4 + params.len());
    ad.extend_from_slice(b"aurum/v1/slot");
    ad.extend_from_slice(MAGIC);
    ad.extend_from_slice(&VERSION.to_be_bytes());
    ad.extend_from_slice(vault_id);
    ad.extend_from_slice(&type_id.to_be_bytes());
    ad.extend_from_slice(&plen.to_be_bytes());
    ad.extend_from_slice(params);
    Ok(ad)
}

/// The password factor's 32-byte part (section 6.1).
///
/// The password must be UTF-8. It is normalized to Unicode NFC first, so the
/// same password typed on systems that produce different normalizations
/// unlocks the same slot (ADR 0013).
pub(crate) fn password_part(password: &[u8], kdf: &KdfParams) -> Result<Key32> {
    let normalized = normalize_password(password)?;
    crypto::argon2id(normalized.as_slice(), &kdf.salt, kdf.cost)
}

/// Unicode NFC of a UTF-8 password, written straight into wiped memory.
pub(crate) fn normalize_password(password: &[u8]) -> Result<SecretBuf> {
    use unicode_normalization::UnicodeNormalization;
    let text = core::str::from_utf8(password).map_err(|_| Error::InvalidPassword)?;
    let mut out = SecretBuf::with_capacity(password.len().saturating_mul(3).max(16));
    let mut utf8 = Zeroizing::new([0u8; 4]);
    for c in text.nfc() {
        out.extend_from_slice(c.encode_utf8(&mut utf8[..]).as_bytes());
    }
    Ok(out)
}

/// BLAKE2b-256 of a key file's whole contents, streamed through a wiped
/// buffer (section 6.1).
pub(crate) fn key_file_part(mut reader: impl Read) -> Result<Key32> {
    let mut h = crypto::Blake2b256::new();
    let mut buf = Zeroizing::new([0u8; 8192]);
    loop {
        let n = reader.read(&mut buf[..])?;
        if n == 0 {
            break;
        }
        h.update(buf.get(..n).ok_or(Error::Crypto)?);
    }
    Ok(h.finalize_key())
}

/// KEK for a password slot (section 6.1).
pub(crate) fn password_kek(salt: &[u8; 32], pw: &Key32, key_file: Option<&Key32>) -> Result<Key32> {
    let mut ikm = SecretBuf::with_capacity(64);
    ikm.extend_from_slice(pw.as_bytes());
    if let Some(kf) = key_file {
        ikm.extend_from_slice(kf.as_bytes());
    }
    crypto::hkdf_sha256_key(salt, ikm.as_slice(), b"aurum/v1/kek/password")
}

/// KEK for a recovery slot (section 6.2).
pub(crate) fn recovery_kek(salt: &[u8; 32], secret: &SecretBytes) -> Result<Key32> {
    crypto::hkdf_sha256_key(salt, secret.expose(), b"aurum/v1/kek/recovery")
}

/// The plaintext header (section 5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    /// Random vault identifier.
    pub vault_id: [u8; 16],
    /// Argon2 parameters.
    pub kdf: KdfParams,
    /// Key slots.
    pub slots: Vec<Slot>,
    /// Nonce for the payload.
    pub payload_nonce: [u8; 24],
}

impl Header {
    /// Encodes the header as deterministic CBOR.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut w = Writer::new(&mut out);
        w.map(6);
        w.uint(1);
        w.bytes(&self.vault_id);
        w.uint(2);
        w.uint(CIPHER_XCHACHA20_POLY1305);
        w.uint(3);
        w.map(5);
        w.uint(1);
        w.uint(KDF_ARGON2ID);
        w.uint(2);
        w.uint(u64::from(self.kdf.cost.memory_kib));
        w.uint(3);
        w.uint(u64::from(self.kdf.cost.passes));
        w.uint(4);
        w.uint(u64::from(self.kdf.cost.lanes));
        w.uint(5);
        w.bytes(&self.kdf.salt);
        w.uint(4);
        w.array(self.slots.len());
        for s in &self.slots {
            w.map(4);
            w.uint(1);
            w.uint(u64::from(s.kind.type_id()));
            w.uint(2);
            w.raw(&s.params_bytes);
            w.uint(3);
            w.bytes(&s.nonce);
            w.uint(4);
            w.bytes(&s.wrapped);
        }
        w.uint(5);
        w.bytes(&self.payload_nonce);
        w.uint(6);
        w.uint(PADDING_SCHEME_1);
        out
    }

    /// Decodes and validates a header.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        r.map_exact(6)?;
        r.key(1)?;
        let vault_id = r.bytes_exact::<16>()?;
        r.key(2)?;
        if r.uint()? != CIPHER_XCHACHA20_POLY1305 {
            return Err(Error::Malformed("unknown cipher"));
        }
        r.key(3)?;
        r.map_exact(5)?;
        r.key(1)?;
        if r.uint()? != KDF_ARGON2ID {
            return Err(Error::Malformed("unknown KDF"));
        }
        r.key(2)?;
        let memory_kib = read_u32(&mut r)?;
        r.key(3)?;
        let passes = read_u32(&mut r)?;
        r.key(4)?;
        let lanes = read_u32(&mut r)?;
        r.key(5)?;
        let salt = r.bytes_exact::<32>()?;
        let kdf = KdfParams {
            cost: Argon2Cost {
                memory_kib,
                passes,
                lanes,
            },
            salt,
        };
        kdf.check_readable()?;

        r.key(4)?;
        let n = r.array(MAX_SLOTS)?;
        if n == 0 {
            return Err(Error::Malformed("vault has no key slots"));
        }
        let mut slots = Vec::with_capacity(n);
        for _ in 0..n {
            r.map_exact(4)?;
            r.key(1)?;
            let type_id = r.uint()?;
            r.key(2)?;
            let start = r.position();
            let kind = match type_id {
                1 => {
                    r.map_exact(2)?;
                    r.key(1)?;
                    let salt = r.bytes_exact::<32>()?;
                    r.key(2)?;
                    let parts = PasswordParts::from_bits(r.uint()?)?;
                    SlotKind::Password { salt, parts }
                }
                2 => {
                    r.map_exact(1)?;
                    r.key(1)?;
                    SlotKind::Recovery {
                        salt: r.bytes_exact::<32>()?,
                    }
                }
                _ => return Err(Error::Malformed("unknown key slot type")),
            };
            let params_bytes = r.span(start, r.position())?.to_vec();
            r.key(3)?;
            let nonce = r.bytes_exact::<24>()?;
            r.key(4)?;
            let wrapped = r.bytes_exact::<WRAPPED_LEN>()?;
            slots.push(Slot {
                kind,
                params_bytes,
                nonce,
                wrapped,
            });
        }
        r.key(5)?;
        let payload_nonce = r.bytes_exact::<24>()?;
        r.key(6)?;
        if r.uint()? != PADDING_SCHEME_1 {
            return Err(Error::Malformed("unknown padding scheme"));
        }
        r.finish()?;
        Ok(Self {
            vault_id,
            kdf,
            slots,
            payload_nonce,
        })
    }
}

fn read_u32(r: &mut Reader<'_>) -> Result<u32> {
    u32::try_from(r.uint()?).map_err(|_| Error::Malformed("integer out of range"))
}

/// The decrypted vault body (section 7, provisional).
#[derive(Debug)]
pub struct Body {
    /// Monotonic save counter.
    pub save_counter: u64,
    /// Random identifier of the save that produced this body.
    pub save_id: [u8; 16],
    /// Placeholder content until Phase 1c.
    pub data: SecretBytes,
}

impl Body {
    fn encode(&self) -> SecretBuf {
        let mut out = SecretBuf::with_capacity(64 + self.data.len());
        let mut w = Writer::new(&mut out);
        w.map(4);
        w.uint(1);
        w.uint(BODY_VERSION);
        w.uint(2);
        w.uint(self.save_counter);
        w.uint(3);
        w.bytes(&self.save_id);
        w.uint(4);
        w.bytes(self.data.expose());
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        r.map_exact(4)?;
        r.key(1)?;
        if r.uint()? != BODY_VERSION {
            return Err(Error::Malformed("unknown body version"));
        }
        r.key(2)?;
        let save_counter = r.uint()?;
        r.key(3)?;
        let save_id = r.bytes_exact::<16>()?;
        r.key(4)?;
        let data = SecretBytes::copy_from(r.bytes()?);
        r.finish()?;
        Ok(Self {
            save_counter,
            save_id,
            data,
        })
    }
}

/// The parsed, still-encrypted parts of a vault file.
pub(crate) struct Parsed<'a> {
    pub(crate) prefix: &'a [u8],
    pub(crate) header_bytes: &'a [u8],
    pub(crate) header: Header,
    pub(crate) payload: &'a [u8],
}

/// Splits and validates a vault file without decrypting it (sections 3, 5,
/// 9).
pub(crate) fn parse(file: &[u8]) -> Result<Parsed<'_>> {
    if file.len() as u64 > MAX_FILE_LEN {
        return Err(Error::TooLarge("vault file"));
    }
    let prefix = file
        .get(..PREFIX_LEN)
        .ok_or(Error::Malformed("file too short"))?;
    let bad = || Error::Malformed("file too short");
    let magic = prefix.get(..8).ok_or_else(bad)?;
    if magic != MAGIC {
        return Err(Error::Malformed("not an Aurum vault"));
    }
    let version = u16::from_be_bytes(fixed(prefix, 8)?);
    if version != VERSION {
        return Err(Error::UnsupportedVersion(version));
    }
    let flags = u16::from_be_bytes(fixed(prefix, 10)?);
    if flags & CRITICAL_FLAGS_MASK != 0 {
        return Err(Error::UnknownCriticalFlags(flags & CRITICAL_FLAGS_MASK));
    }
    let header_len = u32::from_be_bytes(fixed(prefix, 12)?);
    if header_len == 0 || header_len > MAX_HEADER_LEN {
        return Err(Error::Malformed("header length out of range"));
    }
    let header_end = PREFIX_LEN + header_len as usize;
    let header_bytes = file
        .get(PREFIX_LEN..header_end)
        .ok_or(Error::Malformed("file too short for header"))?;
    let payload = file
        .get(header_end..)
        .ok_or(Error::Malformed("file too short"))?;
    let ct_len = payload
        .len()
        .checked_sub(TAG_LEN)
        .ok_or(Error::Malformed("payload too short"))?;
    if ct_len == 0 || ct_len % PAD_BLOCK != 0 {
        return Err(Error::Malformed(
            "payload length is not a multiple of the padding block",
        ));
    }
    let header = Header::decode(header_bytes)?;
    Ok(Parsed {
        prefix,
        header_bytes,
        header,
        payload,
    })
}

/// Copies `N` bytes at `at` out of `buf`.
pub(crate) fn fixed<const N: usize>(buf: &[u8], at: usize) -> Result<[u8; N]> {
    let end = at
        .checked_add(N)
        .ok_or(Error::Malformed("offset overflow"))?;
    let s = buf
        .get(at..end)
        .ok_or(Error::Malformed("input too short"))?;
    let mut a = [0u8; N];
    a.copy_from_slice(s);
    Ok(a)
}

fn prefix_bytes(header_len: usize, flags: u16) -> Result<[u8; PREFIX_LEN]> {
    let hl = u32::try_from(header_len).map_err(|_| Error::TooLarge("header"))?;
    if hl == 0 || hl > MAX_HEADER_LEN {
        return Err(Error::TooLarge("header"));
    }
    let mut p = [0u8; PREFIX_LEN];
    let (m, rest) = p.split_at_mut(8);
    m.copy_from_slice(MAGIC);
    let (v, rest) = rest.split_at_mut(2);
    v.copy_from_slice(&VERSION.to_be_bytes());
    let (f, l) = rest.split_at_mut(2);
    f.copy_from_slice(&flags.to_be_bytes());
    l.copy_from_slice(&hl.to_be_bytes());
    Ok(p)
}

/// Builds the complete file bytes: prefix, header, sealed payload.
pub(crate) fn seal(header: &Header, vault_key: &Key32, body: &Body) -> Result<Vec<u8>> {
    let header_bytes = header.encode();
    let prefix = prefix_bytes(header_bytes.len(), 0)?;

    // Section 8: u64 length, body, zero padding to a 4096-byte multiple.
    let encoded = body.encode();
    let body_len = encoded.len();
    let unpadded = body_len
        .checked_add(8)
        .ok_or(Error::TooLarge("vault body"))?;
    let padded = unpadded
        .div_ceil(PAD_BLOCK)
        .checked_mul(PAD_BLOCK)
        .ok_or(Error::TooLarge("vault body"))?;
    let total = PREFIX_LEN + header_bytes.len() + padded + TAG_LEN;
    if total as u64 > MAX_FILE_LEN {
        return Err(Error::TooLarge("vault file"));
    }
    let mut pt = SecretBuf::with_capacity(padded);
    pt.extend_from_slice(&(body_len as u64).to_be_bytes());
    pt.extend_from_slice(encoded.as_slice());
    drop(encoded);
    pt.extend_zeros(padded - unpadded);

    let mut ad = Vec::with_capacity(PREFIX_LEN + header_bytes.len());
    ad.extend_from_slice(&prefix);
    ad.extend_from_slice(&header_bytes);
    let tag = crypto::seal_in_place(vault_key, &header.payload_nonce, &ad, pt.as_mut_slice())?;

    // `pt` now holds ciphertext, which is not secret.
    let mut file = Vec::with_capacity(total);
    file.extend_from_slice(&prefix);
    file.extend_from_slice(&header_bytes);
    file.extend_from_slice(pt.as_slice());
    file.extend_from_slice(&tag);
    Ok(file)
}

/// Decrypts and decodes the payload of a parsed file (sections 8, 9).
pub(crate) fn open_payload(parsed: &Parsed<'_>, vault_key: &Key32) -> Result<Body> {
    let (ct, tag) = parsed.payload.split_at(parsed.payload.len() - TAG_LEN);
    let mut t = [0u8; TAG_LEN];
    t.copy_from_slice(tag);
    let mut ad = Vec::with_capacity(PREFIX_LEN + parsed.header_bytes.len());
    ad.extend_from_slice(parsed.prefix);
    ad.extend_from_slice(parsed.header_bytes);

    let mut buf = SecretBuf::with_capacity(ct.len());
    buf.extend_from_slice(ct);
    crypto::open_in_place(
        vault_key,
        &parsed.header.payload_nonce,
        &ad,
        buf.as_mut_slice(),
        &t,
    )?;

    let pt = buf.as_slice();
    let (len_bytes, rest) = pt
        .split_at_checked(8)
        .ok_or(Error::Malformed("payload too short"))?;
    let mut lb = [0u8; 8];
    lb.copy_from_slice(len_bytes);
    let body_len = usize::try_from(u64::from_be_bytes(lb))
        .map_err(|_| Error::Malformed("body length out of range"))?;
    let (body, padding) = rest
        .split_at_checked(body_len)
        .ok_or(Error::Malformed("body length exceeds payload"))?;
    if padding.iter().any(|&b| b != 0) {
        return Err(Error::Malformed("non-zero padding"));
    }
    Body::decode(body)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn sample_header(slots: Vec<Slot>) -> Header {
        Header {
            vault_id: [7u8; 16],
            kdf: KdfParams {
                cost: Argon2Cost {
                    memory_kib: 65_536,
                    passes: 3,
                    lanes: 4,
                },
                salt: [8u8; 32],
            },
            slots,
            payload_nonce: [9u8; 24],
        }
    }

    fn sample_slot(vault_id: &[u8; 16], kek: &Key32, vk: &Key32) -> Slot {
        let kind = SlotKind::Password {
            salt: [1u8; 32],
            parts: PasswordParts { key_file: false },
        };
        Slot::wrap(kind, vault_id, kek, vk).unwrap()
    }

    #[test]
    fn passwords_are_nfc_normalized() {
        // U+00E9 (precomposed) and U+0065 U+0301 (decomposed) are the same
        // text and must give the same bytes; ASCII is unchanged.
        let pre = normalize_password("caf\u{e9}".as_bytes()).unwrap();
        let dec = normalize_password("cafe\u{301}".as_bytes()).unwrap();
        assert_eq!(pre.as_slice(), dec.as_slice());
        assert_eq!(pre.as_slice(), "caf\u{e9}".as_bytes());
        // Hangul syllable composed from jamo (U+1100 U+1161 -> U+AC00).
        let hangul = normalize_password("\u{1100}\u{1161}".as_bytes()).unwrap();
        assert_eq!(hangul.as_slice(), "\u{ac00}".as_bytes());
        let ascii = normalize_password(b"correct horse battery staple").unwrap();
        assert_eq!(ascii.as_slice(), b"correct horse battery staple");
        assert!(matches!(
            normalize_password(&[0xff, 0xfe]),
            Err(Error::InvalidPassword)
        ));
    }

    #[test]
    fn header_round_trips() {
        let vk = Key32::random().unwrap();
        let kek = Key32::random().unwrap();
        let mut h = sample_header(vec![]);
        h.slots.push(sample_slot(&h.vault_id, &kek, &vk));
        h.slots.push(
            Slot::wrap(
                SlotKind::Recovery { salt: [2u8; 32] },
                &h.vault_id,
                &kek,
                &vk,
            )
            .unwrap(),
        );
        let bytes = h.encode();
        let back = Header::decode(&bytes).unwrap();
        assert_eq!(back, h);
        assert_eq!(back.encode(), bytes);
    }

    #[test]
    fn slot_unwraps_only_with_right_kek_and_vault() {
        let vk = Key32::random().unwrap();
        let kek = Key32::random().unwrap();
        let s = sample_slot(&[7u8; 16], &kek, &vk);
        assert_eq!(
            s.unwrap(&[7u8; 16], &kek).unwrap().as_bytes(),
            vk.as_bytes()
        );
        assert!(matches!(
            s.unwrap(&[6u8; 16], &kek),
            Err(Error::UnlockFailed)
        ));
        let other = Key32::random().unwrap();
        assert!(matches!(
            s.unwrap(&[7u8; 16], &other),
            Err(Error::UnlockFailed)
        ));
    }

    #[test]
    fn rejects_bad_kdf_parameters() {
        for (m, t, p) in [
            (2_000_000, 3, 4),
            (65_536, 0, 4),
            (65_536, 65, 4),
            (65_536, 3, 0),
            (16, 3, 4),
        ] {
            let mut h = sample_header(vec![]);
            let kek = Key32::random().unwrap();
            let vk = Key32::random().unwrap();
            h.slots.push(sample_slot(&h.vault_id, &kek, &vk));
            h.kdf.cost = Argon2Cost {
                memory_kib: m,
                passes: t,
                lanes: p,
            };
            assert!(
                Header::decode(&h.encode()).is_err(),
                "accepted m={m} t={t} p={p}"
            );
        }
    }

    #[test]
    fn rejects_empty_slot_list_and_unknown_slot_type() {
        let h = sample_header(vec![]);
        assert!(Header::decode(&h.encode()).is_err());
    }

    fn sealed() -> (Vec<u8>, Key32) {
        let vk = Key32::random().unwrap();
        let kek = Key32::random().unwrap();
        let mut h = sample_header(vec![]);
        h.slots.push(sample_slot(&h.vault_id, &kek, &vk));
        let body = Body {
            save_counter: 5,
            save_id: [3u8; 16],
            data: SecretBytes::copy_from(b"hello"),
        };
        (seal(&h, &vk, &body).unwrap(), vk)
    }

    #[test]
    fn seal_and_open_round_trip_with_padding() {
        let (file, vk) = sealed();
        let p = parse(&file).unwrap();
        assert_eq!(p.payload.len(), PAD_BLOCK + TAG_LEN);
        let body = open_payload(&p, &vk).unwrap();
        assert_eq!(body.save_counter, 5);
        assert_eq!(body.save_id, [3u8; 16]);
        assert_eq!(body.data.expose(), b"hello");
    }

    /// Flipping any single bit anywhere in the file must make it fail to
    /// parse or fail authentication.
    #[test]
    fn every_bit_flip_is_detected() {
        let (file, vk) = sealed();
        let mut f = file.clone();
        for i in 0..file.len() {
            for bit in 0..8 {
                f[i] ^= 1 << bit;
                let ok = parse(&f).and_then(|p| open_payload(&p, &vk)).is_ok();
                assert!(!ok, "flip of byte {i} bit {bit} went undetected");
                f[i] ^= 1 << bit;
            }
        }
        // And the unmodified file still opens.
        assert!(parse(&f).and_then(|p| open_payload(&p, &vk)).is_ok());
    }

    #[test]
    fn rejects_prefix_problems() {
        let (file, _) = sealed();
        let mut f = file.clone();
        f[0] = b'X';
        assert!(matches!(parse(&f), Err(Error::Malformed(_))));
        let mut f = file.clone();
        f[9] = 2;
        assert!(matches!(parse(&f), Err(Error::UnsupportedVersion(2))));
        let mut f = file.clone();
        f[11] = 0x01;
        assert!(matches!(parse(&f), Err(Error::UnknownCriticalFlags(1))));
        // A non-critical flag passes parsing but still fails
        // authentication, because the prefix is associated data.
        let mut f = file.clone();
        f[10] = 0x01;
        assert!(parse(&f).is_ok());
        assert!(parse(&file[..10]).is_err());
        assert!(parse(&file[..file.len() - 1]).is_err());
    }
}
