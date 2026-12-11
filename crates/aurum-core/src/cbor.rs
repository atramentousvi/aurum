// SPDX-License-Identifier: GPL-3.0-only

//! A minimal, strict CBOR (RFC 8949) codec for the profile in
//! `docs/format-v1.md` section 4. See ADR 0009.
//!
//! - Major types 0, 2, 3, 4, 5 and the simple values `false` and `true`.
//! - Shortest encodings only; no indefinite lengths, tags, floats, `null`
//!   or negative integers.
//! - Declared lengths are checked against the remaining input before any
//!   allocation; byte and text strings are returned as borrowed slices of
//!   the input, so decoding a secret makes no intermediate copy.
//! - The reader has no recursion: callers walk a fixed schema.

use crate::error::{Error, Result};
use crate::secret::SecretBuf;

const MAJOR_UINT: u8 = 0;
const MAJOR_BYTES: u8 = 2;
const MAJOR_TEXT: u8 = 3;
const MAJOR_ARRAY: u8 = 4;
const MAJOR_MAP: u8 = 5;

const FALSE: u8 = 0xF4;
const TRUE: u8 = 0xF5;

/// Destination for encoded bytes.
pub(crate) trait Sink {
    fn put(&mut self, bytes: &[u8]);
}

impl Sink for Vec<u8> {
    fn put(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

impl Sink for SecretBuf {
    fn put(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

/// Writes CBOR items in shortest form. Callers are responsible for writing
/// map keys in increasing order; the strict reader rejects anything else,
/// and round-trip tests check every schema.
pub(crate) struct Writer<'a, S: Sink> {
    out: &'a mut S,
}

impl<'a, S: Sink> Writer<'a, S> {
    pub(crate) fn new(out: &'a mut S) -> Self {
        Self { out }
    }

    fn head(&mut self, major: u8, arg: u64) {
        let m = major << 5;
        if arg < 24 {
            // `arg < 24` so the cast is lossless.
            self.out.put(&[m | arg as u8]);
        } else if let Ok(v) = u8::try_from(arg) {
            self.out.put(&[m | 24, v]);
        } else if let Ok(v) = u16::try_from(arg) {
            self.out.put(&[m | 25]);
            self.out.put(&v.to_be_bytes());
        } else if let Ok(v) = u32::try_from(arg) {
            self.out.put(&[m | 26]);
            self.out.put(&v.to_be_bytes());
        } else {
            self.out.put(&[m | 27]);
            self.out.put(&arg.to_be_bytes());
        }
    }

    /// Writes bytes that are already a complete CBOR item in this profile.
    pub(crate) fn raw(&mut self, item: &[u8]) {
        self.out.put(item);
    }

    pub(crate) fn uint(&mut self, v: u64) {
        self.head(MAJOR_UINT, v);
    }

    pub(crate) fn bytes(&mut self, b: &[u8]) {
        self.head(MAJOR_BYTES, b.len() as u64);
        self.out.put(b);
    }

    #[allow(dead_code)] // Used by the entry model in Phase 1c.
    pub(crate) fn text(&mut self, s: &str) {
        self.head(MAJOR_TEXT, s.len() as u64);
        self.out.put(s.as_bytes());
    }

    pub(crate) fn array(&mut self, len: usize) {
        self.head(MAJOR_ARRAY, len as u64);
    }

    pub(crate) fn map(&mut self, len: usize) {
        self.head(MAJOR_MAP, len as u64);
    }

    #[allow(dead_code)] // Used by the entry model in Phase 1c.
    pub(crate) fn bool(&mut self, b: bool) {
        self.out.put(&[if b { TRUE } else { FALSE }]);
    }
}

/// Reads CBOR items from a byte slice under the strict profile.
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(Error::Malformed("CBOR length overflow"))?;
        let s = self
            .buf
            .get(self.pos..end)
            .ok_or(Error::Malformed("CBOR item truncated"))?;
        self.pos = end;
        Ok(s)
    }

    fn byte(&mut self) -> Result<u8> {
        let s = self.take(1)?;
        s.first()
            .copied()
            .ok_or(Error::Malformed("CBOR item truncated"))
    }

    /// Reads an initial byte and its argument, enforcing shortest form.
    fn head(&mut self) -> Result<(u8, u8, u64)> {
        let ib = self.byte()?;
        let major = ib >> 5;
        let ai = ib & 0x1F;
        let arg = match ai {
            0..=23 => u64::from(ai),
            24 => {
                let v = u64::from(self.byte()?);
                if v < 24 {
                    return Err(Error::Malformed("CBOR integer not in shortest form"));
                }
                v
            }
            25 => {
                let v = u64::from(u16::from_be_bytes(self.array_n::<2>()?));
                if v <= 0xFF {
                    return Err(Error::Malformed("CBOR integer not in shortest form"));
                }
                v
            }
            26 => {
                let v = u64::from(u32::from_be_bytes(self.array_n::<4>()?));
                if v <= 0xFFFF {
                    return Err(Error::Malformed("CBOR integer not in shortest form"));
                }
                v
            }
            27 => {
                let v = u64::from_be_bytes(self.array_n::<8>()?);
                if v <= 0xFFFF_FFFF {
                    return Err(Error::Malformed("CBOR integer not in shortest form"));
                }
                v
            }
            // 28-30 are reserved; 31 is an indefinite length or break.
            _ => return Err(Error::Malformed("CBOR indefinite or reserved encoding")),
        };
        Ok((major, ai, arg))
    }

    fn array_n<const N: usize>(&mut self) -> Result<[u8; N]> {
        let s = self.take(N)?;
        let mut a = [0u8; N];
        a.copy_from_slice(s);
        Ok(a)
    }

    fn expect(&mut self, want: u8) -> Result<u64> {
        let (major, _ai, arg) = self.head()?;
        if major != want {
            return Err(Error::Malformed("unexpected CBOR type"));
        }
        Ok(arg)
    }

    fn len(&mut self, major: u8) -> Result<usize> {
        let n = self.expect(major)?;
        let n = usize::try_from(n).map_err(|_| Error::Malformed("CBOR length overflow"))?;
        // Every element needs at least one byte, so a length beyond the
        // remaining input is malformed, whatever the type.
        if n > self.remaining() {
            return Err(Error::Malformed("CBOR length exceeds input"));
        }
        Ok(n)
    }

    pub(crate) fn uint(&mut self) -> Result<u64> {
        self.expect(MAJOR_UINT)
    }

    pub(crate) fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.len(MAJOR_BYTES)?;
        self.take(n)
    }

    pub(crate) fn bytes_exact<const N: usize>(&mut self) -> Result<[u8; N]> {
        let b = self.bytes()?;
        let mut a = [0u8; N];
        if b.len() != N {
            return Err(Error::Malformed("CBOR byte string has the wrong length"));
        }
        a.copy_from_slice(b);
        Ok(a)
    }

    #[allow(dead_code)] // Used by the entry model in Phase 1c.
    pub(crate) fn text(&mut self) -> Result<&'a str> {
        let n = self.len(MAJOR_TEXT)?;
        let b = self.take(n)?;
        core::str::from_utf8(b).map_err(|_| Error::Malformed("CBOR text is not UTF-8"))
    }

    /// Reads an array header and returns its length, which must not exceed
    /// `max`.
    pub(crate) fn array(&mut self, max: usize) -> Result<usize> {
        let n = self.len(MAJOR_ARRAY)?;
        if n > max {
            return Err(Error::TooLarge("CBOR array"));
        }
        Ok(n)
    }

    /// Reads a map header and checks it has exactly `n` entries.
    pub(crate) fn map_exact(&mut self, n: usize) -> Result<()> {
        if self.len(MAJOR_MAP)? != n {
            return Err(Error::Malformed("CBOR map has unexpected keys"));
        }
        Ok(())
    }

    /// Reads a map key and checks it is `want`. Calling this with keys in
    /// increasing order, after `map_exact`, enforces both key order and the
    /// absence of unknown or duplicate keys.
    pub(crate) fn key(&mut self, want: u64) -> Result<()> {
        if self.uint()? != want {
            return Err(Error::Malformed("CBOR map has unexpected keys"));
        }
        Ok(())
    }

    #[allow(dead_code)] // Used by the entry model in Phase 1c.
    pub(crate) fn bool(&mut self) -> Result<bool> {
        match self.byte()? {
            FALSE => Ok(false),
            TRUE => Ok(true),
            _ => Err(Error::Malformed("expected CBOR boolean")),
        }
    }

    /// Current offset, for capturing the raw bytes of an item.
    pub(crate) fn position(&self) -> usize {
        self.pos
    }

    /// The input between two offsets returned by [`Reader::position`].
    pub(crate) fn span(&self, start: usize, end: usize) -> Result<&'a [u8]> {
        self.buf
            .get(start..end)
            .ok_or(Error::Malformed("CBOR span out of range"))
    }

    /// Fails unless the whole input has been consumed.
    pub(crate) fn finish(&self) -> Result<()> {
        if self.pos != self.buf.len() {
            return Err(Error::Malformed("trailing bytes after CBOR item"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(f: impl FnOnce(&mut Writer<'_, Vec<u8>>)) -> Vec<u8> {
        let mut v = Vec::new();
        f(&mut Writer::new(&mut v));
        v
    }

    /// Encodings from RFC 8949 appendix A.
    #[test]
    fn writer_matches_rfc8949_appendix_a() {
        let cases: &[(u64, &[u8])] = &[
            (0, &[0x00]),
            (1, &[0x01]),
            (10, &[0x0a]),
            (23, &[0x17]),
            (24, &[0x18, 0x18]),
            (25, &[0x18, 0x19]),
            (100, &[0x18, 0x64]),
            (1000, &[0x19, 0x03, 0xe8]),
            (1_000_000, &[0x1a, 0x00, 0x0f, 0x42, 0x40]),
            (
                1_000_000_000_000,
                &[0x1b, 0x00, 0x00, 0x00, 0xe8, 0xd4, 0xa5, 0x10, 0x00],
            ),
            (
                u64::MAX,
                &[0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            ),
        ];
        for (v, want) in cases {
            assert_eq!(&enc(|w| w.uint(*v)), want, "uint {v}");
            let mut r = Reader::new(want);
            assert_eq!(r.uint().unwrap(), *v);
            r.finish().unwrap();
        }
        assert_eq!(enc(|w| w.bytes(&[])), [0x40]);
        assert_eq!(enc(|w| w.bytes(&[1, 2, 3, 4])), [0x44, 1, 2, 3, 4]);
        assert_eq!(enc(|w| w.text("")), [0x60]);
        assert_eq!(enc(|w| w.text("IETF")), [0x64, 0x49, 0x45, 0x54, 0x46]);
        assert_eq!(enc(|w| w.text("\u{fc}")), [0x62, 0xc3, 0xbc]);
        assert_eq!(enc(|w| w.bool(false)), [0xf4]);
        assert_eq!(enc(|w| w.bool(true)), [0xf5]);
        assert_eq!(enc(|w| w.array(0)), [0x80]);
        assert_eq!(enc(|w| w.map(0)), [0xa0]);
    }

    #[test]
    fn round_trip_structure() {
        let data = enc(|w| {
            w.map(3);
            w.uint(1);
            w.bytes(b"abc");
            w.uint(2);
            w.array(2);
            w.text("x");
            w.bool(true);
            w.uint(30);
            w.uint(500);
        });
        let mut r = Reader::new(&data);
        r.map_exact(3).unwrap();
        r.key(1).unwrap();
        assert_eq!(r.bytes().unwrap(), b"abc");
        r.key(2).unwrap();
        assert_eq!(r.array(2).unwrap(), 2);
        assert_eq!(r.text().unwrap(), "x");
        assert!(r.bool().unwrap());
        r.key(30).unwrap();
        assert_eq!(r.uint().unwrap(), 500);
        r.finish().unwrap();
    }

    fn rejects_uint(bytes: &[u8]) {
        assert!(Reader::new(bytes).uint().is_err(), "accepted {bytes:02x?}");
    }

    #[test]
    fn rejects_non_shortest_integers() {
        rejects_uint(&[0x18, 0x05]);
        rejects_uint(&[0x19, 0x00, 0xff]);
        rejects_uint(&[0x1a, 0x00, 0x00, 0xff, 0xff]);
        rejects_uint(&[0x1b, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
        // Non-shortest lengths are rejected too.
        assert!(Reader::new(&[0x58, 0x01, 0xaa]).bytes().is_err());
    }

    #[test]
    fn rejects_forbidden_types() {
        rejects_uint(&[0x20]); // negative integer
        rejects_uint(&[0xc0, 0x00]); // tag
        rejects_uint(&[0xf9, 0x3c, 0x00]); // half float
        rejects_uint(&[0xfb, 0, 0, 0, 0, 0, 0, 0, 0]); // double
        rejects_uint(&[0xf6]); // null
        rejects_uint(&[0xf7]); // undefined
        rejects_uint(&[0x1c]); // reserved
        assert!(Reader::new(&[0x5f, 0x41, 0x00, 0xff]).bytes().is_err()); // indefinite
        assert!(Reader::new(&[0x9f, 0xff]).array(10).is_err()); // indefinite
        assert!(Reader::new(&[0xbf, 0xff]).map_exact(0).is_err()); // indefinite
        assert!(Reader::new(&[0xf6]).bool().is_err());
    }

    #[test]
    fn rejects_lengths_beyond_input() {
        assert!(
            Reader::new(&[0x5a, 0xff, 0xff, 0xff, 0xff])
                .bytes()
                .is_err()
        );
        assert!(
            Reader::new(&[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff])
                .array(usize::MAX)
                .is_err()
        );
        assert!(Reader::new(&[0x43, 1, 2]).bytes().is_err());
        assert!(Reader::new(&[0x83, 1, 2]).array(3).is_err());
    }

    #[test]
    fn enforces_limits_keys_and_trailing_bytes() {
        assert!(matches!(
            Reader::new(&[0x83, 1, 2, 3]).array(2),
            Err(Error::TooLarge(_))
        ));
        // Wrong key order, unknown keys and duplicates all fail `key`.
        let data = enc(|w| {
            w.map(2);
            w.uint(2);
            w.uint(0);
            w.uint(1);
            w.uint(0);
        });
        let mut r = Reader::new(&data);
        r.map_exact(2).unwrap();
        assert!(r.key(1).is_err());
        assert!(Reader::new(&[0xa1, 1, 1]).map_exact(2).is_err());
        let mut r = Reader::new(&[0x01, 0x02]);
        r.uint().unwrap();
        assert!(r.finish().is_err());
        assert!(Reader::new(&[0x62, 0xff, 0xfe]).text().is_err());
        assert!(Reader::new(&[0x42, 1, 2]).bytes_exact::<3>().is_err());
    }
}
