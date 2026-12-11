// SPDX-License-Identifier: GPL-3.0-only

//! Recovery codes (`docs/format-v1.md` section 6.3): 160 random bits plus a
//! 15-bit typo check, written as 35 Crockford Base32 characters in groups of
//! five.

use std::fmt;

use zeroize::Zeroizing;

use crate::crypto;
use crate::error::{Error, Result};
use crate::secret::{SecretBuf, SecretBytes};

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const SECRET_LEN: usize = 20;
const CHARS: usize = 35;
const GROUP: usize = 5;

/// A recovery code as shown to the user. Secret: it unlocks the vault.
pub struct RecoveryCode(SecretBytes);

impl RecoveryCode {
    /// The code text, for example `ABCDE-FGHJK-...`.
    pub fn expose(&self) -> &str {
        // Built only from ASCII alphabet characters and hyphens.
        core::str::from_utf8(self.0.expose()).unwrap_or("")
    }
}

impl fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

fn check_bits(secret: &[u8]) -> u16 {
    let h = crypto::sha256(&[b"aurum/v1/recovery-check", secret]);
    // First 15 bits of the hash.
    (u16::from_be_bytes([h[0], h[1]])) >> 1
}

/// Packs `secret ‖ check` into 22 bytes, most significant bit first; the
/// last bit is zero padding.
fn pack(secret: &[u8], check: u16) -> Zeroizing<[u8; 22]> {
    let mut bits = Zeroizing::new([0u8; 22]);
    let tail = (check << 1).to_be_bytes();
    for (d, s) in bits
        .iter_mut()
        .zip(secret.iter().take(SECRET_LEN).chain(tail.iter()))
    {
        *d = *s;
    }
    bits
}

fn bit(bits: &[u8], i: usize) -> u8 {
    bits.get(i / 8).map_or(0, |b| (b >> (7 - (i % 8))) & 1)
}

fn set_bit(bits: &mut [u8], i: usize, v: u8) {
    if let Some(b) = bits.get_mut(i / 8) {
        *b |= (v & 1) << (7 - (i % 8));
    }
}

/// Generates a new random secret and its display code.
pub(crate) fn generate() -> Result<(SecretBytes, RecoveryCode)> {
    let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
    crypto::random_fill(&mut secret[..])?;
    let code = encode(&secret[..]);
    Ok((SecretBytes::copy_from(&secret[..]), code))
}

fn encode(secret: &[u8]) -> RecoveryCode {
    let bits = pack(secret, check_bits(secret));
    let mut out = SecretBuf::with_capacity(CHARS + CHARS / GROUP);
    for c in 0..CHARS {
        if c > 0 && c % GROUP == 0 {
            out.push(b'-');
        }
        let mut v = 0usize;
        for j in 0..5 {
            v = (v << 1) | usize::from(bit(&bits[..], c * 5 + j));
        }
        // `v` < 32 because it has five bits.
        out.push(ALPHABET.get(v).copied().unwrap_or(b'0'));
    }
    RecoveryCode(SecretBytes::copy_from(out.as_slice()))
}

fn decode_char(c: u8) -> Option<u8> {
    let c = c.to_ascii_uppercase();
    let c = match c {
        b'O' => b'0',
        b'I' | b'L' => b'1',
        other => other,
    };
    ALPHABET
        .iter()
        .position(|&a| a == c)
        .and_then(|p| u8::try_from(p).ok())
}

/// Parses a typed recovery code into its 20-byte secret.
pub(crate) fn parse(text: &str) -> Result<SecretBytes> {
    let mut bits = Zeroizing::new([0u8; 22]);
    let mut n = 0usize;
    for &c in text.as_bytes() {
        if c == b'-' || c == b' ' {
            continue;
        }
        let v = decode_char(c).ok_or(Error::InvalidRecoveryCode)?;
        if n >= CHARS {
            return Err(Error::InvalidRecoveryCode);
        }
        for j in 0..5 {
            set_bit(&mut bits[..], n * 5 + j, v >> (4 - j));
        }
        n += 1;
    }
    if n != CHARS {
        return Err(Error::InvalidRecoveryCode);
    }
    let (secret, tail) = bits.split_at(SECRET_LEN);
    let tail: [u8; 2] = crate::format::fixed(tail, 0).map_err(|_| Error::InvalidRecoveryCode)?;
    let check = u16::from_be_bytes(tail) >> 1;
    let pad = tail[1] & 1;
    let ok = crypto::ct_eq(&check.to_be_bytes(), &check_bits(secret).to_be_bytes()) && pad == 0;
    if !ok {
        return Err(Error::InvalidRecoveryCode);
    }
    Ok(SecretBytes::copy_from(secret))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_format() {
        let (secret, code) = generate().unwrap();
        let text = code.expose();
        assert_eq!(text.len(), 41);
        assert_eq!(text.split('-').count(), 7);
        assert!(text.split('-').all(|g| g.len() == 5));
        assert_eq!(parse(text).unwrap().expose(), secret.expose());
        // Case-insensitive, spaces allowed, ambiguous letters mapped.
        let loose = text.to_lowercase().replace('-', " ");
        assert_eq!(parse(&loose).unwrap().expose(), secret.expose());
        let swapped = text.replace('0', "O").replace('1', "l");
        assert_eq!(parse(&swapped).unwrap().expose(), secret.expose());
        assert_eq!(format!("{code:?}"), "[REDACTED]");
    }

    #[test]
    fn catches_typos() {
        let (_, code) = generate().unwrap();
        let text = code.expose().replace('-', "");
        let bytes = text.as_bytes();
        let mut caught = 0;
        let mut total = 0;
        for i in 0..bytes.len() {
            for &a in ALPHABET {
                if a == bytes[i] {
                    continue;
                }
                let mut t = bytes.to_vec();
                t[i] = a;
                total += 1;
                if parse(core::str::from_utf8(&t).unwrap()).is_err() {
                    caught += 1;
                }
            }
        }
        // A 15-bit check misses about 1 in 32768 random changes.
        assert!(caught * 1000 >= total * 999, "caught {caught} of {total}");
    }

    #[test]
    fn rejects_wrong_length_and_characters() {
        assert!(parse("").is_err());
        assert!(parse("ABCDE").is_err());
        assert!(parse(&"A".repeat(36)).is_err());
        assert!(parse(&"U".repeat(35)).is_err());
    }

    /// Known answer for a fixed secret, independent of randomness.
    #[test]
    fn fixed_secret_encodes_deterministically() {
        let code = encode(&[0u8; 20]);
        let text = code.expose();
        assert!(text.starts_with("00000-00000-00000-00000-00000-00000-"));
        assert_eq!(parse(text).unwrap().expose(), &[0u8; 20]);
    }
}
