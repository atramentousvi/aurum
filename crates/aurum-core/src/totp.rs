// SPDX-License-Identifier: GPL-3.0-only

//! One-time codes: HOTP (RFC 4226), TOTP (RFC 6238), Base32 secrets
//! (RFC 4648 section 6) and `otpauth://totp/` links (the Key Uri Format
//! description in the google-authenticator wiki). See ADR 0020.
//!
//! Secrets stay in wiped memory from the moment they are decoded. Codes are
//! short-lived but still secret, so [`OtpCode`] is wiped and redacted too.

use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::secret::SecretBytes;

/// The longest secret accepted, in bytes. RFC 4226 asks for at least 128
/// bits and recommends 160; real secrets are rarely above 64 bytes.
pub const MAX_SECRET_LEN: usize = 256;

/// The longest `otpauth://` link accepted, in bytes.
pub const MAX_URI_LEN: usize = 4096;

/// The longest period accepted, in seconds (one day).
pub const MAX_PERIOD: u32 = 86_400;

/// The HMAC hash function (RFC 6238 section 1.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    /// HMAC-SHA-1, the default.
    Sha1,
    /// HMAC-SHA-256.
    Sha256,
    /// HMAC-SHA-512.
    Sha512,
}

/// A TOTP configuration: the secret and its parameters.
pub struct Totp {
    secret: SecretBytes,
    algorithm: Algorithm,
    digits: u8,
    period: u32,
}

impl fmt::Debug for Totp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Totp")
            .field("secret", &"[REDACTED]")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .finish()
    }
}

/// A one-time code: 6 or 8 ASCII digits, wiped on drop.
pub struct OtpCode {
    digits: [u8; 8],
    len: usize,
}

impl OtpCode {
    /// The code as text.
    pub fn as_str(&self) -> &str {
        // Only ASCII digits are ever stored.
        self.digits
            .get(..self.len)
            .and_then(|d| core::str::from_utf8(d).ok())
            .unwrap_or_default()
    }
}

impl Drop for OtpCode {
    fn drop(&mut self) {
        self.digits.zeroize();
    }
}

impl fmt::Debug for OtpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// The issuer and account a link names. Neither is secret.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Label {
    /// The service, from the `issuer` parameter or the label prefix.
    pub issuer: Option<String>,
    /// The account name.
    pub account: String,
}

impl Totp {
    /// A TOTP configuration. `digits` must be 6 or 8 and `period` between 1
    /// and [`MAX_PERIOD`] seconds; the secret must not be empty or longer
    /// than [`MAX_SECRET_LEN`] bytes.
    pub fn new(secret: SecretBytes, algorithm: Algorithm, digits: u8, period: u32) -> Result<Self> {
        if secret.is_empty() {
            return Err(Error::InvalidInput("the TOTP secret is empty"));
        }
        if secret.len() > MAX_SECRET_LEN {
            return Err(Error::InvalidInput("the TOTP secret is too long"));
        }
        if digits != 6 && digits != 8 {
            return Err(Error::InvalidInput("TOTP codes have 6 or 8 digits"));
        }
        if period == 0 || period > MAX_PERIOD {
            return Err(Error::InvalidInput("the TOTP period is out of range"));
        }
        Ok(Self {
            secret,
            algorithm,
            digits,
            period,
        })
    }

    /// An `otpauth://totp/` link holding this configuration, labelled
    /// "Aurum", for export. It holds the secret and is wiped on drop.
    pub fn uri(&self) -> SecretBytes {
        let secret = base32_encode(self.secret.expose());
        let algorithm = match self.algorithm {
            Algorithm::Sha1 => "SHA1",
            Algorithm::Sha256 => "SHA256",
            Algorithm::Sha512 => "SHA512",
        };
        let tail = format!(
            "&algorithm={algorithm}&digits={}&period={}",
            self.digits, self.period
        );
        let head = b"otpauth://totp/Aurum?secret=";
        let mut out = crate::secret::SecretBuf::with_capacity(
            head.len() + secret.expose().len() + tail.len(),
        );
        out.extend_from_slice(head);
        out.extend_from_slice(secret.expose());
        out.extend_from_slice(tail.as_bytes());
        SecretBytes::copy_from(out.as_slice())
    }

    /// The secret.
    pub fn secret(&self) -> &SecretBytes {
        &self.secret
    }

    /// The hash function.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The number of digits, 6 or 8.
    pub fn digits(&self) -> u8 {
        self.digits
    }

    /// The period in seconds.
    pub fn period(&self) -> u32 {
        self.period
    }

    /// The code for `unix_time` seconds since 1970 (RFC 6238 with T0 = 0).
    pub fn code_at(&self, unix_time: u64) -> Result<OtpCode> {
        hotp(
            self.secret.expose(),
            self.algorithm,
            unix_time / u64::from(self.period),
            self.digits,
        )
    }

    /// Seconds until the code for `unix_time` changes, from 1 to the period.
    pub fn remaining_at(&self, unix_time: u64) -> u32 {
        let period = u64::from(self.period);
        // `period - (t % period)` is between 1 and `period`, which fits u32.
        u32::try_from(period - unix_time % period).unwrap_or(self.period)
    }

    /// Parses an `otpauth://totp/` link. `hotp` links are refused: Aurum
    /// stores time-based codes only.
    pub fn from_uri(uri: &str) -> Result<(Self, Label)> {
        if uri.len() > MAX_URI_LEN {
            return Err(Error::InvalidInput("the otpauth link is too long"));
        }
        if uri.contains('#') {
            return Err(Error::InvalidInput("the otpauth link has a fragment"));
        }
        let scheme = "otpauth://";
        let rest = match uri.get(..scheme.len()) {
            Some(p) if p.eq_ignore_ascii_case(scheme) => {
                uri.get(scheme.len()..).unwrap_or_default()
            }
            _ => return Err(Error::InvalidInput("not an otpauth link")),
        };
        let (kind, rest) = rest
            .split_once('/')
            .ok_or(Error::InvalidInput("the otpauth link has no type"))?;
        if kind.eq_ignore_ascii_case("hotp") {
            return Err(Error::InvalidInput(
                "counter-based (HOTP) codes are not supported",
            ));
        }
        if !kind.eq_ignore_ascii_case("totp") {
            return Err(Error::InvalidInput("unknown otpauth type"));
        }
        let (label, query) = rest
            .split_once('?')
            .ok_or(Error::InvalidInput("the otpauth link has no parameters"))?;

        let label = text(&percent_decode(label)?)?;
        let (prefix, account) = match label.split_once(':') {
            Some((issuer, account)) => (Some(issuer.to_owned()), account.trim_start_matches(' ')),
            None => (None, label.as_str()),
        };
        let account = account.to_owned();

        let mut secret = None;
        let mut issuer = None;
        let mut algorithm = None;
        let mut digits = None;
        let mut period = None;
        for pair in query.split('&') {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            let duplicate = match key {
                "secret" => secret.replace(decode_secret(value)?).is_some(),
                "issuer" => issuer.replace(text(&percent_decode(value)?)?).is_some(),
                "algorithm" => algorithm.replace(parse_algorithm(value)?).is_some(),
                "digits" => digits.replace(parse_number(value)?).is_some(),
                "period" => period.replace(parse_number(value)?).is_some(),
                // Other parameters (image, counter of other types) do not
                // affect a TOTP code.
                _ => false,
            };
            if duplicate {
                return Err(Error::InvalidInput("an otpauth parameter is repeated"));
            }
        }
        let secret = secret.ok_or(Error::InvalidInput("the otpauth link has no secret"))?;
        let digits = u8::try_from(digits.unwrap_or(6))
            .map_err(|_| Error::InvalidInput("TOTP codes have 6 or 8 digits"))?;
        let totp = Self::new(
            secret,
            algorithm.unwrap_or(Algorithm::Sha1),
            digits,
            period.unwrap_or(30),
        )?;
        let issuer = issuer.filter(|i| !i.is_empty()).or(prefix);
        Ok((totp, Label { issuer, account }))
    }
}

/// Decodes `%XX` escapes. Any other `%` is an error.
fn percent_decode(s: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(s.len()));
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let hi = bytes.next().and_then(hex_value);
            let lo = bytes.next().and_then(hex_value);
            match (hi, lo) {
                (Some(h), Some(l)) => out.push(h << 4 | l),
                _ => {
                    return Err(Error::InvalidInput(
                        "bad percent escape in the otpauth link",
                    ));
                }
            }
        } else {
            out.push(b);
        }
    }
    Ok(out)
}

fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// The `secret` parameter, kept in wiped memory throughout.
fn decode_secret(value: &str) -> Result<SecretBytes> {
    let raw = percent_decode(value)?;
    let b32 = core::str::from_utf8(&raw)
        .map_err(|_| Error::InvalidInput("the secret is not valid Base32"))?;
    base32_decode(b32)
}

/// Decoded bytes as text. The result is a label, issuer or Base32 text.
fn text(bytes: &[u8]) -> Result<String> {
    core::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| Error::InvalidInput("the otpauth link is not valid UTF-8"))
}

fn parse_algorithm(v: &str) -> Result<Algorithm> {
    if v.eq_ignore_ascii_case("SHA1") {
        Ok(Algorithm::Sha1)
    } else if v.eq_ignore_ascii_case("SHA256") {
        Ok(Algorithm::Sha256)
    } else if v.eq_ignore_ascii_case("SHA512") {
        Ok(Algorithm::Sha512)
    } else {
        Err(Error::InvalidInput("unknown TOTP algorithm"))
    }
}

/// Plain decimal digits only: no sign, no spaces.
fn parse_number(v: &str) -> Result<u32> {
    if v.is_empty() || v.len() > 9 || !v.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidInput("an otpauth number is not valid"));
    }
    v.parse()
        .map_err(|_| Error::InvalidInput("an otpauth number is not valid"))
}

fn mac<M: Mac + KeyInit>(key: &[u8], message: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut m = <M as KeyInit>::new_from_slice(key).map_err(|_| Error::Crypto)?;
    m.update(message);
    let mut tag = m.finalize().into_bytes();
    let out = Zeroizing::new(tag.to_vec());
    tag.zeroize();
    Ok(out)
}

/// The HOTP value for `counter` (RFC 4226 section 5.3), with `digits`
/// digits. With the time step as the counter this is TOTP.
pub fn hotp(key: &[u8], algorithm: Algorithm, counter: u64, digits: u8) -> Result<OtpCode> {
    let message = counter.to_be_bytes();
    let h = match algorithm {
        Algorithm::Sha1 => mac::<Hmac<sha1::Sha1>>(key, &message)?,
        Algorithm::Sha256 => mac::<Hmac<sha2::Sha256>>(key, &message)?,
        Algorithm::Sha512 => mac::<Hmac<sha2::Sha512>>(key, &message)?,
    };
    // Dynamic truncation (RFC 4226 section 5.4).
    let offset = usize::from(h.last().copied().unwrap_or_default() & 0x0f);
    let word = h
        .get(offset..offset + 4)
        .and_then(|w| w.first_chunk::<4>())
        .ok_or(Error::Crypto)?;
    let mut binary = u32::from_be_bytes(*word) & 0x7fff_ffff;
    let len = match digits {
        6 => 6,
        8 => 8,
        _ => return Err(Error::InvalidInput("TOTP codes have 6 or 8 digits")),
    };
    binary %= 10u32.pow(len);
    let mut code = OtpCode {
        digits: [0; 8],
        len: len as usize,
    };
    for slot in code.digits.iter_mut().take(len as usize).rev() {
        // `binary % 10` is below 10, so the cast is lossless.
        *slot = b'0' + (binary % 10) as u8;
        binary /= 10;
    }
    Ok(code)
}

/// Encodes `bytes` as RFC 4648 Base32, upper case and without padding, the
/// form `otpauth` links use. The result is wiped on drop.
pub fn base32_encode(bytes: &[u8]) -> SecretBytes {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = crate::secret::SecretBuf::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    let symbol = |v: u32| ALPHABET.get((v & 31) as usize).copied().unwrap_or(b'A');
    for &b in bytes {
        acc = (acc << 8 | u32::from(b)) & 0x1fff;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(symbol(acc >> bits));
        }
    }
    if bits > 0 {
        out.push(symbol(acc << (5 - bits)));
    }
    acc.zeroize();
    SecretBytes::copy_from(out.as_slice())
}

/// Decodes RFC 4648 Base32 into wiped memory. Letters may be in either
/// case; spaces are ignored, as people often type secrets in groups.
/// Padding is optional but must be correct if present, and the encoding
/// must be canonical (unused trailing bits zero).
pub fn base32_decode(text: &str) -> Result<SecretBytes> {
    let bad = || Error::InvalidInput("the secret is not valid Base32");
    let chars: Zeroizing<Vec<u8>> = Zeroizing::new(text.bytes().filter(|&b| b != b' ').collect());
    let data_len = chars.iter().position(|&b| b == b'=').unwrap_or(chars.len());
    let (data, padding) = chars.split_at(data_len);
    // Unused 5-bit groups: 2, 4, 5 or 7 characters end a partial quantum.
    if data.is_empty() || !matches!(data.len() % 8, 0 | 2 | 4 | 5 | 7) {
        return Err(bad());
    }
    if !padding.is_empty()
        && (data.len() % 8 == 0
            || padding.len() != 8 - data.len() % 8
            || padding.iter().any(|&b| b != b'='))
    {
        return Err(bad());
    }
    let mut out = crate::secret::SecretBuf::with_capacity(data.len() * 5 / 8);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &c in data {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return Err(bad()),
        };
        acc = (acc << 5 | u32::from(v)) & 0x1fff;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            // The shifted value is masked to 8 bits, so the cast is lossless.
            out.push((acc >> bits & 0xff) as u8);
        }
    }
    // The leftover bits are padding and must be zero (RFC 4648 3.5).
    if acc & ((1 << bits) - 1) != 0 {
        return Err(bad());
    }
    acc.zeroize();
    Ok(SecretBytes::copy_from(out.as_slice()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED20: &[u8] = b"12345678901234567890";
    const SEED32: &[u8] = b"12345678901234567890123456789012";
    const SEED64: &[u8] = b"1234567890123456789012345678901234567890123456789012345678901234";

    fn totp(seed: &[u8], alg: Algorithm) -> Totp {
        Totp::new(SecretBytes::copy_from(seed), alg, 8, 30).unwrap()
    }

    /// RFC 4226 Appendix D, Table 2.
    #[test]
    fn rfc4226_vectors() {
        let want = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];
        for (count, w) in want.iter().enumerate() {
            assert_eq!(
                hotp(SEED20, Algorithm::Sha1, count as u64, 6)
                    .unwrap()
                    .as_str(),
                *w
            );
        }
    }

    /// RFC 6238 Appendix B. The SHA-256 and SHA-512 rows use the 32- and
    /// 64-byte seeds of the Appendix A reference code.
    #[test]
    fn rfc6238_vectors() {
        let rows: [(u64, &str, &str, &str); 6] = [
            (59, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_111_111_111, "14050471", "67062674", "99943326"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ];
        let (s1, s256, s512) = (
            totp(SEED20, Algorithm::Sha1),
            totp(SEED32, Algorithm::Sha256),
            totp(SEED64, Algorithm::Sha512),
        );
        for (t, a, b, c) in rows {
            assert_eq!(s1.code_at(t).unwrap().as_str(), a, "SHA1 at {t}");
            assert_eq!(s256.code_at(t).unwrap().as_str(), b, "SHA256 at {t}");
            assert_eq!(s512.code_at(t).unwrap().as_str(), c, "SHA512 at {t}");
        }
    }

    #[test]
    fn remaining_seconds() {
        let t = totp(SEED20, Algorithm::Sha1);
        assert_eq!(t.remaining_at(0), 30);
        assert_eq!(t.remaining_at(59), 1);
        assert_eq!(t.remaining_at(60), 30);
    }

    #[test]
    fn parameters_are_checked() {
        let s = || SecretBytes::copy_from(b"k");
        assert!(Totp::new(SecretBytes::new(Vec::new()), Algorithm::Sha1, 6, 30).is_err());
        assert!(
            Totp::new(
                SecretBytes::new(vec![1; MAX_SECRET_LEN + 1]),
                Algorithm::Sha1,
                6,
                30
            )
            .is_err()
        );
        assert!(Totp::new(s(), Algorithm::Sha1, 7, 30).is_err());
        assert!(Totp::new(s(), Algorithm::Sha1, 6, 0).is_err());
        assert!(Totp::new(s(), Algorithm::Sha1, 6, MAX_PERIOD + 1).is_err());
        assert!(Totp::new(s(), Algorithm::Sha1, 8, MAX_PERIOD).is_ok());
    }

    /// RFC 4648 section 10, encoded without padding, as otpauth links use.
    #[test]
    fn base32_encodes_rfc4648_vectors() {
        let cases = [
            ("", ""),
            ("MY", "f"),
            ("MZXQ", "fo"),
            ("MZXW6", "foo"),
            ("MZXW6YQ", "foob"),
            ("MZXW6YTB", "fooba"),
            ("MZXW6YTBOI", "foobar"),
        ];
        for (enc, dec) in cases {
            assert_eq!(base32_encode(dec.as_bytes()).expose(), enc.as_bytes());
        }
    }

    #[test]
    fn a_totp_round_trips_through_its_uri() {
        let t = Totp::new(
            SecretBytes::copy_from(b"12345678901234567890"),
            Algorithm::Sha256,
            8,
            60,
        )
        .unwrap();
        let uri = t.uri();
        let text = core::str::from_utf8(uri.expose()).unwrap();
        assert_eq!(
            text,
            "otpauth://totp/Aurum?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=60"
        );
        let (back, _) = Totp::from_uri(text).unwrap();
        assert_eq!(back.secret().expose(), t.secret().expose());
        assert_eq!(back.algorithm(), Algorithm::Sha256);
        assert_eq!((back.digits(), back.period()), (8, 60));
    }

    /// RFC 4648 section 10.
    #[test]
    fn base32_rfc4648_vectors() {
        let cases = [
            ("MY======", "f"),
            ("MZXQ====", "fo"),
            ("MZXW6===", "foo"),
            ("MZXW6YQ=", "foob"),
            ("MZXW6YTB", "fooba"),
            ("MZXW6YTBOI======", "foobar"),
        ];
        for (enc, dec) in cases {
            assert_eq!(
                base32_decode(enc).unwrap().expose(),
                dec.as_bytes(),
                "{enc}"
            );
            // Without padding, in lower case, in groups.
            let bare = enc.trim_end_matches('=').to_lowercase();
            assert_eq!(
                base32_decode(&bare).unwrap().expose(),
                dec.as_bytes(),
                "{bare}"
            );
        }
        assert_eq!(base32_decode("MZXW 6YTB OI").unwrap().expose(), b"foobar");
    }

    #[test]
    fn base32_rejects_bad_input() {
        for bad in [
            "",
            "M",
            "MZX",
            "MZXW6Y", // impossible lengths
            "MZ======",
            "MZXR====", // non-zero unused bits ("f" is MY)
            "MY=====",
            "MY=======",
            "MY==A===", // wrong or misplaced padding
            "MZXW1YTB",
            "MZXW6YT!",
            "MZXW8YTB", // outside the alphabet
        ] {
            assert!(base32_decode(bad).is_err(), "{bad:?} was accepted");
        }
    }

    /// The Key Uri Format examples.
    #[test]
    fn otpauth_examples() {
        let (t, l) = Totp::from_uri(
            "otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example",
        )
        .unwrap();
        assert_eq!(t.secret().expose(), b"Hello!\xDE\xAD\xBE\xEF");
        assert_eq!(
            (t.algorithm(), t.digits(), t.period()),
            (Algorithm::Sha1, 6, 30)
        );
        assert_eq!(l.issuer.as_deref(), Some("Example"));
        assert_eq!(l.account, "alice@google.com");

        let (t, l) = Totp::from_uri(
            "otpauth://totp/ACME%20Co:john.doe@email.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co&algorithm=SHA1&digits=6&period=30",
        )
        .unwrap();
        assert_eq!(t.secret().len(), 20);
        assert_eq!(l.issuer.as_deref(), Some("ACME Co"));
        assert_eq!(l.account, "john.doe@email.com");
    }

    #[test]
    fn otpauth_parameters() {
        let (t, l) = Totp::from_uri(
            "OTPAUTH://TOTP/Big%20Corporation%3A%20alice%40bigco.com?algorithm=sha512&digits=8&period=60&secret=jbswy3dpehpk3pxp",
        )
        .unwrap();
        assert_eq!(
            (t.algorithm(), t.digits(), t.period()),
            (Algorithm::Sha512, 8, 60)
        );
        assert_eq!(l.issuer.as_deref(), Some("Big Corporation"));
        assert_eq!(l.account, "alice@bigco.com");

        // No issuer anywhere; unknown parameters are ignored.
        let (_, l) = Totp::from_uri("otpauth://totp/bob?secret=JBSWY3DPEHPK3PXP&image=x").unwrap();
        assert_eq!(
            l,
            Label {
                issuer: None,
                account: "bob".into()
            }
        );

        // The parameter wins over the label prefix.
        let (_, l) =
            Totp::from_uri("otpauth://totp/Old:bob?secret=JBSWY3DPEHPK3PXP&issuer=New").unwrap();
        assert_eq!(l.issuer.as_deref(), Some("New"));
    }

    #[test]
    fn otpauth_rejects_bad_links() {
        let long = format!("otpauth://totp/a?secret={}", "A".repeat(MAX_URI_LEN));
        for bad in [
            "https://totp/a?secret=JBSWY3DPEHPK3PXP",
            "otpauth://hotp/a?secret=JBSWY3DPEHPK3PXP&counter=1",
            "otpauth://totp/a",
            "otpauth://totp/a?issuer=x",
            "otpauth://totp/a?secret=",
            "otpauth://totp/a?secret=JBSW!",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&secret=JBSWY3DPEHPK3PXP",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&digits=7",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=0",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&period=x",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
            "otpauth://totp/a%ZZ?secret=JBSWY3DPEHPK3PXP",
            "otpauth://totp/a%FF?secret=JBSWY3DPEHPK3PXP",
            "otpauth://totp/a?secret=JBSWY3DPEHPK3PXP#frag",
            long.as_str(),
        ] {
            assert!(Totp::from_uri(bad).is_err(), "{bad:?} was accepted");
        }
    }

    #[test]
    fn errors_never_contain_the_secret() {
        let err = Totp::from_uri("otpauth://totp/a?secret=JBSWY3DPEHPK3PX!").unwrap_err();
        assert!(!format!("{err} {err:?}").contains("JBSW"));
    }

    #[test]
    fn debug_is_redacted() {
        let t = totp(SEED20, Algorithm::Sha1);
        let text = format!("{t:?} {:?}", t.code_at(59).unwrap());
        assert!(
            !text.contains("1234567890") && !text.contains("94287082"),
            "{text}"
        );
        assert!(text.contains("[REDACTED]"));
    }
}
