// SPDX-License-Identifier: GPL-3.0-only

//! PIN/UV auth protocols one and two, platform side (CTAP 2.1 sections
//! 6.5.4, 6.5.6 and 6.5.7).

use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::cbor::Value;
use crate::HwError;

type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

const BLOCK: usize = 16;

/// A PIN/UV auth protocol version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Protocol {
    /// Section 6.5.6.
    One,
    /// Section 6.5.7.
    Two,
}

impl Protocol {
    pub(crate) fn number(self) -> u64 {
        match self {
            Protocol::One => 1,
            Protocol::Two => 2,
        }
    }

    /// Picks the first protocol in the authenticator's preference list that
    /// this client supports (section 6.5.5.4).
    pub(crate) fn choose(supported: &[u64]) -> Option<Self> {
        supported.iter().find_map(|p| match p {
            1 => Some(Protocol::One),
            2 => Some(Protocol::Two),
            _ => None,
        })
    }
}

/// The shared secret of one key agreement. Wiped on drop.
pub(crate) struct Shared {
    protocol: Protocol,
    /// 32 bytes (protocol one) or HMAC key ‖ AES key (protocol two).
    secret: Zeroizing<Vec<u8>>,
}

/// Parses a P-256 COSE_Key as used by `getPublicKey` (section 6.5.6):
/// kty 2 (EC2), crv 1 (P-256), 32-byte x and y on the curve.
pub(crate) fn parse_cose_key(key: &Value) -> Result<PublicKey, HwError> {
    let bad = HwError::Protocol("invalid key agreement key");
    if key.get_int(1).and_then(Value::as_int) != Some(2)
        || key.get_int(-1).and_then(Value::as_int) != Some(1)
    {
        return Err(bad);
    }
    let x = key.get_int(-2).and_then(Value::as_bytes).ok_or(bad)?;
    let y = key.get_int(-3).and_then(Value::as_bytes).ok_or(bad)?;
    if x.len() != 32 || y.len() != 32 {
        return Err(bad);
    }
    let mut sec1 = Vec::with_capacity(65);
    sec1.push(0x04);
    sec1.extend_from_slice(x);
    sec1.extend_from_slice(y);
    // Rejects points that are not on the curve, and the identity.
    PublicKey::from_sec1_bytes(&sec1).map_err(|_| bad)
}

/// The COSE_Key of `public` with `alg` -25 (section 6.5.6 getPublicKey).
pub(crate) fn cose_key(public: &PublicKey) -> Result<Value, HwError> {
    let point = public.to_sec1_point(false);
    let x = point.x().ok_or(HwError::Protocol("point"))?;
    let y = point.y().ok_or(HwError::Protocol("point"))?;
    Ok(Value::Map(vec![
        (Value::int(1), Value::int(2)),
        (Value::int(3), Value::int(-25)),
        (Value::int(-1), Value::int(1)),
        (Value::int(-2), Value::Bytes(x.to_vec())),
        (Value::int(-3), Value::Bytes(y.to_vec())),
    ]))
}

/// A fresh P-256 key from the OS random number generator.
pub(crate) fn random_secret() -> Result<SecretKey, HwError> {
    loop {
        let mut bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut bytes[..]).map_err(|_| HwError::Protocol("random"))?;
        // Out of range values (probability about 2^-32) are drawn again.
        if let Ok(k) = SecretKey::from_slice(&bytes[..]) {
            return Ok(k);
        }
    }
}

/// `ecdh` followed by `kdf` (sections 6.5.6 and 6.5.7).
pub(crate) fn agree(
    protocol: Protocol,
    ours: &SecretKey,
    peer: &PublicKey,
) -> Result<Shared, HwError> {
    let shared = ours.diffie_hellman(peer);
    let z = shared.raw_secret_bytes();
    let secret = match protocol {
        Protocol::One => Zeroizing::new(Sha256::digest(z.as_slice()).to_vec()),
        Protocol::Two => {
            let hk = Hkdf::<Sha256>::new(Some(&[0u8; 32]), z.as_slice());
            let mut out = Zeroizing::new(vec![0u8; 64]);
            let (hmac_key, aes_key) = out.split_at_mut(32);
            hk.expand(b"CTAP2 HMAC key", hmac_key)
                .map_err(|_| HwError::Protocol("kdf"))?;
            hk.expand(b"CTAP2 AES key", aes_key)
                .map_err(|_| HwError::Protocol("kdf"))?;
            out
        }
    };
    Ok(Shared { protocol, secret })
}

/// `encapsulate` (section 6.5.4): a fresh platform key, its COSE_Key for
/// the authenticator, and the shared secret.
pub(crate) fn encapsulate(protocol: Protocol, peer: &Value) -> Result<(Value, Shared), HwError> {
    let peer = parse_cose_key(peer)?;
    let ours = random_secret()?;
    let shared = agree(protocol, &ours, &peer)?;
    Ok((cose_key(&ours.public_key())?, shared))
}

impl Shared {
    fn aes_key(&self) -> &[u8] {
        match self.protocol {
            Protocol::One => &self.secret,
            Protocol::Two => self.secret.get(32..).unwrap_or_default(),
        }
    }

    /// `encrypt`. The plaintext must be a whole number of AES blocks.
    pub(crate) fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, HwError> {
        let (blocks, partial) = plaintext.as_chunks::<BLOCK>();
        if !partial.is_empty() {
            return Err(HwError::Protocol("plaintext not block aligned"));
        }
        let mut iv = [0u8; BLOCK];
        if self.protocol == Protocol::Two {
            getrandom::fill(&mut iv).map_err(|_| HwError::Protocol("random"))?;
        }
        let mut enc = Aes256CbcEnc::new_from_slices(self.aes_key(), &iv)
            .map_err(|_| HwError::Protocol("key length"))?;
        let mut out = Vec::with_capacity(BLOCK + plaintext.len());
        if self.protocol == Protocol::Two {
            out.extend_from_slice(&iv);
        }
        for chunk in blocks {
            let mut block = aes::Block::from(*chunk);
            enc.encrypt_block(&mut block);
            out.extend_from_slice(&block);
        }
        Ok(out)
    }

    /// `decrypt`.
    pub(crate) fn decrypt(&self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, HwError> {
        let (iv, ct) = match self.protocol {
            Protocol::One => (&[0u8; BLOCK][..], ciphertext),
            Protocol::Two => {
                if ciphertext.len() < BLOCK {
                    return Err(HwError::Protocol("ciphertext too short"));
                }
                ciphertext.split_at(BLOCK)
            }
        };
        let (blocks, partial) = ct.as_chunks::<BLOCK>();
        if !partial.is_empty() {
            return Err(HwError::Protocol("ciphertext not block aligned"));
        }
        let mut dec = Aes256CbcDec::new_from_slices(self.aes_key(), iv)
            .map_err(|_| HwError::Protocol("key length"))?;
        let mut out = Zeroizing::new(Vec::with_capacity(ct.len()));
        for chunk in blocks {
            let mut block = aes::Block::from(*chunk);
            dec.decrypt_block(&mut block);
            out.extend_from_slice(&block);
            zeroize::Zeroize::zeroize(&mut block[..]);
        }
        Ok(out)
    }

    /// `authenticate` with the shared secret as key.
    pub(crate) fn authenticate(&self, message: &[u8]) -> Result<Vec<u8>, HwError> {
        authenticate(self.protocol, &self.secret, message)
    }
}

/// `authenticate(key, message)`: HMAC-SHA-256, truncated to 16 bytes in
/// protocol one; keyed with at most the first 32 bytes in protocol two.
pub(crate) fn authenticate(
    protocol: Protocol,
    key: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, HwError> {
    let key = match protocol {
        Protocol::One => key,
        Protocol::Two => key.get(..32).unwrap_or(key),
    };
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).map_err(|_| HwError::Protocol("mac key"))?;
    mac.update(message);
    let tag = mac.finalize().into_bytes();
    Ok(match protocol {
        Protocol::One => tag.get(..16).unwrap_or_default().to_vec(),
        Protocol::Two => tag.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 4231 section 4.3, test case 2 (HMAC-SHA-256).
    #[test]
    fn authenticate_is_hmac_sha256() {
        let tag = hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        let two = authenticate(Protocol::Two, b"Jefe", b"what do ya want for nothing?").unwrap();
        assert_eq!(two, tag);
        let one = authenticate(Protocol::One, b"Jefe", b"what do ya want for nothing?").unwrap();
        assert_eq!(one, tag[..16]);
        // Protocol two uses only the first 32 bytes of a 64-byte secret.
        let mut long = vec![7u8; 32];
        long.extend_from_slice(&[9u8; 32]);
        assert_eq!(
            authenticate(Protocol::Two, &long, b"m").unwrap(),
            authenticate(Protocol::Two, &[7u8; 32], b"m").unwrap()
        );
    }

    /// NIST SP 800-38A, F.2.5 and F.2.6 (CBC-AES256), first block.
    #[test]
    fn aes_256_cbc_known_answer() {
        let key = hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
        let iv = hex("000102030405060708090a0b0c0d0e0f");
        let pt = hex("6bc1bee22e409f96e93d7e117393172a");
        let ct = hex("f58c4c04d6e5f1ba779eabfb5f7bfbd6");
        let mut secret = vec![0u8; 32];
        secret.extend_from_slice(&key);
        let s = Shared {
            protocol: Protocol::Two,
            secret: Zeroizing::new(secret),
        };
        let mut input = iv.clone();
        input.extend_from_slice(&ct);
        assert_eq!(&s.decrypt(&input).unwrap()[..], &pt[..]);
        let out = s.encrypt(&pt).unwrap();
        assert_eq!(out.len(), 32);
        assert_eq!(&s.decrypt(&out).unwrap()[..], &pt[..]);
    }

    #[test]
    fn both_sides_agree_and_round_trip() {
        for protocol in [Protocol::One, Protocol::Two] {
            let authenticator = random_secret().unwrap();
            let theirs = cose_key(&authenticator.public_key()).unwrap();
            let (ours, platform) = encapsulate(protocol, &theirs).unwrap();
            let device = agree(protocol, &authenticator, &parse_cose_key(&ours).unwrap()).unwrap();
            assert_eq!(&platform.secret[..], &device.secret[..]);
            let want = if protocol == Protocol::One { 32 } else { 64 };
            assert_eq!(platform.secret.len(), want);
            let msg = [5u8; 64];
            let ct = platform.encrypt(&msg).unwrap();
            assert_eq!(ct.len(), if protocol == Protocol::One { 64 } else { 80 });
            assert_eq!(&device.decrypt(&ct).unwrap()[..], &msg[..]);
            assert!(platform.encrypt(&[0u8; 15]).is_err());
            assert!(platform.decrypt(&[0u8; 33]).is_err());
        }
    }

    #[test]
    fn protocol_one_uses_zero_iv_and_two_a_random_one() {
        let k = random_secret().unwrap();
        let peer = k.public_key();
        let one = agree(Protocol::One, &k, &peer).unwrap();
        assert_eq!(
            one.encrypt(&[1; 16]).unwrap(),
            one.encrypt(&[1; 16]).unwrap()
        );
        let two = agree(Protocol::Two, &k, &peer).unwrap();
        assert_ne!(
            two.encrypt(&[1; 16]).unwrap(),
            two.encrypt(&[1; 16]).unwrap()
        );
    }

    #[test]
    fn rejects_bad_cose_keys() {
        let good = cose_key(&random_secret().unwrap().public_key()).unwrap();
        assert!(parse_cose_key(&good).is_ok());
        let Value::Map(entries) = good else { panic!() };
        let with = |key: i64, v: Value| {
            let mut m = entries.clone();
            for e in &mut m {
                if e.0 == Value::int(key) {
                    e.1 = v.clone();
                }
            }
            Value::Map(m)
        };
        assert!(parse_cose_key(&with(1, Value::int(1))).is_err(), "kty");
        assert!(parse_cose_key(&with(-1, Value::int(2))).is_err(), "crv");
        assert!(
            parse_cose_key(&with(-2, Value::Bytes(vec![1; 31]))).is_err(),
            "x len"
        );
        // A point that is not on the curve.
        assert!(
            parse_cose_key(&with(-3, Value::Bytes(vec![1; 32]))).is_err(),
            "off curve"
        );
        assert!(parse_cose_key(&Value::Uint(0)).is_err());
    }

    #[test]
    fn chooses_first_supported_protocol() {
        assert_eq!(Protocol::choose(&[2, 1]), Some(Protocol::Two));
        assert_eq!(Protocol::choose(&[1, 2]), Some(Protocol::One));
        assert_eq!(Protocol::choose(&[3, 1]), Some(Protocol::One));
        assert_eq!(Protocol::choose(&[3]), None);
    }
}
