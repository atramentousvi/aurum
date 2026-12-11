// SPDX-License-Identifier: GPL-3.0-only

//! Known-answer tests for every primitive Aurum uses, with vectors copied
//! from the standards named on each test. They exercise both the underlying
//! crates and Aurum's own wrappers in `aurum_core::crypto`.

// Integration tests are test code: the workspace restrictions on unwrap,
// expect, panic and indexing apply only to shipped code. clippy.toml
// exempts #[test] functions but not their helpers, hence this allow.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use aurum_core::crypto;

fn hex(s: &str) -> Vec<u8> {
    let s: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// draft-irtf-cfrg-xchacha-03, appendix A.3.1.
#[test]
fn xchacha20poly1305_draft_a_3_1() {
    let pt = hex(
        "4c616469657320616e642047656e746c656d656e206f662074686520636c6173
         73206f66202739393a204966204920636f756c64206f6666657220796f75206f
         6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73
         637265656e20776f756c642062652069742e",
    );
    let aad = hex("50515253c0c1c2c3c4c5c6c7");
    let key: [u8; 32] = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
        .try_into()
        .unwrap();
    let nonce: [u8; 24] = hex("404142434445464748494a4b4c4d4e4f5051525354555657")
        .try_into()
        .unwrap();
    let ct = hex(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb
         731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452
         2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9
         21f9664c97637da9768812f615c68b13b52e",
    );
    let tag = hex("c0875924c1c7987947deafd8780acf49");

    let key = crypto::Key32::from_bytes(key);
    let mut buf = pt.clone();
    let got_tag = crypto::seal_in_place(&key, &nonce, &aad, &mut buf).unwrap();
    assert_eq!(buf, ct);
    assert_eq!(got_tag.to_vec(), tag);

    let t: [u8; 16] = tag.clone().try_into().unwrap();
    crypto::open_in_place(&key, &nonce, &aad, &mut buf, &t).unwrap();
    assert_eq!(buf, pt);

    // Any change to the tag, ciphertext or associated data must fail.
    let mut bad = t;
    bad[0] ^= 1;
    let mut buf2 = ct.clone();
    assert!(crypto::open_in_place(&key, &nonce, &aad, &mut buf2, &bad).is_err());
    let mut buf3 = ct.clone();
    buf3[5] ^= 0x80;
    assert!(crypto::open_in_place(&key, &nonce, &aad, &mut buf3, &t).is_err());
    let mut buf4 = ct;
    assert!(crypto::open_in_place(&key, &nonce, b"other", &mut buf4, &t).is_err());
}

/// RFC 8439, section 2.8.2 (the ChaCha20-Poly1305 construction underneath).
#[test]
fn chacha20poly1305_rfc8439_2_8_2() {
    use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, Key, KeyInit, Nonce};
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let aad = hex("50 51 52 53 c0 c1 c2 c3 c4 c5 c6 c7");
    let key = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    let nonce = hex("07000000 4041424344454647");
    let ct = hex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6
         3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36
         92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc
         3ff4def08e4b7a9de576d26586cec64b6116",
    );
    let tag = hex("1a:e1:0b:59:4f:09:e2:6a:7e:90:2e:cb:d0:60:06:91");
    let cipher = ChaCha20Poly1305::new(&Key::try_from(&key[..]).unwrap());
    let nonce = Nonce::try_from(&nonce[..]).unwrap();
    let mut buf = pt.to_vec();
    let got = cipher
        .encrypt_inout_detached(&nonce, &aad, (&mut buf[..]).into())
        .unwrap();
    assert_eq!(buf, ct);
    assert_eq!(got.to_vec(), tag);
}

/// RFC 9106, section 5.3 (Argon2id, version 0x13, with secret and AD).
#[test]
fn argon2id_rfc9106_5_3() {
    use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
    let params = ParamsBuilder::new()
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .output_len(32)
        .data(AssociatedData::new(&[4u8; 12]).unwrap())
        .build()
        .unwrap();
    let a =
        Argon2::new_with_secret(&[3u8; 8], Algorithm::Argon2id, Version::V0x13, params).unwrap();
    let mut out = [0u8; 32];
    let mut mem = vec![argon2::Block::default(); 32];
    a.hash_password_into_with_memory(&[1u8; 32], &[2u8; 16], &mut out, &mut mem[..])
        .unwrap();
    assert_eq!(
        out.to_vec(),
        hex("0d 64 0d f5 8d 78 76 6c 08 c0 37 a3 4a 8b 53 c9 d0
             1e f0 45 2d 75 b6 5e b5 25 20 e9 6b 01 e6 59")
    );
}

/// Aurum's Argon2id wrapper (no secret, no AD) must agree with the crate
/// called directly, so the wiped-memory path changes nothing.
#[test]
fn argon2id_wrapper_matches_crate() {
    use argon2::{Algorithm, Argon2, Params, Version};
    let salt = [9u8; 32];
    let mut expected = [0u8; 32];
    let params = Params::new(64, 3, 2, Some(32)).unwrap();
    let mut mem = vec![argon2::Block::default(); params.block_count()];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(b"correct horse", &salt, &mut expected, &mut mem[..])
        .unwrap();
    let cost = crypto::Argon2Cost {
        memory_kib: 64,
        passes: 3,
        lanes: 2,
    };
    let got = crypto::argon2id(b"correct horse", &salt, cost).unwrap();
    assert_eq!(got.as_bytes(), &expected);
}

fn hkdf_case(ikm: &str, salt: &str, info: &str, okm: &str) {
    let (ikm, salt, info, okm) = (hex(ikm), hex(salt), hex(info), hex(okm));
    let mut out = vec![0u8; okm.len()];
    crypto::hkdf_sha256_into(&salt, &ikm, &info, &mut out).unwrap();
    assert_eq!(out, okm);
}

/// RFC 5869, appendix A.1.
#[test]
fn hkdf_sha256_rfc5869_a_1() {
    hkdf_case(
        "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
        "000102030405060708090a0b0c",
        "f0f1f2f3f4f5f6f7f8f9",
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    );
}

/// RFC 5869, appendix A.2.
#[test]
fn hkdf_sha256_rfc5869_a_2() {
    hkdf_case(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
         202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
         404142434445464748494a4b4c4d4e4f",
        "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f
         808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f
         a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
        "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf
         d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef
         f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c
         59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71
         cc30c58179ec3e87c14c01d5c1f3434f1d87",
    );
}

/// RFC 5869, appendix A.3 (empty salt and info).
#[test]
fn hkdf_sha256_rfc5869_a_3() {
    hkdf_case(
        "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
        "",
        "",
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
    );
}

/// RFC 7693, appendix E: the BLAKE2b self-test. It hashes deterministic
/// inputs at output lengths 20, 32, 48 and 64, keyed and unkeyed, and
/// compares a BLAKE2b-256 hash of all results with a published value.
#[test]
fn blake2b_rfc7693_appendix_e_selftest() {
    use blake2::digest::consts::{U20, U32, U48, U64};
    use blake2::digest::{Digest, Mac};
    use blake2::{Blake2b, Blake2bMac};

    fn seq(len: usize, seed: u32) -> Vec<u8> {
        let mut a = 0xDEAD_4BADu32.wrapping_mul(seed);
        let mut b = 1u32;
        (0..len)
            .map(|_| {
                let t = a.wrapping_add(b);
                a = b;
                b = t;
                (t >> 24) as u8
            })
            .collect()
    }

    // The digest length is a type parameter in this crate version, so each
    // of the RFC's four output lengths gets its own instantiation.
    macro_rules! round {
        ($grand:expr, $out:ty, $outlen:expr) => {
            for inlen in [0usize, 3, 128, 129, 255, 1024] {
                let input = seq(inlen, inlen as u32);
                $grand.update(Blake2b::<$out>::digest(&input));
                let key = seq($outlen, $outlen as u32);
                let mut m =
                    Blake2bMac::<$out>::new_with_salt_and_personal(Some(&key), &[], &[]).unwrap();
                Mac::update(&mut m, &input);
                $grand.update(m.finalize().into_bytes());
            }
        };
    }

    let mut grand = Blake2b::<U32>::new();
    round!(grand, U20, 20);
    round!(grand, U32, 32);
    round!(grand, U48, 48);
    round!(grand, U64, 64);
    assert_eq!(
        grand.finalize().to_vec(),
        hex("C23A7800D98123BD10F506C61E29DA5603D763B8BBAD2E737F5E765A7BCCD475")
    );

    // Aurum's BLAKE2b-256 wrapper must match the crate's 32-byte digest.
    let input = seq(1024, 1024);
    assert_eq!(
        crypto::blake2b_256(&input).to_vec(),
        Blake2b::<U32>::digest(&input).to_vec()
    );
}

#[test]
fn random_fills_and_differs() {
    let a = crypto::random_array::<32>().unwrap();
    let b = crypto::random_array::<32>().unwrap();
    assert_ne!(a, b);
    assert_ne!(a, [0u8; 32]);
}

#[test]
fn ct_eq_works() {
    assert!(crypto::ct_eq(b"abc", b"abc"));
    assert!(!crypto::ct_eq(b"abc", b"abd"));
    assert!(!crypto::ct_eq(b"abc", b"abcd"));
}
