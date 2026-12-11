// SPDX-License-Identifier: GPL-3.0-only

//! Thin wrappers over the cryptographic primitives in ADR 0002.
//!
//! Everything secret goes in and out of here in wiped buffers. Nothing in
//! this module chooses parameters; callers in `format` do.

use std::fmt;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use blake2::Blake2b;
use blake2::digest::consts::U32;
use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// A 32-byte secret key: a vault key, a key-encryption key, or a 32-byte
/// KDF output.
pub struct Key32(Zeroizing<[u8; 32]>);

impl Key32 {
    /// Wraps the given bytes. The caller's copy is moved in.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// A fresh random key from the OS CSPRNG.
    pub fn random() -> Result<Self> {
        let mut k = Zeroizing::new([0u8; 32]);
        random_fill(&mut k[..])?;
        Ok(Self(k))
    }

    /// The key bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn zeroed() -> Self {
        Self(Zeroizing::new([0u8; 32]))
    }

    fn as_mut(&mut self) -> &mut [u8; 32] {
        &mut self.0
    }
}

impl fmt::Debug for Key32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Fills `buf` from the OS CSPRNG.
pub fn random_fill(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|_| Error::Random)
}

/// An array of `N` bytes from the OS CSPRNG. For non-secret values such as
/// nonces, salts and IDs.
pub fn random_array<const N: usize>() -> Result<[u8; N]> {
    let mut a = [0u8; N];
    random_fill(&mut a)?;
    Ok(a)
}

/// XChaCha20-Poly1305 encryption in place. Returns the 16-byte tag.
pub fn seal_in_place(
    key: &Key32,
    nonce: &[u8; 24],
    aad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; 16]> {
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let tag = cipher
        .encrypt_inout_detached(&XNonce::from(*nonce), aad, buf.into())
        .map_err(|_| Error::Crypto)?;
    Ok(tag.into())
}

/// XChaCha20-Poly1305 decryption in place. On failure the buffer still
/// holds ciphertext and an error is returned without detail.
pub fn open_in_place(
    key: &Key32,
    nonce: &[u8; 24],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; 16],
) -> Result<()> {
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    cipher
        .decrypt_inout_detached(&XNonce::from(*nonce), aad, buf.into(), &(*tag).into())
        .map_err(|_| Error::UnlockFailed)
}

/// Argon2id cost parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Cost {
    /// Memory in KiB.
    pub memory_kib: u32,
    /// Number of passes.
    pub passes: u32,
    /// Degree of parallelism.
    pub lanes: u32,
}

/// Argon2id v1.3 with a 32-byte output, no secret value and no associated
/// data.
///
/// The working memory is allocated here, fallibly, and wiped before it is
/// freed. The crate's own allocating entry point frees it without wiping.
pub fn argon2id(password: &[u8], salt: &[u8], cost: Argon2Cost) -> Result<Key32> {
    let params = Params::new(cost.memory_kib, cost.passes, cost.lanes, Some(32))
        .map_err(|_| Error::Malformed("invalid Argon2 parameters"))?;
    let blocks = params.block_count();
    let mut memory: Vec<Block> = Vec::new();
    memory
        .try_reserve_exact(blocks)
        .map_err(|_| Error::TooLarge("Argon2 memory"))?;
    memory.resize(blocks, Block::default());
    let mut memory = Zeroizing::new(memory);

    let mut out = Key32::zeroed();
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(password, salt, out.as_mut(), &mut memory[..])
        .map_err(|_| Error::Malformed("invalid Argon2 input"))?;
    Ok(out)
}

/// HKDF-SHA-256 (extract and expand) into `out`.
pub fn hkdf_sha256_into(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, out)
        .map_err(|_| Error::Crypto)
}

/// HKDF-SHA-256 producing a 32-byte key.
pub fn hkdf_sha256_key(salt: &[u8], ikm: &[u8], info: &[u8]) -> Result<Key32> {
    let mut k = Key32::zeroed();
    hkdf_sha256_into(salt, ikm, info, k.as_mut())?;
    Ok(k)
}

/// Unkeyed BLAKE2b with a 32-byte digest length.
pub fn blake2b_256(data: &[u8]) -> [u8; 32] {
    Blake2b::<U32>::digest(data).into()
}

/// Incremental BLAKE2b-256, for hashing key files without loading them.
pub(crate) struct Blake2b256(Blake2b<U32>);

impl Blake2b256 {
    pub(crate) fn new() -> Self {
        Self(Blake2b::<U32>::new())
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        Digest::update(&mut self.0, data);
    }

    pub(crate) fn finalize_key(self) -> Key32 {
        Key32::from_bytes(self.0.finalize().into())
    }
}

/// SHA-256 over the concatenation of `parts`.
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Constant-time equality. Unequal lengths compare unequal; the length
/// itself is not treated as secret.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}
