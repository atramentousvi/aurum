// SPDX-License-Identifier: GPL-3.0-only

//! Types that hold secret bytes.
//!
//! They wipe their memory on drop, are not `Clone`, and print `[REDACTED]`
//! in `Debug`. They deliberately do not implement `Display`, `PartialEq` or
//! serialization. Compare secrets with [`crate::crypto::ct_eq`].

use std::fmt;
use zeroize::Zeroizing;

/// A variable-length secret, such as a password or decrypted data.
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Takes ownership of `bytes` without copying them.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Copies `bytes` into a new secret buffer of exactly the right size.
    pub fn copy_from(bytes: &[u8]) -> Self {
        let mut v = Vec::with_capacity(bytes.len());
        v.extend_from_slice(bytes);
        Self::new(v)
    }

    /// The secret bytes.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Number of bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the secret is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// A growable byte buffer for building secret data.
///
/// Unlike `Zeroizing<Vec<u8>>`, growing it never leaves an unwiped copy of
/// the old contents behind: it moves to a larger allocation by hand and
/// wipes the old one first.
pub(crate) struct SecretBuf(Zeroizing<Vec<u8>>);

impl SecretBuf {
    pub(crate) fn with_capacity(cap: usize) -> Self {
        Self(Zeroizing::new(Vec::with_capacity(cap)))
    }

    pub(crate) fn extend_from_slice(&mut self, bytes: &[u8]) {
        let needed = self.0.len().saturating_add(bytes.len());
        if needed > self.0.capacity() {
            let new_cap = needed.max(self.0.capacity().saturating_mul(2)).max(64);
            let mut bigger = Zeroizing::new(Vec::with_capacity(new_cap));
            bigger.extend_from_slice(&self.0);
            // Dropping the old Zeroizing wipes it before freeing.
            self.0 = bigger;
        }
        self.0.extend_from_slice(bytes);
    }

    pub(crate) fn push(&mut self, b: u8) {
        self.extend_from_slice(&[b]);
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }

    /// Appends `n` zero bytes.
    pub(crate) fn extend_zeros(&mut self, n: usize) {
        let needed = self.0.len().saturating_add(n);
        if needed > self.0.capacity() {
            let mut bigger = Zeroizing::new(Vec::with_capacity(needed));
            bigger.extend_from_slice(&self.0);
            self.0 = bigger;
        }
        self.0.resize(needed, 0);
    }
}

impl fmt::Debug for SecretBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_is_redacted() {
        let s = SecretBytes::copy_from(b"hunter2");
        assert_eq!(format!("{s:?}"), "[REDACTED]");
        let mut b = SecretBuf::with_capacity(1);
        b.extend_from_slice(b"hunter2");
        assert_eq!(format!("{b:?}"), "[REDACTED]");
    }

    #[test]
    fn secret_buf_grows_and_keeps_contents() {
        let mut b = SecretBuf::with_capacity(1);
        for i in 0..1000u32 {
            b.extend_from_slice(&i.to_be_bytes());
        }
        b.push(7);
        b.extend_zeros(3);
        assert_eq!(b.len(), 4004);
        assert_eq!(&b.as_slice()[4..8], &1u32.to_be_bytes());
        assert_eq!(&b.as_slice()[4000..], &[7, 0, 0, 0]);
    }
}
