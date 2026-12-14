// SPDX-License-Identifier: GPL-3.0-only

//! Putting a secret on the clipboard, and taking it off again only if it is
//! still there.
//!
//! On Windows the value is set with the formats that keep it out of
//! clipboard history and cloud sync, and "still there" means the
//! clipboard's sequence number has not moved. On Linux the value is handed
//! to `wl-copy` (Wayland), `xclip` or `xsel` (X11) on standard input, and
//! "still there" means reading it back gives the same bytes, compared in
//! constant time. Clipboard managers on Linux may keep their own copy;
//! nothing here can prevent that.

use std::io;

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

/// The longest value accepted.
pub const MAX_VALUE: usize = 64 * 1024;

/// A value this process put on the clipboard.
pub struct Owned {
    #[cfg(unix)]
    inner: unix::Owned,
    #[cfg(windows)]
    inner: windows::Owned,
}

impl std::fmt::Debug for Owned {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Owned([REDACTED])")
    }
}

/// Puts `value` on the clipboard.
pub fn set(value: &[u8]) -> io::Result<Owned> {
    if value.len() > MAX_VALUE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "too large for the clipboard",
        ));
    }
    #[cfg(unix)]
    let inner = unix::set(value)?;
    #[cfg(windows)]
    let inner = windows::set(value)?;
    Ok(Owned { inner })
}

impl Owned {
    /// Empties the clipboard if it still holds the value this process put
    /// there. Returns whether it did.
    pub fn clear_if_unchanged(self) -> io::Result<bool> {
        self.inner.clear_if_unchanged()
    }
}
