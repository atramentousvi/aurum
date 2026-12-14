// SPDX-License-Identifier: GPL-3.0-only

//! The Windows clipboard through `user32.dll`. The value is set as
//! `CF_UNICODETEXT` together with three registered formats that ask
//! clipboard history, cloud clipboard and clipboard monitors to leave it
//! alone (ADR 0027). Whether the value is still there is judged by the
//! clipboard sequence number, so it is never read back.

#![allow(unsafe_code)]

use std::io;
use std::thread::sleep;
use std::time::Duration;

use windows_sys::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardSequenceNumber, OpenClipboard,
    RegisterClipboardFormatW, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
use zeroize::Zeroizing;

/// `CF_UNICODETEXT`, a standard clipboard format (defined under
/// `Win32_System_Ole` in windows-sys, a feature not otherwise needed).
const CF_UNICODETEXT: u32 = 13;

/// Registered formats and the 32-bit value each is given.
const PRIVACY_FORMATS: [(&str, u32); 3] = [
    ("ExcludeClipboardContentFromMonitorProcessing", 0),
    ("CanIncludeInClipboardHistory", 0),
    ("CanUploadToCloudClipboard", 0),
];

/// The clipboard, open for this thread until dropped.
struct Open;

impl Open {
    fn new() -> io::Result<Self> {
        // Another program may hold the clipboard for a moment.
        for _ in 0..20 {
            // SAFETY: a null owner window is allowed; the clipboard is then
            // associated with the current task.
            let ok = unsafe { OpenClipboard(core::ptr::null_mut()) };
            if ok != 0 {
                return Ok(Self);
            }
            sleep(Duration::from_millis(25));
        }
        Err(io::Error::last_os_error())
    }

    fn empty(&self) -> io::Result<()> {
        // SAFETY: the clipboard is open (self exists).
        let ok = unsafe { EmptyClipboard() };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Copies `bytes` into a new global memory block and hands it to the
    /// clipboard as `format`.
    fn put(&self, format: u32, bytes: &[u8]) -> io::Result<()> {
        // SAFETY: plain allocation; the size is that of the data.
        let mem: HGLOBAL = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes.len().max(1)) };
        if mem.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: mem is a live moveable block from GlobalAlloc.
        let dst = unsafe { GlobalLock(mem) };
        if dst.is_null() {
            let e = io::Error::last_os_error();
            // SAFETY: mem was not given to the clipboard; free it.
            unsafe { GlobalFree(mem) };
            return Err(e);
        }
        // SAFETY: dst points to at least bytes.len() writable bytes of the
        // locked block, which cannot overlap the caller's slice.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst.cast::<u8>(), bytes.len()) };
        // SAFETY: balances the GlobalLock above. A zero return with no
        // error only means the block is now unlocked.
        unsafe { GlobalUnlock(mem) };
        // SAFETY: the clipboard is open and was emptied by this process;
        // on success the system owns mem.
        let set: HANDLE = unsafe { SetClipboardData(format, mem) };
        if set.is_null() {
            let e = io::Error::last_os_error();
            // SAFETY: the clipboard did not take mem; free it.
            unsafe { GlobalFree(mem) };
            return Err(e);
        }
        Ok(())
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        // SAFETY: the clipboard was opened by this thread in Open::new.
        unsafe { CloseClipboard() };
    }
}

fn register(name: &str) -> io::Result<u32> {
    let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
    // SAFETY: wide is a NUL-terminated UTF-16 string that outlives the call.
    let format = unsafe { RegisterClipboardFormatW(wide.as_ptr()) };
    if format == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(format)
}

pub(super) struct Owned {
    sequence: u32,
}

pub(super) fn set(value: &[u8]) -> io::Result<Owned> {
    let text = std::str::from_utf8(value)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "the value is not text"))?;
    // UTF-16 with a terminating NUL, as CF_UNICODETEXT requires, stored as
    // little-endian bytes in a wiped buffer of its final size.
    let units = text.encode_utf16().count() + 1;
    let mut wide = Zeroizing::new(Vec::with_capacity(units * 2));
    for u in text.encode_utf16().chain(Some(0)) {
        wide.extend_from_slice(&u.to_le_bytes());
    }
    let formats = PRIVACY_FORMATS
        .iter()
        .map(|(name, v)| Ok((register(name)?, *v)))
        .collect::<io::Result<Vec<_>>>()?;
    let open = Open::new()?;
    open.empty()?;
    for (format, v) in formats {
        open.put(format, &v.to_le_bytes())?;
    }
    open.put(CF_UNICODETEXT, &wide)?;
    drop(open);
    // SAFETY: no preconditions.
    let sequence = unsafe { GetClipboardSequenceNumber() };
    Ok(Owned { sequence })
}

impl Owned {
    pub(super) fn clear_if_unchanged(self) -> io::Result<bool> {
        // SAFETY: no preconditions.
        let now = unsafe { GetClipboardSequenceNumber() };
        if now != self.sequence {
            return Ok(false);
        }
        let open = Open::new()?;
        open.empty()?;
        Ok(true)
    }
}
