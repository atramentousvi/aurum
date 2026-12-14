// SPDX-License-Identifier: GPL-3.0-only

//! Windows implementation. Every unsafe block is a single Win32 call or
//! pointer read, and each carries a SAFETY comment.

#![allow(unsafe_code)]

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::path::Path;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE,
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Closes a Win32 handle on drop.
struct OwnedWinHandle(HANDLE);

impl Drop for OwnedWinHandle {
    fn drop(&mut self) {
        // SAFETY: the handle was returned by a successful Win32 call, is owned
        // by this guard alone, and is closed exactly once here.
        unsafe { CloseHandle(self.0) };
    }
}

/// Frees memory allocated by the system with `LocalAlloc` on drop.
struct LocalMem(*mut core::ffi::c_void);

impl Drop for LocalMem {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer was returned by a Win32 function documented
            // to allocate with LocalAlloc, and is freed exactly once here.
            unsafe { LocalFree(self.0) };
        }
    }
}

fn wide_nul(s: &OsStr) -> io::Result<Vec<u16>> {
    let mut v: Vec<u16> = s.encode_wide().collect();
    if v.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains NUL",
        ));
    }
    v.push(0);
    Ok(v)
}

/// Returns the current user's SID in string form, for example `S-1-5-21-...`.
fn current_user_sid_string() -> io::Result<String> {
    let mut raw: HANDLE = core::ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo-handle and has no
    // preconditions.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: `raw` is a valid out-pointer for the token handle.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut raw) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = OwnedWinHandle(raw);

    let mut needed: u32 = 0;
    // SAFETY: a null buffer with length 0 is the documented way to query the
    // required size; `needed` is a valid out-pointer.
    let ok =
        unsafe { GetTokenInformation(token.0, TokenUser, core::ptr::null_mut(), 0, &mut needed) };
    // SAFETY: GetLastError has no preconditions.
    if ok != 0 || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER {
        return Err(io::Error::last_os_error());
    }
    // A u64 buffer gives the alignment TOKEN_USER needs.
    let words = (needed as usize).div_ceil(8);
    let mut buf: Vec<u64> = vec![0; words];
    let len = u32::try_from(words * 8)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "token too large"))?;
    // SAFETY: `buf` is writable for `len` bytes and suitably aligned.
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buf.as_mut_ptr().cast(),
            len,
            &mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let user = buf.as_ptr().cast::<TOKEN_USER>();
    // SAFETY: the call succeeded, so `buf` starts with an initialised
    // TOKEN_USER whose SID pointer points into `buf`, which outlives this use.
    let sid = unsafe { (*user).User.Sid };

    let mut wstr: *mut u16 = core::ptr::null_mut();
    // SAFETY: `sid` is a valid SID from the token; `wstr` is a valid
    // out-pointer that receives a LocalAlloc'd string.
    if unsafe { ConvertSidToStringSidW(sid, &mut wstr) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let guard = LocalMem(wstr.cast());
    let mut n = 0usize;
    loop {
        // SAFETY: ConvertSidToStringSidW returns a NUL-terminated string, and
        // `n` never passes its terminator.
        let p = wstr.wrapping_add(n);
        // SAFETY: see above; `p` is within the string or at its terminator.
        let c = unsafe { *p };
        if c == 0 {
            break;
        }
        n += 1;
    }
    // SAFETY: the first `n` u16 values were just read and are initialised.
    let units = unsafe { core::slice::from_raw_parts(wstr, n) };
    let s = String::from_utf16(units)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SID string is not UTF-16"))?;
    drop(guard);
    Ok(s)
}

/// A security descriptor that makes the current user the owner and grants
/// only that user `rights` (an SDDL access string such as `FA` or `GA`),
/// with inheritance blocked.
pub(crate) struct UserOnly {
    sd: LocalMem,
}

impl UserOnly {
    pub(crate) fn new(rights: &str) -> io::Result<Self> {
        let sid = current_user_sid_string()?;
        let sddl = format!("O:{sid}D:P(A;;{rights};;;{sid})");
        let sddl_w = wide_nul(OsStr::new(&sddl))?;
        let mut sd: PSECURITY_DESCRIPTOR = core::ptr::null_mut();
        // SAFETY: `sddl_w` is NUL-terminated; `sd` is a valid out-pointer that
        // receives a LocalAlloc'd descriptor; the size out-pointer may be null.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                core::ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { sd: LocalMem(sd) })
    }

    /// Attributes pointing at the descriptor, valid while `self` lives.
    pub(crate) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: core::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.sd.0,
            bInheritHandle: 0,
        }
    }
}

pub(super) fn create_private_file(path: &Path) -> io::Result<File> {
    // Owner: the user. DACL: protected (no inheritance), one ACE granting
    // the user full file access.
    let sd = UserOnly::new("FA")?;
    let attrs = sd.attributes();
    let path_w = wide_nul(path.as_os_str())?;
    // SAFETY: `path_w` is NUL-terminated, `attrs` points to a valid
    // descriptor that lives until after the call, and the template handle
    // is null.
    let handle = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            // Other handles may open the file, as the advisory lock file
            // requires; access is still limited to the user by the DACL.
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &attrs,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            core::ptr::null_mut(),
        )
    };
    drop(sd);
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is a valid, newly created file handle owned by no one
    // else; ownership moves into the File.
    Ok(unsafe { File::from_raw_handle(handle as RawHandle) })
}

pub(super) fn durable_replace(from: &Path, to: &Path) -> io::Result<()> {
    let from_w = wide_nul(from.as_os_str())?;
    let to_w = wide_nul(to.as_os_str())?;
    // SAFETY: both paths are NUL-terminated UTF-16 strings that outlive the
    // call.
    if unsafe {
        MoveFileExW(
            from_w.as_ptr(),
            to_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
