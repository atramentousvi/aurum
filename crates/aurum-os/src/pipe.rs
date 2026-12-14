// SPDX-License-Identifier: GPL-3.0-only

//! A local named pipe server on Windows, for the SSH agent (ADR 0028).
//!
//! The pipe is created with a descriptor that lets only the current user
//! connect, refuses remote clients, and claims the name with
//! `FILE_FLAG_FIRST_PIPE_INSTANCE` so that a pipe someone else already
//! made under that name is never served. The next instance is always made
//! before a connected one is handed out, so the name is never free.

#![allow(unsafe_code)]

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{FromRawHandle, RawHandle};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_PIPE_CONNECTED, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

use crate::fs::windows::UserOnly;

const BUFFER: u32 = 64 * 1024;

/// A pipe instance not yet handed out.
struct Instance(HANDLE);

impl Drop for Instance {
    fn drop(&mut self) {
        // SAFETY: the handle came from CreateNamedPipeW, is owned here
        // alone, and is closed exactly once.
        unsafe { CloseHandle(self.0) };
    }
}

/// Serves connections on one pipe name.
pub struct PipeListener {
    name: Vec<u16>,
    next: Option<Instance>,
}

fn create(name: &[u16], first: bool) -> io::Result<Instance> {
    let sd = UserOnly::new("GA")?;
    let attrs = sd.attributes();
    let open_mode = PIPE_ACCESS_DUPLEX
        | if first {
            FILE_FLAG_FIRST_PIPE_INSTANCE
        } else {
            0
        };
    // SAFETY: `name` is NUL-terminated and `attrs` points at a descriptor
    // that lives until after the call.
    let handle = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            BUFFER,
            BUFFER,
            0,
            &attrs,
        )
    };
    drop(sd);
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(Instance(handle))
}

impl PipeListener {
    /// Claims `name`, such as `\\.\pipe\aurum-ssh-agent`. Fails if a pipe
    /// with that name already exists.
    pub fn bind(name: &str) -> io::Result<Self> {
        let mut wide: Vec<u16> = OsStr::new(name).encode_wide().collect();
        if wide.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "name contains NUL",
            ));
        }
        wide.push(0);
        let first = create(&wide, true)?;
        Ok(Self {
            name: wide,
            next: Some(first),
        })
    }

    /// Waits for a client and returns the connection as a file.
    pub fn accept(&mut self) -> io::Result<File> {
        let instance = match self.next.take() {
            Some(i) => i,
            None => create(&self.name, false)?,
        };
        // SAFETY: the handle is a pipe instance owned by `instance`; a null
        // OVERLAPPED makes the call wait for a client.
        let ok = unsafe { ConnectNamedPipe(instance.0, core::ptr::null_mut()) };
        // SAFETY: no preconditions.
        if ok == 0 && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
            return Err(io::Error::last_os_error());
        }
        // Keep the name taken before handing this one out.
        self.next = Some(create(&self.name, false)?);
        let handle = instance.0;
        std::mem::forget(instance);
        // SAFETY: the connected handle is owned by nothing else now that
        // `instance` was forgotten; the File takes ownership.
        Ok(unsafe { File::from_raw_handle(handle as RawHandle) })
    }
}
