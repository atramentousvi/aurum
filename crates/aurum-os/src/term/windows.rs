// SPDX-License-Identifier: GPL-3.0-only

//! Console input on Windows through `GetConsoleMode`, `SetConsoleMode` and
//! `ReadConsoleW`. Input is read as UTF-16 and stored as UTF-8, so the
//! console code page does not matter.

#![allow(unsafe_code)]

use std::io::{self, Write};
use std::os::windows::io::AsRawHandle;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Console::{
    CONSOLE_MODE, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT, GetConsoleMode,
    ReadConsoleW, SetConsoleMode,
};
use zeroize::Zeroize;

use super::{Echo, Input, LineBuf};

/// Puts the console back as it was when dropped, even on an error.
struct Restore {
    handle: HANDLE,
    original: CONSOLE_MODE,
}

impl Drop for Restore {
    fn drop(&mut self) {
        // SAFETY: `handle` is the process's standard input console handle,
        // valid for the life of the process.
        let _ = unsafe { SetConsoleMode(self.handle, self.original) };
    }
}

const CTRL_C: u16 = 0x03;
const BACKSPACE: u16 = 0x08;
const CTRL_U: u16 = 0x15;
const CTRL_Z: u16 = 0x1A;

pub(super) fn read_console(prompt: &str, echo: Echo) -> io::Result<Input> {
    let mut err = io::stderr();
    err.write_all(prompt.as_bytes())?;
    err.flush()?;

    let handle: HANDLE = io::stdin().as_raw_handle();
    let mut original: CONSOLE_MODE = 0;
    // SAFETY: `handle` is standard input, which `interactive()` found to be
    // a console, and `original` is valid for one write.
    if unsafe { GetConsoleMode(handle, &mut original) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let guard = Restore { handle, original };
    // Keys are handled one at a time here, so that Ctrl-C can restore the
    // console instead of ending the process with echo off.
    let mode = original & !(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
    // SAFETY: as above; `mode` only clears documented input-mode flags.
    if unsafe { SetConsoleMode(handle, mode) } == 0 {
        return Err(io::Error::last_os_error());
    }

    let mut line = LineBuf::new();
    let mut pending_high: Option<u16> = None;
    let result = loop {
        let mut unit = [0u16; 1];
        let mut read: u32 = 0;
        // SAFETY: `unit` is valid for one UTF-16 unit and `read` for one
        // write; no input control structure is passed.
        let ok = unsafe {
            ReadConsoleW(
                handle,
                unit.as_mut_ptr().cast(),
                1,
                &mut read,
                std::ptr::null(),
            )
        };
        if ok == 0 {
            break Err(io::Error::last_os_error());
        }
        if read == 0 {
            continue;
        }
        let [u] = unit;
        unit.zeroize();
        match u {
            0x0D | 0x0A => break Ok(()),
            CTRL_C => break Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled")),
            CTRL_Z if line.is_empty() => {
                break Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "input ended before a line was read",
                ));
            }
            BACKSPACE => {
                line.backspace();
                if echo == Echo::On {
                    let _ = err.write_all(b"\x08 \x08");
                }
            }
            CTRL_U => line.clear(),
            0xD800..=0xDBFF => pending_high = Some(u),
            _ if u < 0x20 => {}
            _ => {
                let (mut units, n) = match pending_high.take() {
                    Some(high) if (0xDC00..=0xDFFF).contains(&u) => ([high, u], 2),
                    _ => ([u, 0], 1),
                };
                let mut failed = None;
                for c in char::decode_utf16(units.iter().take(n).copied()) {
                    let c = c.unwrap_or(char::REPLACEMENT_CHARACTER);
                    if let Err(e) = line.push_char(c) {
                        failed = Some(e);
                        break;
                    }
                    if echo == Echo::On {
                        let mut tmp = [0u8; 4];
                        let _ = err.write_all(c.encode_utf8(&mut tmp).as_bytes());
                    }
                }
                units.zeroize();
                if let Some(e) = failed {
                    break Err(e);
                }
            }
        }
    };
    drop(guard);
    let _ = err.write_all(b"\r\n");
    result.map(|()| line.finish())
}
