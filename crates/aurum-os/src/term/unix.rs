// SPDX-License-Identifier: GPL-3.0-only

//! Terminal input on Unix through termios (POSIX `tcgetattr` and
//! `tcsetattr`), using the controlling terminal `/dev/tty`.

#![allow(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, RawFd};

use zeroize::Zeroize;

use super::{Echo, Input, LineBuf, read_line};

/// Puts the terminal back as it was when dropped, even on an error.
struct Restore {
    fd: RawFd,
    original: libc::termios,
}

impl Drop for Restore {
    fn drop(&mut self) {
        // SAFETY: `fd` belongs to the terminal file, which outlives this
        // guard, and `original` was filled by a successful `tcgetattr`.
        let _ = unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &self.original) };
    }
}

fn get(fd: RawFd) -> io::Result<libc::termios> {
    let mut t = MaybeUninit::<libc::termios>::uninit();
    // SAFETY: `fd` is an open descriptor and `t` is valid for writes of one
    // `termios`.
    if unsafe { libc::tcgetattr(fd, t.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `tcgetattr` returned 0, so it filled `t`.
    Ok(unsafe { t.assume_init() })
}

fn set(fd: RawFd, t: &libc::termios) -> io::Result<()> {
    // SAFETY: `fd` is an open descriptor and `t` points to a valid
    // `termios`. TCSAFLUSH also drops keys typed before the prompt.
    if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn read_terminal(prompt: &str, echo: Echo) -> io::Result<Input> {
    let mut tty = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    tty.write_all(prompt.as_bytes())?;
    tty.flush()?;
    match echo {
        // Answers that are not secret use the terminal's own line editing.
        Echo::On => read_line(&mut tty),
        Echo::Off => read_hidden(&mut tty),
    }
}

/// Reads with echo, line editing and signals off, handling the editing
/// keys here so that Ctrl-C can restore the terminal before returning.
fn read_hidden(tty: &mut File) -> io::Result<Input> {
    let fd = tty.as_raw_fd();
    let original = get(fd)?;
    let mut raw = original;
    raw.c_lflag &= !(libc::ECHO | libc::ICANON | libc::ISIG | libc::IEXTEN);
    if let Some(min) = raw.c_cc.get_mut(libc::VMIN) {
        *min = 1;
    }
    if let Some(time) = raw.c_cc.get_mut(libc::VTIME) {
        *time = 0;
    }
    let cc = |i: usize| original.c_cc.get(i).copied();
    let (intr, eof, erase, kill) = (
        cc(libc::VINTR),
        cc(libc::VEOF),
        cc(libc::VERASE),
        cc(libc::VKILL),
    );
    let guard = Restore { fd, original };
    set(fd, &raw)?;

    let mut line = LineBuf::new();
    let mut byte = [0u8; 1];
    let result = loop {
        match tty.read(&mut byte) {
            Ok(0) => {
                break Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the terminal closed",
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => break Err(e),
        }
        let [b] = byte;
        match b {
            b'\r' | b'\n' => break Ok(()),
            _ if Some(b) == intr => {
                break Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
            }
            _ if Some(b) == eof => {
                if line.is_empty() {
                    break Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "input ended before a line was read",
                    ));
                }
            }
            0x08 | 0x7F => line.backspace(),
            _ if Some(b) == erase => line.backspace(),
            _ if Some(b) == kill => line.clear(),
            _ if b < 0x20 => {}
            _ => {
                if let Err(e) = line.push(b) {
                    break Err(e);
                }
            }
        }
    };
    byte.zeroize();
    drop(guard);
    let _ = tty.write_all(b"\n");
    result.map(|()| line.finish())
}
