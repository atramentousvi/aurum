// SPDX-License-Identifier: GPL-3.0-only

//! Reading secrets and answers from the user.
//!
//! When standard input is a terminal, secrets are read with echo off, one
//! key at a time, straight into a wiped buffer that never grows (so no
//! copy is left behind by a reallocation). Backspace, Ctrl-U (clear) and
//! Ctrl-C (cancel) work as usual; Ctrl-C restores the terminal before
//! returning instead of killing the process with echo still off.
//!
//! When standard input is not a terminal (a pipe or a file), one line is
//! read from it without any buffering beyond that line, so that several
//! prompts can read consecutive lines and nothing stays in a library
//! buffer.

use std::io::{self, IsTerminal, Read};

use zeroize::{Zeroize, Zeroizing};

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

/// Longest secret or answer accepted, in bytes.
pub const MAX_INPUT: usize = 4096;

/// What a prompt returns: the bytes typed, without the line ending, in a
/// buffer wiped on drop.
pub type Input = Zeroizing<Vec<u8>>;

/// Whether keys typed are shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Echo {
    /// Shown, for answers that are not secret.
    On,
    /// Hidden, for passwords, PINs and recovery codes.
    Off,
}

/// Asks for a secret. `prompt` is shown only when standard input is a
/// terminal. Returns an error of kind `Interrupted` if the user pressed
/// Ctrl-C and `UnexpectedEof` if input ended first.
pub fn secret(prompt: &str) -> io::Result<Input> {
    read(prompt, Echo::Off)
}

/// Asks for an answer that is not secret, such as a confirmation.
pub fn answer(prompt: &str) -> io::Result<Input> {
    read(prompt, Echo::On)
}

/// Whether standard input is a terminal.
pub fn interactive() -> bool {
    io::stdin().is_terminal()
}

fn read(prompt: &str, echo: Echo) -> io::Result<Input> {
    if interactive() {
        #[cfg(unix)]
        return unix::read_terminal(prompt, echo);
        #[cfg(windows)]
        return windows::read_console(prompt, echo);
        #[cfg(not(any(unix, windows)))]
        return Err(io::Error::other("terminal input is not supported here"));
    }
    read_line(&mut unbuffered_stdin()?)
}

/// A handle to standard input that reads exactly what is asked for, unlike
/// `std::io::Stdin`, which keeps its own buffer.
fn unbuffered_stdin() -> io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        Ok(std::fs::File::from(
            io::stdin().as_fd().try_clone_to_owned()?,
        ))
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsHandle;
        Ok(std::fs::File::from(
            io::stdin().as_handle().try_clone_to_owned()?,
        ))
    }
}

/// Reads one line, a byte at a time, so nothing past the line ending is
/// consumed. A trailing CR is removed.
pub(crate) fn read_line<R: Read>(r: &mut R) -> io::Result<Input> {
    let mut line = LineBuf::new();
    let mut byte = [0u8; 1];
    loop {
        match r.read(&mut byte) {
            Ok(0) if line.is_empty() => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "input ended before a line was read",
                ));
            }
            Ok(0) => break,
            Ok(_) => {
                let [b] = byte;
                if b == b'\n' {
                    break;
                }
                line.push(b)?;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    byte.zeroize();
    line.strip_cr();
    Ok(line.finish())
}

/// A fixed-capacity buffer for typed input. It never reallocates, so no
/// unwiped copy is left in freed memory.
pub(crate) struct LineBuf(Input);

impl LineBuf {
    pub(crate) fn new() -> Self {
        Self(Zeroizing::new(Vec::with_capacity(MAX_INPUT)))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn push(&mut self, b: u8) -> io::Result<()> {
        if self.0.len() >= MAX_INPUT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "input is too long",
            ));
        }
        self.0.push(b);
        Ok(())
    }

    #[cfg_attr(not(windows), allow(dead_code))] // Used by the console reader.
    pub(crate) fn push_char(&mut self, c: char) -> io::Result<()> {
        let mut tmp = [0u8; 4];
        let encoded = c.encode_utf8(&mut tmp).len();
        let result = tmp
            .get(..encoded)
            .unwrap_or_default()
            .iter()
            .try_for_each(|&b| self.push(b));
        tmp.zeroize();
        result
    }

    /// Removes the last character, which may be several UTF-8 bytes.
    pub(crate) fn backspace(&mut self) {
        while let Some(b) = self.0.pop() {
            if b & 0xC0 != 0x80 {
                break;
            }
        }
        self.wipe_spare();
    }

    pub(crate) fn clear(&mut self) {
        self.0.clear();
        self.wipe_spare();
    }

    fn strip_cr(&mut self) {
        if self.0.last() == Some(&b'\r') {
            self.0.pop();
            self.wipe_spare();
        }
    }

    /// Overwrites the unused capacity, where removed bytes still sit.
    fn wipe_spare(&mut self) {
        let len = self.0.len();
        self.0.resize(MAX_INPUT, 0);
        self.0.truncate(len);
    }

    pub(crate) fn finish(self) -> Input {
        self.0
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn reads_one_line_at_a_time_and_strips_line_endings() {
        let mut input: &[u8] = b"first\r\nsecond\nthird";
        assert_eq!(read_line(&mut input).unwrap().as_slice(), b"first");
        assert_eq!(read_line(&mut input).unwrap().as_slice(), b"second");
        assert_eq!(read_line(&mut input).unwrap().as_slice(), b"third");
        assert_eq!(
            read_line(&mut input).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn an_empty_line_is_empty_not_end_of_input() {
        let mut input: &[u8] = b"\n";
        assert!(read_line(&mut input).unwrap().is_empty());
    }

    #[test]
    fn long_input_is_refused() {
        let long = vec![b'a'; MAX_INPUT + 1];
        let mut input: &[u8] = &long;
        assert_eq!(
            read_line(&mut input).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn editing_removes_whole_characters_and_wipes_them() {
        let mut b = LineBuf::new();
        for c in "pé".chars() {
            b.push_char(c).unwrap();
        }
        b.backspace();
        assert_eq!(b.0.as_slice(), b"p");
        // Safe code cannot read the spare capacity, so the wiping itself is
        // not observable here; the buffer must at least never reallocate.
        assert_eq!(b.0.capacity(), MAX_INPUT);
        b.clear();
        assert!(b.is_empty());
        assert_eq!(b.0.capacity(), MAX_INPUT);
    }
}
