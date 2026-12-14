// SPDX-License-Identifier: GPL-3.0-only

//! The clipboard through command-line tools: `wl-copy` and `wl-paste` on
//! Wayland, else `xclip` or `xsel` on X11. Values go through standard input
//! and output, never through arguments.

use std::io::{self, Read, Write};
use std::process::{Command, Stdio};

use zeroize::Zeroizing;

use super::MAX_VALUE;

#[derive(Clone, Copy)]
enum Tool {
    Wayland,
    Xclip,
    Xsel,
}

impl Tool {
    fn set_command(self) -> Command {
        match self {
            Self::Wayland => {
                let mut c = Command::new("wl-copy");
                c.args(["--type", "text/plain"]);
                c
            }
            Self::Xclip => {
                let mut c = Command::new("xclip");
                c.args(["-selection", "clipboard", "-in"]);
                c
            }
            Self::Xsel => {
                let mut c = Command::new("xsel");
                c.args(["--clipboard", "--input"]);
                c
            }
        }
    }

    fn get_command(self) -> Command {
        match self {
            Self::Wayland => {
                let mut c = Command::new("wl-paste");
                c.arg("--no-newline");
                c
            }
            Self::Xclip => {
                let mut c = Command::new("xclip");
                c.args(["-selection", "clipboard", "-out"]);
                c
            }
            Self::Xsel => {
                let mut c = Command::new("xsel");
                c.args(["--clipboard", "--output"]);
                c
            }
        }
    }

    fn clear(self) -> io::Result<()> {
        match self {
            Self::Wayland => run(Command::new("wl-copy").arg("--clear"), b""),
            // An empty selection.
            Self::Xclip => run(&mut self.set_command(), b""),
            Self::Xsel => run(Command::new("xsel").args(["--clipboard", "--clear"]), b""),
        }
    }
}

/// Runs `c` with `input` on standard input and waits for it.
fn run(c: &mut Command, input: &[u8]) -> io::Result<()> {
    // The X11 tools stay behind to serve the selection; they must not hold
    // this process's output open.
    let mut child = c
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input)?;
    }
    let status = child.wait()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other("the clipboard tool failed"))
    }
}

fn candidates() -> Vec<Tool> {
    let set = |name| std::env::var_os(name).is_some_and(|v| !v.is_empty());
    let mut tools = Vec::new();
    if set("WAYLAND_DISPLAY") {
        tools.push(Tool::Wayland);
    }
    if set("DISPLAY") {
        tools.extend([Tool::Xclip, Tool::Xsel]);
    }
    tools
}

pub(super) struct Owned {
    tool: Tool,
    value: Zeroizing<Vec<u8>>,
}

pub(super) fn set(value: &[u8]) -> io::Result<Owned> {
    let tools = candidates();
    if tools.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no graphical session (neither WAYLAND_DISPLAY nor DISPLAY is set)",
        ));
    }
    for tool in tools {
        match run(&mut tool.set_command(), value) {
            Ok(()) => {
                let mut copy = Zeroizing::new(Vec::with_capacity(value.len()));
                copy.extend_from_slice(value);
                return Ok(Owned { tool, value: copy });
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no clipboard tool found: install wl-clipboard (Wayland), or xclip or xsel (X11)",
    ))
}

impl Owned {
    fn read(&self) -> io::Result<Zeroizing<Vec<u8>>> {
        let mut child = self
            .tool
            .get_command()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        // Room for one byte more than the value: anything longer differs.
        let mut got = Zeroizing::new(Vec::with_capacity(self.value.len() + 1));
        if let Some(out) = child.stdout.take() {
            out.take(self.value.len() as u64 + 1)
                .read_to_end(&mut got)?;
        }
        let _ = child.kill();
        child.wait()?;
        Ok(got)
    }

    pub(super) fn clear_if_unchanged(self) -> io::Result<bool> {
        debug_assert!(self.value.len() <= MAX_VALUE);
        let now = self.read()?;
        let same = now.len() == self.value.len()
            && bool::from(subtle::ConstantTimeEq::ct_eq(
                now.as_slice(),
                self.value.as_slice(),
            ));
        if same {
            self.tool.clear()?;
        }
        Ok(same)
    }
}
