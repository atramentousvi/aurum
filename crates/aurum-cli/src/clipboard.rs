// SPDX-License-Identifier: GPL-3.0-only

//! `--copy`: the value goes to a detached `aurum __clipboard` process on
//! standard input. That process puts it on the clipboard, reports back,
//! waits, and empties the clipboard only if it still holds the value
//! (ADR 0027). The command that asked returns at once.

use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};
use std::time::Duration;

use clap::ArgMatches;
use zeroize::Zeroizing;

use crate::failure::{Failure, Outcome};
use crate::session::{Ctx, note};

/// The name of the hidden helper command.
pub const HELPER: &str = "__clipboard";

/// Copies `value`, cleared after the configured time if unchanged.
pub fn copy(ctx: &Ctx, value: &[u8], what: &str) -> Outcome {
    let seconds = ctx.settings.clipboard_clear_seconds;
    let exe = std::env::current_exe()
        .map_err(|e| Failure::general(format!("cannot find the aurum program: {e}")))?;
    let mut c = Command::new(exe);
    c.args([HELPER, "--seconds", &seconds.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    detach(&mut c);
    let mut child = c
        .spawn()
        .map_err(|e| Failure::general(format!("cannot start the clipboard helper: {e}")))?;
    {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| Failure::general("the clipboard helper has no input"))?;
        stdin.write_all(value)?;
    }
    let mut answer = String::new();
    if let Some(out) = child.stdout.take() {
        BufReader::new(out.take(1024)).read_line(&mut answer)?;
    }
    match answer.trim_end().strip_prefix("ok") {
        Some(_) => {
            note(&format!(
                "Copied the {what}. The clipboard is emptied in {seconds} seconds if it still holds it."
            ));
            Ok(())
        }
        None => {
            let _ = child.wait();
            let why = answer
                .trim_end()
                .strip_prefix("error: ")
                .unwrap_or("the clipboard helper stopped");
            Err(Failure::general(format!("could not copy: {why}")))
        }
    }
}

/// Starts the helper outside this process's group, so that it outlives
/// the command and a Ctrl-C at the terminal.
fn detach(c: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        c.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP, values from the
        // Win32 process creation flags (windows-sys 0.61 Threading).
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        c.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }
}

fn raw_stdin() -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        Ok(std::fs::File::from(
            std::io::stdin().as_fd().try_clone_to_owned()?,
        ))
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsHandle;
        Ok(std::fs::File::from(
            std::io::stdin().as_handle().try_clone_to_owned()?,
        ))
    }
}

/// The helper: reads the value, sets the clipboard, answers "ok" or
/// "error: ..." on one line, waits and clears.
pub fn hold(m: &ArgMatches) -> Outcome {
    let seconds = m
        .get_one::<u64>("seconds")
        .copied()
        .unwrap_or(20)
        .clamp(1, 600);
    let max = aurum_os::clipboard::MAX_VALUE;
    let mut value = Zeroizing::new(Vec::with_capacity(max + 1));
    // An unbuffered handle, so no library buffer keeps a copy.
    raw_stdin()?.take(max as u64 + 1).read_to_end(&mut value)?;
    let mut out = crate::out::Out::stdout()?;
    if value.len() > max {
        out.line("error: the value is too large for the clipboard")?;
        return Ok(());
    }
    let owned = match aurum_os::clipboard::set(&value) {
        Ok(o) => o,
        Err(e) => {
            out.line(&format!("error: {e}"))?;
            return Ok(());
        }
    };
    drop(value);
    out.line("ok")?;
    drop(out);
    std::thread::sleep(Duration::from_secs(seconds));
    owned.clear_if_unchanged()?;
    Ok(())
}
