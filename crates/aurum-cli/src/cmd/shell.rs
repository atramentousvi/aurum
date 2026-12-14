// SPDX-License-Identifier: GPL-3.0-only

//! `aurum shell`: unlock once, then run commands against the open vault
//! until `exit`, end of input, or the idle time runs out (ADR 0025).

use std::cell::RefCell;
use std::sync::mpsc;
use std::time::Duration;

use aurum_os::term;

use crate::failure::{Failure, Outcome};
use crate::session::{Ctx, note};

/// Commands that make no sense inside the shell.
const REFUSED: &[&str] = &["init", "shell", "ssh-agent", crate::clipboard::HELPER];
/// Options that choose how to unlock, which the shell already did.
const UNLOCK_OPTIONS: &[&str] = &[
    "vault",
    "key-file",
    "recovery",
    "fido2",
    "yubikey",
    "accept-rollback",
];

/// Splits a line into words: spaces separate, single quotes keep
/// everything literally, double quotes allow `\"` and `\\`.
pub fn words(line: &str) -> Result<Vec<String>, &'static str> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut started = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            c if c.is_whitespace() => {
                if started {
                    out.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            '\'' => {
                started = true;
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(c) => word.push(c),
                        None => return Err("a quote is not closed"),
                    }
                }
            }
            '"' => {
                started = true;
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some(c @ ('"' | '\\')) => word.push(c),
                            Some(c) => {
                                word.push('\\');
                                word.push(c);
                            }
                            None => return Err("a quote is not closed"),
                        },
                        Some(c) => word.push(c),
                        None => return Err("a quote is not closed"),
                    }
                }
            }
            c => {
                started = true;
                word.push(c);
            }
        }
    }
    if started {
        out.push(word);
    }
    Ok(out)
}

pub fn shell(mut ctx: Ctx) -> Outcome {
    let path = ctx.vault_path()?;
    let vault = ctx.open(&path, true)?;
    ctx.vault = Some(path);
    ctx.shared = Some(RefCell::new(vault));
    let minutes = ctx.settings.lock_after_minutes;
    let span = if minutes == 1 {
        "1 minute".to_owned()
    } else {
        format!("{minutes} minutes")
    };
    note(&format!(
        "Unlocked. Type a command without `aurum`, `help` for the list, or `exit` to lock. \
         Locks after {span} without input."
    ));

    // Lines are read on their own thread, one per request, so the wait
    // for the next line can time out.
    let (want, wanted) = mpsc::channel::<()>();
    let (send, lines) = mpsc::channel();
    std::thread::spawn(move || {
        while wanted.recv().is_ok() {
            let line = term::answer("aurum> ");
            if send.send(line).is_err() {
                return;
            }
        }
    });
    let idle = Duration::from_secs(u64::from(minutes) * 60);
    loop {
        if want.send(()).is_err() {
            break;
        }
        let line = match lines.recv_timeout(idle) {
            Ok(Ok(line)) => line,
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Ok(Err(e)) => return Err(e.into()),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                drop(ctx.shared.take());
                eprintln!();
                note(&format!("Locked after {span} without input."));
                return Ok(());
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        let text = std::str::from_utf8(&line).map_err(|_| Failure::usage("not UTF-8 text"));
        let args = match text.and_then(|t| words(t).map_err(Failure::usage)) {
            Ok(a) => a,
            Err(f) => {
                eprintln!("aurum: {}", f.message);
                continue;
            }
        };
        match args.first().map(String::as_str) {
            None => continue,
            Some("exit" | "quit") => break,
            Some("help") => {
                let _ = crate::cli().print_help();
                continue;
            }
            Some(_) => {}
        }
        if let Err(f) = run_line(&mut ctx, &args) {
            eprintln!("aurum: {}", f.message);
        }
    }
    drop(ctx.shared.take());
    note("Locked.");
    Ok(())
}

fn run_line(ctx: &mut Ctx, args: &[String]) -> Outcome {
    let argv = std::iter::once("aurum").chain(args.iter().map(String::as_str));
    let m = match crate::cli().try_get_matches_from(argv) {
        Ok(m) => m,
        Err(e) => {
            let _ = e.print();
            return Ok(());
        }
    };
    if let Some((name, _)) = m.subcommand()
        && REFUSED.contains(&name)
    {
        return Err(Failure::usage(format!(
            "`{name}` is not available inside the shell"
        )));
    }
    for option in UNLOCK_OPTIONS {
        let given = m
            .value_source(option)
            .is_some_and(|s| s == clap::parser::ValueSource::CommandLine);
        if given {
            return Err(Failure::usage(format!(
                "--{option} is not available inside the shell; the vault is already open"
            )));
        }
    }
    ctx.json = m.get_flag("json");
    crate::dispatch(ctx, &m)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn words_split_like_a_simple_shell() {
        assert_eq!(words("  ls  /Work ").unwrap(), ["ls", "/Work"]);
        assert_eq!(
            words(r#"get "My Bank" --field 'Security answer'"#).unwrap(),
            ["get", "My Bank", "--field", "Security answer"]
        );
        assert_eq!(words(r#"a"b c"d"#).unwrap(), ["ab cd"]);
        assert_eq!(
            words(r#""say \"hi\" \\ \n""#).unwrap(),
            [r#"say "hi" \ \n"#]
        );
        assert_eq!(words("''").unwrap(), [""]);
        assert!(words("").unwrap().is_empty());
        assert!(words("get 'open").is_err());
        assert!(words("get \"open").is_err());
    }
}
