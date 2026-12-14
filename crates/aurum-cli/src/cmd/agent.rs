// SPDX-License-Identifier: GPL-3.0-only

//! `aurum ssh-agent`: serves the vault's SSH keys to OpenSSH on a Unix
//! socket (mode 0600, in a private folder) or, on Windows, a named pipe
//! only the user can open (ADR 0028). The vault is unlocked once to load
//! the keys and then dropped; the keys are wiped when the agent locks
//! after the idle time or is stopped.

use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aurum_core::agent::{self, Keys, LoadError, Loaded};
use aurum_core::model::now;
use aurum_os::term;
use clap::ArgMatches;

use crate::failure::{Failure, Outcome};
use crate::session::{Ctx, note, warn};

/// How long one client may stay silent mid-conversation.
#[cfg(unix)]
const CLIENT_TIMEOUT: Duration = Duration::from_secs(30);

type Shared = Arc<Mutex<Option<Keys>>>;

/// Asks on the agent's terminal whether `k` may sign.
fn confirm(k: &Loaded) -> bool {
    let question = format!(
        "Allow a program to use the SSH key \"{}\" ({})? [y/N] ",
        k.comment, k.fingerprint
    );
    match term::answer(&question) {
        Ok(a) => matches!(a.as_slice(), b"y" | b"Y" | b"yes" | b"Yes" | b"YES"),
        Err(_) => false,
    }
}

/// Answers messages on one connection until it closes.
fn serve(conn: &mut (impl Read + Write), keys: &Shared, last: &AtomicU64) {
    loop {
        let frame = match agent::read_frame(conn) {
            Ok(Some(f)) => f,
            Ok(None) | Err(_) => return,
        };
        last.store(now(), Ordering::Relaxed);
        let reply = {
            let Ok(guard) = keys.lock() else { return };
            match guard.as_ref() {
                Some(k) => k.answer(&frame, &mut confirm),
                None => return,
            }
        };
        if conn.write_all(&reply).and_then(|()| conn.flush()).is_err() {
            return;
        }
    }
}

/// Locks after `idle` without requests: wipes the keys, runs `cleanup`,
/// and ends the process.
fn watchdog(keys: Shared, last: Arc<AtomicU64>, idle: u64, cleanup: impl Fn() + Send + 'static) {
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(1));
            if now().saturating_sub(last.load(Ordering::Relaxed)) >= idle {
                if let Ok(mut guard) = keys.lock() {
                    drop(guard.take());
                }
                cleanup();
                note("The SSH agent locked after its idle time; its keys are wiped.");
                std::process::exit(0);
            }
        }
    });
}

fn load(ctx: &Ctx) -> Outcome<Keys> {
    let vault = ctx.open_default(false)?;
    let model = vault.model();
    let (keys, failed) = Keys::from_model(model);
    for (id, why) in failed {
        let title = model
            .entry(id)
            .map(|e| e.data().title.as_str().to_owned())
            .unwrap_or_default();
        warn(&match why {
            LoadError::Parse => format!("the SSH key of {title} could not be read; skipped"),
            LoadError::Unsupported => {
                format!("the SSH key of {title} is of a type the agent does not sign with; skipped")
            }
            LoadError::Passphrase => {
                format!("the stored passphrase does not open the SSH key of {title}; skipped")
            }
        });
    }
    drop(vault);
    if keys.list().is_empty() {
        return Err(Failure::general(
            "no SSH keys to serve; store one with `aurum edit ENTRY --ssh-key FILE`",
        ));
    }
    Ok(keys)
}

fn describe(keys: &Keys, minutes: u64) {
    for k in keys.list() {
        note(&format!(
            "  {}  {}{}",
            k.fingerprint,
            k.comment,
            if k.confirm { "  (asks first)" } else { "" }
        ));
    }
    note(&format!(
        "Serving {} keys. The agent locks after {minutes} minutes without requests; Ctrl-C stops it.",
        keys.list().len()
    ));
}

/// `aurum ssh-agent`: runs `aurum-ssh-agent` from the same folder with the
/// same arguments. On Unix this process becomes the agent (`exec`), so its
/// process id and signals are the agent's; on Windows the agent runs as a
/// child sharing the console, and its exit code is passed on.
pub fn delegate() -> std::process::ExitCode {
    use std::process::ExitCode;
    let general = ExitCode::from(crate::failure::GENERAL);
    let name = format!("aurum-ssh-agent{}", std::env::consts::EXE_SUFFIX);
    let program = match std::env::current_exe() {
        Ok(me) => me.with_file_name(name),
        Err(e) => {
            eprintln!("aurum: cannot find the aurum program's folder: {e}");
            return general;
        }
    };
    let mut command = std::process::Command::new(&program);
    command.args(std::env::args_os().skip(1));
    #[cfg(unix)]
    let result: std::io::Result<ExitCode> = {
        use std::os::unix::process::CommandExt;
        // exec returns only if it failed.
        Err(command.exec())
    };
    #[cfg(not(unix))]
    let result = command.status().map(|status| {
        status
            .code()
            .and_then(|c| u8::try_from(c).ok())
            .map_or(ExitCode::from(crate::failure::GENERAL), ExitCode::from)
    });
    result.unwrap_or_else(|e| {
        eprintln!(
            "aurum: cannot start {} (it is installed next to aurum): {e}",
            program.display()
        );
        general
    })
}

#[cfg(unix)]
pub fn ssh_agent(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;

    let minutes = m.get_one::<u64>("lock-after").copied().unwrap_or(60);
    let path = match m.get_one::<PathBuf>("socket") {
        Some(p) => p.clone(),
        None => {
            let base = std::env::var_os("XDG_RUNTIME_DIR")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map_or_else(|| ctx.dirs.state.clone(), |r| r.join("aurum"));
            base.join("agent.sock")
        }
    };
    let dir = path
        .parent()
        .ok_or_else(|| Failure::usage("the socket needs a folder"))?;
    aurum_os::fs::create_private_dir_all(dir)?;
    // Others must not be able to reach the socket while it is made.
    let mode = std::fs::metadata(dir)?.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(Failure::general(format!(
            "{} can be opened by other users; put the socket in a private folder",
            dir.display()
        )));
    }
    if let Ok(md) = std::fs::symlink_metadata(&path) {
        if !md.file_type().is_socket() {
            return Err(Failure::general(format!(
                "{} exists and is not a socket",
                path.display()
            )));
        }
        if UnixStream::connect(&path).is_ok() {
            return Err(Failure::general(format!(
                "an agent is already listening on {}",
                path.display()
            )));
        }
        std::fs::remove_file(&path)?;
    }

    let keys = load(ctx)?;
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    describe(&keys, minutes);
    let shown = path.display().to_string();
    crate::out::Out::stdout()?.line(&format!("SSH_AUTH_SOCK={shown}; export SSH_AUTH_SOCK;"))?;

    let keys: Shared = Arc::new(Mutex::new(Some(keys)));
    let last = Arc::new(AtomicU64::new(now()));
    let cleanup_path = path.clone();
    watchdog(keys.clone(), last.clone(), minutes * 60, move || {
        let _ = std::fs::remove_file(&cleanup_path);
    });
    for conn in listener.incoming() {
        let Ok(mut conn) = conn else { continue };
        let _ = conn.set_read_timeout(Some(CLIENT_TIMEOUT));
        let _ = conn.set_write_timeout(Some(CLIENT_TIMEOUT));
        serve(&mut conn, &keys, &last);
    }
    Ok(())
}

#[cfg(windows)]
pub fn ssh_agent(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    let minutes = m.get_one::<u64>("lock-after").copied().unwrap_or(60);
    let name = m
        .get_one::<String>("pipe")
        .cloned()
        .unwrap_or_else(|| r"\\.\pipe\aurum-ssh-agent".to_owned());
    let keys = load(ctx)?;
    let mut listener = aurum_os::pipe::PipeListener::bind(&name).map_err(|e| {
        Failure::general(format!(
            "cannot create the pipe {name} (is an agent already running?): {e}"
        ))
    })?;
    describe(&keys, minutes);
    crate::out::Out::stdout()?.line(&format!("set SSH_AUTH_SOCK={name}"))?;
    let keys: Shared = Arc::new(Mutex::new(Some(keys)));
    let last = Arc::new(AtomicU64::new(now()));
    watchdog(keys.clone(), last.clone(), minutes * 60, || {});
    loop {
        let Ok(mut conn) = listener.accept() else {
            continue;
        };
        serve(&mut conn, &keys, &last);
    }
}
