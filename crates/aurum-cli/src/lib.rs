// SPDX-License-Identifier: GPL-3.0-only

//! The Aurum command-line application, built as two programs: `aurum`, and
//! `aurum-ssh-agent`, which `aurum ssh-agent` starts. Only the second links
//! socket code (ADR 0028).
//!
//! Secrets are never taken from the command line: passwords, PINs,
//! recovery codes, TOTP secrets and hidden fields are typed at a no-echo
//! prompt or read from standard input, one per line.

#![forbid(unsafe_code)]

mod clipboard;
mod cmd;
mod csv;
mod failure;
mod out;
mod paths;
mod refs;
mod session;
mod settings;
mod time;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};

use crate::failure::{Failure, Outcome, USAGE};
use crate::paths::Dirs;
use crate::session::{Ctx, KeyKind};
use crate::settings::Settings;

fn flag(id: &'static str, help: &'static str) -> Arg {
    Arg::new(id).long(id).action(ArgAction::SetTrue).help(help)
}

fn text(id: &'static str, value: &'static str, help: &'static str) -> Arg {
    Arg::new(id).long(id).value_name(value).help(help)
}

fn path(id: &'static str, value: &'static str, help: &'static str) -> Arg {
    text(id, value, help).value_parser(value_parser!(PathBuf))
}

fn many(id: &'static str, value: &'static str, help: &'static str) -> Arg {
    text(id, value, help).action(ArgAction::Append)
}

fn vault_path_arg() -> Arg {
    Arg::new("path")
        .value_name("PATH")
        .value_parser(value_parser!(PathBuf))
        .help("Vault file (default: --vault, AURUM_VAULT or the settings file)")
}

/// Options shared by `add` and `edit`.
fn entry_options(c: Command) -> Command {
    c.arg(text("title", "TITLE", "Title"))
        .arg(text("username", "NAME", "User name"))
        .arg(text("url", "URL", "Web address"))
        .arg(flag("password", "Prompt for the password").conflicts_with("generate"))
        .arg(flag("generate", "Generate a 24-character password"))
        .arg(flag("notes", "Prompt for one line of notes"))
        .arg(path(
            "notes-file",
            "FILE",
            "Read the notes from a UTF-8 file",
        ))
        .arg(many("tag", "TAG", "Add a tag (repeatable)"))
        .arg(many("remove-tag", "TAG", "Remove a tag (repeatable)"))
        .arg(many(
            "field",
            "NAME",
            "Add or replace a custom field; its value is prompted (repeatable)",
        ))
        .arg(many(
            "secret-field",
            "NAME",
            "Add or replace a hidden field; its value is prompted without echo (repeatable)",
        ))
        .arg(many(
            "remove-field",
            "NAME",
            "Remove a custom field (repeatable)",
        ))
        .arg(
            many("attach", "FILE", "Attach a file, up to 10 MiB (repeatable)")
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(many("detach", "NAME", "Remove an attachment (repeatable)"))
        .arg(flag(
            "totp",
            "Prompt for an otpauth:// link or Base32 secret, hidden",
        ))
        .arg(flag("remove-totp", "Remove the TOTP set-up"))
        .arg(text(
            "expires",
            "DATE",
            "Expiry date, YYYY-MM-DD, or `never`",
        ))
        .arg(
            path(
                "ssh-key",
                "FILE",
                "Store an OpenSSH private key file; asks for its passphrase if it has one",
            )
            .conflicts_with("remove-ssh-key"),
        )
        .arg(flag("remove-ssh-key", "Remove the stored SSH key"))
        .arg(
            flag("ssh-confirm", "Ask before the agent uses the SSH key")
                .conflicts_with("ssh-no-confirm"),
        )
        .arg(flag(
            "ssh-no-confirm",
            "Let the agent use the SSH key without asking",
        ))
        .arg(flag("ssh-no-agent", "Keep the SSH key out of the agent").conflicts_with("ssh-agent"))
        .arg(flag(
            "ssh-agent",
            "Offer the SSH key through the agent (the default)",
        ))
}

pub(crate) fn cli() -> Command {
    Command::new("aurum")
        .version(env!("CARGO_PKG_VERSION"))
        .about(
            "Aurum, an offline password manager. Secrets are prompted, never taken as arguments.",
        )
        .subcommand_required(true)
        .arg_required_else_help(true)
        .arg(
            path(
                "vault",
                "PATH",
                "Vault to use (or AURUM_VAULT, or `vault` in settings)",
            )
            .global(true),
        )
        .arg(
            path(
                "key-file",
                "FILE",
                "Key file that the password slot combines",
            )
            .global(true),
        )
        .arg(
            flag(
                "recovery",
                "Unlock with the recovery code instead of the password",
            )
            .global(true),
        )
        .arg(
            flag("fido2", "Unlock with a FIDO2 security key")
                .global(true)
                .conflicts_with("recovery"),
        )
        .arg(
            flag("yubikey", "Unlock with a YubiKey (HMAC-SHA1)")
                .global(true)
                .conflicts_with_all(["recovery", "fido2"]),
        )
        .arg(flag("json", "Machine-readable output; secrets only with --show").global(true))
        .arg(
            flag(
                "accept-rollback",
                "Accept an older copy of the vault as current",
            )
            .global(true),
        )
        .subcommand(
            Command::new("init")
                .about("Create a vault, calibrate the KDF and show the recovery code")
                .arg(vault_path_arg())
                .arg(flag("no-recovery", "Do not add a recovery code"))
                .arg(
                    text(
                        "kdf-memory-mib",
                        "MIB",
                        "Argon2 memory instead of calibrating (at least 64)",
                    )
                    .value_parser(value_parser!(u32)),
                )
                .arg(
                    text(
                        "kdf-passes",
                        "N",
                        "Argon2 passes instead of calibrating (at least 3)",
                    )
                    .value_parser(value_parser!(u32)),
                )
                .arg(text("kdf-lanes", "N", "Argon2 lanes").value_parser(value_parser!(u32))),
        )
        .subcommand(
            Command::new("info")
                .about("Show the format, KDF and key slots without unlocking")
                .arg(vault_path_arg()),
        )
        .subcommand(
            Command::new("verify")
                .about("Unlock and check that everything authenticates")
                .arg(vault_path_arg()),
        )
        .subcommand(
            Command::new("ls")
                .about("List groups and entries")
                .arg(
                    Arg::new("group")
                        .value_name("GROUP")
                        .help("Start at this group path"),
                )
                .arg(flag("all", "Include the recycle bin")),
        )
        .subcommand(
            Command::new("search")
                .about("Find entries by title, user name, URL, tags or notes")
                .arg(Arg::new("query").value_name("TEXT").required(true)),
        )
        .subcommand(entry_options(
            Command::new("add")
                .about("Add an entry, or a group with --new-group")
                .arg(text("group", "GROUP", "Group to add the entry to"))
                .arg(
                    text("new-group", "PATH", "Add a group instead of an entry")
                        .conflicts_with_all(["title", "group"]),
                )
                .arg(
                    flag("no-password", "Do not prompt for a password").conflicts_with("generate"),
                ),
        ))
        .subcommand(entry_options(
            Command::new("edit")
                .about("Change an entry (the old version goes to its history) or a group")
                .arg(
                    Arg::new("entry")
                        .value_name("ENTRY")
                        .help("Id, Group/Path/Title or title"),
                )
                .arg(text("group-path", "GROUP", "Edit this group instead").conflicts_with("entry"))
                .arg(text("name", "NAME", "New group name (with --group-path)")),
        ))
        .subcommand(
            Command::new("rm")
                .about("Move to the recycle bin; from the bin, delete for good")
                .arg(Arg::new("entry").value_name("ENTRY"))
                .arg(
                    text("group-path", "GROUP", "Remove this group instead")
                        .conflicts_with("entry"),
                )
                .arg(
                    flag("empty-bin", "Delete everything in the recycle bin")
                        .conflicts_with_all(["entry", "group-path"]),
                ),
        )
        .subcommand(
            Command::new("mv")
                .about("Move an entry, or a group with --group-path, to another group")
                .arg(Arg::new("entry").value_name("ENTRY"))
                .arg(text("group-path", "GROUP", "Move this group instead").conflicts_with("entry"))
                .arg(
                    Arg::new("dest")
                        .long("to")
                        .value_name("GROUP")
                        .required(true)
                        .help("Destination group"),
                ),
        )
        .subcommand(
            Command::new("get")
                .about("Show an entry; secrets only with --show")
                .arg(Arg::new("entry").value_name("ENTRY").required(true))
                .arg(flag("show", "Print passwords and hidden fields"))
                .arg(text(
                    "field",
                    "NAME",
                    "Print one field: title, username, password, url, notes or a custom field",
                ))
                .arg(flag("history", "List the earlier versions"))
                .arg(
                    flag(
                        "copy",
                        "Copy the password (or --field) to the clipboard instead of printing",
                    )
                    .conflicts_with_all(["show", "history", "json"]),
                ),
        )
        .subcommand(
            Command::new("totp")
                .about("Show the entry's current one-time code")
                .arg(Arg::new("entry").value_name("ENTRY").required(true))
                .arg(flag("show", "Include the code in --json output"))
                .arg(
                    flag("copy", "Copy the code to the clipboard instead of printing")
                        .conflicts_with("json"),
                ),
        )
        .subcommand(
            Command::new("gen")
                .about("Generate a random password or passphrase")
                .arg(
                    text("length", "N", "Password length, 4 to 256 (default 24)")
                        .value_parser(value_parser!(usize)),
                )
                .arg(flag("no-lower", "No lower-case letters"))
                .arg(flag("no-upper", "No upper-case letters"))
                .arg(flag("no-digits", "No digits"))
                .arg(flag("no-symbols", "No punctuation"))
                .arg(flag("exclude-ambiguous", "Leave out 0 O o 1 l I |"))
                .arg(flag("passphrase", "Words from the EFF large list instead"))
                .arg(
                    text("words", "N", "Passphrase words, 3 to 64 (default 6)")
                        .value_parser(value_parser!(usize)),
                )
                .arg(text("separator", "CHAR", "Between words (default space)"))
                .arg(flag("capitalize", "Capitalize each word"))
                .arg(flag("show", "Include the secret in --json output"))
                .arg(
                    flag(
                        "copy",
                        "Copy the secret to the clipboard instead of printing",
                    )
                    .conflicts_with("json"),
                ),
        )
        .subcommand(
            Command::new("passwd")
                .about("Change the master password")
                .arg(
                    text(
                        "slot",
                        "N",
                        "Password slot to change (see `aurum key list`)",
                    )
                    .value_parser(value_parser!(usize)),
                )
                .arg(path(
                    "new-key-file",
                    "FILE",
                    "Combine a different key file from now on",
                ))
                .arg(
                    flag("drop-key-file", "Stop requiring a key file")
                        .conflicts_with("new-key-file"),
                ),
        )
        .subcommand(
            Command::new("rekey")
                .about("Rotate the vault key; every slot is replaced")
                .arg(path(
                    "new-key-file",
                    "FILE",
                    "Combine a key file with the new password",
                ))
                .arg(flag(
                    "add-recovery",
                    "Add a recovery code even if there was none",
                ))
                .arg(
                    flag("no-recovery", "Do not add a recovery code")
                        .conflicts_with("add-recovery"),
                )
                .arg(flag(
                    "yes",
                    "Go ahead even though security key slots will be removed",
                )),
        )
        .subcommand(
            Command::new("key")
                .about("Manage unlock slots: passwords, security keys and the recovery code")
                .subcommand_required(true)
                .subcommand(Command::new("list").about("List the key slots"))
                .subcommand(
                    Command::new("add")
                        .about("Add a slot")
                        .arg(
                            Arg::new("type")
                                .value_name("TYPE")
                                .required(true)
                                .value_parser(["password", "recovery", "fido2", "yubikey"]),
                        )
                        .arg(path("new-key-file", "FILE", "Key file for the new slot"))
                        .arg(flag(
                            "key-only",
                            "FIDO2: unlock with the key and its PIN alone (lower assurance)",
                        ))
                        .arg(
                            text("otp-slot", "1|2", "YubiKey configuration slot (default 2)")
                                .value_parser(value_parser!(u8).range(1..=2)),
                        )
                        .arg(
                            text("device", "N", "Which plugged-in key to use")
                                .value_parser(value_parser!(usize)),
                        ),
                )
                .subcommand(
                    Command::new("remove").about("Remove a slot").arg(
                        Arg::new("index")
                            .value_name("N")
                            .required(true)
                            .value_parser(value_parser!(usize)),
                    ),
                ),
        )
        .subcommand(
            Command::new("backup")
                .about("Write an encrypted copy of the vault")
                .arg(
                    Arg::new("dest")
                        .value_name("FILE")
                        .required(true)
                        .value_parser(value_parser!(PathBuf)),
                ),
        )
        .subcommand(
            Command::new(clipboard::HELPER)
                .hide(true)
                .about("Holds a copied value and clears it later (internal)")
                .arg(text("seconds", "N", "Seconds to wait").value_parser(value_parser!(u64))),
        )
        .subcommand(
            Command::new("ssh-agent")
                .about("Serve the vault's SSH keys to ssh until idle or stopped")
                .arg(
                    text(
                        "lock-after",
                        "MINUTES",
                        "Lock after this many minutes without requests (default 60)",
                    )
                    .value_parser(value_parser!(u64).range(1..=1440)),
                )
                .arg(path("socket", "PATH", "Unix socket to listen on"))
                .arg(text(
                    "pipe",
                    "NAME",
                    r"Windows pipe name (default \\.\pipe\aurum-ssh-agent)",
                )),
        )
        .subcommand(
            Command::new("shell").about("Unlock once and run several commands; locks when idle"),
        )
        .subcommand(
            Command::new("health")
                .about("Report weak, reused, old and expired passwords")
                .arg(
                    text(
                        "max-age-days",
                        "DAYS",
                        "Call a password old after this many days (default 365)",
                    )
                    .value_parser(value_parser!(u64)),
                ),
        )
        .subcommand(
            Command::new("breach")
                .about("Check passwords against a downloaded breach list, offline")
                .subcommand_required(true)
                .subcommand(
                    Command::new("import")
                        .about("Build the breach index from the Pwned Passwords SHA-1 list")
                        .arg(
                            Arg::new("source")
                                .value_name("PATH")
                                .required(true)
                                .help("The downloader's single file, or its folder of range files")
                                .value_parser(value_parser!(PathBuf)),
                        )
                        .arg(
                            text(
                                "top",
                                "N",
                                "Keep the N most common hashes (default 10000000)",
                            )
                            .value_parser(value_parser!(u64))
                            .conflicts_with("full"),
                        )
                        .arg(
                            text(
                                "fp-rate",
                                "RATE",
                                "False-positive rate of the filter (default 0.001)",
                            )
                            .value_parser(value_parser!(f64))
                            .conflicts_with("full"),
                        )
                        .arg(flag(
                            "full",
                            "Keep every hash, 20 bytes each, for certain answers",
                        ))
                        .arg(path("index", "FILE", "Where to write the index")),
                )
                .subcommand(
                    Command::new("check")
                        .about("Look up every password in the breach index")
                        .arg(path("index", "FILE", "The index to use")),
                ),
        )
        .subcommand(
            Command::new("import")
                .about("Add entries from a CSV file with a header row")
                .arg(
                    Arg::new("file")
                        .value_name("FILE")
                        .required(true)
                        .value_parser(value_parser!(PathBuf)),
                )
                .arg(text("group", "GROUP", "Put the entries under this group"))
                .arg(flag(
                    "dry-run",
                    "Show how the columns are read, without unlocking or changing anything",
                )),
        )
        .subcommand(
            Command::new("export")
                .about("Write every entry to a new CSV file, unencrypted")
                .arg(
                    Arg::new("file")
                        .value_name("FILE")
                        .required(true)
                        .value_parser(value_parser!(PathBuf)),
                )
                .arg(flag(
                    "plaintext",
                    "Confirm that the file will hold every password unencrypted",
                )),
        )
        .subcommand(
            Command::new("upgrade")
                .about("Migrate an older vault format version")
                .arg(vault_path_arg()),
        )
}

fn context(m: &ArgMatches) -> Outcome<Ctx> {
    let dirs = Dirs::find()?;
    let settings = Settings::load(&dirs.settings_file()).map_err(Failure::general)?;
    let hardware = if m.get_flag("fido2") {
        Some(KeyKind::Fido2)
    } else if m.get_flag("yubikey") {
        Some(KeyKind::YubiKey)
    } else {
        None
    };
    Ok(Ctx {
        json: m.get_flag("json"),
        vault: m.get_one::<PathBuf>("vault").cloned(),
        key_file: m.get_one::<PathBuf>("key-file").cloned(),
        recovery: m.get_flag("recovery"),
        hardware,
        accept_rollback: m.get_flag("accept-rollback"),
        settings,
        dirs,
        shared: None,
    })
}

fn run(m: &ArgMatches) -> Outcome {
    // The clipboard helper needs no settings or folders.
    if let Some((clipboard::HELPER, s)) = m.subcommand() {
        return clipboard::hold(s);
    }
    let ctx = context(m)?;
    if let Some(("shell", _)) = m.subcommand() {
        return cmd::shell::shell(ctx);
    }
    dispatch(&ctx, m)
}

/// Runs the command `m` names.
pub(crate) fn dispatch(ctx: &Ctx, m: &ArgMatches) -> Outcome {
    match m.subcommand() {
        Some(("init", s)) => cmd::vault::init(ctx, s),
        Some(("info", s)) => cmd::vault::info(ctx, s),
        Some(("verify", s)) => cmd::vault::verify(ctx, s),
        Some(("ls", s)) => cmd::entries::ls(ctx, s),
        Some(("search", s)) => cmd::entries::search(ctx, s),
        Some(("add", s)) => cmd::entries::add(ctx, s),
        Some(("edit", s)) => cmd::entries::edit(ctx, s),
        Some(("rm", s)) => cmd::entries::rm(ctx, s),
        Some(("mv", s)) => cmd::entries::mv(ctx, s),
        Some(("get", s)) => cmd::entries::get(ctx, s),
        Some(("totp", s)) => cmd::entries::totp_cmd(ctx, s),
        Some(("gen", s)) => cmd::generate::generate(ctx, s),
        Some(("passwd", s)) => cmd::vault::passwd(ctx, s),
        Some(("rekey", s)) => cmd::vault::rekey(ctx, s),
        Some(("key", s)) => cmd::vault::key(ctx, s),
        Some(("backup", s)) => cmd::vault::backup(ctx, s),
        Some(("import", s)) => cmd::transfer::import(ctx, s),
        Some(("health", s)) => cmd::health::health(ctx, s),
        Some(("breach", s)) => match s.subcommand() {
            Some(("import", b)) => cmd::breach::import(ctx, b),
            Some(("check", b)) => cmd::breach::check(ctx, b),
            _ => Err(Failure::usage("see `aurum breach --help`")),
        },
        Some(("export", s)) => cmd::transfer::export(ctx, s),
        Some(("upgrade", s)) => cmd::vault::upgrade(ctx, s),
        _ => Err(Failure::usage("unknown command; see `aurum --help`")),
    }
}

/// Parses the command line, or prints help or a usage error.
fn parse() -> Result<ArgMatches, ExitCode> {
    cli().try_get_matches().map_err(|e| {
        // Help and version requests are not errors.
        let code = if e.use_stderr() { USAGE } else { 0 };
        let _ = e.print();
        ExitCode::from(code)
    })
}

fn finish(outcome: Outcome) -> ExitCode {
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(f) => {
            eprintln!("aurum: {f}");
            ExitCode::from(f.code)
        }
    }
}

/// The `aurum` program.
pub fn main_aurum() -> ExitCode {
    let matches = match parse() {
        Ok(m) => m,
        Err(code) => return code,
    };
    // The agent is a program of its own, so that this one links no
    // socket functions.
    if let Some(("ssh-agent", _)) = matches.subcommand() {
        return cmd::agent::delegate();
    }
    finish(run(&matches))
}

/// The `aurum-ssh-agent` program. It takes the same command line as
/// `aurum ssh-agent` and nothing else.
pub fn main_ssh_agent() -> ExitCode {
    let matches = match parse() {
        Ok(m) => m,
        Err(code) => return code,
    };
    finish(match matches.subcommand() {
        Some(("ssh-agent", s)) => context(&matches).and_then(|ctx| cmd::agent::ssh_agent(&ctx, s)),
        _ => Err(Failure::usage(
            "this program runs only the SSH agent; use `aurum ssh-agent`",
        )),
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn command_line_definition_is_valid() {
        super::cli().debug_assert();
    }
}
