// SPDX-License-Identifier: GPL-3.0-only

//! Suites that drive the repository's own tools and check the built
//! programs from outside: setup, build, policy, supply chain, offline, and
//! the features that do not exist yet.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::harness::{Recorder, Status};

const MIN: Duration = Duration::from_secs(60);

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Runs a tool, recording PASS, FAIL, or SKIP when the tool is missing.
fn tool(
    rec: &mut Recorder,
    id: &str,
    title: &str,
    features: &[&str],
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Option<String> {
    let repo = rec.repo.clone();
    let run = rec.run(program, args, &repo, timeout);
    if run.code.is_none() && !run.timed_out && run.stderr.starts_with("could not start") {
        rec.record(
            id,
            title,
            features,
            Status::Skip,
            format!("{program} is not installed"),
        );
        return None;
    }
    // `cargo foo` with foo missing.
    if program == "cargo" && run.stderr.contains("no such command") {
        rec.record_with(
            id,
            title,
            features,
            Status::Skip,
            format!(
                "cargo {} is not installed",
                args.first().copied().unwrap_or_default()
            ),
            vec![run.transcript],
        );
        return None;
    }
    let status = if run.ok() { Status::Pass } else { Status::Fail };
    let detail = if run.ok() {
        String::new()
    } else {
        run.why_failed()
    };
    let out = run.both();
    rec.record_with(id, title, features, status, detail, vec![run.transcript]);
    Some(out)
}

pub fn setup(rec: &mut Recorder) -> Vec<(String, String)> {
    let repo = rec.repo.clone();
    let mut env = Vec::new();
    let git = rec.run("git", &["rev-parse", "HEAD"], &repo, MIN);
    env.push(("commit".to_owned(), git.stdout.trim().to_owned()));
    let dirty = rec.run("git", &["status", "--porcelain"], &repo, MIN);
    let changes = dirty
        .stdout
        .lines()
        .filter(|l| !l.contains("review-results/"))
        .count();
    env.push(("uncommitted changes".to_owned(), changes.to_string()));
    let files = rec.run("git", &["ls-files", "-z"], &repo, MIN);
    let mut h = Sha256::new();
    let mut n = 0;
    for f in files.stdout.split('\0').filter(|f| !f.is_empty()) {
        if let Ok(bytes) = fs::read(repo.join(f)) {
            h.update(f.as_bytes());
            h.update((bytes.len() as u64).to_le_bytes());
            h.update(&bytes);
            n += 1;
        }
    }
    env.push(("tracked files".to_owned(), n.to_string()));
    env.push(("tracked tree sha256".to_owned(), hex(&h.finalize())));
    if let Ok(lock) = fs::read(repo.join("Cargo.lock")) {
        env.push(("Cargo.lock sha256".to_owned(), hex(&Sha256::digest(&lock))));
    }
    for (label, program, args) in [
        ("rustc", "rustc", &["-vV"][..]),
        ("cargo", "cargo", &["-V"][..]),
    ] {
        let r = rec.run(program, args, &repo, MIN);
        let first = r.stdout.lines().next().unwrap_or_default().to_owned();
        let host = r
            .stdout
            .lines()
            .find_map(|l| l.strip_prefix("host: "))
            .map(|h| format!(" ({h})"))
            .unwrap_or_default();
        env.push((label.to_owned(), format!("{first}{host}")));
    }
    env.push((
        "os".to_owned(),
        format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
    ));
    env.push(("strict".to_owned(), rec.strict.to_string()));
    rec.expect(
        "SET-GIT",
        "the review knows which commit it reviewed",
        &[],
        git.ok() && git.stdout.trim().len() == 40,
        git.why_failed(),
    );
    if changes > 0 {
        rec.record(
            "SET-CLEAN",
            "the working tree matches the commit",
            &[],
            Status::Skip,
            format!("{changes} uncommitted changes; this report describes the working tree, not the commit"),
        );
    } else {
        rec.record(
            "SET-CLEAN",
            "the working tree matches the commit",
            &[],
            Status::Pass,
            "",
        );
    }
    env
}

pub fn build(rec: &mut Recorder) {
    let long = Duration::from_secs(1800);
    tool(
        rec,
        "BLD-FMT",
        "cargo fmt --check",
        &["QA-01"],
        "cargo",
        &["fmt", "--all", "--check"],
        MIN * 5,
    );
    tool(
        rec,
        "BLD-CLIPPY",
        "clippy, default features, warnings denied",
        &["QA-01"],
        "cargo",
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--locked",
            "--",
            "-D",
            "warnings",
        ],
        long,
    );
    tool(
        rec,
        "BLD-CLIPPY-ALL",
        "clippy, every feature (real hardware code), warnings denied",
        &["QA-01"],
        "cargo",
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--all-features",
            "--locked",
            "--",
            "-D",
            "warnings",
        ],
        long,
    );
    // The other platform's code, where its standard library is installed.
    let other = if cfg!(windows) {
        "x86_64-unknown-linux-gnu"
    } else {
        "x86_64-pc-windows-gnu"
    };
    let repo = rec.repo.clone();
    let targets = rec.run("rustup", &["target", "list", "--installed"], &repo, MIN);
    if targets.stdout.lines().any(|l| l.trim() == other) {
        tool(
            rec,
            "BLD-CROSS",
            "clippy for the other platform, every feature",
            &["QA-01"],
            "cargo",
            &[
                "clippy",
                "--workspace",
                "--all-targets",
                "--all-features",
                "--locked",
                "--target",
                other,
                "--",
                "-D",
                "warnings",
            ],
            long,
        );
    } else {
        rec.record(
            "BLD-CROSS",
            "clippy for the other platform, every feature",
            &["QA-01"],
            Status::Skip,
            format!("rustup target {other} is not installed; CI covers it on the other runner"),
        );
    }
    let out = tool(
        rec,
        "BLD-TEST",
        "the unit and integration tests, every feature",
        &["QA-02"],
        "cargo",
        &[
            "test",
            "--workspace",
            "--all-features",
            "--locked",
            "--no-fail-fast",
        ],
        long,
    );
    if let Some(out) = out {
        let (mut passed, mut failed, mut ignored) = (0u64, 0u64, 0u64);
        for line in out.lines().filter(|l| l.starts_with("test result:")) {
            for part in line.split([';', ':', '.']) {
                let mut words = part.split_whitespace();
                if let (Some(n), Some(what)) = (
                    words.next().and_then(|w| w.parse::<u64>().ok()),
                    words.next(),
                ) {
                    match what {
                        "passed" => passed += n,
                        "failed" => failed += n,
                        "ignored" => ignored += n,
                        _ => {}
                    }
                }
            }
        }
        rec.measure("Tests passed", passed as f64, "tests", None);
        rec.measure(
            "Tests failed",
            failed as f64,
            "tests",
            Some((0.0, "every test must pass")),
        );
        rec.measure("Tests ignored", ignored as f64, "tests", None);
        rec.expect(
            "BLD-TEST-COUNT",
            "the test run found tests and none were ignored",
            &["QA-02"],
            passed > 0 && ignored == 0,
            format!("{passed} passed, {failed} failed, {ignored} ignored"),
        );
    }
}

pub fn policy(rec: &mut Recorder) {
    tool(
        rec,
        "POL-NONET",
        "ci/no-network.sh finds no networking code",
        &["SEC-01"],
        "bash",
        &["ci/no-network.sh"],
        MIN * 2,
    );
    tool(
        rec,
        "POL-NONET-SELF",
        "ci/no-network.sh still catches what it should",
        &["SEC-01"],
        "bash",
        &["ci/no-network.sh", "--self-test"],
        MIN * 2,
    );
    tool(
        rec,
        "POL-RULES",
        "ci/check-source-rules.sh",
        &["SEC-02", "SEC-03"],
        "bash",
        &["ci/check-source-rules.sh"],
        MIN * 2,
    );
    unsafe_scan(rec);
    lint_tables(rec);
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() && p.file_name().is_none_or(|n| n != "target") {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// An independent reading of the unsafe rules: no `unsafe` outside
/// aurum-os; inside it, only in modules that opt in, and with a `SAFETY:`
/// comment above every block.
fn unsafe_scan(rec: &mut Recorder) {
    let keyword = ["un", "safe"].concat();
    let mut files = Vec::new();
    rust_files(&rec.repo.join("crates"), &mut files);
    let (mut outside, mut undocumented, mut not_opted, mut blocks) =
        (Vec::new(), Vec::new(), Vec::new(), 0);
    for f in &files {
        let Ok(text) = fs::read_to_string(f) else {
            continue;
        };
        let rel = f
            .strip_prefix(&rec.repo)
            .unwrap_or(f)
            .to_string_lossy()
            .replace('\\', "/");
        let in_os = rel.starts_with("crates/aurum-os/");
        let lines: Vec<&str> = text.lines().collect();
        let opted = text.contains(&format!("#![allow({keyword}_code)]"));
        for (i, line) in lines.iter().enumerate() {
            let code = line.split("//").next().unwrap_or_default();
            let uses = [" {", "{", " fn ", " impl ", " extern"]
                .iter()
                .any(|t| code.contains(&format!("{keyword}{t}")))
                || code.trim_start().starts_with(&format!("{keyword} "));
            if !uses {
                continue;
            }
            if !in_os {
                outside.push(format!("{rel}:{}", i + 1));
                continue;
            }
            if !opted {
                not_opted.push(format!("{rel}:{}", i + 1));
            }
            if code.contains(&format!("{keyword} {{"))
                || code.trim_end().ends_with(&format!("{keyword} {{"))
            {
                blocks += 1;
                let above = lines.get(i.saturating_sub(6)..i).unwrap_or_default();
                if !above.iter().any(|l| l.contains("SAFETY:")) && !line.contains("SAFETY:") {
                    undocumented.push(format!("{rel}:{}", i + 1));
                }
            }
        }
    }
    rec.expect(
        "POL-UNSAFE-WHERE",
        "unsafe code appears only in aurum-os",
        &["SEC-02"],
        outside.is_empty() && !files.is_empty(),
        format!("found at {outside:?}"),
    );
    rec.expect(
        "POL-UNSAFE-OPTIN",
        "every aurum-os module with unsafe code opts in explicitly",
        &["SEC-02"],
        not_opted.is_empty(),
        format!("not opted in: {not_opted:?}"),
    );
    rec.expect(
        "POL-SAFETY",
        "every unsafe block has a SAFETY comment",
        &["SEC-02"],
        undocumented.is_empty() && blocks > 0,
        format!("{blocks} blocks; without a comment: {undocumented:?}"),
    );
    rec.measure("Unsafe blocks in aurum-os", blocks as f64, "blocks", None);
}

fn lint_table(text: &str, header: &str) -> Vec<String> {
    let mut on = false;
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            on = t == header;
            continue;
        }
        if on && t.contains('=') {
            out.push(t.replace(' ', ""));
        }
    }
    out
}

/// aurum-os keeps every clippy restriction of the workspace table.
fn lint_tables(rec: &mut Recorder) {
    let ws = fs::read_to_string(rec.repo.join("Cargo.toml")).unwrap_or_default();
    let os = fs::read_to_string(rec.repo.join("crates/aurum-os/Cargo.toml")).unwrap_or_default();
    let want = lint_table(&ws, "[workspace.lints.clippy]");
    let have = lint_table(&os, "[lints.clippy]");
    let missing: Vec<&String> = want.iter().filter(|l| !have.contains(l)).collect();
    rec.expect(
        "POL-LINTS",
        "aurum-os keeps every workspace clippy restriction",
        &["SEC-02"],
        !want.is_empty() && missing.is_empty(),
        format!("missing in aurum-os: {missing:?}"),
    );
}

pub fn supply(rec: &mut Recorder) {
    let long = Duration::from_secs(900);
    tool(
        rec,
        "SUP-TREE",
        "ci/dep-tree-check.sh: no network crate in the resolved tree",
        &["SEC-01", "SUP-01"],
        "bash",
        &["ci/dep-tree-check.sh"],
        long,
    );
    tool(
        rec,
        "SUP-DENY",
        "cargo deny: advisories, bans, licenses, sources",
        &["SUP-01"],
        "cargo",
        &["deny", "check", "advisories", "bans", "licenses", "sources"],
        long,
    );
    tool(
        rec,
        "SUP-AUDIT",
        "cargo audit, warnings denied",
        &["SUP-01"],
        "cargo",
        &["audit", "--deny", "warnings"],
        long,
    );
    tool(
        rec,
        "SUP-VET",
        "cargo vet: every dependency audited or exempted",
        &["SUP-01"],
        "cargo",
        &["vet", "--locked"],
        long,
    );
}

/// Names of C library functions that reach the network. A binary that
/// imports none of them cannot open a network connection through libc.
/// `socketpair`, `sendmsg` and `recvmsg` are left out: they work on Unix
/// domain sockets too, which are local IPC (the standard library uses them
/// to start child processes), and `socket` itself is still listed.
const NET_SYMBOLS: &[&str] = &[
    "socket",
    "connect",
    "bind",
    "listen",
    "accept",
    "accept4",
    "sendto",
    "recvfrom",
    "getaddrinfo",
    "gethostbyname",
    "gethostbyname_r",
    "getnameinfo",
];
/// The socket functions a Unix-socket server needs. Only the SSH agent
/// program may import these, and OFF-AGENT checks at run time that every
/// socket it opens is a Unix socket (ADR 0028). The resolver functions and
/// sendto/recvfrom stay forbidden for it too.
const UNIX_SOCKET_SYMBOLS: &[&str] = &["socket", "connect", "bind", "listen", "accept", "accept4"];
/// The program allowed `UNIX_SOCKET_SYMBOLS`.
const AGENT_BIN: &str = "aurum-ssh-agent";
/// Windows DLLs that provide networking.
const NET_DLLS: &[&str] = &[
    "ws2_32.dll",
    "wsock32.dll",
    "wininet.dll",
    "winhttp.dll",
    "dnsapi.dll",
    "iphlpapi.dll",
    "mswsock.dll",
    "websocket.dll",
    "webio.dll",
];

pub fn offline(rec: &mut Recorder) {
    let release = rec.repo.join("target").join("release");
    let exe = std::env::consts::EXE_SUFFIX;
    let built = rec.run(
        "cargo",
        &[
            "build",
            "--release",
            "--locked",
            "-p",
            "aurum-cli",
            "-p",
            "aurum-gui",
        ],
        &rec.repo.clone(),
        Duration::from_secs(1800),
    );
    let mut bins = vec![
        release.join(format!("aurum{exe}")),
        release.join(format!("{AGENT_BIN}{exe}")),
        release.join(format!("aurum-gui{exe}")),
    ];
    if let Ok(me) = std::env::current_exe() {
        bins.push(me);
    }
    let built_ok = built.ok();
    if !built_ok {
        rec.record_with(
            "OFF-IMPORTS",
            "release binaries import no networking functions",
            &["SEC-01"],
            Status::Fail,
            built.why_failed(),
            vec![built.transcript],
        );
    } else if cfg!(windows) {
        let mut found = Vec::new();
        let mut read = 0;
        for b in &bins {
            if let Ok(bytes) = fs::read(b) {
                match crate::pe::imported_dlls(&bytes) {
                    Some(dlls) => {
                        read += 1;
                        found.extend(
                            dlls.into_iter()
                                .filter(|d| NET_DLLS.contains(&d.to_ascii_lowercase().as_str())),
                        );
                    }
                    None => found.push(format!(
                        "could not read the import table of {}",
                        b.display()
                    )),
                }
            }
        }
        rec.expect(
            "OFF-IMPORTS",
            "release binaries import no networking DLL",
            &["SEC-01"],
            read == bins.len() && found.is_empty(),
            format!("{read} of {} read; found {found:?}", bins.len()),
        );
    } else if rec.have("nm", "--version") {
        let mut found = Vec::new();
        let mut evidence = Vec::new();
        let mut read = 0;
        for b in &bins {
            let path = b.to_string_lossy().into_owned();
            let run = rec.run(
                "nm",
                &["-D", "--undefined-only", &path],
                &rec.repo.clone(),
                MIN,
            );
            evidence.push(run.transcript.clone());
            if run.ok() {
                read += 1;
                for line in run.stdout.lines() {
                    let name = line.split_whitespace().last().unwrap_or_default();
                    let base = name.split('@').next().unwrap_or_default();
                    let agent = b.file_stem().is_some_and(|n| n == AGENT_BIN);
                    let allowed = agent && UNIX_SOCKET_SYMBOLS.contains(&base);
                    if NET_SYMBOLS.contains(&base) && !allowed {
                        found.push(format!(
                            "{base} in {}",
                            b.file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_default()
                        ));
                    }
                }
            }
        }
        let status = if read == bins.len() && found.is_empty() {
            Status::Pass
        } else {
            Status::Fail
        };
        rec.record_with(
            "OFF-IMPORTS",
            "release binaries import no networking function from libc (the SSH agent: Unix-socket functions only)",
            &["SEC-01"],
            status,
            format!("{read} of {} binaries read; found {found:?}", bins.len()),
            evidence,
        );
    } else {
        rec.record(
            "OFF-IMPORTS",
            "release binaries import no networking function",
            &["SEC-01"],
            Status::Skip,
            "nm (binutils) is not installed",
        );
    }

    // At run time: the SSH agent opens only Unix sockets.
    let agent_title = "the SSH agent, used by OpenSSH under strace, opens only Unix sockets";
    if !cfg!(target_os = "linux") {
        rec.record(
            "OFF-AGENT",
            agent_title,
            &["SEC-01"],
            Status::NotRun,
            "strace is a Linux tool; the Windows agent uses a named pipe and imports no networking DLL",
        );
    } else if !(rec.have("strace", "-V") && rec.have("ssh", "-V")) {
        rec.record(
            "OFF-AGENT",
            agent_title,
            &["SEC-01"],
            Status::Skip,
            "needs strace and the OpenSSH client",
        );
    } else {
        let script = rec.repo.join("ci").join("ssh-agent-check.sh");
        let keys = rec
            .repo
            .join("crates")
            .join("aurum-core")
            .join("tests")
            .join("data")
            .join("ssh");
        let aurum = release.join(format!("aurum{exe}"));
        let run = rec.run(
            "bash",
            &[
                &script.to_string_lossy(),
                &aurum.to_string_lossy(),
                &keys.to_string_lossy(),
            ],
            &rec.repo.clone(),
            MIN * 2,
        );
        let ok = built_ok && run.ok() && run.stdout.contains("all AF_UNIX");
        rec.record_with(
            "OFF-AGENT",
            agent_title,
            &["SEC-01"],
            if ok { Status::Pass } else { Status::Fail },
            if ok { String::new() } else { run.why_failed() },
            vec![run.transcript],
        );
    }

    // At run time: a full vault life cycle under strace, Linux only.
    if !cfg!(target_os = "linux") {
        rec.record(
            "OFF-SYSCALLS",
            "a vault life cycle makes no network system call",
            &["SEC-01"],
            Status::NotRun,
            "strace is a Linux tool",
        );
        return;
    }
    if !rec.have("strace", "-V") {
        rec.record(
            "OFF-SYSCALLS",
            "a vault life cycle makes no network system call",
            &["SEC-01"],
            Status::Skip,
            "strace is not installed",
        );
        return;
    }
    let dir = rec.work.join("strace");
    let _ = fs::create_dir_all(&dir);
    let log = dir.join("trace.log");
    let me = bins
        .last()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let (log_s, dir_s) = (
        log.to_string_lossy().into_owned(),
        dir.to_string_lossy().into_owned(),
    );
    let run = rec.run(
        "strace",
        &[
            "-f",
            "-qq",
            "-e",
            "trace=%network",
            "-o",
            &log_s,
            &me,
            "--exercise",
            "lifecycle",
            &dir_s,
        ],
        &dir,
        Duration::from_secs(600),
    );
    let trace = fs::read_to_string(&log).unwrap_or_default();
    let calls: Vec<&str> = trace
        .lines()
        .filter(|l| !l.trim().is_empty())
        .take(5)
        .collect();
    let ran = run.ok() && run.stdout.contains("life cycle ok");
    let status = if ran && calls.is_empty() && log.is_file() {
        Status::Pass
    } else {
        Status::Fail
    };
    let detail = if ran {
        format!("network system calls: {calls:?}")
    } else {
        run.why_failed()
    };
    rec.record_with(
        "OFF-SYSCALLS",
        "create, save, add a slot, fail and succeed an unlock: zero network system calls",
        &["SEC-01"],
        status,
        detail,
        vec![run.transcript],
    );
}

/// The commands in the brief's CLI table, plus the interactive shell.
const CLI_COMMANDS: &[&str] = &[
    "init",
    "info",
    "verify",
    "add",
    "edit",
    "rm",
    "mv",
    "ls",
    "search",
    "get",
    "totp",
    "gen",
    "health",
    "breach",
    "key",
    "passwd",
    "rekey",
    "backup",
    "import",
    "export",
    "ssh-agent",
    "upgrade",
    "shell",
];

/// Words that name a secret. No option with one of these in its name may
/// take a value: secrets come only from prompts or standard input.
const SECRET_WORDS: &[&str] = &["password", "passphrase", "pin", "secret", "recovery", "otp"];

/// The subcommand names a `--help` page lists under "Commands:".
fn help_commands(help: &str) -> Vec<String> {
    help.lines()
        .skip_while(|l| !l.starts_with("Commands:"))
        .skip(1)
        .take_while(|l| l.starts_with("  "))
        .filter_map(|l| l.split_whitespace().next())
        .filter(|c| *c != "help")
        .map(str::to_owned)
        .collect()
}

/// Options whose names hold a secret word but whose values are not
/// secrets: the name of a field whose value is then prompted for, and the
/// number (1 or 2) of a YubiKey's OTP slot.
const NOT_SECRET_VALUES: &[&str] = &["secret-field", "otp-slot"];

/// Options on a `--help` page that take a value and whose name holds a
/// secret word, such as `--password <P>`.
fn secret_value_options(help: &str) -> Vec<String> {
    let mut found = Vec::new();
    for line in help.lines() {
        let mut words = line.split_whitespace().peekable();
        while let Some(w) = words.next() {
            let Some(name) = w.strip_prefix("--") else {
                continue;
            };
            let name = name.trim_end_matches(',');
            let takes_value = words.peek().is_some_and(|n| n.starts_with('<'));
            if takes_value
                && SECRET_WORDS.iter().any(|s| name.contains(s))
                && !NOT_SECRET_VALUES.contains(&name)
            {
                found.push(format!("--{name}"));
            }
        }
    }
    found
}

/// The command-line app, from outside: its commands, its prompts, and its
/// hardware unlock path with the mock key.
pub fn frontend(rec: &mut Recorder) {
    let repo = rec.repo.clone();
    let built = rec.run(
        "cargo",
        &["build", "--locked", "-p", "aurum-cli"],
        &repo,
        MIN * 30,
    );
    let bin = repo
        .join("target")
        .join("debug")
        .join(format!("aurum{}", std::env::consts::EXE_SUFFIX));
    let built_ok = built.ok();
    if !built_ok {
        rec.record_with(
            "CLI-01",
            "aurum-cli: every command in the brief's CLI table",
            &["CLI-01"],
            Status::Fail,
            built.why_failed(),
            vec![built.transcript],
        );
    } else {
        let bin_s = bin.display().to_string();
        let top = rec.run(&bin_s, &["--help"], &repo, MIN);
        let have = help_commands(&top.stdout);
        let missing: Vec<&str> = CLI_COMMANDS
            .iter()
            .copied()
            .filter(|c| !have.iter().any(|h| h == c))
            .collect();
        let tests = rec.run(
            "cargo",
            &[
                "test",
                "--locked",
                "-p",
                "aurum-cli",
                "--all-features",
                "--test",
                "cli",
            ],
            &repo,
            MIN * 30,
        );
        let detail = if !missing.is_empty() {
            format!("missing: {}", missing.join(", "))
        } else if !tests.ok() {
            format!("integration tests: {}", tests.why_failed())
        } else {
            String::new()
        };
        rec.record_with(
            "CLI-01",
            "aurum-cli: every command in the brief's CLI table, integration tests pass",
            &["CLI-01"],
            if detail.is_empty() {
                Status::Pass
            } else {
                Status::Fail
            },
            detail,
            vec![top.transcript, tests.transcript],
        );

        // Every help page, one level of subcommands deep (`key add`).
        let mut pages = vec![(String::new(), top.stdout.clone())];
        for c in &have {
            let page = rec.run(&bin_s, &[c, "--help"], &repo, MIN);
            for sub in help_commands(&page.stdout) {
                let p = rec.run(&bin_s, &[c, &sub, "--help"], &repo, MIN);
                pages.push((format!("{c} {sub}"), p.stdout));
            }
            pages.push((c.clone(), page.stdout));
        }
        let bad: Vec<String> = pages
            .iter()
            .flat_map(|(c, h)| {
                secret_value_options(h)
                    .into_iter()
                    .map(move |o| format!("{c} {o}"))
            })
            .collect();
        rec.expect(
            "CLI-02-ARGV",
            "aurum-cli: no option takes a secret as its value",
            &["CLI-02"],
            bad.is_empty(),
            format!("options taking a secret: {}", bad.join(", ")),
        );

        let script = repo.join("ci").join("hidden-input-check.py");
        if cfg!(unix) && rec.have("python3", "--version") {
            let script_s = script.display().to_string();
            let run = rec.run("python3", &["-I", &script_s, &bin_s], &repo, MIN * 2);
            let detail = if run.ok() {
                String::new()
            } else {
                run.why_failed()
            };
            rec.record_with(
                "CLI-02-PTY",
                "aurum-cli: hidden prompts do not echo on a terminal",
                &["CLI-02"],
                if run.ok() { Status::Pass } else { Status::Fail },
                detail,
                vec![run.transcript],
            );
        } else if !cfg!(unix) {
            rec.record(
                "CLI-02-PTY",
                "aurum-cli: hidden prompts do not echo on a terminal",
                &["CLI-02"],
                Status::NotRun,
                "needs a Unix pseudo-terminal; the Windows console path is checked by hand",
            );
        } else {
            rec.record(
                "CLI-02-PTY",
                "aurum-cli: hidden prompts do not echo on a terminal",
                &["CLI-02"],
                Status::Skip,
                "needs python3",
            );
        }
    }

    // CLI-03: the clipboard, on an X server of its own.
    let clip_title = "clipboard copy clears after the set time, only if unchanged";
    if built_ok && cfg!(unix) && rec.have("xvfb-run", "--help") && rec.have("xclip", "-version") {
        let script = repo
            .join("ci")
            .join("clipboard-check.sh")
            .display()
            .to_string();
        let run = rec.run(
            "xvfb-run",
            &["-a", "bash", &script, &bin.display().to_string()],
            &repo,
            MIN * 2,
        );
        let detail = if run.ok() {
            String::new()
        } else {
            run.why_failed()
        };
        rec.record_with(
            "CLI-03",
            clip_title,
            &["CLI-03"],
            if run.ok() { Status::Pass } else { Status::Fail },
            detail,
            vec![run.transcript],
        );
    } else if !cfg!(unix) {
        rec.record(
            "CLI-03",
            clip_title,
            &["CLI-03"],
            Status::NotRun,
            "runs on Linux under Xvfb; the Windows clipboard is checked by hand",
        );
    } else {
        rec.record(
            "CLI-03",
            clip_title,
            &["CLI-03"],
            Status::Skip,
            "needs a built aurum, xvfb-run and xclip",
        );
    }

    let hw = rec.run(
        "cargo",
        &[
            "test",
            "--locked",
            "-p",
            "aurum-cli",
            "--features",
            "mock-hardware",
            "--test",
            "cli",
            "--",
            "--exact",
            "a_security_key_slot_unlocks_the_vault",
        ],
        &repo,
        MIN * 30,
    );
    let ran = hw.stdout.contains("1 passed");
    let detail = if hw.ok() && ran {
        String::new()
    } else if hw.ok() {
        "the hardware test did not run".to_owned()
    } else {
        hw.why_failed()
    };
    rec.record_with(
        "CLI-04",
        "aurum-cli: unlock with a (mock) security key, PIN prompt and touch",
        &["CLI-04"],
        if detail.is_empty() {
            Status::Pass
        } else {
            Status::Fail
        },
        detail,
        vec![hw.transcript],
    );

    // CLI-05: the health report and the breach index, end to end.
    let hb = rec.run(
        "cargo",
        &[
            "test",
            "--locked",
            "-p",
            "aurum-cli",
            "--all-features",
            "--test",
            "cli",
            "--",
            "health",
            "breach",
        ],
        &repo,
        MIN * 30,
    );
    let ran = hb.stdout.contains("4 passed");
    let detail = if hb.ok() && ran {
        String::new()
    } else if hb.ok() {
        format!("expected 4 health and breach tests: {}", hb.tail(2))
    } else {
        hb.why_failed()
    };
    rec.record_with(
        "CLI-05",
        "aurum-cli: health report, offline breach import and check",
        &["CLI-05"],
        if detail.is_empty() {
            Status::Pass
        } else {
            Status::Fail
        },
        detail,
        vec![hb.transcript],
    );

    // CLI-06: the agent against the real OpenSSH client tools.
    let agent_title = "ssh-agent lists and signs for OpenSSH; confirm-on-use refuses";
    if cfg!(unix) && rec.have("ssh", "-V") {
        let ag = rec.run(
            "cargo",
            &[
                "test",
                "--locked",
                "-p",
                "aurum-cli",
                "--all-features",
                "--test",
                "cli",
                "--",
                "ssh_agent",
                "--nocapture",
            ],
            &repo,
            MIN * 30,
        );
        let ran = ag.stdout.contains("1 passed") && !ag.stderr.contains("skipping");
        let detail = if ag.ok() && ran {
            String::new()
        } else if ag.ok() {
            format!("the OpenSSH agent test did not run: {}", ag.tail(2))
        } else {
            ag.why_failed()
        };
        rec.record_with(
            "CLI-06",
            agent_title,
            &["CLI-06"],
            if detail.is_empty() {
                Status::Pass
            } else {
                Status::Fail
            },
            detail,
            vec![ag.transcript],
        );
    } else if !cfg!(unix) {
        rec.record(
            "CLI-06",
            agent_title,
            &["CLI-06"],
            Status::NotRun,
            "the OpenSSH test uses a Unix socket; the Windows pipe is checked by hand",
        );
    } else {
        rec.record(
            "CLI-06",
            agent_title,
            &["CLI-06"],
            Status::Skip,
            "needs the OpenSSH client",
        );
    }

    // The mock exists only for tests; a release build must not contain it.
    let release = rec.run(
        "cargo",
        &["build", "--release", "--locked", "-p", "aurum-cli"],
        &repo,
        MIN * 30,
    );
    let rel_bin = repo
        .join("target")
        .join("release")
        .join(format!("aurum{}", std::env::consts::EXE_SUFFIX));
    let clean = release.ok()
        && fs::read(&rel_bin).is_ok_and(|b| !b.windows(14).any(|w| w == b"AURUM_MOCK_KEY"));
    rec.expect(
        "CLI-04-NOMOCK",
        "release aurum binary has no mock security key",
        &["CLI-04"],
        clean,
        if release.ok() {
            "the release binary contains AURUM_MOCK_KEY".to_owned()
        } else {
            release.why_failed()
        },
    );

    planned(rec, "frontend");
}

/// Features the roadmap promises that do not exist yet. Each stays listed
/// as BLOCKED until a check replaces it, so the review never claims more
/// than it covers.
pub const PLANNED: &[(&str, &str, &str, &str)] = &[
    (
        "GUI-01",
        "frontend",
        "desktop app: create and unlock screens",
        "Phase 3",
    ),
    (
        "GUI-02",
        "frontend",
        "desktop app: every CLI feature",
        "Phase 3",
    ),
    (
        "GUI-03",
        "frontend",
        "desktop app: auto-lock on idle and on screen lock",
        "Phase 3",
    ),
    (
        "GUI-04",
        "frontend",
        "desktop app: theme matches the palette and meets WCAG AA contrast",
        "Phase 3",
    ),
    (
        "GUI-05",
        "frontend",
        "desktop app: keyboard-only use and screen-reader labels",
        "Phase 3",
    ),
    (
        "HRD-01",
        "planned",
        "fuzzing of the vault parser, run clean for a sustained period",
        "Phase 4",
    ),
    (
        "HRD-02",
        "planned",
        "memory locking, core dumps off, screen-capture protection",
        "Phase 4",
    ),
    (
        "HRD-03",
        "planned",
        "process split with aurum-keyd and sandboxing",
        "Phase 4",
    ),
    (
        "REL-01",
        "planned",
        "reproducible build verified by a second builder",
        "Phase 5",
    ),
    (
        "REL-02",
        "planned",
        "signed checksums and packages",
        "Phase 5",
    ),
];

pub fn planned(rec: &mut Recorder, suite: &str) {
    for (id, s, title, phase) in PLANNED {
        if *s == suite {
            rec.record(
                id,
                title,
                &[id],
                Status::Blocked,
                format!("not built yet ({phase})"),
            );
        }
    }
}
