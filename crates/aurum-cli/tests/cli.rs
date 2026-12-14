// SPDX-License-Identifier: GPL-3.0-only

//! End-to-end tests of the `aurum` binary. Each test runs it in a fresh
//! home directory and feeds secrets on standard input, the same way a
//! script would.

// Integration tests are test code: the workspace restrictions on unwrap,
// expect, panic and indexing apply only to shipped code. clippy.toml
// exempts #[test] functions but not their helpers, hence this allow.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_aurum");
const MASTER: &str = "correct horse battery";

struct Home {
    dir: tempfile::TempDir,
}

impl Home {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn vault(&self) -> PathBuf {
        self.dir.path().join("test.aurum")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(BIN);
        c.args(args)
            .env("AURUM_HOME", self.dir.path().join("home"))
            .env("AURUM_VAULT", self.vault())
            .env_remove("AURUM_MOCK_KEY")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    }

    /// Runs `aurum` with `input` as standard input.
    fn run(&self, args: &[&str], input: &str) -> Run {
        let mut child = self.command(args).spawn().unwrap();
        // A command that fails early may exit before reading its input.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        Run(child.wait_with_output().unwrap())
    }

    /// Creates a vault without a recovery code at the lowest allowed cost.
    fn init(&self) {
        self.run(
            &[
                "init",
                "--kdf-memory-mib",
                "64",
                "--kdf-passes",
                "3",
                "--no-recovery",
            ],
            &format!("{MASTER}\n"),
        )
        .ok();
    }

    fn add(&self, title: &str, group: &str, password: &str) -> Run {
        self.run(
            &["add", "--title", title, "--group", group, "--username", "u"],
            &format!("{MASTER}\n{password}\n"),
        )
        .ok()
    }
}

struct Run(Output);

impl Run {
    fn code(&self) -> i32 {
        self.0.status.code().unwrap()
    }

    fn stdout(&self) -> String {
        String::from_utf8(self.0.stdout.clone()).unwrap()
    }

    fn stderr(&self) -> String {
        String::from_utf8(self.0.stderr.clone()).unwrap()
    }

    #[track_caller]
    fn ok(self) -> Self {
        assert_eq!(
            self.code(),
            0,
            "stdout: {}\nstderr: {}",
            self.stdout(),
            self.stderr()
        );
        self
    }

    #[track_caller]
    fn fails_with(self, code: i32) -> Self {
        assert_eq!(
            self.code(),
            code,
            "stdout: {}\nstderr: {}",
            self.stdout(),
            self.stderr()
        );
        self
    }
}

fn flip_last_byte(path: &Path) {
    let mut bytes = std::fs::read(path).unwrap();
    let last = bytes.last_mut().unwrap();
    *last ^= 1;
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn an_entry_round_trips_through_the_vault() {
    let h = Home::new();
    h.init();
    h.add("Mail", "/", "hunter2-mail");
    h.run(&["add", "--new-group", "/Work"], &format!("{MASTER}\n"))
        .ok();
    h.add("Wiki", "/Work", "hunter2-wiki");

    let ls = h.run(&["ls"], &format!("{MASTER}\n")).ok();
    assert!(ls.stdout().contains("Mail"));
    assert!(ls.stdout().contains("Work"));
    assert!(ls.stdout().contains("Wiki"));

    let get = h
        .run(
            &["get", "Work/Wiki", "--field", "password", "--show"],
            &format!("{MASTER}\n"),
        )
        .ok();
    assert_eq!(get.stdout(), "hunter2-wiki\n");

    let found = h.run(&["search", "wik"], &format!("{MASTER}\n")).ok();
    assert!(found.stdout().contains("Wiki"));
    assert!(!found.stdout().contains("Mail"));
}

#[test]
fn secrets_stay_out_of_output_unless_shown() {
    let h = Home::new();
    h.init();
    h.add("Mail", "/", "hunter2-mail");

    let plain = h.run(&["get", "Mail"], &format!("{MASTER}\n")).ok();
    assert!(!plain.stdout().contains("hunter2"));
    assert!(!plain.stderr().contains("hunter2"));

    let json = h
        .run(&["get", "Mail", "--json"], &format!("{MASTER}\n"))
        .ok();
    assert!(!json.stdout().contains("hunter2"));
    assert!(json.stdout().contains("\"password_set\":true"));

    let shown = h
        .run(&["get", "Mail", "--json", "--show"], &format!("{MASTER}\n"))
        .ok();
    assert!(shown.stdout().contains("hunter2-mail"));

    // A secret field needs --show too.
    h.run(
        &["get", "Mail", "--field", "password"],
        &format!("{MASTER}\n"),
    )
    .fails_with(2);

    // Nothing the user typed is echoed back in any prompt or message.
    for run in [&plain, &json, &shown] {
        assert!(!run.stderr().contains(MASTER));
        assert!(!run.stdout().contains(MASTER));
    }
}

#[test]
fn generated_secrets_need_show_in_json() {
    let h = Home::new();
    let json = h.run(&["gen", "--json"], "").ok();
    assert!(json.stdout().contains("entropy_bits"));
    assert!(!json.stdout().contains("\"secret\""));
    let shown = h.run(&["gen", "--json", "--show"], "").ok();
    assert!(shown.stdout().contains("\"secret\""));

    let text = h.run(&["gen", "--length", "30"], "").ok();
    assert_eq!(text.stdout().trim_end().chars().count(), 30);
}

#[test]
fn a_wrong_password_exits_with_code_3_and_a_generic_message() {
    let h = Home::new();
    h.init();
    let run = h.run(&["ls"], "not the password\n").fails_with(3);
    assert!(run.stderr().contains("could not unlock"));
    assert!(!run.stderr().contains("password was"));
}

#[test]
fn usage_errors_exit_with_code_2() {
    let h = Home::new();
    h.run(&["no-such-command"], "").fails_with(2);
    h.run(&["get"], "").fails_with(2);
    // No vault named anywhere.
    let mut c = h.command(&["ls"]);
    c.env_remove("AURUM_VAULT");
    let out = c.stdin(Stdio::null()).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn passwords_are_never_taken_as_arguments() {
    let h = Home::new();
    h.init();
    // --password is a flag that asks for a prompt; a value is refused.
    h.run(
        &[
            "add",
            "--title",
            "X",
            "--group",
            "/",
            "--password",
            "hunter2",
        ],
        &format!("{MASTER}\nsecret\n"),
    )
    .fails_with(2);
}

#[test]
fn a_damaged_vault_exits_with_code_4() {
    let h = Home::new();
    h.init();
    h.add("Mail", "/", "hunter2-mail");
    flip_last_byte(&h.vault());
    h.run(&["ls"], &format!("{MASTER}\n")).fails_with(4);
}

#[test]
fn an_older_copy_is_refused_until_accepted() {
    let h = Home::new();
    h.init();
    let old = h.dir.path().join("old.aurum");
    std::fs::copy(h.vault(), &old).unwrap();
    h.add("Mail", "/", "hunter2-mail");
    // Seeing the newer save records it; then the older copy comes back.
    h.run(&["ls"], &format!("{MASTER}\n")).ok();
    std::fs::copy(&old, h.vault()).unwrap();

    let refused = h.run(&["ls"], &format!("{MASTER}\n")).fails_with(4);
    assert!(refused.stderr().contains("--accept-rollback"));

    let accepted = h
        .run(&["ls", "--accept-rollback"], &format!("{MASTER}\n"))
        .ok();
    assert!(accepted.stderr().contains("warning"));
    h.run(&["ls"], &format!("{MASTER}\n")).ok();
}

#[test]
fn init_never_overwrites_a_file() {
    let h = Home::new();
    std::fs::write(h.vault(), b"precious").unwrap();
    h.run(&["init", "--no-recovery"], &format!("{MASTER}\n"))
        .fails_with(1);
    assert_eq!(std::fs::read(h.vault()).unwrap(), b"precious");
}

#[test]
fn info_reads_the_header_without_a_password() {
    let h = Home::new();
    h.init();
    let info = h.run(&["info", "--json"], "").ok();
    assert!(info.stdout().contains("\"format_version\":1"));
    assert!(info.stdout().contains("\"password\""));
}

#[test]
fn entries_move_and_go_to_the_recycle_bin() {
    let h = Home::new();
    h.init();
    h.run(&["add", "--new-group", "/Old"], &format!("{MASTER}\n"))
        .ok();
    h.add("Mail", "/", "hunter2-mail");
    h.run(&["mv", "Mail", "--to", "/Old"], &format!("{MASTER}\n"))
        .ok();
    h.run(
        &["get", "Old/Mail", "--field", "username"],
        &format!("{MASTER}\n"),
    )
    .ok();
    h.run(&["rm", "Old/Mail"], &format!("{MASTER}\n")).ok();
    // Gone from a normal listing, still in the bin.
    let ls = h.run(&["ls"], &format!("{MASTER}\n")).ok();
    assert!(!ls.stdout().contains("Mail"));
    let all = h.run(&["ls", "--all"], &format!("{MASTER}\n")).ok();
    assert!(all.stdout().contains("Mail"));
    h.run(&["rm", "--empty-bin"], &format!("{MASTER}\n")).ok();
    let all = h.run(&["ls", "--all"], &format!("{MASTER}\n")).ok();
    assert!(!all.stdout().contains("Mail"));
}

#[test]
fn edit_keeps_history() {
    let h = Home::new();
    h.init();
    h.add("Mail", "/", "first-secret");
    h.run(
        &["edit", "Mail", "--password"],
        &format!("{MASTER}\nsecond-secret\n"),
    )
    .ok();
    let now = h
        .run(
            &["get", "Mail", "--field", "password", "--show"],
            &format!("{MASTER}\n"),
        )
        .ok();
    assert_eq!(now.stdout(), "second-secret\n");
    let json = h
        .run(&["get", "Mail", "--json"], &format!("{MASTER}\n"))
        .ok();
    assert!(json.stdout().contains("\"history\":1"));
}

#[test]
fn totp_codes_come_from_the_stored_secret() {
    let h = Home::new();
    h.init();
    h.add("Bank", "/", "pw");
    // RFC 6238's SHA-1 test secret, "12345678901234567890", in Base32.
    h.run(
        &["edit", "Bank", "--totp"],
        &format!("{MASTER}\nGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\n"),
    )
    .ok();
    let code = h.run(&["totp", "Bank"], &format!("{MASTER}\n")).ok();
    let line = code.stdout();
    let digits = line.trim_end();
    assert_eq!(digits.len(), 6, "{line}");
    assert!(digits.bytes().all(|b| b.is_ascii_digit()));
    let json = h
        .run(&["totp", "Bank", "--json"], &format!("{MASTER}\n"))
        .ok();
    assert!(!json.stdout().contains(digits));
}

#[test]
fn the_master_password_can_be_changed() {
    let h = Home::new();
    h.init();
    h.add("Mail", "/", "hunter2-mail");
    h.run(&["passwd"], &format!("{MASTER}\nnew master\n")).ok();
    h.run(&["ls"], &format!("{MASTER}\n")).fails_with(3);
    h.run(&["ls"], "new master\n").ok();
}

#[test]
fn rekey_replaces_the_vault_key() {
    let h = Home::new();
    h.init();
    h.add("Mail", "/", "hunter2-mail");
    h.run(&["rekey", "--no-recovery"], &format!("{MASTER}\nrekeyed\n"))
        .ok();
    h.run(&["ls"], &format!("{MASTER}\n")).fails_with(3);
    let get = h
        .run(
            &["get", "Mail", "--field", "password", "--show"],
            "rekeyed\n",
        )
        .ok();
    assert_eq!(get.stdout(), "hunter2-mail\n");
    // The backup copy is under the new key too.
    let bak = h.dir.path().join("test.aurum.bak");
    assert!(bak.exists());
    {
        let mut c = h.command(&["ls", "--vault", bak.to_str().unwrap()]);
        c.env("AURUM_HOME", h.dir.path().join("other-home"));
        let mut child = c.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{MASTER}\n").as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(3));
    }
}

#[test]
fn a_key_file_becomes_part_of_the_password_slot() {
    let h = Home::new();
    h.init();
    let key = h.dir.path().join("key.bin");
    std::fs::write(&key, [7u8; 64]).unwrap();
    let key = key.to_str().unwrap();
    h.run(
        &["passwd", "--new-key-file", key],
        &format!("{MASTER}\n{MASTER}\n"),
    )
    .ok();
    h.run(&["ls"], &format!("{MASTER}\n")).fails_with(3);
    h.run(&["ls", "--key-file", key], &format!("{MASTER}\n"))
        .ok();
}

#[test]
fn backup_writes_a_copy_that_opens() {
    let h = Home::new();
    h.init();
    h.add("Mail", "/", "hunter2-mail");
    let dest = h.dir.path().join("copy.aurum");
    let dest = dest.to_str().unwrap();
    h.run(&["backup", dest], &format!("{MASTER}\n")).ok();
    h.run(&["backup", dest], &format!("{MASTER}\n"))
        .fails_with(1);
    let get = h
        .run(
            &["get", "Mail", "--field", "username", "--vault", dest],
            &format!("{MASTER}\n"),
        )
        .ok();
    assert_eq!(get.stdout(), "u\n");
}

#[test]
fn a_recovery_code_opens_the_vault() {
    let h = Home::new();
    let mut child = h
        .command(&["init", "--kdf-memory-mib", "64", "--kdf-passes", "3"])
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(format!("{MASTER}\n").as_bytes()).unwrap();
    stdin.flush().unwrap();
    // The code is printed indented on standard error, then confirmed.
    let mut err = BufReader::new(child.stderr.take().unwrap());
    let code = loop {
        let mut line = String::new();
        assert!(err.read_line(&mut line).unwrap() > 0, "no recovery code");
        if let Some(c) = line.strip_prefix("    ") {
            break c.trim().to_owned();
        }
    };
    stdin.write_all(format!("{code}\n").as_bytes()).unwrap();
    drop(stdin);
    assert!(child.wait().unwrap().success());

    h.run(&["ls", "--recovery"], &format!("{code}\n")).ok();
    h.run(&["ls", "--recovery"], "AAAA-BBBB\n").fails_with(3);
}

#[test]
fn key_slots_are_listed_and_removed() {
    let h = Home::new();
    h.init();
    h.run(
        &["key", "add", "password"],
        &format!("{MASTER}\nsecond password\n"),
    )
    .ok();
    let list = h.run(&["key", "list"], "").ok();
    assert_eq!(
        list.stdout().matches("password").count(),
        2,
        "{}",
        list.stdout()
    );
    h.run(&["ls"], "second password\n").ok();
    h.run(&["key", "remove", "1"], &format!("{MASTER}\n")).ok();
    h.run(&["ls"], "second password\n").fails_with(3);
}

#[cfg(unix)]
#[test]
fn the_vault_and_state_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let h = Home::new();
    h.init();
    h.run(&["ls"], &format!("{MASTER}\n")).ok();
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&h.vault()), 0o600);
    let home = h.dir.path().join("home");
    assert_eq!(mode(&home), 0o700);
    assert_eq!(mode(&home.join("seen")), 0o600);
}

#[cfg(feature = "mock-hardware")]
#[test]
fn a_security_key_slot_unlocks_the_vault() {
    let h = Home::new();
    h.init();
    let mut add = h.command(&["key", "add", "fido2", "--key-only"]);
    add.env("AURUM_MOCK_KEY", "9");
    let mut child = add.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{MASTER}\n1234\n1234\n").as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The mock device's PIN is 1234; an empty password picks the
    // key-only slot.
    let unlock = |seed: &str| {
        let mut ls = h.command(&["ls", "--fido2"]);
        ls.env("AURUM_MOCK_KEY", seed);
        let mut child = ls.spawn().unwrap();
        let _ = child.stdin.take().unwrap().write_all(b"\n1234\n");
        child.wait_with_output().unwrap()
    };
    let ok = unlock("9");
    assert_eq!(
        ok.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    // A different key does not hold the credential at all.
    let other = unlock("10");
    assert_eq!(other.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&other.stderr).contains("no matching security key"));
}

#[cfg(feature = "mock-hardware")]
#[test]
fn init_can_enroll_a_yubikey_with_the_master_password() {
    let h = Home::new();
    let with_key = |args: &[&str], input: &str, seed: &str| {
        let mut c = h.command(args);
        c.env("AURUM_MOCK_KEY", seed);
        let mut child = c.spawn().unwrap();
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        Run(child.wait_with_output().unwrap())
    };
    let made = with_key(
        &[
            "init",
            "--yubikey",
            "--kdf-memory-mib",
            "64",
            "--kdf-passes",
            "3",
            "--no-recovery",
        ],
        &format!("{MASTER}\n"),
        "5",
    )
    .ok();
    assert!(made.stdout().contains("YubiKey"));
    let info = h.run(&["key", "list"], "").ok();
    assert!(info.stdout().contains("YubiKey"), "{}", info.stdout());
    // The key with the password, or the password alone.
    with_key(&["ls", "--yubikey"], &format!("{MASTER}\n"), "5").ok();
    h.run(&["ls"], &format!("{MASTER}\n")).ok();
    // A different key's response does not open the YubiKey slot.
    with_key(&["ls", "--yubikey"], &format!("{MASTER}\n"), "6").fails_with(3);
}

#[test]
fn csv_import_maps_columns_and_makes_groups() {
    let h = Home::new();
    h.init();
    let file = h.dir.path().join("in.csv");
    std::fs::write(
        &file,
        "\u{feff}Name,Login,Password,Website,Folder,Notes,OTP,Security answer\r\n\
         Mail,bob,\"pa,ss\"\"word\",https://mail.example,Personal/Email,\"two\r\nlines\",GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ,blue\r\n\
         ,carol,hunter2,https://shop.example,,,,\r\n",
    )
    .unwrap();
    let f = file.to_str().unwrap();
    let dry = h.run(&["import", f, "--dry-run"], "").ok();
    assert!(dry.stdout().contains("Would import 2 entries"));
    assert!(dry.stderr().contains("Security answer"));
    assert!(dry.stderr().contains("hidden custom field"));

    let run = h.run(&["import", f], &format!("{MASTER}\n")).ok();
    assert!(
        run.stdout()
            .contains("Imported 2 entries and made 2 groups")
    );
    let pw = h
        .run(
            &[
                "get",
                "Personal/Email/Mail",
                "--field",
                "password",
                "--show",
            ],
            &format!("{MASTER}\n"),
        )
        .ok();
    assert_eq!(pw.stdout(), "pa,ss\"word\n");
    let ans = h
        .run(
            &["get", "Mail", "--field", "Security answer", "--show"],
            &format!("{MASTER}\n"),
        )
        .ok();
    assert_eq!(ans.stdout(), "blue\n");
    h.run(&["totp", "Mail"], &format!("{MASTER}\n")).ok();
    // A row without a title is named after its URL's host.
    h.run(
        &["get", "shop.example", "--field", "username"],
        &format!("{MASTER}\n"),
    )
    .ok();
}

#[test]
fn malformed_csv_is_refused_with_its_line() {
    let h = Home::new();
    h.init();
    let file = h.dir.path().join("bad.csv");
    std::fs::write(&file, "title,password\nok,1\nbad\"quote,2\n").unwrap();
    let run = h
        .run(&["import", file.to_str().unwrap()], &format!("{MASTER}\n"))
        .fails_with(1);
    assert!(run.stderr().contains("line 3"), "{}", run.stderr());
}

#[test]
fn export_needs_the_plaintext_flag_and_round_trips() {
    let h = Home::new();
    h.init();
    h.run(&["add", "--new-group", "/Work"], &format!("{MASTER}\n"))
        .ok();
    h.add("Wiki", "/Work", "wiki \"secret\", 1");
    let out = h.dir.path().join("out.csv");
    let o = out.to_str().unwrap();
    h.run(&["export", o], &format!("{MASTER}\n")).fails_with(2);
    assert!(!out.exists());
    let run = h
        .run(&["export", o, "--plaintext"], &format!("{MASTER}\n"))
        .ok();
    assert!(run.stderr().contains("plain text"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    // Never overwrites.
    h.run(&["export", o, "--plaintext"], &format!("{MASTER}\n"))
        .fails_with(1);

    // The export imports into a new vault unchanged.
    let other = Home::new();
    other.init();
    other.run(&["import", o], &format!("{MASTER}\n")).ok();
    let pw = other
        .run(
            &["get", "Work/Wiki", "--field", "password", "--show"],
            &format!("{MASTER}\n"),
        )
        .ok();
    assert_eq!(pw.stdout(), "wiki \"secret\", 1\n");
}

fn sha1_hex(password: &str) -> String {
    aurum_core::breach::password_hash(password.as_bytes())
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect()
}

fn breach_vault(h: &Home) {
    h.init();
    h.add("Mail", "/", "hunter2-mail");
    h.add("Shop", "/", "password1");
    h.add("Bank", "/", "a long unique passphrase");
}

#[test]
fn breach_filter_keeps_the_most_common_hashes() {
    let h = Home::new();
    breach_vault(&h);
    let list = h.dir.path().join("pwned.txt");
    let mut text = String::new();
    // Not sorted by count, with CRLF, padding and lower case mixed in.
    text.push_str(&format!("{}:5\r\n", sha1_hex("password1")));
    text.push_str(&format!("{}:0\r\n", sha1_hex("padding")));
    text.push_str(&format!(
        "{}:900\r\n",
        sha1_hex("hunter2-mail").to_lowercase()
    ));
    text.push_str(&format!("{}:2\r\n", sha1_hex("something else")));
    std::fs::write(&list, text).unwrap();
    let l = list.to_str().unwrap();

    let made = h.run(&["breach", "import", l, "--top", "1"], "").ok();
    assert!(
        made.stdout()
            .contains("Indexed 1 hashes (seen at least 900 times)")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let idx = h.dir.path().join("home").join("breach.idx");
        let mode = std::fs::metadata(idx).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let check = h.run(&["breach", "check"], &format!("{MASTER}\n")).ok();
    assert!(
        check
            .stdout()
            .contains("probably in the breach list: /Mail")
    );
    assert!(!check.stdout().contains("Shop"));
    assert!(check.stdout().contains("1 of 3 passwords found"));

    // Keeping both.
    h.run(&["breach", "import", l], "").ok();
    let json = h
        .run(&["breach", "check", "--json"], &format!("{MASTER}\n"))
        .ok();
    assert!(json.stdout().contains("\"title\":\"Mail\""));
    assert!(json.stdout().contains("\"title\":\"Shop\""));
    assert!(!json.stdout().contains("Bank"));
    assert!(!json.stdout().contains("hunter2"));
}

#[test]
fn breach_full_index_from_range_files() {
    let h = Home::new();
    breach_vault(&h);
    let dir = h.dir.path().join("ranges");
    std::fs::create_dir(&dir).unwrap();
    let mut hashes = [
        sha1_hex("hunter2-mail"),
        sha1_hex("password1"),
        sha1_hex("x"),
    ];
    hashes.sort();
    for hash in &hashes {
        let file = dir.join(format!("{}.txt", &hash[..5]));
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(file)
            .unwrap();
        writeln!(f, "{}:3", &hash[5..]).unwrap();
    }
    let d = dir.to_str().unwrap();
    let made = h.run(&["breach", "import", d, "--full"], "").ok();
    assert!(
        made.stdout().contains("Indexed 3 hashes"),
        "{}",
        made.stdout()
    );
    assert!(made.stderr().contains("range files are there"));
    let check = h.run(&["breach", "check"], &format!("{MASTER}\n")).ok();
    assert!(check.stdout().contains("in the breach list: /Mail"));
    assert!(check.stdout().contains("in the breach list: /Shop"));
    assert!(!check.stdout().contains("probably"));
    assert!(check.stdout().contains("2 of 3 passwords found"));
}

#[test]
fn breach_import_refuses_bad_input() {
    let h = Home::new();
    let list = h.dir.path().join("bad.txt");
    let l = list.to_str().unwrap();
    std::fs::write(&list, format!("{}:1\nnot a hash\n", sha1_hex("a"))).unwrap();
    let run = h.run(&["breach", "import", l], "").fails_with(1);
    assert!(run.stderr().contains("line 2"), "{}", run.stderr());

    let mut two = [sha1_hex("a"), sha1_hex("b")];
    two.sort();
    two.reverse();
    std::fs::write(&list, format!("{}:1\n{}:1\n", two[0], two[1])).unwrap();
    let run = h.run(&["breach", "import", l, "--full"], "").fails_with(1);
    assert!(run.stderr().contains("not sorted"));
    // The failed import left no index behind.
    assert!(!h.dir.path().join("home").join("breach.idx").exists());

    std::fs::write(&list, "8846F7EAEE8FB117AD06BDD830B7586C:3\n").unwrap();
    let run = h.run(&["breach", "import", l], "").fails_with(1);
    assert!(run.stderr().contains("NTLM"));

    h.init();
    let run = h
        .run(&["breach", "check"], &format!("{MASTER}\n"))
        .fails_with(1);
    assert!(run.stderr().contains("breach import"));
}

#[test]
fn health_reports_weak_reused_and_expired_without_secrets() {
    let h = Home::new();
    h.init();
    h.add("Mail", "/", "password1");
    h.add("Shop", "/", "Gq7#vL2$mW9!xR4^zT8&");
    h.add("Forum", "/", "Gq7#vL2$mW9!xR4^zT8&");
    h.add("Bank", "/", "k3J9xQ2mZ8vB1nL5pR7tY4wE");
    h.run(
        &["edit", "Bank", "--expires", "2001-01-01"],
        &format!("{MASTER}\n"),
    )
    .ok();
    let run = h.run(&["health"], &format!("{MASTER}\n")).ok();
    let text = run.stdout();
    assert!(text.contains("Checked 4 passwords"), "{text}");
    assert!(text.contains("Weak (1):\n  /Mail"), "{text}");
    assert!(
        text.contains("Reused, each line one password (1):\n  /Shop, /Forum")
            || text.contains("Reused, each line one password (1):\n  /Forum, /Shop"),
        "{text}"
    );
    assert!(
        text.contains("Expired (1):\n  /Bank  (on 2001-01-01)"),
        "{text}"
    );
    assert!(run.stderr().contains("4 entries have no one-time code"));

    let json = h.run(&["health", "--json"], &format!("{MASTER}\n")).ok();
    let j = json.stdout();
    assert!(
        j.contains("\"weak\":1") && j.contains("\"reused\":2") && j.contains("\"expired\":1"),
        "{j}"
    );
    for secret in ["password1", "Gq7#", "k3J9"] {
        assert!(!j.contains(secret) && !text.contains(secret));
    }
}

#[test]
fn the_shell_unlocks_once_and_runs_commands() {
    let h = Home::new();
    h.init();
    let input = format!(
        "{MASTER}\n\
         add --title Mail --group / --username bob\n\
         shell-typed-secret\n\
         ls\n\
         get Mail --field password --show\n\
         get \"Mail\" --json\n\
         ls --vault /elsewhere\n\
         init\n\
         no-such-command\n\
         get 'unclosed\n\
         exit\n\
         ls\n"
    );
    let run = h.run(&["shell"], &input).ok();
    let out = run.stdout();
    let err = run.stderr();
    assert!(out.contains("Added Mail"), "{out}\n{err}");
    assert!(out.contains("Mail  (bob)"), "{out}");
    assert!(out.contains("shell-typed-secret\n"), "{out}");
    assert!(out.contains("\"title\":\"Mail\""), "{out}");
    assert!(
        err.contains("--vault is not available inside the shell"),
        "{err}"
    );
    assert!(
        err.contains("`init` is not available inside the shell"),
        "{err}"
    );
    assert!(err.contains("a quote is not closed"), "{err}");
    assert!(err.contains("Locked."), "{err}");
    // Commands after exit are not run: only one listing.
    assert_eq!(out.matches("Mail  (bob)").count(), 1, "{out}");
    // The change was saved.
    h.run(
        &["get", "Mail", "--field", "username"],
        &format!("{MASTER}\n"),
    )
    .ok();
}

#[test]
fn the_shell_ends_at_end_of_input_and_needs_the_password() {
    let h = Home::new();
    h.init();
    h.run(&["shell"], "wrong\n").fails_with(3);
    let run = h.run(&["shell"], &format!("{MASTER}\nls\n")).ok();
    assert!(run.stderr().contains("Locked."));
}

/// The test keys shared with aurum-core's agent tests.
#[cfg(unix)]
fn ssh_data(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../aurum-core/tests/data/ssh")
        .join(name)
}

#[cfg(unix)]
fn openssh_present() -> bool {
    ["ssh-add", "ssh-keygen"].iter().all(|t| {
        Command::new(t)
            .arg("-?")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
    })
}

/// Runs an OpenSSH tool against the agent on `sock`.
#[cfg(unix)]
fn openssh(sock: &Path, tool: &str, args: &[&str], dir: &Path) -> Output {
    Command::new(tool)
        .args(args)
        .current_dir(dir)
        .env("SSH_AUTH_SOCK", sock)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[cfg(unix)]
#[test]
fn the_ssh_agent_signs_for_openssh() {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    if !openssh_present() {
        eprintln!("OpenSSH client tools are not installed; skipping");
        return;
    }
    let h = Home::new();
    h.init();
    for (title, file, extra, input) in [
        ("Ed", "k_ed", None, format!("{MASTER}\n")),
        ("Rsa", "k_rsa", None, format!("{MASTER}\n")),
        (
            "P384",
            "k_p384",
            Some("--ssh-confirm"),
            format!("{MASTER}\npass phrase\n"),
        ),
    ] {
        h.run(
            &["add", "--title", title, "--group", "/", "--no-password"],
            &format!("{MASTER}\n"),
        )
        .ok();
        let key = ssh_data(file);
        let mut args = vec!["edit", title, "--ssh-key", key.to_str().unwrap()];
        args.extend(extra);
        h.run(&args, &input).ok();
    }
    // A key kept out of the agent is not offered.
    h.run(
        &["add", "--title", "Hidden", "--group", "/", "--no-password"],
        &format!("{MASTER}\n"),
    )
    .ok();
    let hidden = ssh_data("k_p256");
    h.run(
        &[
            "edit",
            "Hidden",
            "--ssh-key",
            hidden.to_str().unwrap(),
            "--ssh-no-agent",
        ],
        &format!("{MASTER}\n"),
    )
    .ok();

    // A key type the agent cannot sign with is refused when stored.
    let p521 = ssh_data("k_p521");
    let run = h
        .run(
            &["edit", "Hidden", "--ssh-key", p521.to_str().unwrap()],
            &format!("{MASTER}\n"),
        )
        .fails_with(1);
    assert!(run.stderr().contains("cannot sign with this key type"));

    // The socket's folder must be private.
    let open = h.dir.path().join("open");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
    let sock = open.join("a.sock");
    let run = h.run(
        &["ssh-agent", "--socket", sock.to_str().unwrap()],
        &format!("{MASTER}\n"),
    );
    run.fails_with(1);

    let private = h.dir.path().join("private");
    let sock = private.join("a.sock");
    let mut agent = h
        .command(&["ssh-agent", "--socket", sock.to_str().unwrap()])
        .spawn()
        .unwrap();
    let mut stdin = agent.stdin.take().unwrap();
    stdin.write_all(format!("{MASTER}\n").as_bytes()).unwrap();
    let mut first = String::new();
    BufReader::new(agent.stdout.take().unwrap())
        .read_line(&mut first)
        .unwrap();
    assert_eq!(
        first,
        format!("SSH_AUTH_SOCK={}; export SSH_AUTH_SOCK;\n", sock.display())
    );
    let md = std::fs::symlink_metadata(&sock).unwrap();
    assert!(md.file_type().is_socket());
    assert_eq!(md.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        std::fs::metadata(&private).unwrap().permissions().mode() & 0o777,
        0o700
    );

    let work = h.dir.path();
    let listed = openssh(&sock, "ssh-add", &["-l"], work);
    let listed = String::from_utf8(listed.stdout).unwrap();
    assert!(listed.contains("test ed25519 (ED25519)"), "{listed}");
    assert!(listed.contains("test rsa (RSA)"), "{listed}");
    assert!(listed.contains("test p384 enc (ECDSA)"), "{listed}");
    assert!(!listed.contains("p256"), "{listed}");
    assert_eq!(listed.lines().count(), 3, "{listed}");

    std::fs::write(work.join("msg"), b"signed by the agent\n").unwrap();
    let sign = |public: &str| {
        let _ = std::fs::remove_file(work.join("msg.sig"));
        let p = ssh_data(public);
        openssh(
            &sock,
            "ssh-keygen",
            &["-Y", "sign", "-f", p.to_str().unwrap(), "-n", "test", "msg"],
            work,
        )
    };
    let verify = |public: &str| {
        let text = std::fs::read_to_string(ssh_data(public)).unwrap();
        let mut parts = text.split_whitespace();
        let line = format!(
            "tester {} {}\n",
            parts.next().unwrap(),
            parts.next().unwrap()
        );
        std::fs::write(work.join("allowed"), line).unwrap();
        let mut c = Command::new("ssh-keygen")
            .args([
                "-Y", "verify", "-f", "allowed", "-I", "tester", "-n", "test", "-s", "msg.sig",
            ])
            .current_dir(work)
            .stdin(std::fs::File::open(work.join("msg")).unwrap())
            .output()
            .unwrap();
        c.stdout.append(&mut c.stderr);
        String::from_utf8(c.stdout).unwrap()
    };
    for public in ["k_ed.pub", "k_rsa.pub"] {
        let s = sign(public);
        assert!(s.status.success(), "{s:?}");
        let v = verify(public);
        assert!(v.contains("Good \"test\" signature for tester"), "{v}");
    }

    // The confirmed key asks first: a "no" refuses, a "yes" signs.
    stdin.write_all(b"n\n").unwrap();
    let s = sign("k_p384.pub");
    assert!(!s.status.success());
    assert!(String::from_utf8_lossy(&s.stderr).contains("agent refused operation"));
    stdin.write_all(b"y\n").unwrap();
    let s = sign("k_p384.pub");
    assert!(s.status.success(), "{s:?}");
    assert!(verify("k_p384.pub").contains("Good \"test\" signature"));

    // A second agent on the same socket is refused.
    h.run(
        &["ssh-agent", "--socket", sock.to_str().unwrap()],
        &format!("{MASTER}\n"),
    )
    .fails_with(1);

    agent.kill().unwrap();
    agent.wait().unwrap();
}

#[test]
fn the_agent_program_runs_only_the_agent() {
    let h = Home::new();
    h.init();
    let out = Command::new(env!("CARGO_BIN_EXE_aurum-ssh-agent"))
        .arg("ls")
        .env("AURUM_HOME", h.dir.path().join("home"))
        .env("AURUM_VAULT", h.vault())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("runs only the SSH agent"));
}
