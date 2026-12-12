// SPDX-License-Identifier: GPL-3.0-only

//! The back end, driven through `aurum-core`'s public API exactly as the
//! command-line and desktop apps will drive it: vault life cycle, unlock
//! methods, file handling, secrets at rest, hardware slots (with the mock
//! factor), the format's reference vectors, and hostile files.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aurum_core::crypto::Argon2Cost;
use aurum_core::format::{KDF_FLOOR_MEMORY_KIB, KDF_FLOOR_PASSES, MAX_FILE_LEN};
use aurum_core::generator::{self, PassphraseOptions, PasswordOptions};
use aurum_core::model::{Attachment, EntryData, Field, SshKey, Text};
use aurum_core::totp::{self, Algorithm, Totp};
use aurum_core::{
    CreateOptions, Error, Fido2Combine, OpenMode, RollbackStatus, SecretBytes, StateFile, Unlock,
    Vault,
};
use aurum_hw::{Interaction, MockFactor, OtpSlot, Pin};

use crate::harness::{Recorder, Status};

pub const PASSWORD: &str = "review-needle-password-7f3a";
pub const CONTENTS: &str = "review-needle-contents-91c2";
const KEY_FILE: &str = "review-needle-keyfile-5d0e";
const SECOND_PASSWORD: &str = "review-needle-second-44b1";
const NOTES: &str = "review-needle-notes-2b8e";
const FIELD: &str = "review-needle-field-6a17";
const ATTACHMENT: &str = "review-needle-attachment-c03d";
const TOTP_SECRET: &str = "review-needle-totp-0d5b";
const SSH_KEY: &str = "review-needle-sshkey-e9f4";
const SSH_PASSPHRASE: &str = "review-needle-sshpass-71aa";
/// Every needle a vault holds; none may appear in files at rest, `Debug`
/// output or the reports.
const NEEDLES: &[&str] = &[
    PASSWORD,
    CONTENTS,
    KEY_FILE,
    SECOND_PASSWORD,
    NOTES,
    FIELD,
    ATTACHMENT,
    TOTP_SECRET,
    SSH_KEY,
    SSH_PASSPHRASE,
];
/// A searchable title shared by every probe entry.
const PROBE_TITLE: &str = "Review probe";

const COST: Argon2Cost = Argon2Cost {
    memory_kib: KDF_FLOOR_MEMORY_KIB,
    passes: KDF_FLOOR_PASSES,
    lanes: 1,
};

struct Pins;
impl Interaction for Pins {
    fn pin(&self, _retries: Option<u8>) -> Option<Pin> {
        Some(Pin::new(b"1234".to_vec()))
    }
    fn touch(&self) {}
}

fn pw(password: &str) -> Unlock<'_> {
    Unlock::Password {
        password: password.as_bytes(),
        key_file: None,
    }
}

fn open(
    path: &Path,
    state: &StateFile,
    unlock: &Unlock<'_>,
    mode: OpenMode,
) -> Result<Vault, Error> {
    Vault::open(path, unlock, state, mode)
}

/// A short, secret-free name for an outcome.
fn outcome<T>(r: &Result<T, Error>) -> String {
    match r {
        Ok(_) => "opened".to_owned(),
        Err(e) => format!("{e:?}")
            .split(['(', ' ', '{'])
            .next()
            .unwrap_or_default()
            .to_owned(),
    }
}

pub fn register_secrets(rec: &mut Recorder) {
    for s in NEEDLES {
        rec.secrets.insert((*s).to_owned());
    }
}

/// An entry that uses every kind of entry data, with `password` as its
/// password and needles everywhere else that holds a secret.
fn probe(password: &str) -> Result<EntryData, Error> {
    Ok(EntryData {
        title: Text::new(PROBE_TITLE),
        username: Text::new("reviewer"),
        password: Text::new(password),
        url: Text::new("https://example.invalid/login"),
        notes: Text::new(NOTES),
        tags: vec![Text::new("review")],
        fields: vec![Field {
            name: Text::new("PIN"),
            value: Text::new(FIELD),
            protected: true,
        }],
        attachments: vec![Attachment {
            name: Text::new("note.txt"),
            data: SecretBytes::copy_from(ATTACHMENT.as_bytes()),
        }],
        totp: Some(Totp::new(
            SecretBytes::copy_from(TOTP_SECRET.as_bytes()),
            Algorithm::Sha256,
            8,
            30,
        )?),
        ssh_key: Some(SshKey {
            private_key: SecretBytes::copy_from(SSH_KEY.as_bytes()),
            public_key: Text::new("ssh-ed25519 AAAA review"),
            comment: Text::new("review@aurum"),
            passphrase: SecretBytes::copy_from(SSH_PASSPHRASE.as_bytes()),
            add_to_agent: true,
            confirm_on_use: true,
        }),
        expires: None,
    })
}

/// Stores `password` in the vault's probe entry, adding the entry the
/// first time.
fn fill(v: &mut Vault, password: &str) -> Result<(), Error> {
    let data = probe(password)?;
    let m = v.model_mut();
    let existing = m
        .entries()
        .iter()
        .find(|e| e.data().title.as_str() == PROBE_TITLE)
        .map(|e| e.id());
    match existing {
        Some(id) => m.update_entry(id, data, 2),
        None => {
            let root = m.root();
            m.add_entry(root, data, 1).map(|_| ())
        }
    }
}

/// Whether the vault's probe entry holds `password` and every needle.
fn holds(v: &Vault, password: &str) -> bool {
    v.model().entries().iter().any(|e| {
        let d = e.data();
        d.title.as_str() == PROBE_TITLE
            && d.password.as_str() == password
            && d.notes.as_str() == NOTES
            && d.fields
                .first()
                .is_some_and(|f| f.value.as_str() == FIELD && f.protected)
            && d.attachments
                .first()
                .is_some_and(|a| a.data.expose() == ATTACHMENT.as_bytes())
            && d.totp
                .as_ref()
                .is_some_and(|t| t.secret().expose() == TOTP_SECRET.as_bytes())
            && d.ssh_key.as_ref().is_some_and(|k| {
                k.private_key.expose() == SSH_KEY.as_bytes()
                    && k.passphrase.expose() == SSH_PASSPHRASE.as_bytes()
            })
    })
}

/// Creates a vault holding [`CONTENTS`], saves it and returns its path.
fn new_vault(
    dir: &Path,
    name: &str,
    state: &StateFile,
    key_file: Option<&Path>,
) -> Result<PathBuf, Error> {
    let path = dir.join(name);
    let opts = CreateOptions {
        password: PASSWORD.as_bytes(),
        key_file,
        kdf: COST,
        recovery: false,
    };
    let (mut v, _) = Vault::create(&path, &opts)?;
    fill(&mut v, CONTENTS)?;
    v.save(state)?;
    Ok(path)
}

pub fn suite(rec: &mut Recorder) {
    let dir = rec.work.join("vault");
    if let Err(e) = fs::create_dir_all(&dir) {
        rec.record(
            "VLT-SETUP",
            "work folder for vault checks",
            &[],
            Status::Fail,
            e.to_string(),
        );
        return;
    }
    let state = StateFile::new(dir.join("state"));
    register_secrets(rec);

    // Creation below the security floor is refused.
    let weak = CreateOptions {
        password: PASSWORD.as_bytes(),
        key_file: None,
        kdf: Argon2Cost {
            memory_kib: KDF_FLOOR_MEMORY_KIB / 2,
            ..COST
        },
        recovery: false,
    };
    let r = Vault::create(&dir.join("weak.aurum"), &weak);
    rec.expect(
        "VLT-FLOOR",
        "creating a vault below the Argon2 floor is refused",
        &["VLT-01"],
        matches!(r, Err(Error::BelowFloor(_))),
        format!("got {}", outcome(&r)),
    );

    let t = Instant::now();
    let main = match new_vault(&dir, "main.aurum", &state, None) {
        Ok(p) => p,
        Err(e) => {
            rec.record(
                "VLT-CREATE",
                "create and save a password vault",
                &["VLT-01"],
                Status::Fail,
                e.to_string(),
            );
            return;
        }
    };
    rec.measure(
        "Create and save a vault (Argon2 at the floor)",
        t.elapsed().as_secs_f64() * 1000.0,
        "ms",
        None,
    );
    rec.expect(
        "VLT-CREATE",
        "create and save a password vault",
        &["VLT-01"],
        main.is_file(),
        "no file was written",
    );

    let t = Instant::now();
    let r = open(&main, &state, &pw(PASSWORD), OpenMode::ReadOnly);
    rec.measure(
        "Unlock with the right password",
        t.elapsed().as_secs_f64() * 1000.0,
        "ms",
        None,
    );
    let round_trip = r.as_ref().is_ok_and(|v| holds(v, CONTENTS));
    rec.expect(
        "VLT-REOPEN",
        "reopen with the password; every field of an entry round-trips",
        &["VLT-02"],
        round_trip,
        format!("got {}", outcome(&r)),
    );
    drop(r);

    // One generic error, whichever secret is wrong.
    let wrong = open(&main, &state, &pw("not-the-password"), OpenMode::ReadOnly);
    let generic = matches!(wrong, Err(Error::UnlockFailed));
    let message = wrong
        .as_ref()
        .err()
        .map(ToString::to_string)
        .unwrap_or_default();
    rec.expect(
        "VLT-WRONG-PW",
        "a wrong password gives the generic unlock error",
        &["VLT-03"],
        generic,
        format!("got {}", outcome(&wrong)),
    );
    let names_secret = ["password", "key file", "recovery"]
        .iter()
        .any(|w| message.to_lowercase().contains(w));
    rec.expect(
        "VLT-GENERIC-TEXT",
        "the unlock error does not say which secret was wrong",
        &["VLT-03"],
        !message.is_empty() && !names_secret,
        format!("message: {message:?}"),
    );

    // Key file.
    let kf = dir.join("review.key");
    let kf_ok = fs::write(&kf, KEY_FILE).is_ok();
    match new_vault(&dir, "keyfile.aurum", &state, Some(&kf))
        .ok()
        .filter(|_| kf_ok)
    {
        Some(path) => {
            let both = open(
                &path,
                &state,
                &Unlock::Password {
                    password: PASSWORD.as_bytes(),
                    key_file: Some(&kf),
                },
                OpenMode::ReadOnly,
            );
            let alone = open(&path, &state, &pw(PASSWORD), OpenMode::ReadOnly);
            let other = dir.join("other.key");
            let _ = fs::write(&other, "a different key file");
            let wrong_kf = open(
                &path,
                &state,
                &Unlock::Password {
                    password: PASSWORD.as_bytes(),
                    key_file: Some(&other),
                },
                OpenMode::ReadOnly,
            );
            let same_text = alone.as_ref().err().map(ToString::to_string)
                == wrong.as_ref().err().map(ToString::to_string);
            rec.expect(
                "VLT-KEYFILE",
                "password + key file opens; password alone or a wrong key file is refused with the same error",
                &["VLT-04", "VLT-03"],
                both.is_ok() && matches!(alone, Err(Error::UnlockFailed)) && matches!(wrong_kf, Err(Error::UnlockFailed)) && same_text,
                format!("both: {}, alone: {}, wrong key file: {}", outcome(&both), outcome(&alone), outcome(&wrong_kf)),
            );
        }
        None => rec.record(
            "VLT-KEYFILE",
            "key file vault",
            &["VLT-04"],
            Status::Fail,
            "could not create the vault",
        ),
    }

    recovery(rec, &dir, &state);
    files(rec, &dir, &state, &main);
    slots(rec, &dir, &state);
    at_rest(rec, &dir, &main);
    hardware(rec, &dir, &state);
    entries(rec, &dir, &state);
    one_time_codes(rec);
    generator_checks(rec);
}

fn recovery(rec: &mut Recorder, dir: &Path, state: &StateFile) {
    let path = dir.join("recovery.aurum");
    let opts = CreateOptions {
        password: PASSWORD.as_bytes(),
        key_file: None,
        kdf: COST,
        recovery: true,
    };
    let Ok((mut v, Some(code))) = Vault::create(&path, &opts) else {
        rec.record(
            "VLT-RECOVERY",
            "vault with a recovery code",
            &["VLT-05"],
            Status::Fail,
            "no recovery code was issued",
        );
        return;
    };
    let text = code.expose().to_owned();
    rec.secrets.insert(text.clone());
    for group in text.split(['-', ' ']).filter(|g| g.len() >= 6) {
        rec.secrets.insert(group.to_owned());
    }
    let filled = fill(&mut v, CONTENTS);
    let unconfirmed = v.save(state);
    let mistyped = v.confirm_recovery(&text.chars().rev().collect::<String>());
    let confirmed = v.confirm_recovery(&text);
    let saved = v.save(state);
    drop(v);
    let by_code = open(
        &path,
        state,
        &Unlock::Recovery { code: &text },
        OpenMode::ReadOnly,
    );
    rec.expect(
        "VLT-RECOVERY",
        "the recovery code must be confirmed before saving, and then unlocks the vault",
        &["VLT-05"],
        filled.is_ok()
            && matches!(unconfirmed, Err(Error::RecoveryUnconfirmed))
            && mistyped.is_err()
            && confirmed.is_ok()
            && saved.is_ok()
            && by_code.as_ref().is_ok_and(|v| holds(v, CONTENTS)),
        format!(
            "unconfirmed save: {}, mistyped: {}, confirmed: {}, save: {}, unlock: {}",
            outcome(&unconfirmed),
            outcome(&mistyped),
            outcome(&confirmed),
            outcome(&saved),
            outcome(&by_code)
        ),
    );
}

fn files(rec: &mut Recorder, dir: &Path, state: &StateFile, main: &Path) {
    // Saving again keeps one backup and leaves no temporary files.
    let r = open(main, state, &pw(PASSWORD), OpenMode::ReadWrite).and_then(|mut v| {
        fill(&mut v, &format!("{CONTENTS} v2"))?;
        v.save(state)
    });
    let bak = PathBuf::from(format!("{}.bak", main.display()));
    let leftovers: Vec<String> = fs::read_dir(dir)
        .map(|d| {
            d.filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.ends_with(".tmp"))
                .collect()
        })
        .unwrap_or_default();
    rec.expect(
        "VLT-ATOMIC",
        "a second save keeps <vault>.bak and leaves no temporary files",
        &["VLT-07"],
        r.is_ok() && bak.is_file() && leftovers.is_empty(),
        format!(
            "save: {}, backup present: {}, temporary files: {leftovers:?}",
            outcome(&r),
            bak.is_file()
        ),
    );
    let bak_opens = open(
        &bak,
        &StateFile::new(dir.join("state-bak")),
        &pw(PASSWORD),
        OpenMode::ReadOnly,
    );
    rec.expect(
        "VLT-BACKUP",
        "the backup is the previous version and opens",
        &["VLT-07"],
        bak_opens.as_ref().is_ok_and(|v| holds(v, CONTENTS)),
        format!("got {}", outcome(&bak_opens)),
    );
    drop(bak_opens);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let modes: Vec<(String, u32)> = [main.to_path_buf(), bak.clone()]
            .iter()
            .filter_map(|p| {
                fs::metadata(p).ok().map(|m| {
                    (
                        p.file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                        m.permissions().mode() & 0o777,
                    )
                })
            })
            .collect();
        rec.expect(
            "VLT-PRIVATE",
            "the vault and its backup are readable by the owner only (0600)",
            &["VLT-08"],
            modes.len() == 2 && modes.iter().all(|(_, m)| *m == 0o600),
            format!("modes: {modes:?}"),
        );
    }
    #[cfg(not(unix))]
    rec.record(
        "VLT-PRIVATE",
        "the vault and its backup are readable by the owner only",
        &["VLT-08"],
        Status::NotRun,
        "file modes are a Unix check; the Windows ACL is checked by aurum-os's own tests",
    );

    // Two writers.
    let first = open(main, state, &pw(PASSWORD), OpenMode::ReadWrite);
    let second = open(main, state, &pw(PASSWORD), OpenMode::ReadWrite);
    let reader = open(main, state, &pw(PASSWORD), OpenMode::ReadOnly);
    rec.expect(
        "VLT-LOCK",
        "a second writer is refused while the first holds the lock; readers are not",
        &["VLT-09"],
        first.is_ok() && matches!(second, Err(Error::Locked)) && reader.is_ok(),
        format!(
            "first: {}, second: {}, reader: {}",
            outcome(&first),
            outcome(&second),
            outcome(&reader)
        ),
    );
    drop((first, second, reader));

    // Rollback: put the older file back.
    let old = fs::read(main);
    let saved =
        open(main, state, &pw(PASSWORD), OpenMode::ReadWrite).and_then(|mut v| v.save(state));
    let restored = old.and_then(|bytes| fs::write(main, bytes));
    let rolled = open(main, state, &pw(PASSWORD), OpenMode::ReadWrite);
    let status = rolled
        .as_ref()
        .map(|v| (v.rollback_status(), v.is_read_only()));
    rec.expect(
        "VLT-ROLLBACK",
        "an older copy put back in place is reported as a rollback and opens read-only",
        &["VLT-10"],
        saved.is_ok()
            && restored.is_ok()
            && matches!(status, Ok((RollbackStatus::Rollback { .. }, true))),
        format!("got {:?}", status.as_ref().map_err(|_| outcome(&rolled))),
    );
    drop(rolled);

    // Tampering anywhere is caught.
    if let Ok(bytes) = fs::read(main) {
        let mut results = Vec::new();
        for at in [8usize, bytes.len() / 2, bytes.len().saturating_sub(1)] {
            let mut copy = bytes.clone();
            if let Some(b) = copy.get_mut(at) {
                *b ^= 0x01;
            }
            let p = dir.join(format!("tampered-{at}.aurum"));
            let r = fs::write(&p, &copy).map_err(Error::Io).and_then(|()| {
                open(
                    &p,
                    &StateFile::new(dir.join("state-t")),
                    &pw(PASSWORD),
                    OpenMode::ReadOnly,
                )
            });
            results.push(outcome(&r));
        }
        rec.expect(
            "VLT-TAMPER",
            "a one-bit change in the header, middle or end of the file is refused",
            &["VLT-06"],
            results.iter().all(|r| r != "opened"),
            format!("outcomes: {results:?}"),
        );
    }

    // Size limit, with a sparse file so nothing large is written.
    let big = dir.join("too-big.aurum");
    let made = fs::File::create(&big).and_then(|f| f.set_len(MAX_FILE_LEN + 1));
    let t = Instant::now();
    let r = made
        .map_err(Error::Io)
        .and_then(|()| open(&big, state, &pw(PASSWORD), OpenMode::ReadOnly));
    let ms = t.elapsed().as_secs_f64() * 1000.0;
    let _ = fs::remove_file(&big);
    rec.expect(
        "FMT-SIZE",
        "a file over the 256 MiB limit is refused before it is read",
        &["FMT-02"],
        matches!(r, Err(Error::TooLarge(_))) && ms < 1000.0,
        format!("got {} after {ms:.0} ms", outcome(&r)),
    );
}

fn slots(rec: &mut Recorder, dir: &Path, state: &StateFile) {
    let Ok(path) = new_vault(dir, "slots.aurum", state, None) else {
        rec.record(
            "VLT-SLOTS",
            "slot management",
            &["VLT-11"],
            Status::Fail,
            "could not create the vault",
        );
        return;
    };
    let r = open(&path, state, &pw(PASSWORD), OpenMode::ReadWrite).and_then(|mut v| {
        v.add_password_slot(SECOND_PASSWORD.as_bytes(), None)?;
        v.save(state)
    });
    let second = open(&path, state, &pw(SECOND_PASSWORD), OpenMode::ReadOnly).map(drop);
    rec.expect(
        "VLT-ADD-SLOT",
        "a second password slot is added and unlocks the same vault",
        &["VLT-11"],
        r.is_ok() && second.is_ok(),
        format!("add: {}, unlock: {}", outcome(&r), outcome(&second)),
    );
    let changed = open(&path, state, &pw(PASSWORD), OpenMode::ReadWrite).and_then(|mut v| {
        v.change_password(0, b"review-changed-password", None)?;
        v.save(state)
    });
    let old = open(&path, state, &pw(PASSWORD), OpenMode::ReadOnly).map(drop);
    let new = open(
        &path,
        state,
        &pw("review-changed-password"),
        OpenMode::ReadOnly,
    )
    .map(drop);
    rec.expect(
        "VLT-CHANGE-PW",
        "changing a password: the old one stops working, the new one works",
        &["VLT-11"],
        changed.is_ok() && matches!(old, Err(Error::UnlockFailed)) && new.is_ok(),
        format!(
            "change: {}, old: {}, new: {}",
            outcome(&changed),
            outcome(&old),
            outcome(&new)
        ),
    );
    let last = open(&path, state, &pw(SECOND_PASSWORD), OpenMode::ReadWrite).and_then(|mut v| {
        v.remove_slot(1)?;
        v.remove_slot(0)
    });
    rec.expect(
        "VLT-LAST-SLOT",
        "removing the last slot is refused",
        &["VLT-11"],
        matches!(last, Err(Error::LastSlot)),
        format!("got {}", outcome(&last)),
    );
}

/// Encodings a careless implementation might leave a secret in.
fn encodings(s: &str) -> Vec<Vec<u8>> {
    let b = s.as_bytes();
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    let utf16: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
    vec![
        b.to_vec(),
        hex.into_bytes(),
        utf16,
        b.iter().rev().copied().collect(),
    ]
}

fn at_rest(rec: &mut Recorder, dir: &Path, main: &Path) {
    let mut files = vec![
        main.to_path_buf(),
        PathBuf::from(format!("{}.bak", main.display())),
        dir.join("state"),
    ];
    files.retain(|p| p.is_file());
    let mut found = Vec::new();
    for f in &files {
        let Ok(bytes) = fs::read(f) else { continue };
        for secret in NEEDLES {
            for enc in encodings(secret) {
                if bytes.windows(enc.len()).any(|w| w == enc.as_slice()) {
                    found.push(format!(
                        "{} in {}",
                        &secret[..secret.len().min(14)],
                        f.display()
                    ));
                }
            }
        }
    }
    rec.expect(
        "VLT-AT-REST",
        "no password, key file or entry secret (password, notes, field, attachment, TOTP, SSH key) in the vault, backup or state file (plain, hex, UTF-16, reversed)",
        &["VLT-12"],
        found.is_empty() && files.len() == 3,
        format!("files checked: {}, found: {found:?}", files.len()),
    );

    // Debug output of everything that holds a secret.
    let state = StateFile::new(dir.join("state-debug"));
    let opened = open(main, &state, &pw(PASSWORD), OpenMode::ReadOnly);
    let mut texts = vec![
        ("Unlock", format!("{:?}", pw(PASSWORD))),
        (
            "SecretBytes",
            format!("{:?}", SecretBytes::copy_from(CONTENTS.as_bytes())),
        ),
        (
            "Fido2Combine",
            format!("{:?}", Fido2Combine::Password(PASSWORD.as_bytes())),
        ),
        (
            "Pin",
            format!("{:?}", Pin::new(PASSWORD.as_bytes().to_vec())),
        ),
        (
            "HardwareSecret",
            format!(
                "{:?}",
                aurum_hw::HardwareSecret::new(CONTENTS.as_bytes().to_vec())
            ),
        ),
        (
            "CreateOptions",
            format!(
                "{:?}",
                CreateOptions {
                    password: PASSWORD.as_bytes(),
                    key_file: None,
                    kdf: COST,
                    recovery: false
                }
            ),
        ),
    ];
    if let Ok(v) = &opened {
        texts.push(("Vault", format!("{v:?}")));
    }
    if let Ok(d) = probe(CONTENTS) {
        texts.push(("EntryData", format!("{d:?}")));
    }
    let leaks: Vec<&str> = texts
        .iter()
        .filter(|(_, t)| {
            NEEDLES
                .iter()
                .any(|n| t.contains(n) || contains_bytes(t, n))
        })
        .map(|(name, _)| *name)
        .collect();
    rec.expect(
        "VLT-DEBUG",
        "Debug output of vaults, entries, unlock requests, PINs and secrets shows no secret",
        &["VLT-13"],
        opened.is_ok() && leaks.is_empty() && texts.len() == 8,
        format!("{} types checked; secret shown by {leaks:?}", texts.len()),
    );
}

/// Whether `text` contains `secret` printed as a byte list, as a derived
/// `Debug` on `Vec<u8>` would show it.
fn contains_bytes(text: &str, secret: &str) -> bool {
    let list: Vec<String> = secret.bytes().map(|b| b.to_string()).collect();
    text.replace(' ', "").contains(&list.join(","))
}

fn hardware(rec: &mut Recorder, dir: &Path, state: &StateFile) {
    // FIDO2 with the mock factor: one key combined with a password, a
    // second key on its own (allowed because the password slot remains).
    let keys = MockFactor::fido2();
    let key = keys.add_device(1);
    let solo = keys.add_device(4);
    let r = new_vault(dir, "fido2.aurum", state, None).and_then(|path| {
        let mut v = open(&path, state, &pw(PASSWORD), OpenMode::ReadWrite)?;
        v.add_fido2_slot(
            &keys,
            &Pins,
            &key,
            Fido2Combine::Password(SECOND_PASSWORD.as_bytes()),
        )?;
        let again = v
            .add_fido2_slot(&keys, &Pins, &key, Fido2Combine::HardwareOnly)
            .map(drop);
        v.save(state)?;
        drop(v);
        Ok((path, again))
    });
    match r {
        Ok((path, again)) => {
            let hw = |password: Option<&'static str>| Unlock::Hardware {
                factor: &keys,
                ui: &Pins,
                password: password.map(str::as_bytes),
                key_file: None,
            };
            let with = open(&path, state, &hw(Some(SECOND_PASSWORD)), OpenMode::ReadOnly).map(drop);
            let wrong = open(&path, state, &hw(Some("wrong")), OpenMode::ReadOnly).map(drop);
            keys.unplug(&key);
            let gone = open(&path, state, &hw(Some(SECOND_PASSWORD)), OpenMode::ReadOnly).map(drop);
            keys.plug(&key);
            rec.expect(
                "HW-FIDO2",
                "a FIDO2 slot (mock key) unlocks with key + password; a wrong password, a missing key or enrolling the same key twice does not",
                &["HW-01"],
                with.is_ok()
                    && matches!(wrong, Err(Error::UnlockFailed))
                    && gone.is_err()
                    && matches!(again, Err(Error::Hardware(aurum_hw::HwError::AlreadyEnrolled))),
                format!("unlock: {}, wrong password: {}, unplugged: {}, same key again: {}", outcome(&with), outcome(&wrong), outcome(&gone), outcome(&again)),
            );
        }
        Err(e) => rec.record(
            "HW-FIDO2",
            "FIDO2 slot with the mock key",
            &["HW-01"],
            Status::Fail,
            e.to_string(),
        ),
    }
    let r = new_vault(dir, "fido2-solo.aurum", state, None).and_then(|path| {
        let mut v = open(&path, state, &pw(PASSWORD), OpenMode::ReadWrite)?;
        v.add_fido2_slot(&keys, &Pins, &solo, Fido2Combine::HardwareOnly)?;
        v.save(state)?;
        drop(v);
        open(
            &path,
            state,
            &Unlock::Hardware {
                factor: &keys,
                ui: &Pins,
                password: None,
                key_file: None,
            },
            OpenMode::ReadOnly,
        )
        .map(drop)
    });
    rec.expect(
        "HW-FIDO2-ONLY",
        "a hardware-only FIDO2 slot next to a password slot unlocks with the key alone",
        &["HW-01"],
        r.is_ok(),
        format!("got {}", outcome(&r)),
    );
    // A hardware-only slot can never be the only slot.
    let keys2 = MockFactor::fido2();
    let k2 = keys2.add_device(2);
    let only = new_vault(dir, "fido2-only.aurum", state, None).and_then(|path| {
        let mut v = open(&path, state, &pw(PASSWORD), OpenMode::ReadWrite)?;
        v.add_fido2_slot(&keys2, &Pins, &k2, Fido2Combine::HardwareOnly)?;
        v.remove_slot(0)
    });
    rec.expect(
        "HW-BACKUP-RULE",
        "removing the password slot from a vault left with only a hardware slot is refused",
        &["HW-01"],
        matches!(only, Err(Error::HardwareOnlyNeedsBackup)),
        format!("got {}", outcome(&only)),
    );

    // YubiKey with the mock factor.
    let yk = MockFactor::hmac_sha1();
    let dev = yk.add_device(3);
    let r = new_vault(dir, "yubikey.aurum", state, None).and_then(|path| {
        let mut v = open(&path, state, &pw(PASSWORD), OpenMode::ReadWrite)?;
        v.add_yubikey_slot(
            &yk,
            &Pins,
            &dev,
            OtpSlot::Two,
            SECOND_PASSWORD.as_bytes(),
            None,
        )?;
        v.save(state)?;
        drop(v);
        let hw = |password: &'static str| Unlock::Hardware {
            factor: &yk,
            ui: &Pins,
            password: Some(password.as_bytes()),
            key_file: None,
        };
        let ok = open(&path, state, &hw(SECOND_PASSWORD), OpenMode::ReadOnly).map(drop);
        let wrong = open(&path, state, &hw("wrong"), OpenMode::ReadOnly).map(drop);
        Ok((ok, wrong))
    });
    match r {
        Ok((ok, wrong)) => rec.expect(
            "HW-YUBIKEY",
            "a YubiKey slot (mock key) unlocks with key + password; a wrong password does not",
            &["HW-02"],
            ok.is_ok() && matches!(wrong, Err(Error::UnlockFailed)),
            format!(
                "unlock: {}, wrong password: {}",
                outcome(&ok),
                outcome(&wrong)
            ),
        ),
        Err(e) => rec.record(
            "HW-YUBIKEY",
            "YubiKey slot with the mock key",
            &["HW-02"],
            Status::Fail,
            e.to_string(),
        ),
    }
}

/// Device discovery on this system returns without error, with or without
/// keys attached. Real keys are a manual check.
pub fn discovery(rec: &mut Recorder) {
    use aurum_hw::HardwareFactor;
    #[cfg(target_os = "linux")]
    {
        let fido = aurum_hw::Fido2Factor::new(aurum_hw::LinuxHidBus).enumerate();
        let otp = aurum_hw::YubiKeyFactor::new(aurum_hw::LinuxOtpBus).enumerate();
        rec.expect(
            "HW-DISCOVER",
            "FIDO2 and YubiKey discovery through hidraw returns a list",
            &["HW-03"],
            fido.is_ok() && otp.is_ok(),
            format!(
                "fido2: {:?}, yubikey: {:?}",
                fido.map(|l| l.len()),
                otp.map(|l| l.len())
            ),
        );
    }
    #[cfg(windows)]
    {
        let fido = aurum_hw::WebAuthnFactor::new().enumerate();
        let otp = aurum_hw::YubiKeyFactor::new(aurum_hw::WindowsOtpBus).enumerate();
        rec.expect(
            "HW-DISCOVER",
            "WebAuthn availability and YubiKey discovery through SetupAPI return an answer",
            &["HW-03"],
            matches!(fido, Ok(_) | Err(aurum_hw::HwError::Unsupported)) && otp.is_ok(),
            format!(
                "webauthn: {:?}, yubikey: {:?}",
                fido.map(|l| l.len()),
                otp.map(|l| l.len())
            ),
        );
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    rec.record(
        "HW-DISCOVER",
        "device discovery",
        &["HW-03"],
        Status::NotRun,
        "no hardware transport on this system yet",
    );
}

/// The format's reference vectors, computed by the independent Python
/// implementations in `docs/` and compared with the values the spec prints.
pub fn format_vectors(rec: &mut Recorder) {
    // Prefer an interpreter that has the reference scripts' modules; a
    // machine can have several (CI installs them for one). `-P` keeps the
    // script's folder and the working folder off the import path while
    // still allowing user-installed packages, which `-I` would hide.
    // It needs Python 3.11 or later.
    let candidates = if cfg!(windows) {
        ["python", "python3"]
    } else {
        ["python3", "python"]
    };
    let usable = |p: &&str, args: &[&str]| {
        std::process::Command::new(p)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    };
    let python = candidates
        .iter()
        .find(|p| usable(p, &["-P", "-c", "import argon2, nacl"]))
        .or_else(|| candidates.iter().find(|p| usable(p, &["--version"])))
        .copied();
    let Some(python) = python else {
        for (id, f) in [("FMT-VECTOR", "FMT-01"), ("FMT-HW-VECTOR", "FMT-01")] {
            rec.record(
                id,
                "reference vector from the independent Python implementation",
                &[f],
                Status::Skip,
                "Python 3 is not installed",
            );
        }
        return;
    };
    let spec = fs::read_to_string(rec.repo.join("docs/format-v1.md"))
        .unwrap_or_default()
        .replace(char::is_whitespace, "");
    let vector: String = fs::read_to_string(
        rec.repo
            .join("crates/aurum-core/tests/data/format-v1-vector.hex"),
    )
    .unwrap_or_default()
    .chars()
    .filter(char::is_ascii_hexdigit)
    .collect();
    let repo = rec.repo.clone();
    for (id, script, title) in [
        (
            "FMT-HW-VECTOR",
            "docs/format-v1-hw-reference.py",
            "hardware slot vector (spec 6.8) reproduced independently",
        ),
        (
            "FMT-VECTOR",
            "docs/format-v1-reference.py",
            "full vault vector reproduced independently",
        ),
    ] {
        let run = rec.run(python, &["-P", script], &repo, Duration::from_secs(300));
        if let Some(module) = run
            .stderr
            .lines()
            .find_map(|l| l.strip_prefix("ModuleNotFoundError: No module named "))
        {
            let detail =
                format!("the Python module {module} is not installed (see docs/review.md)");
            rec.record_with(
                id,
                title,
                &["FMT-01"],
                Status::Skip,
                detail,
                vec![run.transcript],
            );
            continue;
        }
        if !run.ok() {
            rec.record_with(
                id,
                title,
                &["FMT-01"],
                Status::Fail,
                run.why_failed(),
                vec![run.transcript],
            );
            continue;
        }
        // Named values ("NAME hex", "name: hex") must appear in the spec.
        // Lines of bare hex are the vault file itself, which must equal the
        // file the spec points to, byte for byte.
        // The full script prints its intermediate values to standard error.
        let output = run.both();
        let named: Vec<&str> = output
            .lines()
            .filter(|l| !is_hex(l.trim()))
            .flat_map(str::split_whitespace)
            .filter(|w| w.len() >= 32 && w.chars().all(|c| c.is_ascii_hexdigit()))
            .collect();
        let file: String = run.stdout.lines().filter(|l| is_hex(l.trim())).collect();
        let missing = named.iter().filter(|v| !spec.contains(**v)).count();
        let file_ok = file.is_empty() || file == vector;
        let status = if !named.is_empty() && missing == 0 && file_ok {
            Status::Pass
        } else {
            Status::Fail
        };
        let file_note = if file.is_empty() {
            String::new()
        } else {
            format!(
                "; the {}-byte file {} the documented vector",
                file.len() / 2,
                if file_ok { "matches" } else { "does not match" }
            )
        };
        rec.record_with(
            id,
            title,
            &["FMT-01"],
            status,
            format!(
                "{} named values, {missing} not in docs/format-v1.md{file_note}",
                named.len()
            ),
            vec![run.transcript],
        );
    }
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Deterministic mutations of a valid vault, opened by a child process so a
/// crash is caught and reported.
pub fn robustness(rec: &mut Recorder) {
    const COUNT: usize = 160;
    let dir = rec.work.join("mutations");
    let state = StateFile::new(rec.work.join("mutations-state"));
    let made = fs::create_dir_all(&dir)
        .map_err(Error::Io)
        .and_then(|()| new_vault(&rec.work, "seed.aurum", &state, None));
    let (Ok(seed_path), Ok(exe)) = (made, std::env::current_exe()) else {
        rec.record(
            "ROB-MUTATE",
            "mutated vault files",
            &["VLT-14"],
            Status::Fail,
            "could not prepare the seed vault",
        );
        return;
    };
    let Ok(seed) = fs::read(&seed_path) else {
        return;
    };
    let mut rng = 0x5eed_a0a0_u64;
    let mut next = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    let mut written = 0;
    for i in 0..COUNT {
        let mut m = seed.clone();
        let len = m.len().max(1) as u64;
        // Mutations favour the header, where parsing happens.
        let at = (next() % if i % 2 == 0 { len.min(512) } else { len }) as usize;
        match i % 6 {
            0 => {
                if let Some(b) = m.get_mut(at) {
                    *b ^= 1 << (next() % 8);
                }
            }
            1 => m.truncate(at),
            2 => m.insert(at.min(m.len()), (next() & 0xff) as u8),
            3 => {
                if let Some(b) = m.get_mut(at) {
                    *b = [0x00, 0xff, 0x7f, 0x80]
                        .get((next() % 4) as usize)
                        .copied()
                        .unwrap_or(0);
                }
            }
            4 => m.extend_from_slice(&[0u8; 7]),
            _ => {
                let end = (at + 4).min(m.len());
                if let Some(s) = m.get_mut(at..end) {
                    s.fill(0xff);
                }
            }
        }
        if m != seed && fs::write(dir.join(format!("{i:03}.mut")), &m).is_ok() {
            written += 1;
        }
    }
    let exe = exe.to_string_lossy().into_owned();
    let dir_s = dir.to_string_lossy().into_owned();
    let run = rec.run(
        &exe,
        &["--exercise", "open-all", &dir_s],
        &rec.work.clone(),
        Duration::from_secs(900),
    );
    let opened: Vec<&str> = run
        .stdout
        .lines()
        .filter(|l| l.ends_with(" opened"))
        .collect();
    let answered = run
        .stdout
        .lines()
        .filter(|l| l.ends_with(".mut") || l.contains(".mut "))
        .count();
    let status = if run.ok() && answered == written && opened.is_empty() {
        Status::Pass
    } else {
        Status::Fail
    };
    let detail = if run.ok() {
        format!(
            "{written} mutated files, {answered} answered, {} opened: {opened:?}",
            opened.len()
        )
    } else {
        format!(
            "the opener ended abnormally ({}); the inputs are copied to mutations/",
            run.why_failed()
        )
    };
    if status == Status::Fail {
        let keep = rec.out_dir.join("mutations");
        if fs::create_dir_all(&keep).is_ok() {
            for e in fs::read_dir(&dir).into_iter().flatten().flatten() {
                let _ = fs::copy(e.path(), keep.join(e.file_name()));
            }
        }
    }
    rec.record_with(
        "ROB-MUTATE",
        "160 mutated vault files are all refused, without a crash",
        &["VLT-14"],
        status,
        detail,
        vec![run.transcript],
    );
    rec.measure(
        "Open 160 mutated files",
        run.elapsed.as_secs_f64(),
        "s",
        None,
    );
}

/// The child side of [`robustness`]: opens every `.mut` file and prints
/// "<name> <outcome>".
pub fn open_all(dir: &Path) -> i32 {
    let state = StateFile::new(dir.join("state"));
    let Ok(entries) = fs::read_dir(dir) else {
        return 2;
    };
    let mut names: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "mut"))
        .collect();
    names.sort();
    for p in names {
        let r = open(&p, &state, &pw(PASSWORD), OpenMode::ReadOnly);
        println!(
            "{} {}",
            p.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            outcome(&r)
        );
    }
    0
}

/// The child side of the run-time network check: a full vault life cycle.
pub fn lifecycle(dir: &Path) -> i32 {
    let state = StateFile::new(dir.join("state"));
    let ok = new_vault(dir, "net.aurum", &state, None)
        .and_then(|p| {
            let mut v = open(&p, &state, &pw(PASSWORD), OpenMode::ReadWrite)?;
            v.add_password_slot(SECOND_PASSWORD.as_bytes(), None)?;
            v.save(&state)?;
            drop(v);
            open(&p, &state, &pw("wrong"), OpenMode::ReadOnly)
                .map(drop)
                .or(Ok::<(), Error>(()))?;
            open(&p, &state, &pw(SECOND_PASSWORD), OpenMode::ReadOnly).map(drop)
        })
        .is_ok();
    println!(
        "{}",
        if ok {
            "life cycle ok"
        } else {
            "life cycle failed"
        }
    );
    i32::from(!ok)
}

/// Groups, history, the recycle bin and search, through a saved and
/// reopened vault; SSH key data kept exactly.
fn entries(rec: &mut Recorder, dir: &Path, state: &StateFile) {
    let path = dir.join("entries.aurum");
    let opts = CreateOptions {
        password: PASSWORD.as_bytes(),
        key_file: None,
        kdf: COST,
        recovery: false,
    };
    let built = Vault::create(&path, &opts).and_then(|(mut v, _)| {
        let m = v.model_mut();
        let root = m.root();
        let work = m.add_group(root, "Work", 1)?;
        let id = m.add_entry(work, probe("first version")?, 1)?;
        m.update_entry(id, probe("second version")?, 2)?;
        m.update_entry(id, probe(CONTENTS)?, 3)?;
        let spare = EntryData {
            title: Text::new("Spare"),
            ..EntryData::default()
        };
        let spare = m.add_entry(root, spare, 1)?;
        m.delete_entry(spare, 4)?;
        v.save(state)?;
        Ok((id, work, spare))
    });
    let Ok((id, work, spare)) = built else {
        rec.record(
            "ENT-MODEL",
            "groups, entries and history survive a save",
            &["ENT-01"],
            Status::Fail,
            format!("building the vault: {}", outcome(&built)),
        );
        return;
    };
    let reopened = open(&path, state, &pw(PASSWORD), OpenMode::ReadWrite);
    let Ok(mut v) = reopened else {
        rec.record(
            "ENT-MODEL",
            "groups, entries and history survive a save",
            &["ENT-01"],
            Status::Fail,
            format!("reopening: {}", outcome(&reopened)),
        );
        return;
    };

    let m = v.model();
    let entry = m.entry(id);
    let history: Vec<&str> = entry
        .map(|e| {
            e.history()
                .iter()
                .map(|h| h.data().password.as_str())
                .collect()
        })
        .unwrap_or_default();
    let in_group = entry.is_some_and(|e| e.group() == work)
        && m.group(work)
            .is_some_and(|g| g.name().as_str() == "Work" && g.parent() == Some(m.root()));
    rec.expect(
        "ENT-MODEL",
        "an entry in a subgroup keeps its two earlier versions, oldest first, across a save",
        &["ENT-01"],
        holds(&v, CONTENTS) && in_group && history == ["first version", "second version"],
        format!(
            "current version intact: {}, in its group: {in_group}, versions kept: {}",
            holds(&v, CONTENTS),
            history.len()
        ),
    );

    let binned = m.entry(spare).is_some_and(|e| m.in_recycle_bin(e.group()));
    let by_title = m.search("review PROBE").iter().any(|e| e.id() == id);
    let by_secret: usize = [CONTENTS, FIELD, ATTACHMENT, SSH_KEY]
        .iter()
        .map(|s| m.search(s).len())
        .sum();
    rec.expect(
        "ENT-SEARCH",
        "search ignores case and finds titles, but never matches passwords, fields, attachments or keys",
        &["ENT-01"],
        by_title && by_secret == 0,
        format!("found by title: {by_title}, matches on secrets: {by_secret}"),
    );

    let m = v.model_mut();
    let capped =
        m.set_history_max(1).is_ok() && m.entry(id).is_some_and(|e| e.history().len() == 1);
    let purged = m.delete_entry(spare, 5).is_ok() && m.entry(spare).is_none();
    let over = m
        .set_history_max(aurum_core::model::MAX_HISTORY + 1)
        .is_err();
    rec.expect(
        "ENT-BIN",
        "delete moves to the recycle bin and a second delete purges; lowering the history limit drops old versions",
        &["ENT-01"],
        binned && purged && capped && over,
        format!("in bin: {binned}, purged: {purged}, history capped: {capped}, limit enforced: {over}"),
    );

    let ssh = v.model().entry(id).and_then(|e| e.data().ssh_key.as_ref());
    let kept = ssh.is_some_and(|k| {
        k.private_key.expose() == SSH_KEY.as_bytes()
            && k.passphrase.expose() == SSH_PASSPHRASE.as_bytes()
            && k.public_key.as_str() == "ssh-ed25519 AAAA review"
            && k.comment.as_str() == "review@aurum"
            && k.add_to_agent
            && k.confirm_on_use
    });
    let mut too_big = probe("x").ok();
    if let Some(k) = too_big.as_mut().and_then(|d| d.ssh_key.as_mut()) {
        k.private_key = SecretBytes::new(vec![b'k'; aurum_core::model::MAX_SSH_KEY + 1]);
    }
    let refused = too_big.is_some_and(|d| {
        let m = v.model_mut();
        let root = m.root();
        m.add_entry(root, d, 6).is_err()
    });
    rec.expect(
        "ENT-SSH",
        "SSH key data (key, passphrase, public line, comment, agent flags) is kept exactly; an oversized key is refused",
        &["ENT-03"],
        kept && refused,
        format!("kept: {kept}, oversized refused: {refused}"),
    );
}

/// RFC 6238 appendix B, links in the Key Uri Format, and codes from a
/// stored secret.
fn one_time_codes(rec: &mut Recorder) {
    // RFC 6238 appendix B: the seed is the ASCII digits repeated to the
    // hash's block-size key length.
    let seed = |n: usize| -> Vec<u8> { b"1234567890".iter().copied().cycle().take(n).collect() };
    let cases: [(Algorithm, usize, u64, &str); 6] = [
        (Algorithm::Sha1, 20, 59, "94287082"),
        (Algorithm::Sha256, 32, 59, "46119246"),
        (Algorithm::Sha512, 64, 59, "90693936"),
        (Algorithm::Sha1, 20, 1_111_111_109, "07081804"),
        (Algorithm::Sha256, 32, 1_111_111_109, "68084774"),
        (Algorithm::Sha512, 64, 20_000_000_000, "47863826"),
    ];
    let mut wrong = Vec::new();
    for (alg, len, time, want) in cases {
        let got = Totp::new(SecretBytes::new(seed(len)), alg, 8, 30)
            .and_then(|t| t.code_at(time))
            .map(|c| c.as_str() == want);
        if !matches!(got, Ok(true)) {
            wrong.push(format!("{alg:?} at {time}"));
        }
    }
    rec.expect(
        "ENT-TOTP-RFC",
        "TOTP codes match RFC 6238 appendix B for SHA-1, SHA-256 and SHA-512",
        &["ENT-02"],
        wrong.is_empty(),
        format!("mismatches: {wrong:?}"),
    );

    let link = Totp::from_uri(
        "otpauth://totp/Example:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example&digits=8",
    );
    let parsed = link.as_ref().is_ok_and(|(t, label)| {
        t.secret().expose() == b"12345678901234567890"
            && t.digits() == 8
            && t.period() == 30
            && label.issuer.as_deref() == Some("Example")
            && label.account == "alice@example.com"
    });
    let refused: Vec<&str> = [
        "otpauth://hotp/x?secret=GEZDGNBV&counter=1",
        "otpauth://totp/x?secret=GEZDGNBV&secret=GEZDGNBV",
        "otpauth://totp/x?secret=not-base32!",
        "otpauth://totp/x?secret=GEZDGNBV&digits=7",
        "https://example.com/?secret=GEZDGNBV",
    ]
    .into_iter()
    .filter(|u| Totp::from_uri(u).is_ok())
    .collect();
    let base32 = totp::base32_decode("MZXW6YTBOI======").is_ok_and(|b| b.expose() == b"foobar");
    rec.expect(
        "ENT-TOTP-URI",
        "an otpauth link is read (secret, digits, issuer, account); malformed or HOTP links are refused",
        &["ENT-02"],
        parsed && refused.is_empty() && base32,
        format!("parsed: {parsed}, RFC 4648 vector: {base32}, wrongly accepted: {refused:?}"),
    );
}

/// Random passwords and passphrases: length, character classes, word list
/// and entropy, and limits.
fn generator_checks(rec: &mut Recorder) {
    let opts = PasswordOptions::default();
    let a = generator::password(&opts);
    let b = generator::password(&opts);
    let classes = |s: &[u8]| {
        s.iter().any(u8::is_ascii_lowercase)
            && s.iter().any(u8::is_ascii_uppercase)
            && s.iter().any(u8::is_ascii_digit)
            && s.iter().any(u8::is_ascii_punctuation)
    };
    let mut ok = false;
    let mut detail = "generation failed".to_owned();
    if let (Ok(a), Ok(b)) = (&a, &b) {
        let (sa, sb) = (a.secret.expose(), b.secret.expose());
        for s in [sa, sb] {
            if let Ok(text) = std::str::from_utf8(s) {
                rec.secrets.insert(text.to_owned());
            }
        }
        ok = sa.len() == opts.length
            && classes(sa)
            && classes(sb)
            && sa != sb
            && a.entropy_bits > 150.0;
        detail = format!(
            "length {}, all classes: {}, two differ: {}, entropy {:.1} bits",
            sa.len(),
            classes(sa) && classes(sb),
            sa != sb,
            a.entropy_bits
        );
    }
    let plain = PasswordOptions {
        length: 64,
        symbols: false,
        exclude_ambiguous: true,
        ..PasswordOptions::default()
    };
    let clean = generator::password(&plain).is_ok_and(|g| {
        g.secret
            .expose()
            .iter()
            .all(|c| c.is_ascii_alphanumeric() && !b"0Oo1lI|".contains(c))
    });
    let limits = [3usize, 257].iter().all(|&length| {
        generator::password(&PasswordOptions {
            length,
            ..PasswordOptions::default()
        })
        .is_err()
    }) && generator::password(&PasswordOptions {
        lower: false,
        upper: false,
        digits: false,
        symbols: false,
        ..PasswordOptions::default()
    })
    .is_err();
    rec.expect(
        "ENT-GEN-PASSWORD",
        "passwords have the asked length and classes, leave out what was excluded, differ each time and refuse impossible settings",
        &["ENT-04"],
        ok && clean && limits,
        format!("{detail}; exclusions kept: {clean}; limits enforced: {limits}"),
    );

    let list: std::collections::HashSet<&str> = generator::words().collect();
    let phrase = generator::passphrase(&PassphraseOptions::default());
    let mut ok = false;
    let mut detail = "generation failed".to_owned();
    if let Ok(p) = &phrase {
        let text = std::str::from_utf8(p.secret.expose()).unwrap_or_default();
        rec.secrets.insert(text.to_owned());
        let words: Vec<&str> = text.split(' ').collect();
        let known = words.iter().all(|w| list.contains(w));
        let expected = 6.0 * (generator::WORDLIST_LEN as f64).log2();
        ok = words.len() == 6 && known && (p.entropy_bits - expected).abs() < 0.01;
        detail = format!(
            "{} words, all from the list: {known}, entropy {:.1} bits",
            words.len(),
            p.entropy_bits
        );
    }
    let few = generator::passphrase(&PassphraseOptions {
        words: 2,
        ..PassphraseOptions::default()
    })
    .is_err();
    rec.expect(
        "ENT-GEN-PASSPHRASE",
        "passphrases use the 7776-word list with the stated entropy; too few words is refused",
        &["ENT-04"],
        list.len() == generator::WORDLIST_LEN && ok && few,
        format!(
            "word list: {} distinct words; {detail}; too few refused: {few}",
            list.len()
        ),
    );
}
