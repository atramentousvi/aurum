// SPDX-License-Identifier: GPL-3.0-only

//! End-to-end tests of the public vault API: the Phase 1a gate.

// Integration tests are test code: the workspace restrictions on unwrap,
// expect, panic and indexing apply only to shipped code. clippy.toml
// exempts #[test] functions but not their helpers, hence this allow.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};

use aurum_core::crypto::Argon2Cost;
use aurum_core::format::{KDF_FLOOR_MEMORY_KIB, KDF_FLOOR_PASSES};
use aurum_core::model::{EntryData, Text};
use aurum_core::{CreateOptions, Error, OpenMode, RollbackStatus, StateFile, Unlock, Vault};

const COST: Argon2Cost = Argon2Cost {
    memory_kib: KDF_FLOOR_MEMORY_KIB,
    passes: KDF_FLOOR_PASSES,
    lanes: 1,
};

struct Env {
    dir: tempfile::TempDir,
}

impl Env {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }
    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
    fn state(&self) -> StateFile {
        StateFile::new(self.path("state"))
    }
}

fn pw(p: &[u8]) -> Unlock<'_> {
    Unlock::Password {
        password: p,
        key_file: None,
    }
}

fn create(path: &Path, state: &StateFile, data: &[u8]) {
    let opts = CreateOptions {
        password: b"correct horse",
        key_file: None,
        kdf: COST,
        recovery: false,
    };
    let (mut v, code) = Vault::create(path, &opts).unwrap();
    assert!(code.is_none());
    put(&mut v, data);
    v.save(state).unwrap();
}

/// Stores `secret` as the password of the vault's single probe entry.
fn put(v: &mut Vault, secret: &[u8]) {
    let data = EntryData {
        title: Text::new("probe"),
        password: Text::new(std::str::from_utf8(secret).unwrap()),
        ..EntryData::default()
    };
    let m = v.model_mut();
    match m.entries().first().map(|e| e.id()) {
        Some(id) => m.update_entry(id, data, 2).unwrap(),
        None => {
            let root = m.root();
            m.add_entry(root, data, 1).unwrap();
        }
    }
}

/// The probe entry's password.
fn get(v: &Vault) -> Vec<u8> {
    v.model().entries()[0]
        .data()
        .password
        .as_str()
        .as_bytes()
        .to_vec()
}

#[test]
fn create_save_reopen_edit() {
    let env = Env::new();
    let (path, state) = (env.path("v.aurum"), env.state());
    create(&path, &state, b"first");

    let mut v = Vault::open(&path, &pw(b"correct horse"), &state, OpenMode::ReadWrite).unwrap();
    assert_eq!(get(&v), b"first");
    assert_eq!(v.save_counter(), 1);
    assert_eq!(v.rollback_status(), RollbackStatus::Current);
    put(&mut v, b"second");
    v.save(&state).unwrap();
    drop(v);

    let v = Vault::open(&path, &pw(b"correct horse"), &state, OpenMode::ReadOnly).unwrap();
    assert_eq!(get(&v), b"second");
    assert_eq!(v.save_counter(), 2);
    assert!(v.is_read_only());
}

#[test]
fn wrong_password_gives_generic_error() {
    let env = Env::new();
    let (path, state) = (env.path("v.aurum"), env.state());
    create(&path, &state, b"x");
    let e = Vault::open(&path, &pw(b"wrong"), &state, OpenMode::ReadOnly).unwrap_err();
    assert!(matches!(e, Error::UnlockFailed));
    assert_eq!(e.to_string(), "unlock failed");
}

#[test]
fn every_save_changes_the_whole_ciphertext() {
    let env = Env::new();
    let (path, state) = (env.path("v.aurum"), env.state());
    create(&path, &state, b"same");
    let a = std::fs::read(&path).unwrap();
    let mut v = Vault::open(&path, &pw(b"correct horse"), &state, OpenMode::ReadWrite).unwrap();
    v.save(&state).unwrap();
    let b = std::fs::read(&path).unwrap();
    assert_eq!(a.len(), b.len());
    // Same contents, but a fresh nonce: the payloads share no long run.
    let tail = 4096;
    assert_ne!(a[a.len() - tail..], b[b.len() - tail..]);
}

#[test]
fn key_file_is_required_when_enrolled() {
    let env = Env::new();
    let (path, state) = (env.path("v.aurum"), env.state());
    let kf = env.path("key.bin");
    std::fs::write(&kf, [0x5au8; 1000]).unwrap();
    let opts = CreateOptions {
        password: b"pw",
        key_file: Some(&kf),
        kdf: COST,
        recovery: false,
    };
    let (mut v, _) = Vault::create(&path, &opts).unwrap();
    v.save(&state).unwrap();
    drop(v);

    let with = Unlock::Password {
        password: b"pw",
        key_file: Some(&kf),
    };
    assert!(Vault::open(&path, &with, &state, OpenMode::ReadOnly).is_ok());
    assert!(matches!(
        Vault::open(&path, &pw(b"pw"), &state, OpenMode::ReadOnly),
        Err(Error::UnlockFailed)
    ));
    let other = env.path("other.bin");
    std::fs::write(&other, [0x5bu8; 1000]).unwrap();
    let wrong = Unlock::Password {
        password: b"pw",
        key_file: Some(&other),
    };
    assert!(matches!(
        Vault::open(&path, &wrong, &state, OpenMode::ReadOnly),
        Err(Error::UnlockFailed)
    ));
}

#[test]
fn recovery_code_must_be_confirmed_and_unlocks() {
    let env = Env::new();
    let (path, state) = (env.path("v.aurum"), env.state());
    let opts = CreateOptions {
        password: b"pw",
        key_file: None,
        kdf: COST,
        recovery: true,
    };
    let (mut v, code) = Vault::create(&path, &opts).unwrap();
    let code = code.unwrap();
    let text = code.expose().to_string();
    assert!(matches!(v.save(&state), Err(Error::RecoveryUnconfirmed)));
    let mut typo = text.clone().into_bytes();
    typo[0] = if typo[0] == b'A' { b'B' } else { b'A' };
    assert!(
        v.confirm_recovery(core::str::from_utf8(&typo).unwrap())
            .is_err()
    );
    v.confirm_recovery(&text).unwrap();
    put(&mut v, b"rescued");
    v.save(&state).unwrap();
    drop(v);

    let r = Unlock::Recovery { code: &text };
    let v = Vault::open(&path, &r, &state, OpenMode::ReadOnly).unwrap();
    assert_eq!(get(&v), b"rescued");
    assert!(matches!(
        Vault::open(
            &path,
            &Unlock::Recovery { code: "nonsense" },
            &state,
            OpenMode::ReadOnly
        ),
        Err(Error::UnlockFailed)
    ));
}

#[test]
fn slot_management() {
    let env = Env::new();
    let (path, state) = (env.path("v.aurum"), env.state());
    create(&path, &state, b"x");
    let mut v = Vault::open(&path, &pw(b"correct horse"), &state, OpenMode::ReadWrite).unwrap();
    v.add_password_slot(b"second", None).unwrap();
    v.change_password(0, b"new first", None).unwrap();
    v.save(&state).unwrap();
    drop(v);

    assert!(Vault::open(&path, &pw(b"correct horse"), &state, OpenMode::ReadOnly).is_err());
    assert!(Vault::open(&path, &pw(b"second"), &state, OpenMode::ReadOnly).is_ok());
    let mut v = Vault::open(&path, &pw(b"new first"), &state, OpenMode::ReadWrite).unwrap();
    v.remove_slot(1).unwrap();
    assert!(matches!(v.remove_slot(0), Err(Error::LastSlot)));
    v.save(&state).unwrap();
    drop(v);
    assert!(Vault::open(&path, &pw(b"second"), &state, OpenMode::ReadOnly).is_err());
}

#[test]
fn second_writer_is_refused() {
    let env = Env::new();
    let (path, state) = (env.path("v.aurum"), env.state());
    create(&path, &state, b"x");
    let _a = Vault::open(&path, &pw(b"correct horse"), &state, OpenMode::ReadWrite).unwrap();
    assert!(matches!(
        Vault::open(&path, &pw(b"correct horse"), &state, OpenMode::ReadWrite),
        Err(Error::Locked)
    ));
    // Readers do not need the lock.
    let mut r = Vault::open(&path, &pw(b"correct horse"), &state, OpenMode::ReadOnly).unwrap();
    assert!(matches!(r.save(&state), Err(Error::ReadOnly)));
}

#[test]
fn rollback_is_detected_and_can_be_accepted() {
    let env = Env::new();
    let (path, state) = (env.path("v.aurum"), env.state());
    create(&path, &state, b"v1");
    let old = std::fs::read(&path).unwrap();
    let mut v = Vault::open(&path, &pw(b"correct horse"), &state, OpenMode::ReadWrite).unwrap();
    put(&mut v, b"v2");
    v.save(&state).unwrap();
    drop(v);

    // An attacker, or a sync conflict, puts the older file back.
    std::fs::write(&path, &old).unwrap();
    let mut v = Vault::open(&path, &pw(b"correct horse"), &state, OpenMode::ReadWrite).unwrap();
    assert_eq!(
        v.rollback_status(),
        RollbackStatus::Rollback {
            recorded: 2,
            found: 1
        }
    );
    assert!(v.is_read_only());
    assert!(matches!(v.save(&state), Err(Error::ReadOnly)));
    assert_eq!(get(&v), b"v1");

    v.accept_rollback(&state).unwrap();
    assert!(!v.is_read_only());
    v.save(&state).unwrap();
    drop(v);
    let v = Vault::open(&path, &pw(b"correct horse"), &state, OpenMode::ReadOnly).unwrap();
    assert_eq!(v.rollback_status(), RollbackStatus::Current);
}

#[test]
fn backup_holds_previous_version() {
    let env = Env::new();
    let (path, state) = (env.path("v.aurum"), env.state());
    create(&path, &state, b"v1");
    let mut v = Vault::open(&path, &pw(b"correct horse"), &state, OpenMode::ReadWrite).unwrap();
    put(&mut v, b"v2");
    v.save(&state).unwrap();
    drop(v);
    let bak = env.path("v.aurum.bak");
    // The backup is a complete older vault; opening it reports a rollback.
    let v = Vault::open(&bak, &pw(b"correct horse"), &state, OpenMode::ReadOnly).unwrap();
    assert_eq!(get(&v), b"v1");
    assert!(v.rollback_status().needs_acceptance());
}

/// A slot copied from one vault into another never unlocks it, because the
/// slot's associated data binds the vault ID.
#[test]
fn slots_do_not_move_between_vaults() {
    let env = Env::new();
    let state = env.state();
    let (a, b) = (env.path("a.aurum"), env.path("b.aurum"));
    create(&a, &state, b"A");
    let opts = CreateOptions {
        password: b"other",
        key_file: None,
        kdf: COST,
        recovery: false,
    };
    let (mut v, _) = Vault::create(&b, &opts).unwrap();
    v.save(&state).unwrap();
    drop(v);

    // Splice vault A's header (with its slot) onto vault B's payload. The
    // header lengths match because both have one password slot.
    let fa = std::fs::read(&a).unwrap();
    let fb = std::fs::read(&b).unwrap();
    let hl = |f: &[u8]| u32::from_be_bytes(f[12..16].try_into().unwrap()) as usize;
    assert_eq!(hl(&fa), hl(&fb));
    let mut spliced = fa[..16 + hl(&fa)].to_vec();
    spliced.extend_from_slice(&fb[16 + hl(&fb)..]);
    std::fs::write(&b, &spliced).unwrap();
    // A's password unwraps A's slot, but B's payload is under another key.
    assert!(matches!(
        Vault::open(&b, &pw(b"correct horse"), &state, OpenMode::ReadOnly),
        Err(Error::IntegrityFailed)
    ));
    assert!(Vault::open(&b, &pw(b"other"), &state, OpenMode::ReadOnly).is_err());
}

#[test]
fn tampered_payload_is_an_integrity_error() {
    let env = Env::new();
    let (path, state) = (env.path("v.aurum"), env.state());
    create(&path, &state, b"x");
    let mut f = std::fs::read(&path).unwrap();
    let last = f.len() - 1;
    f[last] ^= 1;
    std::fs::write(&path, &f).unwrap();
    assert!(matches!(
        Vault::open(&path, &pw(b"correct horse"), &state, OpenMode::ReadOnly),
        Err(Error::IntegrityFailed)
    ));
}

#[test]
fn refuses_to_overwrite_existing_vault() {
    let env = Env::new();
    let (path, state) = (env.path("v.aurum"), env.state());
    create(&path, &state, b"x");
    let opts = CreateOptions {
        password: b"pw",
        key_file: None,
        kdf: COST,
        recovery: false,
    };
    assert!(Vault::create(&path, &opts).is_err());
}

#[test]
fn debug_output_redacts_secrets() {
    let env = Env::new();
    let (path, state) = (env.path("v.aurum"), env.state());
    create(&path, &state, b"TOP-SECRET-VALUE");
    let v = Vault::open(&path, &pw(b"correct horse"), &state, OpenMode::ReadOnly).unwrap();
    let dbg = format!("{v:?}");
    assert!(!dbg.contains("TOP-SECRET-VALUE"));
    assert!(dbg.contains("[REDACTED]"));
}

/// A password typed in decomposed form unlocks a vault created with the
/// precomposed form (NFC normalization, ADR 0013).
#[test]
fn password_normalization_is_applied() {
    let env = Env::new();
    let (path, state) = (env.path("v.aurum"), env.state());
    let pre = "Caf\u{e9} \u{212b}ngstr\u{f6}m".as_bytes(); // includes the Angstrom sign
    let dec = "Cafe\u{301} A\u{30a}ngstro\u{308}m".as_bytes();
    let opts = CreateOptions {
        password: pre,
        key_file: None,
        kdf: COST,
        recovery: false,
    };
    let (mut v, _) = Vault::create(&path, &opts).unwrap();
    v.save(&state).unwrap();
    drop(v);
    assert!(Vault::open(&path, &pw(dec), &state, OpenMode::ReadOnly).is_ok());
    assert!(matches!(
        Vault::open(&path, &pw(&[0xc3, 0x28]), &state, OpenMode::ReadOnly),
        Err(Error::InvalidPassword)
    ));
}

#[test]
fn inspect_reads_the_header_without_unlocking() {
    let env = Env::new();
    let (path, state) = (env.path("v.aurum"), env.state());
    create(&path, &state, b"secret");
    let h = Vault::inspect(&path).unwrap();
    assert_eq!(h.slots.len(), 1);
    assert_eq!(h.kdf.cost.memory_kib, COST.memory_kib);
    let text = format!("{h:?}");
    assert!(!text.contains("secret") && !text.contains("correct horse"));
}

#[test]
fn rekey_changes_the_key_and_keeps_the_contents() {
    let env = Env::new();
    let (path, state) = (env.path("v.aurum"), env.state());
    create(&path, &state, b"kept");
    let before = Vault::inspect(&path).unwrap();

    let mut v = Vault::open(&path, &pw(b"correct horse"), &state, OpenMode::ReadWrite).unwrap();
    v.add_password_slot(b"second password", None).unwrap();
    let code = v.rekey(b"new password", None, true).unwrap().unwrap();
    assert!(matches!(v.save(&state), Err(Error::RecoveryUnconfirmed)));
    v.confirm_recovery(code.expose()).unwrap();
    v.save(&state).unwrap();
    v.save(&state).unwrap();
    drop(v);

    let after = Vault::inspect(&path).unwrap();
    assert_eq!(after.vault_id, before.vault_id);
    assert_ne!(after.kdf.salt, before.kdf.salt);
    assert_eq!(
        after.slots.len(),
        2,
        "one password slot and one recovery slot"
    );
    for old in [&b"correct horse"[..], b"second password"] {
        assert!(matches!(
            Vault::open(&path, &pw(old), &state, OpenMode::ReadOnly),
            Err(Error::UnlockFailed)
        ));
    }
    let v = Vault::open(&path, &pw(b"new password"), &state, OpenMode::ReadOnly).unwrap();
    assert_eq!(get(&v), b"kept");
    let by_code = Vault::open(
        &path,
        &Unlock::Recovery {
            code: code.expose(),
        },
        &state,
        OpenMode::ReadOnly,
    );
    assert!(by_code.is_ok());

    // After the second save the backup is under the new key too.
    let bak = PathBuf::from(format!("{}.bak", path.display()));
    assert!(matches!(
        Vault::open(
            &bak,
            &pw(b"correct horse"),
            &env.state(),
            OpenMode::ReadOnly
        ),
        Err(Error::UnlockFailed)
    ));
}

#[test]
fn backup_is_an_encrypted_copy_that_opens_without_a_rollback_warning() {
    let env = Env::new();
    let (path, state) = (env.path("v.aurum"), env.state());
    create(&path, &state, b"backed up");
    let v = Vault::open(&path, &pw(b"correct horse"), &state, OpenMode::ReadOnly).unwrap();
    let dest = env.path("copy.aurum");
    v.backup_to(&dest).unwrap();
    assert!(
        matches!(v.backup_to(&dest), Err(Error::Io(_))),
        "never overwrites"
    );
    drop(v);

    let original = std::fs::read(&path).unwrap();
    let copy = std::fs::read(&dest).unwrap();
    assert_ne!(original, copy, "fresh nonce");
    assert!(!copy.windows(9).any(|w| w == b"backed up"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let b = Vault::open(&dest, &pw(b"correct horse"), &state, OpenMode::ReadOnly).unwrap();
    assert_eq!(get(&b), b"backed up");
    assert_eq!(b.rollback_status(), RollbackStatus::Current);
}
