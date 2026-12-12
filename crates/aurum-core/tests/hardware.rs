// SPDX-License-Identifier: GPL-3.0-only

//! End-to-end tests of hardware key slots with the mock factor: the
//! Phase 1b gate. Real keys are tested by hand (docs/hardware-testing.md).

// See tests/vault.rs for why test helpers need this allow.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};

use aurum_core::crypto::Argon2Cost;
use aurum_core::format::{KDF_FLOOR_MEMORY_KIB, KDF_FLOOR_PASSES, SlotKind};
use aurum_core::model::{EntryData, Text};
use aurum_core::{CreateOptions, Error, Fido2Combine, OpenMode, StateFile, Unlock, Vault};
use aurum_hw::{DeviceId, HwError, Interaction, MockFactor, OtpSlot, Pin};

const COST: Argon2Cost = Argon2Cost {
    memory_kib: KDF_FLOOR_MEMORY_KIB,
    passes: KDF_FLOOR_PASSES,
    lanes: 1,
};

struct Ui(&'static [u8]);

impl Interaction for Ui {
    fn pin(&self, _retries: Option<u8>) -> Option<Pin> {
        Some(Pin::new(self.0.to_vec()))
    }
    fn touch(&self) {}
}

const RIGHT_PIN: Ui = Ui(b"1234");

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
    fn vault(&self) -> PathBuf {
        self.path("v.aurum")
    }
}

/// A new vault with one password slot (`master`), holding `secret data`.
fn create(env: &Env, recovery: bool) -> (Vault, Option<String>) {
    let opts = CreateOptions {
        password: b"master",
        key_file: None,
        kdf: COST,
        recovery,
    };
    let (mut v, code) = Vault::create(&env.vault(), &opts).unwrap();
    let code = code.map(|c| {
        let text = c.expose().to_owned();
        v.confirm_recovery(&text).unwrap();
        text
    });
    put(&mut v, b"secret data");
    (v, code)
}

fn hw<'a>(
    factor: &'a MockFactor,
    ui: &'a dyn Interaction,
    password: Option<&'a [u8]>,
    key_file: Option<&'a Path>,
) -> Unlock<'a> {
    Unlock::Hardware {
        factor,
        ui,
        password,
        key_file,
    }
}

fn open(env: &Env, unlock: &Unlock<'_>) -> Result<Vault, Error> {
    Vault::open(&env.vault(), unlock, &env.state(), OpenMode::ReadOnly)
}

fn fido_env() -> (Env, MockFactor, DeviceId, Vault) {
    let env = Env::new();
    let keys = MockFactor::fido2();
    let a = keys.add_device(1);
    let (v, _) = create(&env, false);
    (env, keys, a, v)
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
fn fido2_with_password_unlocks_and_needs_both() {
    let (env, keys, a, mut v) = fido_env();
    let i = v
        .add_fido2_slot(&keys, &RIGHT_PIN, &a, Fido2Combine::Password(b"pw2"))
        .unwrap();
    assert_eq!(i, 1);
    assert_eq!(keys.touches(&a), 2, "enroll and first derive");
    assert!(!v.slots()[1].kind.is_hardware_only());
    v.save(&env.state()).unwrap();
    drop(v);

    let v = open(&env, &hw(&keys, &RIGHT_PIN, Some(b"pw2"), None)).unwrap();
    assert_eq!(get(&v), b"secret data");
    assert_eq!(keys.touches(&a), 3);
    drop(v);

    // Wrong password with the right key: the generic error.
    let e = open(&env, &hw(&keys, &RIGHT_PIN, Some(b"wrong"), None)).unwrap_err();
    assert!(matches!(e, Error::UnlockFailed), "{e:?}");
    // The key alone does not match a password-combined slot.
    let e = open(&env, &hw(&keys, &RIGHT_PIN, None, None)).unwrap_err();
    assert!(matches!(e, Error::UnlockFailed), "{e:?}");
    // The password alone does not open the hardware slot.
    let e = open(
        &env,
        &Unlock::Password {
            password: b"pw2",
            key_file: None,
        },
    )
    .unwrap_err();
    assert!(matches!(e, Error::UnlockFailed), "{e:?}");
    // The master password still works.
    open(
        &env,
        &Unlock::Password {
            password: b"master",
            key_file: None,
        },
    )
    .unwrap();
}

#[test]
fn missing_key_and_pin_problems_are_reported() {
    let (env, keys, a, mut v) = fido_env();
    v.add_fido2_slot(&keys, &RIGHT_PIN, &a, Fido2Combine::Password(b"pw2"))
        .unwrap();
    v.save(&env.state()).unwrap();
    drop(v);

    keys.unplug(&a);
    let e = open(&env, &hw(&keys, &RIGHT_PIN, Some(b"pw2"), None)).unwrap_err();
    assert!(matches!(e, Error::Hardware(HwError::NotFound)), "{e:?}");

    // A different key does not hold the credential: also "not found".
    let b = keys.add_device(2);
    let e = open(&env, &hw(&keys, &RIGHT_PIN, Some(b"pw2"), None)).unwrap_err();
    assert!(matches!(e, Error::Hardware(HwError::NotFound)), "{e:?}");
    keys.unplug(&b);

    keys.plug(&a);
    let e = open(&env, &hw(&keys, &Ui(b"0000"), Some(b"pw2"), None)).unwrap_err();
    assert!(matches!(e, Error::Hardware(HwError::WrongPin)), "{e:?}");
    keys.fail_next(&a, HwError::Timeout);
    let e = open(&env, &hw(&keys, &RIGHT_PIN, Some(b"pw2"), None)).unwrap_err();
    assert!(matches!(e, Error::Hardware(HwError::Timeout)), "{e:?}");
    // Messages are plain and say nothing about the vault's secrets.
    assert_eq!(e.to_string(), "the security key was not touched in time");
}

#[test]
fn fido2_with_password_and_key_file() {
    let (env, keys, a, mut v) = fido_env();
    let kf = env.path("key.bin");
    std::fs::write(&kf, b"key file contents").unwrap();
    v.add_fido2_slot(
        &keys,
        &RIGHT_PIN,
        &a,
        Fido2Combine::PasswordAndKeyFile(b"pw2", &kf),
    )
    .unwrap();
    v.save(&env.state()).unwrap();
    drop(v);
    open(&env, &hw(&keys, &RIGHT_PIN, Some(b"pw2"), Some(&kf))).unwrap();
    let e = open(&env, &hw(&keys, &RIGHT_PIN, Some(b"pw2"), None)).unwrap_err();
    assert!(matches!(e, Error::UnlockFailed), "{e:?}");
}

#[test]
fn hardware_only_slot_is_never_alone() {
    let (env, keys, a, mut v) = fido_env();
    v.add_fido2_slot(&keys, &RIGHT_PIN, &a, Fido2Combine::HardwareOnly)
        .unwrap();
    assert!(v.slots()[1].kind.is_hardware_only());
    // Removing the password slot would leave the hardware-only slot alone.
    assert!(matches!(
        v.remove_slot(0),
        Err(Error::HardwareOnlyNeedsBackup)
    ));
    v.save(&env.state()).unwrap();
    drop(v);

    let v = open(&env, &hw(&keys, &RIGHT_PIN, None, None)).unwrap();
    assert_eq!(get(&v), b"secret data");
    drop(v);
    // The PIN is the second factor: without it nothing opens.
    let e = open(&env, &hw(&keys, &Ui(b"9999"), None, None)).unwrap_err();
    assert!(matches!(e, Error::Hardware(HwError::WrongPin)), "{e:?}");
}

#[test]
fn hardware_only_slot_may_stand_with_a_recovery_slot() {
    let env = Env::new();
    let keys = MockFactor::fido2();
    let a = keys.add_device(1);
    let (mut v, code) = create(&env, true);
    v.add_fido2_slot(&keys, &RIGHT_PIN, &a, Fido2Combine::HardwareOnly)
        .unwrap();
    // Slots: password, recovery, hardware-only. Drop the password.
    v.remove_slot(0).unwrap();
    // Dropping the recovery slot too would leave the key alone.
    assert!(matches!(
        v.remove_slot(0),
        Err(Error::HardwareOnlyNeedsBackup)
    ));
    v.save(&env.state()).unwrap();
    drop(v);
    open(&env, &hw(&keys, &RIGHT_PIN, None, None)).unwrap();
    open(
        &env,
        &Unlock::Recovery {
            code: &code.unwrap(),
        },
    )
    .unwrap();
}

#[test]
fn second_key_must_be_a_different_device() {
    let (env, keys, a, mut v) = fido_env();
    let b = keys.add_device(2);
    v.add_fido2_slot(&keys, &RIGHT_PIN, &a, Fido2Combine::Password(b"pw2"))
        .unwrap();
    let e = v
        .add_fido2_slot(&keys, &RIGHT_PIN, &a, Fido2Combine::Password(b"pw2"))
        .unwrap_err();
    assert!(
        matches!(e, Error::Hardware(HwError::AlreadyEnrolled)),
        "{e:?}"
    );
    assert_eq!(v.slots().len(), 2);
    v.add_fido2_slot(&keys, &RIGHT_PIN, &b, Fido2Combine::Password(b"pw2"))
        .unwrap();
    v.save(&env.state()).unwrap();
    drop(v);

    // Either key alone opens the vault.
    keys.unplug(&a);
    open(&env, &hw(&keys, &RIGHT_PIN, Some(b"pw2"), None)).unwrap();
    keys.plug(&a);
    keys.unplug(&b);
    open(&env, &hw(&keys, &RIGHT_PIN, Some(b"pw2"), None)).unwrap();
}

#[test]
fn yubikey_slot_needs_password_and_key() {
    let env = Env::new();
    let keys = MockFactor::hmac_sha1();
    let a = keys.add_device(1);
    let (mut v, _) = create(&env, false);
    let e = v
        .add_yubikey_slot(&keys, &RIGHT_PIN, &a, OtpSlot::One, b"pw2", None)
        .unwrap_err();
    assert!(matches!(e, Error::Hardware(HwError::Unsupported)), "{e:?}");
    v.add_yubikey_slot(&keys, &RIGHT_PIN, &a, OtpSlot::Two, b"pw2", None)
        .unwrap();
    assert!(matches!(
        v.slots()[1].kind,
        SlotKind::YubiKey {
            otp_slot: OtpSlot::Two,
            ..
        }
    ));
    v.save(&env.state()).unwrap();
    drop(v);

    let v = open(&env, &hw(&keys, &RIGHT_PIN, Some(b"pw2"), None)).unwrap();
    assert_eq!(get(&v), b"secret data");
    drop(v);
    let e = open(&env, &hw(&keys, &RIGHT_PIN, Some(b"nope"), None)).unwrap_err();
    assert!(matches!(e, Error::UnlockFailed), "{e:?}");
    let e = open(&env, &hw(&keys, &RIGHT_PIN, None, None)).unwrap_err();
    assert!(matches!(e, Error::UnlockFailed), "{e:?}");
    keys.unplug(&a);
    let e = open(&env, &hw(&keys, &RIGHT_PIN, Some(b"pw2"), None)).unwrap_err();
    assert!(matches!(e, Error::Hardware(HwError::NotFound)), "{e:?}");
}

#[test]
fn two_yubikeys_each_open_the_vault() {
    let env = Env::new();
    let keys = MockFactor::hmac_sha1();
    let a = keys.add_device(1);
    let b = keys.add_device(2);
    let (mut v, _) = create(&env, false);
    keys.unplug(&b);
    v.add_yubikey_slot(&keys, &RIGHT_PIN, &a, OtpSlot::Two, b"pw2", None)
        .unwrap();
    keys.unplug(&a);
    keys.plug(&b);
    v.add_yubikey_slot(&keys, &RIGHT_PIN, &b, OtpSlot::Two, b"pw2", None)
        .unwrap();
    v.save(&env.state()).unwrap();
    drop(v);
    // Key B answers the first slot wrongly, then the second correctly.
    open(&env, &hw(&keys, &RIGHT_PIN, Some(b"pw2"), None)).unwrap();
    keys.unplug(&b);
    keys.plug(&a);
    open(&env, &hw(&keys, &RIGHT_PIN, Some(b"pw2"), None)).unwrap();
}

#[test]
fn factor_kind_must_match() {
    let env = Env::new();
    let yk = MockFactor::hmac_sha1();
    let a = yk.add_device(1);
    let (mut v, _) = create(&env, false);
    let e = v
        .add_fido2_slot(&yk, &RIGHT_PIN, &a, Fido2Combine::Password(b"x"))
        .unwrap_err();
    assert!(matches!(e, Error::Hardware(HwError::Unsupported)), "{e:?}");
    let fido = MockFactor::fido2();
    let f = fido.add_device(1);
    let e = v
        .add_yubikey_slot(&fido, &RIGHT_PIN, &f, OtpSlot::Two, b"x", None)
        .unwrap_err();
    assert!(matches!(e, Error::Hardware(HwError::Unsupported)), "{e:?}");
    assert_eq!(v.slots().len(), 1);
    v.save(&env.state()).unwrap();
    drop(v);
    // A vault without hardware slots: the generic error, no device access.
    let e = open(&env, &hw(&fido, &RIGHT_PIN, Some(b"master"), None)).unwrap_err();
    assert!(matches!(e, Error::UnlockFailed), "{e:?}");
    assert_eq!(fido.touches(&f), 0);
}

#[test]
fn hardware_unlock_debug_hides_password() {
    let keys = MockFactor::fido2();
    let u = hw(&keys, &RIGHT_PIN, Some(b"hunter2"), None);
    let s = format!("{u:?}");
    assert!(!s.contains("hunter2"), "{s}");
    assert!(s.contains("REDACTED"), "{s}");
}
