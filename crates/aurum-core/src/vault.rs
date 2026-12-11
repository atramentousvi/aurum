// SPDX-License-Identifier: GPL-3.0-only

//! Creating, unlocking, editing and saving a vault.
//!
//! A [`Vault`] holds the decrypted vault key and body in wiped memory for as
//! long as it lives. Dropping it wipes them; there is no separate lock call.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::crypto::{self, Argon2Cost, Key32};
use crate::error::{Error, Result};
use crate::format::{
    self, Body, Header, KDF_FLOOR_MEMORY_KIB, KDF_FLOOR_PASSES, KDF_START, KdfParams,
    PasswordParts, Slot, SlotKind,
};
use crate::fsio::{self, FaultHook, NoFaults, WriteLock};
use crate::recovery::{self, RecoveryCode};
use crate::secret::SecretBytes;
use crate::state::{RollbackStatus, Seen, StateFile};

/// The factors supplied to unlock a vault.
#[derive(Debug)]
pub enum Unlock<'a> {
    /// A password, with a key file if the slot requires one.
    Password {
        /// The password bytes. Hold them in wiped memory.
        password: &'a [u8],
        /// Path to the key file, if any.
        key_file: Option<&'a Path>,
    },
    /// A recovery code as typed by the user.
    Recovery {
        /// The code text.
        code: &'a str,
    },
}

/// Whether to take the write lock when opening.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenMode {
    /// Take the advisory write lock; saving is possible.
    ReadWrite,
    /// No lock; saving is refused.
    ReadOnly,
}

/// Settings for a new vault.
#[derive(Debug)]
pub struct CreateOptions<'a> {
    /// The master password.
    pub password: &'a [u8],
    /// A key file to combine with the password.
    pub key_file: Option<&'a Path>,
    /// Argon2 cost, normally from [`calibrate`]. Must meet the floor.
    pub kdf: Argon2Cost,
    /// Whether to add a recovery slot.
    pub recovery: bool,
}

/// An unlocked vault.
#[derive(Debug)]
pub struct Vault {
    path: PathBuf,
    header: Header,
    vault_key: Key32,
    body: Body,
    lock: Option<WriteLock>,
    rollback: RollbackStatus,
    pending_recovery: Option<SecretBytes>,
}

impl Vault {
    /// Prepares a new vault at `path` in memory and takes its write lock.
    /// Nothing is written until [`Vault::save`].
    ///
    /// If `options.recovery` is set, the returned code must be shown to the
    /// user and confirmed with [`Vault::confirm_recovery`] before saving.
    pub fn create(
        path: &Path,
        options: &CreateOptions<'_>,
    ) -> Result<(Self, Option<RecoveryCode>)> {
        let cost = options.kdf;
        if cost.memory_kib < KDF_FLOOR_MEMORY_KIB {
            return Err(Error::BelowFloor("Argon2 memory"));
        }
        if cost.passes < KDF_FLOOR_PASSES {
            return Err(Error::BelowFloor("Argon2 passes"));
        }
        let lock = WriteLock::acquire(path)?;
        if path.exists() {
            return Err(Error::Io(std::io::Error::from(
                std::io::ErrorKind::AlreadyExists,
            )));
        }

        let vault_id = crypto::random_array::<16>()?;
        let kdf = KdfParams {
            cost,
            salt: crypto::random_array::<32>()?,
        };
        let vault_key = Key32::random()?;

        let mut slots = Vec::with_capacity(2);
        slots.push(password_slot(
            &vault_id,
            &kdf,
            &vault_key,
            options.password,
            options.key_file,
        )?);
        let mut pending = None;
        let mut code = None;
        if options.recovery {
            let (secret, c) = recovery::generate()?;
            slots.push(recovery_slot(&vault_id, &vault_key, &secret)?);
            pending = Some(secret);
            code = Some(c);
        }

        let header = Header {
            vault_id,
            kdf,
            slots,
            payload_nonce: crypto::random_array::<24>()?,
        };
        let body = Body {
            save_counter: 0,
            save_id: crypto::random_array::<16>()?,
            data: SecretBytes::new(Vec::new()),
        };
        let vault = Self {
            path: path.to_path_buf(),
            header,
            vault_key,
            body,
            lock: Some(lock),
            rollback: RollbackStatus::FirstSeen,
            pending_recovery: pending,
        };
        Ok((vault, code))
    }

    /// Opens and unlocks the vault at `path`.
    ///
    /// After unlocking, the save counter is compared with `state`. If the
    /// vault is older than one this device has seen, or diverged from it,
    /// the vault opens read-only and [`Vault::rollback_status`] says why;
    /// [`Vault::accept_rollback`] makes it writable again.
    pub fn open(
        path: &Path,
        unlock: &Unlock<'_>,
        state: &StateFile,
        mode: OpenMode,
    ) -> Result<Self> {
        let lock = match mode {
            OpenMode::ReadWrite => Some(WriteLock::acquire(path)?),
            OpenMode::ReadOnly => None,
        };
        let file = fsio::read_limited(path, format::MAX_FILE_LEN)?;
        let parsed = format::parse(&file)?;
        let vault_key = unlock_slots(&parsed.header, unlock)?;
        let body = format::open_payload(&parsed, &vault_key).map_err(|e| match e {
            Error::UnlockFailed => Error::IntegrityFailed,
            other => other,
        })?;
        let header = parsed.header;

        let seen = Seen {
            save_counter: body.save_counter,
            save_id: body.save_id,
        };
        let rollback = state.check(&header.vault_id, seen)?;
        if !rollback.needs_acceptance() {
            state.raise(&header.vault_id, seen)?;
        }
        Ok(Self {
            path: path.to_path_buf(),
            header,
            vault_key,
            body,
            lock,
            rollback,
            pending_recovery: None,
        })
    }

    /// The result of the rollback check made when the vault was opened.
    pub fn rollback_status(&self) -> RollbackStatus {
        self.rollback
    }

    /// Whether saving is refused: no write lock, or an unaccepted rollback.
    pub fn is_read_only(&self) -> bool {
        self.lock.is_none() || self.rollback.needs_acceptance()
    }

    /// Accepts the opened vault as current after a rollback warning, for
    /// example after a deliberate restore from backup. Resets this device's
    /// record to the opened vault and makes it writable.
    pub fn accept_rollback(&mut self, state: &StateFile) -> Result<()> {
        if self.lock.is_none() {
            return Err(Error::ReadOnly);
        }
        let seen = Seen {
            save_counter: self.body.save_counter,
            save_id: self.body.save_id,
        };
        state.reset(&self.header.vault_id, seen)?;
        self.rollback = RollbackStatus::Current;
        Ok(())
    }

    /// Whether the stored Argon2 cost is below the current floor. Callers
    /// should warn the user and suggest raising it.
    pub fn kdf_below_floor(&self) -> bool {
        self.header.kdf.below_floor()
    }

    /// The vault's random identifier.
    pub fn vault_id(&self) -> &[u8; 16] {
        &self.header.vault_id
    }

    /// The key slots, for display.
    pub fn slots(&self) -> &[Slot] {
        &self.header.slots
    }

    /// The save counter of the current contents.
    pub fn save_counter(&self) -> u64 {
        self.body.save_counter
    }

    /// The vault's contents. Placeholder until Phase 1c.
    pub fn data(&self) -> &SecretBytes {
        &self.body.data
    }

    /// Replaces the vault's contents. Placeholder until Phase 1c.
    pub fn set_data(&mut self, data: SecretBytes) {
        self.body.data = data;
    }

    /// Confirms that the user retyped the recovery code correctly.
    pub fn confirm_recovery(&mut self, typed: &str) -> Result<()> {
        let pending = self
            .pending_recovery
            .as_ref()
            .ok_or(Error::InvalidRecoveryCode)?;
        let typed = recovery::parse(typed)?;
        if !crypto::ct_eq(typed.expose(), pending.expose()) {
            return Err(Error::InvalidRecoveryCode);
        }
        self.pending_recovery = None;
        Ok(())
    }

    /// Adds a password slot, with a key file if given.
    pub fn add_password_slot(&mut self, password: &[u8], key_file: Option<&Path>) -> Result<()> {
        self.check_slot_room()?;
        let slot = password_slot(
            &self.header.vault_id,
            &self.header.kdf,
            &self.vault_key,
            password,
            key_file,
        )?;
        self.header.slots.push(slot);
        Ok(())
    }

    /// Adds a recovery slot and returns its code, which must be confirmed
    /// with [`Vault::confirm_recovery`] before the next save.
    pub fn add_recovery_slot(&mut self) -> Result<RecoveryCode> {
        self.check_slot_room()?;
        let (secret, code) = recovery::generate()?;
        let slot = recovery_slot(&self.header.vault_id, &self.vault_key, &secret)?;
        self.header.slots.push(slot);
        self.pending_recovery = Some(secret);
        Ok(code)
    }

    /// Replaces the password slot at `index` with one for a new password.
    pub fn change_password(
        &mut self,
        index: usize,
        password: &[u8],
        key_file: Option<&Path>,
    ) -> Result<()> {
        match self.header.slots.get(index).map(|s| s.kind) {
            Some(SlotKind::Password { .. }) => {}
            _ => return Err(Error::Malformed("not a password slot")),
        }
        let slot = password_slot(
            &self.header.vault_id,
            &self.header.kdf,
            &self.vault_key,
            password,
            key_file,
        )?;
        let entry = self
            .header
            .slots
            .get_mut(index)
            .ok_or(Error::Malformed("no such slot"))?;
        *entry = slot;
        Ok(())
    }

    /// Removes the slot at `index`. Removing the last slot is refused.
    pub fn remove_slot(&mut self, index: usize) -> Result<()> {
        if index >= self.header.slots.len() {
            return Err(Error::Malformed("no such slot"));
        }
        if self.header.slots.len() == 1 {
            return Err(Error::LastSlot);
        }
        self.header.slots.remove(index);
        Ok(())
    }

    fn check_slot_room(&self) -> Result<()> {
        if self.header.slots.len() >= format::MAX_SLOTS {
            return Err(Error::TooLarge("key slots"));
        }
        Ok(())
    }

    /// Encrypts and atomically writes the vault, keeping the previous file
    /// as `.bak`, then records the new save counter in `state`.
    pub fn save(&mut self, state: &StateFile) -> Result<()> {
        self.save_with(state, &mut NoFaults)
    }

    pub(crate) fn save_with(&mut self, state: &StateFile, hook: &mut dyn FaultHook) -> Result<()> {
        if self.is_read_only() {
            return Err(Error::ReadOnly);
        }
        if self.pending_recovery.is_some() {
            return Err(Error::RecoveryUnconfirmed);
        }
        self.body.save_counter = self
            .body
            .save_counter
            .checked_add(1)
            .ok_or(Error::TooLarge("save counter"))?;
        self.body.save_id = crypto::random_array::<16>()?;
        self.header.payload_nonce = crypto::random_array::<24>()?;
        let bytes = format::seal(&self.header, &self.vault_key, &self.body)?;
        fsio::atomic_write(&self.path, &bytes, true, hook)?;
        let seen = Seen {
            save_counter: self.body.save_counter,
            save_id: self.body.save_id,
        };
        state.raise(&self.header.vault_id, seen)
    }
}

fn password_slot(
    vault_id: &[u8; 16],
    kdf: &KdfParams,
    vault_key: &Key32,
    password: &[u8],
    key_file: Option<&Path>,
) -> Result<Slot> {
    let pw = format::password_part(password, kdf)?;
    let kf = key_file
        .map(|p| format::key_file_part(File::open(p)?))
        .transpose()?;
    let salt = crypto::random_array::<32>()?;
    let kek = format::password_kek(&salt, &pw, kf.as_ref())?;
    let kind = SlotKind::Password {
        salt,
        parts: PasswordParts {
            key_file: kf.is_some(),
        },
    };
    Slot::wrap(kind, vault_id, &kek, vault_key)
}

fn recovery_slot(vault_id: &[u8; 16], vault_key: &Key32, secret: &SecretBytes) -> Result<Slot> {
    let salt = crypto::random_array::<32>()?;
    let kek = format::recovery_kek(&salt, secret)?;
    Slot::wrap(SlotKind::Recovery { salt }, vault_id, &kek, vault_key)
}

/// Tries every slot that matches the supplied factors. Any failure,
/// including a mistyped recovery code, is reported as `UnlockFailed`.
fn unlock_slots(header: &Header, unlock: &Unlock<'_>) -> Result<Key32> {
    match unlock {
        Unlock::Password { password, key_file } => {
            let want_kf = key_file.is_some();
            let candidates: Vec<&Slot> = header
                .slots
                .iter()
                .filter(|s| matches!(s.kind, SlotKind::Password { parts, .. } if parts.key_file == want_kf))
                .collect();
            if candidates.is_empty() {
                return Err(Error::UnlockFailed);
            }
            let pw = format::password_part(password, &header.kdf)?;
            let kf = key_file
                .map(|p| format::key_file_part(File::open(p)?))
                .transpose()?;
            for slot in candidates {
                if let SlotKind::Password { salt, .. } = &slot.kind {
                    let kek = format::password_kek(salt, &pw, kf.as_ref())?;
                    if let Ok(k) = slot.unwrap(&header.vault_id, &kek) {
                        return Ok(k);
                    }
                }
            }
            Err(Error::UnlockFailed)
        }
        Unlock::Recovery { code } => {
            let secret = recovery::parse(code).map_err(|_| Error::UnlockFailed)?;
            for slot in &header.slots {
                if let SlotKind::Recovery { salt } = &slot.kind {
                    let kek = format::recovery_kek(salt, &secret)?;
                    if let Ok(k) = slot.unwrap(&header.vault_id, &kek) {
                        return Ok(k);
                    }
                }
            }
            Err(Error::UnlockFailed)
        }
    }
}

/// Chooses an Argon2 cost that takes about `target` on this machine.
///
/// Starts from 256 MiB, 3 passes, 4 lanes. If that memory cannot be
/// allocated, or one run takes more than twice the target, memory is halved
/// down to the 64 MiB floor. Passes are then scaled up towards the target.
/// Fails with `BelowFloor` if even the floor cannot be allocated.
pub fn calibrate(target: Duration) -> Result<Argon2Cost> {
    let salt = [0u8; 32];
    let mut cost = KDF_START;
    loop {
        let start = Instant::now();
        match crypto::argon2id(b"aurum calibration", &salt, cost) {
            Ok(_) => {}
            Err(Error::TooLarge(_)) if cost.memory_kib / 2 >= KDF_FLOOR_MEMORY_KIB => {
                cost.memory_kib /= 2;
                continue;
            }
            Err(Error::TooLarge(_)) => return Err(Error::BelowFloor("available memory")),
            Err(e) => return Err(e),
        }
        let elapsed = start.elapsed();
        if elapsed > target.saturating_mul(2) && cost.memory_kib / 2 >= KDF_FLOOR_MEMORY_KIB {
            cost.memory_kib /= 2;
            continue;
        }
        let per_pass = elapsed.as_secs_f64() / f64::from(cost.passes);
        if per_pass > 0.0 {
            let want = (target.as_secs_f64() / per_pass).floor();
            // Clamp to [floor, 64]; the float is finite and in range here.
            let want = want.clamp(f64::from(KDF_FLOOR_PASSES), 64.0);
            cost.passes = want as u32;
        }
        return Ok(cost);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsio::Step;

    pub(crate) const TEST_COST: Argon2Cost = Argon2Cost {
        memory_kib: KDF_FLOOR_MEMORY_KIB,
        passes: KDF_FLOOR_PASSES,
        lanes: 1,
    };

    struct FailAt(Step);
    impl FaultHook for FailAt {
        fn before(&mut self, step: Step) -> std::io::Result<()> {
            if step == self.0 {
                Err(std::io::Error::other("injected"))
            } else {
                Ok(())
            }
        }
    }

    /// A failure at each step of a save leaves a vault that opens as either
    /// the old or the new version.
    #[test]
    fn crash_during_save_leaves_old_or_new_vault() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.aurum");
        let state = StateFile::new(dir.path().join("state"));
        let opts = CreateOptions {
            password: b"pw",
            key_file: None,
            kdf: TEST_COST,
            recovery: false,
        };
        let (mut v, _) = Vault::create(&path, &opts).unwrap();
        v.set_data(SecretBytes::copy_from(b"old"));
        v.save(&state).unwrap();

        for step in [
            Step::CreateTemp,
            Step::WriteTemp,
            Step::SyncTemp,
            Step::CopyBackup,
            Step::ReplaceBackup,
            Step::ReplaceVault,
        ] {
            v.set_data(SecretBytes::copy_from(b"new"));
            assert!(v.save_with(&state, &mut FailAt(step)).is_err());
            let unlock = Unlock::Password {
                password: b"pw",
                key_file: None,
            };
            let reopened = Vault::open(&path, &unlock, &state, OpenMode::ReadOnly).unwrap();
            assert_eq!(
                reopened.data().expose(),
                b"old",
                "after failure at {step:?}"
            );
        }
    }

    #[test]
    fn create_refuses_cost_below_floor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.aurum");
        for kdf in [
            Argon2Cost {
                memory_kib: KDF_FLOOR_MEMORY_KIB - 1,
                ..TEST_COST
            },
            Argon2Cost {
                passes: KDF_FLOOR_PASSES - 1,
                ..TEST_COST
            },
        ] {
            let opts = CreateOptions {
                password: b"pw",
                key_file: None,
                kdf,
                recovery: false,
            };
            assert!(matches!(
                Vault::create(&path, &opts),
                Err(Error::BelowFloor(_))
            ));
        }
    }

    #[test]
    fn calibrate_meets_floor() {
        let c = calibrate(Duration::from_millis(50)).unwrap();
        assert!(c.memory_kib >= KDF_FLOOR_MEMORY_KIB);
        assert!(c.passes >= KDF_FLOOR_PASSES && c.passes <= 64);
        assert_eq!(c.lanes, 4);
    }
}
