// SPDX-License-Identifier: GPL-3.0-only

//! Creating, unlocking, editing and saving a vault.
//!
//! A [`Vault`] holds the decrypted vault key and body in wiped memory for as
//! long as it lives. Dropping it wipes them; there is no separate lock call.

use std::fmt;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aurum_hw::{
    DeriveRequest, DeviceId, EnrollRequest, Enrollment, FactorKind, HardwareFactor, HwError,
    Interaction, MAX_CREDENTIAL_ID_LEN, OtpSlot,
};

use crate::crypto::{self, Argon2Cost, Key32};
use crate::error::{Error, Result};
use crate::format::{
    self, Body, FIDO2_KEK_INFO, HardwareParts, Header, KDF_FLOOR_MEMORY_KIB, KDF_FLOOR_PASSES,
    KDF_START, KdfParams, PasswordParts, Slot, SlotKind, YUBIKEY_KEK_INFO,
};
use crate::fsio::{self, FaultHook, NoFaults, WriteLock};
use crate::model::{self, Model};
use crate::recovery::{self, RecoveryCode};
use crate::secret::SecretBytes;
use crate::state::{RollbackStatus, Seen, StateFile};

/// The factors supplied to unlock a vault.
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
    /// A security key, with the password and key file if the slot also
    /// requires them.
    Hardware {
        /// The device driver to ask.
        factor: &'a dyn HardwareFactor,
        /// PIN and touch prompts.
        ui: &'a dyn Interaction,
        /// The password, if the slot combines one.
        password: Option<&'a [u8]>,
        /// Path to the key file, if the slot combines one.
        key_file: Option<&'a Path>,
    },
}

impl fmt::Debug for Unlock<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Unlock::Password { key_file, .. } => f
                .debug_struct("Password")
                .field("password", &"[REDACTED]")
                .field("key_file", key_file)
                .finish(),
            Unlock::Recovery { .. } => f
                .debug_struct("Recovery")
                .field("code", &"[REDACTED]")
                .finish(),
            Unlock::Hardware {
                factor,
                password,
                key_file,
                ..
            } => f
                .debug_struct("Hardware")
                .field("kind", &factor.kind())
                .field("password", &password.map(|_| "[REDACTED]"))
                .field("key_file", key_file)
                .finish(),
        }
    }
}

/// What a FIDO2 slot combines with the security key's secret.
#[derive(Clone, Copy)]
pub enum Fido2Combine<'a> {
    /// The password too. The recommended default.
    Password(&'a [u8]),
    /// The password and a key file too.
    PasswordAndKeyFile(&'a [u8], &'a Path),
    /// The key alone, protected by its PIN. Lower assurance; allowed only
    /// when the vault keeps another slot (format section 6.7).
    HardwareOnly,
}

impl fmt::Debug for Fido2Combine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Fido2Combine::Password(_) => "Password([REDACTED])",
            Fido2Combine::PasswordAndKeyFile(..) => "PasswordAndKeyFile([REDACTED], ..)",
            Fido2Combine::HardwareOnly => "HardwareOnly",
        })
    }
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

impl fmt::Debug for CreateOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateOptions")
            .field("password", &"[REDACTED]")
            .field("key_file", &self.key_file)
            .field("kdf", &self.kdf)
            .field("recovery", &self.recovery)
            .finish()
    }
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
            model: Model::new(model::now())?,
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

    /// Reads a vault's plaintext header without unlocking it: format
    /// version, Argon2 cost and the kinds of key slot. Nothing in it is
    /// secret, and the payload is not read past the size check.
    pub fn inspect(path: &Path) -> Result<Header> {
        let file = fsio::read_limited(path, format::MAX_FILE_LEN)?;
        Ok(format::parse(&file)?.header)
    }

    /// Where the vault is stored.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Rotates the vault key: a new random vault key and a new Argon2 salt,
    /// with every key slot replaced by one password slot (and, if
    /// `recovery` is set, a new recovery slot whose code must be confirmed
    /// before saving). Hardware slots cannot be rewrapped without each key
    /// and are removed; enroll them again afterwards.
    ///
    /// The payload is re-encrypted under the new key at the next save. The
    /// file kept as `.bak` by that save is still the old version under the
    /// old key, so callers should save twice.
    pub fn rekey(
        &mut self,
        password: &[u8],
        key_file: Option<&Path>,
        recovery: bool,
    ) -> Result<Option<RecoveryCode>> {
        if self.is_read_only() {
            return Err(Error::ReadOnly);
        }
        let vault_key = Key32::random()?;
        let kdf = KdfParams {
            cost: self.header.kdf.cost,
            salt: crypto::random_array::<32>()?,
        };
        let mut slots = vec![password_slot(
            &self.header.vault_id,
            &kdf,
            &vault_key,
            password,
            key_file,
        )?];
        let mut pending = None;
        let mut code = None;
        if recovery {
            let (secret, c) = recovery::generate()?;
            slots.push(recovery_slot(&self.header.vault_id, &vault_key, &secret)?);
            pending = Some(secret);
            code = Some(c);
        }
        self.header.kdf = kdf;
        self.header.slots = slots;
        self.vault_key = vault_key;
        self.pending_recovery = pending;
        Ok(code)
    }

    /// Writes an encrypted copy of the vault, as last saved or edited, to
    /// `dest`: the same key slots, so it unlocks with the same factors, and
    /// the same save counter, so it opens without a rollback warning. The
    /// file is created readable by the owner only. An existing file is
    /// never replaced.
    pub fn backup_to(&self, dest: &Path) -> Result<()> {
        if self.pending_recovery.is_some() {
            return Err(Error::RecoveryUnconfirmed);
        }
        if dest.exists() {
            return Err(Error::Io(std::io::Error::from(
                std::io::ErrorKind::AlreadyExists,
            )));
        }
        let mut header = self.header.clone();
        header.payload_nonce = crypto::random_array::<24>()?;
        let bytes = format::seal(&header, &self.vault_key, &self.body)?;
        fsio::atomic_write(dest, &bytes, false, &mut NoFaults)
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

    /// The vault's groups and entries.
    pub fn model(&self) -> &Model {
        &self.body.model
    }

    /// The vault's groups and entries, for editing. Changes are written by
    /// the next [`Vault::save`].
    pub fn model_mut(&mut self) -> &mut Model {
        &mut self.body.model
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
        if !matches!(
            self.header.slots.get(index).map(|s| &s.kind),
            Some(SlotKind::Password { .. })
        ) {
            return Err(Error::Malformed("not a password slot"));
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

    /// Removes the slot at `index`. Removing the last slot, or leaving a
    /// hardware-only slot as the only one, is refused.
    pub fn remove_slot(&mut self, index: usize) -> Result<()> {
        if index >= self.header.slots.len() {
            return Err(Error::Malformed("no such slot"));
        }
        let remaining: Vec<&Slot> = self
            .header
            .slots
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != index)
            .map(|(_, s)| s)
            .collect();
        check_policy(&remaining)?;
        self.header.slots.remove(index);
        Ok(())
    }

    /// Enrolls a FIDO2 security key and adds a slot for it. Returns the new
    /// slot's index.
    ///
    /// The key is asked twice: once to create the credential and once for
    /// its `hmac-secret` output, so the user touches it twice. A key that
    /// already holds one of this vault's credentials is refused.
    pub fn add_fido2_slot(
        &mut self,
        factor: &dyn HardwareFactor,
        ui: &dyn Interaction,
        device: &DeviceId,
        combine: Fido2Combine<'_>,
    ) -> Result<usize> {
        self.check_slot_room()?;
        if factor.kind() != FactorKind::Fido2HmacSecret {
            return Err(Error::Hardware(HwError::Unsupported));
        }
        let (password, key_file) = match combine {
            Fido2Combine::Password(p) => (Some(p), None),
            Fido2Combine::PasswordAndKeyFile(p, k) => (Some(p), Some(k)),
            Fido2Combine::HardwareOnly => (None, None),
        };
        let parts = HardwareParts {
            password: password.is_some(),
            key_file: key_file.is_some(),
        };
        let existing: Vec<&[u8]> = self
            .header
            .slots
            .iter()
            .filter_map(|s| match &s.kind {
                SlotKind::Fido2 { credential_id, .. } => Some(credential_id.as_slice()),
                _ => None,
            })
            .collect();
        // Check the policy for the result before asking for a touch.
        let probe = SlotKind::Fido2 {
            salt: [0; 32],
            parts,
            credential_id: vec![0],
            hmac_salt: [0; 32],
        };
        check_policy_with(&self.header.slots.iter().collect::<Vec<_>>(), Some(&probe))?;

        let request = EnrollRequest::Fido2 {
            device,
            exclude: &existing,
        };
        let credential_id = match factor.enroll(&request, ui)? {
            Enrollment::Fido2 { credential_id } => credential_id,
            Enrollment::HmacSha1 { .. } => {
                return Err(Error::Hardware(HwError::Protocol("wrong enrollment kind")));
            }
        };
        if credential_id.is_empty() || credential_id.len() > MAX_CREDENTIAL_ID_LEN {
            return Err(Error::Hardware(HwError::Protocol("credential ID length")));
        }
        if existing.contains(&credential_id.as_slice()) {
            return Err(Error::Hardware(HwError::AlreadyEnrolled));
        }
        let hmac_salt = crypto::random_array::<32>()?;
        let output = factor.derive(
            &DeriveRequest::Fido2 {
                credential_id: &credential_id,
                salt: &hmac_salt,
            },
            ui,
        )?;
        let hw = format::fido2_hw_part(output.expose())?;
        drop(output);
        let (pw, kf) = self.soft_parts(password, key_file)?;
        let salt = crypto::random_array::<32>()?;
        let kek = format::hardware_kek(FIDO2_KEK_INFO, &salt, pw.as_ref(), kf.as_ref(), &hw)?;
        let kind = SlotKind::Fido2 {
            salt,
            parts,
            credential_id,
            hmac_salt,
        };
        self.push_slot(Slot::wrap(
            kind,
            &self.header.vault_id,
            &kek,
            &self.vault_key,
        )?)
    }

    /// Adds a slot for a YubiKey HMAC-SHA1 challenge-response slot, always
    /// combined with a password. Returns the new slot's index.
    pub fn add_yubikey_slot(
        &mut self,
        factor: &dyn HardwareFactor,
        ui: &dyn Interaction,
        device: &DeviceId,
        otp_slot: OtpSlot,
        password: &[u8],
        key_file: Option<&Path>,
    ) -> Result<usize> {
        self.check_slot_room()?;
        if factor.kind() != FactorKind::HmacSha1 {
            return Err(Error::Hardware(HwError::Unsupported));
        }
        match factor.enroll(
            &EnrollRequest::HmacSha1 {
                device,
                slot: otp_slot,
            },
            ui,
        )? {
            Enrollment::HmacSha1 { slot } if slot == otp_slot => {}
            _ => return Err(Error::Hardware(HwError::Protocol("wrong enrollment kind"))),
        }
        let challenge = crypto::random_array::<32>()?;
        let response = factor.derive(
            &DeriveRequest::HmacSha1 {
                slot: otp_slot,
                challenge: &challenge,
            },
            ui,
        )?;
        let hw = format::yubikey_hw_part(&challenge, response.expose())?;
        drop(response);
        let (pw, kf) = self.soft_parts(Some(password), key_file)?;
        let salt = crypto::random_array::<32>()?;
        let kek = format::hardware_kek(YUBIKEY_KEK_INFO, &salt, pw.as_ref(), kf.as_ref(), &hw)?;
        let kind = SlotKind::YubiKey {
            salt,
            parts: HardwareParts {
                password: true,
                key_file: key_file.is_some(),
            },
            challenge,
            otp_slot,
        };
        self.push_slot(Slot::wrap(
            kind,
            &self.header.vault_id,
            &kek,
            &self.vault_key,
        )?)
    }

    fn soft_parts(
        &self,
        password: Option<&[u8]>,
        key_file: Option<&Path>,
    ) -> Result<(Option<Key32>, Option<Key32>)> {
        let pw = password
            .map(|p| format::password_part(p, &self.header.kdf))
            .transpose()?;
        let kf = key_file
            .map(|p| format::key_file_part(File::open(p)?))
            .transpose()?;
        Ok((pw, kf))
    }

    fn push_slot(&mut self, slot: Slot) -> Result<usize> {
        check_policy_with(
            &self.header.slots.iter().collect::<Vec<_>>(),
            Some(&slot.kind),
        )?;
        self.header.slots.push(slot);
        Ok(self.header.slots.len().saturating_sub(1))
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

/// Format section 6.7: at least one slot, and a hardware-only slot never
/// alone.
fn check_policy(slots: &[&Slot]) -> Result<()> {
    check_policy_with(slots, None)
}

fn check_policy_with(slots: &[&Slot], added: Option<&SlotKind>) -> Result<()> {
    let kinds: Vec<&SlotKind> = slots.iter().map(|s| &s.kind).chain(added).collect();
    if kinds.is_empty() {
        return Err(Error::LastSlot);
    }
    let has_recovery = kinds.iter().any(|k| matches!(k, SlotKind::Recovery { .. }));
    if kinds.iter().any(|k| k.is_hardware_only()) && kinds.len() < 2 && !has_recovery {
        return Err(Error::HardwareOnlyNeedsBackup);
    }
    Ok(())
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
        Unlock::Hardware {
            factor,
            ui,
            password,
            key_file,
        } => unlock_hardware(header, *factor, *ui, *password, *key_file),
    }
}

/// Asks the security key about every hardware slot of its kind whose parts
/// match the supplied factors. A missing key is reported as such; anything
/// else that fails is `UnlockFailed`.
fn unlock_hardware(
    header: &Header,
    factor: &dyn HardwareFactor,
    ui: &dyn Interaction,
    password: Option<&[u8]>,
    key_file: Option<&Path>,
) -> Result<Key32> {
    let want = HardwareParts {
        password: password.is_some(),
        key_file: key_file.is_some(),
    };
    let kind = factor.kind();
    let candidates: Vec<&Slot> = header
        .slots
        .iter()
        .filter(|s| match &s.kind {
            SlotKind::Fido2 { parts, .. } => kind == FactorKind::Fido2HmacSecret && *parts == want,
            SlotKind::YubiKey { parts, .. } => kind == FactorKind::HmacSha1 && *parts == want,
            SlotKind::Password { .. } | SlotKind::Recovery { .. } => false,
        })
        .collect();
    if candidates.is_empty() {
        return Err(Error::UnlockFailed);
    }
    // The password and key file parts are computed once, after the key
    // has answered, so a missing key costs no Argon2 run.
    let mut soft: Option<(Option<Key32>, Option<Key32>)> = None;
    let mut answered = false;
    for slot in candidates {
        let (request, info) = match &slot.kind {
            SlotKind::Fido2 {
                credential_id,
                hmac_salt,
                ..
            } => (
                DeriveRequest::Fido2 {
                    credential_id,
                    salt: hmac_salt,
                },
                FIDO2_KEK_INFO,
            ),
            SlotKind::YubiKey {
                challenge,
                otp_slot,
                ..
            } => (
                DeriveRequest::HmacSha1 {
                    slot: *otp_slot,
                    challenge,
                },
                YUBIKEY_KEK_INFO,
            ),
            SlotKind::Password { .. } | SlotKind::Recovery { .. } => continue,
        };
        let output = match factor.derive(&request, ui) {
            Ok(o) => o,
            Err(HwError::NotFound) => continue,
            Err(e) => return Err(Error::Hardware(e)),
        };
        answered = true;
        let hw = match &slot.kind {
            SlotKind::YubiKey { challenge, .. } => {
                format::yubikey_hw_part(challenge, output.expose())?
            }
            _ => format::fido2_hw_part(output.expose())?,
        };
        drop(output);
        if soft.is_none() {
            let pw = password
                .map(|p| format::password_part(p, &header.kdf))
                .transpose()?;
            let kf = key_file
                .map(|p| format::key_file_part(File::open(p)?))
                .transpose()?;
            soft = Some((pw, kf));
        }
        let (pw, kf) = soft.as_ref().ok_or(Error::Crypto)?;
        let salt = match &slot.kind {
            SlotKind::Fido2 { salt, .. } | SlotKind::YubiKey { salt, .. } => salt,
            SlotKind::Password { .. } | SlotKind::Recovery { .. } => continue,
        };
        let kek = format::hardware_kek(info, salt, pw.as_ref(), kf.as_ref(), &hw)?;
        if let Ok(k) = slot.unwrap(&header.vault_id, &kek) {
            return Ok(k);
        }
    }
    if answered {
        Err(Error::UnlockFailed)
    } else {
        Err(Error::Hardware(HwError::NotFound))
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

    /// Found by the review (VLT-DEBUG): a derived Debug printed the
    /// password as a byte list.
    #[test]
    fn create_options_debug_hides_the_password() {
        let opts = CreateOptions {
            password: b"hunter2-secret",
            key_file: None,
            kdf: TEST_COST,
            recovery: false,
        };
        let text = format!("{opts:?}");
        let bytes: Vec<String> = b"hunter2-secret".iter().map(u8::to_string).collect();
        assert!(!text.contains("hunter2"), "{text}");
        assert!(!text.replace(' ', "").contains(&bytes.join(",")), "{text}");
        assert!(text.contains("[REDACTED]"), "{text}");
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
        v.model_mut().set_name("old").unwrap();
        v.save(&state).unwrap();

        for step in [
            Step::CreateTemp,
            Step::WriteTemp,
            Step::SyncTemp,
            Step::CopyBackup,
            Step::ReplaceBackup,
            Step::ReplaceVault,
        ] {
            v.model_mut().set_name("new").unwrap();
            assert!(v.save_with(&state, &mut FailAt(step)).is_err());
            let unlock = Unlock::Password {
                password: b"pw",
                key_file: None,
            };
            let reopened = Vault::open(&path, &unlock, &state, OpenMode::ReadOnly).unwrap();
            assert_eq!(
                reopened.model().name().as_str(),
                "old",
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
