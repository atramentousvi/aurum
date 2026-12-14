// SPDX-License-Identifier: GPL-3.0-only

//! What every command shares: the global options, settings, the state
//! file, prompts and unlocking.

use std::cell::{RefCell, RefMut};
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};

use aurum_core::format::SlotKind;
use aurum_core::{OpenMode, RollbackStatus, StateFile, Unlock, Vault};
use aurum_hw::{HardwareFactor, Interaction, Pin};
use aurum_os::term::{self, Input};
use subtle::ConstantTimeEq;

use crate::failure::{Failure, Outcome};
use crate::paths::Dirs;
use crate::settings::Settings;

/// Which security key family to use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    Fido2,
    YubiKey,
}

/// The global options and the environment they resolve to.
pub struct Ctx {
    pub json: bool,
    pub vault: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    pub recovery: bool,
    pub hardware: Option<KeyKind>,
    pub accept_rollback: bool,
    pub settings: Settings,
    pub dirs: Dirs,
    /// In `aurum shell`, the vault unlocked once for every command.
    pub shared: Option<RefCell<Vault>>,
}

/// A vault a command works on: opened for it, or the shell's.
pub enum Held<'a> {
    Owned(Box<Vault>),
    Shared(RefMut<'a, Vault>),
}

impl Deref for Held<'_> {
    type Target = Vault;
    fn deref(&self) -> &Vault {
        match self {
            Self::Owned(v) => v,
            Self::Shared(v) => v,
        }
    }
}

impl DerefMut for Held<'_> {
    fn deref_mut(&mut self) -> &mut Vault {
        match self {
            Self::Owned(v) => v,
            Self::Shared(v) => v,
        }
    }
}

impl Ctx {
    /// The rollback state file, creating its folder if needed.
    pub fn state(&self) -> Outcome<StateFile> {
        aurum_os::fs::create_private_dir_all(&self.dirs.state)
            .map_err(|e| Failure::general(format!("cannot create the state folder: {e}")))?;
        Ok(StateFile::new(self.dirs.state_file()))
    }

    /// The vault to use: `--vault`, then `AURUM_VAULT`, then the settings.
    pub fn vault_path(&self) -> Outcome<PathBuf> {
        self.vault
            .clone()
            .or_else(|| std::env::var_os("AURUM_VAULT").map(PathBuf::from))
            .or_else(|| self.settings.vault.clone())
            .ok_or_else(|| {
                Failure::usage(
                    "no vault given: use --vault PATH, set AURUM_VAULT, or set `vault` in the settings file",
                )
            })
    }

    /// Unlocks the vault at `path`, prompting for what the options name.
    /// With `write`, the write lock is taken. A rollback is refused with
    /// exit code 4 unless `--accept-rollback` was given.
    pub fn open(&self, path: &Path, write: bool) -> Outcome<Vault> {
        existing(path)?;
        let state = self.state()?;
        let mode = if write || self.accept_rollback {
            OpenMode::ReadWrite
        } else {
            OpenMode::ReadOnly
        };
        let name = path.file_name().map_or_else(
            || path.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        let mut vault = if self.recovery {
            let code = term::secret("Recovery code: ")?;
            let code = utf8(&code)?;
            Vault::open(path, &Unlock::Recovery { code }, &state, mode)?
        } else if let Some(kind) = self.hardware {
            let factor = hardware(kind)?;
            let pw = term::secret(&format!(
                "Password for {name} (leave empty for a key-only slot): "
            ))?;
            let unlock = Unlock::Hardware {
                factor: factor.as_ref(),
                ui: &Prompts,
                password: if pw.is_empty() { None } else { Some(&pw) },
                key_file: self.key_file.as_deref(),
            };
            Vault::open(path, &unlock, &state, mode)?
        } else {
            let pw = term::secret(&format!("Password for {name}: "))?;
            let unlock = Unlock::Password {
                password: &pw,
                key_file: self.key_file.as_deref(),
            };
            Vault::open(path, &unlock, &state, mode)?
        };
        match vault.rollback_status() {
            RollbackStatus::Rollback { recorded, found } => {
                if !self.accept_rollback {
                    return Err(Failure::integrity(format!(
                        "possible rollback: this device has seen save {recorded} of this vault, but the file holds save {found}. \
                         If you restored it from a backup on purpose, run again with --accept-rollback"
                    )));
                }
                vault.accept_rollback(&state)?;
                warn("rollback accepted; this device now treats the opened file as current");
            }
            RollbackStatus::Diverged { counter } => {
                if !self.accept_rollback {
                    return Err(Failure::integrity(format!(
                        "possible rollback: the file holds save {counter} of this vault, but not the copy this device saw. \
                         If that is expected, run again with --accept-rollback"
                    )));
                }
                vault.accept_rollback(&state)?;
                warn("rollback accepted; this device now treats the opened file as current");
            }
            RollbackStatus::FirstSeen | RollbackStatus::Current => {}
        }
        if vault.kdf_below_floor() {
            warn("this vault's Argon2 cost is below Aurum's floor; run `aurum rekey` to raise it");
        }
        Ok(vault)
    }

    /// Opens the vault named by the options for reading.
    pub fn open_default(&self, write: bool) -> Outcome<Held<'_>> {
        if let Some(shared) = &self.shared {
            let vault = shared
                .try_borrow_mut()
                .map_err(|_| Failure::general("the vault is busy"))?;
            return Ok(Held::Shared(vault));
        }
        let path = self.vault_path()?;
        Ok(Held::Owned(Box::new(self.open(&path, write)?)))
    }
}

/// Refuses a vault path that names no file, with a clearer message than
/// the operating system's.
pub fn existing(path: &Path) -> Outcome {
    if path.is_file() {
        Ok(())
    } else {
        Err(Failure::general(format!(
            "no vault file at {}",
            path.display()
        )))
    }
}

/// A warning on standard error.
pub fn warn(msg: &str) {
    eprintln!("aurum: warning: {msg}");
}

/// A note on standard error, for progress and hints.
pub fn note(msg: &str) {
    eprintln!("{msg}");
}

pub fn utf8(input: &Input) -> Outcome<&str> {
    std::str::from_utf8(input).map_err(|_| Failure::general("input is not valid UTF-8"))
}

/// Asks for a new secret, twice when typing at a terminal.
pub fn new_secret(what: &str) -> Outcome<Input> {
    let first = term::secret(&format!("New {what}: "))?;
    if first.is_empty() {
        return Err(Failure::general(format!("the {what} must not be empty")));
    }
    utf8(&first)?;
    if term::interactive() {
        let again = term::secret(&format!("Repeat the {what}: "))?;
        if !bool::from(first.as_slice().ct_eq(again.as_slice())) {
            return Err(Failure::general(format!("the two {what}s differ")));
        }
    }
    Ok(first)
}

/// Shows a recovery code once and has the user type it back.
pub fn confirm_recovery(vault: &mut Vault, code: &aurum_core::RecoveryCode) -> Outcome {
    note("");
    note("Your recovery code. Write it down and keep it somewhere safe; it is shown only once:");
    note("");
    eprintln!("    {}", code.expose());
    note("");
    let typed = term::secret("Type the recovery code to confirm: ")?;
    vault.confirm_recovery(utf8(&typed)?)?;
    Ok(())
}

/// PIN and touch prompts for security keys.
pub struct Prompts;

impl Interaction for Prompts {
    fn pin(&self, retries: Option<u8>) -> Option<Pin> {
        let prompt = match retries {
            Some(n) => format!("Security key PIN ({n} tries left): "),
            None => "Security key PIN: ".to_owned(),
        };
        term::secret(&prompt).ok().map(|p| Pin::new(p.to_vec()))
    }

    fn touch(&self) {
        note("Touch your security key.");
    }
}

/// The driver for a family of security keys on this system.
pub fn hardware(kind: KeyKind) -> Outcome<Box<dyn HardwareFactor>> {
    #[cfg(feature = "mock-hardware")]
    if let Some(seed) = std::env::var("AURUM_MOCK_KEY")
        .ok()
        .and_then(|s| s.parse::<u8>().ok())
    {
        let mock = match kind {
            KeyKind::Fido2 => aurum_hw::MockFactor::fido2(),
            KeyKind::YubiKey => aurum_hw::MockFactor::hmac_sha1(),
        };
        let id = mock.add_device(seed);
        // Each run is a new process; recreate what earlier runs enrolled.
        mock.remember_credentials(&id, 4);
        return Ok(Box::new(mock));
    }
    #[cfg(target_os = "linux")]
    {
        Ok(match kind {
            KeyKind::Fido2 => Box::new(aurum_hw::Fido2Factor::new(aurum_hw::LinuxHidBus)),
            KeyKind::YubiKey => Box::new(aurum_hw::YubiKeyFactor::new(aurum_hw::LinuxOtpBus)),
        })
    }
    #[cfg(windows)]
    {
        Ok(match kind {
            KeyKind::Fido2 => Box::new(aurum_hw::WebAuthnFactor::new()),
            KeyKind::YubiKey => Box::new(aurum_hw::YubiKeyFactor::new(aurum_hw::WindowsOtpBus)),
        })
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = kind;
        Err(Failure::general(
            "security keys are not supported on this system yet",
        ))
    }
}

/// A short description of a key slot. Nothing in it is secret.
pub fn describe_slot(kind: &SlotKind) -> String {
    match kind {
        SlotKind::Password { parts, .. } => {
            if parts.key_file {
                "password + key file".to_owned()
            } else {
                "password".to_owned()
            }
        }
        SlotKind::Recovery { .. } => "recovery code".to_owned(),
        SlotKind::Fido2 { parts, .. } => match (parts.password, parts.key_file) {
            (false, _) => "FIDO2 security key only (lower assurance)".to_owned(),
            (true, false) => "FIDO2 security key + password".to_owned(),
            (true, true) => "FIDO2 security key + password + key file".to_owned(),
        },
        SlotKind::YubiKey {
            parts, otp_slot, ..
        } => format!(
            "YubiKey HMAC-SHA1 (slot {}) + password{}",
            otp_slot.number(),
            if parts.key_file { " + key file" } else { "" }
        ),
    }
}

/// The short name used in JSON for a slot kind.
pub fn slot_type(kind: &SlotKind) -> &'static str {
    match kind {
        SlotKind::Password { .. } => "password",
        SlotKind::Recovery { .. } => "recovery",
        SlotKind::Fido2 { .. } => "fido2",
        SlotKind::YubiKey { .. } => "yubikey",
    }
}
