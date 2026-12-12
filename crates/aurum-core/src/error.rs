// SPDX-License-Identifier: GPL-3.0-only

//! Error type for `aurum-core`.
//!
//! No variant carries secret material. Unlock failure is a single variant
//! that never says which factor was wrong.

use std::fmt;
use std::io;

/// Errors returned by `aurum-core`.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// An I/O operation failed.
    Io(io::Error),
    /// The operating system's random number generator failed.
    Random,
    /// The input is not a valid Aurum file. The reason is a fixed string
    /// and never contains data from the file.
    Malformed(&'static str),
    /// The file uses a format version this build does not implement.
    UnsupportedVersion(u16),
    /// The file sets a critical flag this build does not understand.
    UnknownCriticalFlags(u16),
    /// The input exceeds a size or count limit.
    TooLarge(&'static str),
    /// The requested parameters are below Aurum's security floor.
    BelowFloor(&'static str),
    /// No key slot could be unlocked with the supplied factors.
    UnlockFailed,
    /// Encryption failed. This indicates a bug, not bad input.
    Crypto,
    /// Another process holds the vault's write lock.
    Locked,
    /// The vault was opened read-only, for example after a rollback warning.
    ReadOnly,
    /// A recovery code was mistyped or has the wrong length.
    InvalidRecoveryCode,
    /// The operation would leave the vault without any key slot.
    LastSlot,
    /// The vault unlocked but its contents failed authentication: the file
    /// was modified or damaged.
    IntegrityFailed,
    /// A new recovery code must be confirmed before the vault is saved.
    RecoveryUnconfirmed,
    /// A password is not valid UTF-8.
    InvalidPassword,
    /// A security key reported a problem. These may be shown to the user;
    /// none of them concerns the vault's own secrets.
    Hardware(aurum_hw::HwError),
    /// A hardware-only slot would be the vault's only slot (section 6.7).
    HardwareOnlyNeedsBackup,
    /// Data the user entered (a TOTP link or secret, generator settings)
    /// is not valid. The reason is a fixed string and never contains the
    /// input.
    InvalidInput(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "I/O error: {e}"),
            Error::Random => f.write_str("the system random number generator failed"),
            Error::Malformed(why) => write!(f, "not a valid Aurum file: {why}"),
            Error::UnsupportedVersion(v) => write!(f, "unsupported vault format version {v}"),
            Error::UnknownCriticalFlags(x) => write!(f, "unknown critical flags {x:#06x}"),
            Error::TooLarge(what) => write!(f, "{what} exceeds its size limit"),
            Error::BelowFloor(what) => write!(f, "{what} is below the security floor"),
            Error::UnlockFailed => f.write_str("unlock failed"),
            Error::Crypto => f.write_str("internal encryption error"),
            Error::Locked => f.write_str("the vault is open for writing elsewhere"),
            Error::ReadOnly => f.write_str("the vault is open read-only"),
            Error::InvalidRecoveryCode => f.write_str("the recovery code is not valid"),
            Error::LastSlot => f.write_str("a vault must keep at least one unlock method"),
            Error::IntegrityFailed => f.write_str("the vault contents failed authentication"),
            Error::InvalidPassword => f.write_str("the password is not valid UTF-8"),
            Error::Hardware(e) => write!(f, "{e}"),
            Error::HardwareOnlyNeedsBackup => f.write_str(
                "a hardware-only unlock method needs another unlock method or a recovery code",
            ),
            Error::InvalidInput(why) => write!(f, "invalid input: {why}"),
            Error::RecoveryUnconfirmed => {
                f.write_str("the new recovery code must be confirmed before saving")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            Error::Hardware(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<aurum_hw::HwError> for Error {
    fn from(e: aurum_hw::HwError) -> Self {
        Error::Hardware(e)
    }
}

/// Result alias for `aurum-core`.
pub type Result<T> = std::result::Result<T, Error>;
