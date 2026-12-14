// SPDX-License-Identifier: GPL-3.0-only

//! Errors and the stable exit codes of the brief: 0 success, 1 general
//! error, 2 usage error, 3 unlock failed, 4 vault integrity error.

use std::fmt;

use aurum_core::Error;

/// Exit code: something went wrong that is not one of the others.
pub const GENERAL: u8 = 1;
/// Exit code: the command line was wrong.
pub const USAGE: u8 = 2;
/// Exit code: the vault did not unlock.
pub const UNLOCK: u8 = 3;
/// Exit code: the vault is damaged, tampered with or rolled back.
pub const INTEGRITY: u8 = 4;

/// A failed command: an exit code and a message that never holds secrets.
#[derive(Debug)]
pub struct Failure {
    pub code: u8,
    pub message: String,
}

impl Failure {
    pub fn general(message: impl Into<String>) -> Self {
        Self {
            code: GENERAL,
            message: message.into(),
        }
    }

    pub fn usage(message: impl Into<String>) -> Self {
        Self {
            code: USAGE,
            message: message.into(),
        }
    }

    pub fn integrity(message: impl Into<String>) -> Self {
        Self {
            code: INTEGRITY,
            message: message.into(),
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

/// `aurum-core` errors carry fixed text only, never secrets or file data.
impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        let code = match e {
            Error::UnlockFailed | Error::InvalidRecoveryCode | Error::InvalidPassword => UNLOCK,
            Error::IntegrityFailed
            | Error::Malformed(_)
            | Error::UnsupportedVersion(_)
            | Error::UnknownCriticalFlags(_) => INTEGRITY,
            _ => GENERAL,
        };
        let message = match &e {
            Error::UnlockFailed => "could not unlock the vault with what was given".to_owned(),
            Error::Locked => "another program has this vault open for writing".to_owned(),
            Error::ReadOnly => "the vault is open read-only".to_owned(),
            _ => e.to_string(),
        };
        Self { code, message }
    }
}

impl From<std::io::Error> for Failure {
    fn from(e: std::io::Error) -> Self {
        match e.kind() {
            std::io::ErrorKind::Interrupted => Self::general("cancelled"),
            std::io::ErrorKind::UnexpectedEof => Self::general("input ended early"),
            _ => Self::general(e.to_string()),
        }
    }
}

pub type Outcome<T = ()> = Result<T, Failure>;
