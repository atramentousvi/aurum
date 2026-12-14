// SPDX-License-Identifier: GPL-3.0-only

//! Vault format, cryptography and data model for Aurum.
//!
//! This crate has no user interface and no networking. The file format is
//! specified in `docs/format-v1.md`.

#![forbid(unsafe_code)]

pub mod agent;
pub mod breach;
mod cbor;
pub mod crypto;
pub mod error;
pub mod format;
mod fsio;
pub mod generator;
pub mod model;
pub mod recovery;
pub mod secret;
pub mod state;
pub mod strength;
mod test_vector;
pub mod totp;
pub mod vault;

pub use error::{Error, Result};
pub use recovery::RecoveryCode;
pub use secret::SecretBytes;
pub use state::{RollbackStatus, StateFile};
pub use vault::{CreateOptions, Fido2Combine, OpenMode, Unlock, Vault, calibrate};
