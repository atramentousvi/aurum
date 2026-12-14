// SPDX-License-Identifier: GPL-3.0-only

//! Operating-system layer for Aurum: private file creation, durable
//! renames, terminal input, and later memory locking, core-dump control, clipboard access
//! and screen-capture protection.
//!
//! This is the only crate in the workspace that may contain `unsafe` code.
//! Unsafe is denied crate-wide; a module that needs it opts in locally with
//! `#[allow(unsafe_code)]`, and every unsafe block carries a `SAFETY:`
//! comment and performs a single unsafe operation.

#![deny(unsafe_code)]

pub mod clipboard;
pub mod fs;
pub mod hid;
#[cfg(windows)]
pub mod pipe;
pub mod term;
#[cfg(windows)]
pub mod webauthn;
