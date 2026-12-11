// SPDX-License-Identifier: GPL-3.0-only

//! Operating-system layer for Aurum: memory locking, core-dump control,
//! clipboard access and screen-capture protection.
//!
//! This is the only crate in the workspace that may contain `unsafe` code.
//! Unsafe is denied crate-wide; a module that needs it opts in locally with
//! `#[allow(unsafe_code)]`, and every unsafe block carries a `SAFETY:`
//! comment. The crate is empty until a later phase needs it.

#![deny(unsafe_code)]
