// SPDX-License-Identifier: GPL-3.0-only

//! A CTAP 2.1 client for the operations Aurum needs: authenticatorGetInfo,
//! authenticatorClientPIN (PIN token), authenticatorMakeCredential and
//! authenticatorGetAssertion with the `hmac-secret` extension.
//!
//! Section numbers refer to the CTAP 2.1 Proposed Standard of 2021-06-15.

pub(crate) mod cbor;
pub(crate) mod client;
pub mod hid;
pub(crate) mod pin;
#[cfg(test)]
pub(crate) mod sim;
