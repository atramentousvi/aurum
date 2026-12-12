// SPDX-License-Identifier: GPL-3.0-only

//! Hardware unlock factors for Aurum.
//!
//! A [`HardwareFactor`] turns a challenge stored in a vault's key slot into a
//! secret that only a physical security key can produce. Two kinds exist:
//!
//! - [`FactorKind::Fido2HmacSecret`]: a FIDO2 credential with the
//!   `hmac-secret` extension. User verification (the key's PIN) is always
//!   required. The output is 32 bytes.
//! - [`FactorKind::HmacSha1`]: a YubiKey HMAC-SHA1 challenge-response slot.
//!   The output is the key's 20-byte response.
//!
//! This crate knows nothing about the vault format; `aurum-core` decides
//! what to store and how the output enters key derivation.
//!
//! [`MockFactor`] (feature `mock`) is a software stand-in used by every
//! automated test. Real devices are reached only through implementations
//! that sit behind their own features.

#![forbid(unsafe_code)]

use std::fmt;
use std::time::Duration;

use zeroize::Zeroizing;

#[cfg(feature = "fido2")]
pub mod ctap;
#[cfg(feature = "fido2")]
mod fido2;
#[cfg(feature = "fido2")]
pub use fido2::{Fido2Factor, HidBus};
#[cfg(all(any(feature = "fido2", feature = "yubikey"), target_os = "linux"))]
mod linux;
#[cfg(all(feature = "fido2", target_os = "linux"))]
pub use linux::LinuxHidBus;
#[cfg(all(feature = "fido2", windows))]
mod windows;
#[cfg(all(feature = "fido2", windows))]
pub use windows::WebAuthnFactor;
#[cfg(feature = "yubikey")]
mod otp;
#[cfg(all(feature = "yubikey", target_os = "linux"))]
pub use linux::LinuxOtpBus;
#[cfg(all(feature = "yubikey", windows))]
mod windows_otp;
#[cfg(feature = "yubikey")]
pub use otp::{FeatureDevice, OtpBus, YubiKeyFactor};
#[cfg(all(feature = "yubikey", windows))]
pub use windows_otp::WindowsOtpBus;
#[cfg(feature = "mock")]
mod mock;
#[cfg(feature = "mock")]
pub use mock::MockFactor;

/// The fixed FIDO2 relying party ID for every Aurum credential.
///
/// `.invalid` is reserved by RFC 6761 and never resolves, so no website can
/// ever request assertions for this ID.
pub const RP_ID: &str = "aurum.invalid";

/// How long an operation waits for the user to touch the key or enter a PIN.
pub const TIMEOUT: Duration = Duration::from_secs(30);

/// Length of a FIDO2 `hmac-secret` output and of its salt input.
pub const FIDO2_SECRET_LEN: usize = 32;

/// Length of an HMAC-SHA1 response.
pub const HMAC_SHA1_RESPONSE_LEN: usize = 20;

/// Largest credential ID accepted from a key or a vault file. WebAuthn caps
/// credential IDs at 1023 bytes.
pub const MAX_CREDENTIAL_ID_LEN: usize = 1023;

/// Which kind of hardware factor an implementation drives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FactorKind {
    /// FIDO2 `hmac-secret`.
    Fido2HmacSecret,
    /// YubiKey HMAC-SHA1 challenge-response.
    HmacSha1,
}

/// A YubiKey configuration slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OtpSlot {
    /// Slot 1 (short touch). Usually holds Yubico OTP.
    One,
    /// Slot 2 (long touch). The default for challenge-response.
    Two,
}

impl OtpSlot {
    /// The slot number, 1 or 2.
    pub fn number(self) -> u8 {
        match self {
            OtpSlot::One => 1,
            OtpSlot::Two => 2,
        }
    }

    /// The slot with this number, if it exists.
    pub fn from_number(n: u64) -> Option<Self> {
        match n {
            1 => Some(OtpSlot::One),
            2 => Some(OtpSlot::Two),
            _ => None,
        }
    }
}

/// Identifies a connected device for the lifetime of one [`HardwareFactor`]
/// value. It is not stable across reconnects and is never stored in a vault.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DeviceId(String);

impl DeviceId {
    /// Wraps an implementation-chosen identifier.
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// The identifier text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A connected device, as listed by [`HardwareFactor::enumerate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceInfo {
    /// Handle for [`EnrollRequest`].
    pub id: DeviceId,
    /// Human-readable product name, for display only.
    pub label: String,
}

/// A FIDO2 PIN typed by the user. Wiped on drop; never printed.
pub struct Pin(Zeroizing<Vec<u8>>);

impl Pin {
    /// Takes ownership of the PIN bytes (UTF-8, as the user typed them).
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The PIN bytes.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// The secret a key returns. Wiped on drop; never printed; not `Clone`.
pub struct HardwareSecret(Zeroizing<Vec<u8>>);

impl HardwareSecret {
    /// Takes ownership of the output bytes.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The output bytes.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for HardwareSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// How an implementation talks to the user while a key is busy.
///
/// Platforms that show their own PIN and touch dialogs (the Windows WebAuthn
/// API) may never call these.
pub trait Interaction {
    /// Asks for the key's PIN. `retries` is the number of attempts left, if
    /// the key reports it. Returning `None` cancels the operation.
    fn pin(&self, retries: Option<u8>) -> Option<Pin>;

    /// Tells the user that the key is waiting for a touch.
    fn touch(&self);
}

/// What to enroll.
#[derive(Debug)]
pub enum EnrollRequest<'a> {
    /// Create a new non-resident FIDO2 credential with `hmac-secret` for
    /// [`RP_ID`], with user verification required.
    Fido2 {
        /// The device to enroll.
        device: &'a DeviceId,
        /// Credential IDs already in the vault. A key that holds one of them
        /// refuses with [`HwError::AlreadyEnrolled`], so a second slot is
        /// always a different physical key.
        exclude: &'a [&'a [u8]],
    },
    /// Check that a YubiKey answers challenges on `slot`. Programming the
    /// slot is left to the vendor's tools.
    HmacSha1 {
        /// The device to check.
        device: &'a DeviceId,
        /// The configuration slot.
        slot: OtpSlot,
    },
}

/// The result of a successful enrollment, to be stored in the key slot.
#[derive(Debug, PartialEq, Eq)]
pub enum Enrollment {
    /// The new credential's ID.
    Fido2 {
        /// Opaque credential ID, at most [`MAX_CREDENTIAL_ID_LEN`] bytes.
        credential_id: Vec<u8>,
    },
    /// The checked slot.
    HmacSha1 {
        /// The configuration slot.
        slot: OtpSlot,
    },
}

/// The challenge stored in a key slot.
#[derive(Debug)]
pub enum DeriveRequest<'a> {
    /// A FIDO2 assertion with user verification and an `hmac-secret` salt.
    Fido2 {
        /// The credential created at enrollment.
        credential_id: &'a [u8],
        /// The `hmac-secret` salt input.
        salt: &'a [u8; FIDO2_SECRET_LEN],
    },
    /// An HMAC-SHA1 challenge.
    HmacSha1 {
        /// The configuration slot.
        slot: OtpSlot,
        /// The challenge.
        challenge: &'a [u8; 32],
    },
}

/// Hardware errors. These may be shown to the user: none of them says
/// anything about the vault's own secrets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HwError {
    /// No connected key can answer: none is plugged in, or none holds the
    /// requested credential.
    NotFound,
    /// The user did not touch the key or enter the PIN within [`TIMEOUT`].
    Timeout,
    /// The user cancelled.
    Cancelled,
    /// The PIN was wrong.
    WrongPin,
    /// The key has no PIN set. Aurum requires one for FIDO2.
    PinNotSet,
    /// The key locked its PIN after too many wrong attempts.
    PinBlocked,
    /// This key already holds one of the vault's credentials.
    AlreadyEnrolled,
    /// The key or the platform lacks the required feature, or the slot is
    /// not configured for challenge-response.
    Unsupported,
    /// The operating system refused access to the device.
    PermissionDenied,
    /// The device answered with something unexpected.
    Protocol(&'static str),
}

impl fmt::Display for HwError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            HwError::NotFound => "no matching security key is connected",
            HwError::Timeout => "the security key was not touched in time",
            HwError::Cancelled => "the operation was cancelled",
            HwError::WrongPin => "the security key PIN is wrong",
            HwError::PinNotSet => "set a PIN on the security key first",
            HwError::PinBlocked => "the security key PIN is blocked",
            HwError::AlreadyEnrolled => "this security key is already enrolled",
            HwError::Unsupported => "the security key does not support this unlock method",
            HwError::PermissionDenied => "the system denied access to the security key",
            HwError::Protocol(why) => return write!(f, "security key error: {why}"),
        };
        f.write_str(msg)
    }
}

impl std::error::Error for HwError {}

/// A source of hardware secrets.
pub trait HardwareFactor {
    /// Which kind of factor this drives.
    fn kind(&self) -> FactorKind;

    /// Lists connected devices of this kind.
    fn enumerate(&self) -> Result<Vec<DeviceInfo>, HwError>;

    /// Enrolls a device. A request of the other kind fails with
    /// [`HwError::Unsupported`].
    fn enroll(
        &self,
        request: &EnrollRequest<'_>,
        ui: &dyn Interaction,
    ) -> Result<Enrollment, HwError>;

    /// Asks a connected key for its secret. FIDO2 outputs are exactly
    /// [`FIDO2_SECRET_LEN`] bytes and HMAC-SHA1 outputs exactly
    /// [`HMAC_SHA1_RESPONSE_LEN`] bytes; callers reject anything else.
    fn derive(
        &self,
        request: &DeriveRequest<'_>,
        ui: &dyn Interaction,
    ) -> Result<HardwareSecret, HwError>;
}

/// An [`Interaction`] that never supplies a PIN and ignores touch prompts.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoInteraction;

impl Interaction for NoInteraction {
    fn pin(&self, _retries: Option<u8>) -> Option<Pin> {
        None
    }
    fn touch(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_redacted_in_debug() {
        let s = HardwareSecret::new(vec![0x41; 32]);
        assert_eq!(format!("{s:?}"), "[REDACTED]");
        let p = Pin::new(b"1234".to_vec());
        assert_eq!(format!("{p:?}"), "[REDACTED]");
    }

    #[test]
    fn otp_slot_numbers_round_trip() {
        for s in [OtpSlot::One, OtpSlot::Two] {
            assert_eq!(OtpSlot::from_number(u64::from(s.number())), Some(s));
        }
        assert_eq!(OtpSlot::from_number(0), None);
        assert_eq!(OtpSlot::from_number(3), None);
    }
}
