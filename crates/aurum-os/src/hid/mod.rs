// SPDX-License-Identifier: GPL-3.0-only

//! Raw HID access for security keys.
//!
//! On Linux, devices are `/dev/hidraw*` nodes found through
//! `/sys/class/hidraw`. A device is a FIDO authenticator if its HID report
//! descriptor declares usage page 0xF1D0, usage 0x01 (CTAP 2.1 section
//! 11.2.8.2). Reports are exchanged with plain reads and writes. The YubiKey
//! OTP interface is a Yubico keyboard interface; it speaks through feature
//! reports, which need the hidraw ioctls in `linux/feature.rs`.
//!
//! On Windows only the YubiKey OTP interface is reached here
//! (`windows.rs`), through SetupAPI and the HID client functions; FIDO2
//! goes through `crate::webauthn`. Those two files and `linux/feature.rs`
//! are the parts of this module that use `unsafe`.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::{HidRaw, list_fido_devices, list_yubikey_otp_devices};
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{HidFeature, list_yubikey_otp_devices};

/// FIDO Alliance HID usage page (CTAP 2.1 section 11.2.8.2).
pub const FIDO_USAGE_PAGE: u32 = 0xF1D0;
/// CTAPHID usage within the FIDO usage page.
pub const FIDO_USAGE_CTAPHID: u32 = 0x01;

/// Yubico's USB vendor ID.
pub const YUBICO_VENDOR_ID: u32 = 0x1050;
/// Generic Desktop usage page (HID Usage Tables).
pub const KEYBOARD_USAGE_PAGE: u32 = 0x01;
/// Keyboard usage: the YubiKey OTP interface presents itself as one.
pub const KEYBOARD_USAGE: u32 = 0x06;

/// Largest report descriptor read; the HID specification allows 4096 bytes.
pub const MAX_REPORT_DESCRIPTOR: usize = 4096;

/// A HID device found on the system.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HidDeviceInfo {
    /// Path to open, for example `/dev/hidraw3`.
    pub path: std::path::PathBuf,
    /// Product name as the kernel reports it, for display only.
    pub name: String,
}

/// Whether a HID report descriptor declares the given top-level usage.
///
/// The descriptor comes from the device and is treated as hostile: items
/// are walked with bounds checks and anything malformed ends the walk with
/// `false`. Only short items carry usages; long items are skipped.
pub fn declares_usage(descriptor: &[u8], page: u32, usage: u32) -> bool {
    let mut current_page = 0u32;
    let mut rest = descriptor;
    while let Some((&prefix, tail)) = rest.split_first() {
        if prefix == 0xFE {
            // Long item: size byte, tag byte, data.
            let Some((&size, tail)) = tail.split_first() else {
                return false;
            };
            let Some(tail) = tail.get(1 + usize::from(size)..) else {
                return false;
            };
            rest = tail;
            continue;
        }
        let size = match prefix & 0x03 {
            3 => 4,
            n => usize::from(n),
        };
        let Some((data, tail)) = tail.split_at_checked(size) else {
            return false;
        };
        let value = data
            .iter()
            .rev()
            .fold(0u32, |acc, &b| (acc << 8) | u32::from(b));
        match prefix & 0xFC {
            // Global item: Usage Page.
            0x04 => current_page = value,
            // Local item: Usage. A 4-byte usage carries its own page.
            0x08 => {
                let (p, u) = if size == 4 {
                    (value >> 16, value & 0xFFFF)
                } else {
                    (current_page, value)
                };
                if p == page && u == usage {
                    return true;
                }
            }
            // Main item: Collection. Only the first top-level usage counts.
            0xA0 => return false,
            _ => {}
        }
        rest = tail;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The descriptor shape given in CTAP 2.1 section 11.2.8.2.
    const FIDO: &[u8] = &[
        0x06, 0xD0, 0xF1, // Usage Page (0xF1D0)
        0x09, 0x01, // Usage (CTAPHID)
        0xA1, 0x01, // Collection (Application)
        0x09, 0x20, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x40, 0x81, 0x02, 0x09, 0x21,
        0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91, 0x02,
        0xC0, // End Collection
    ];

    /// A boot keyboard: Generic Desktop page, usage Keyboard.
    const KEYBOARD: &[u8] = &[0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0xC0];

    #[test]
    fn recognises_fido_devices() {
        assert!(declares_usage(FIDO, FIDO_USAGE_PAGE, FIDO_USAGE_CTAPHID));
        assert!(!declares_usage(
            KEYBOARD,
            FIDO_USAGE_PAGE,
            FIDO_USAGE_CTAPHID
        ));
        assert!(declares_usage(KEYBOARD, 0x01, 0x06));
        // Extended usage with the page in the upper half.
        assert!(declares_usage(
            &[0x0B, 0x01, 0x00, 0xD0, 0xF1, 0xA1, 0x01],
            FIDO_USAGE_PAGE,
            FIDO_USAGE_CTAPHID
        ));
        // A long item before the usage is skipped.
        let mut long = vec![0xFE, 0x02, 0x10, 0xAA, 0xBB];
        long.extend_from_slice(FIDO);
        assert!(declares_usage(&long, FIDO_USAGE_PAGE, FIDO_USAGE_CTAPHID));
    }

    #[test]
    fn malformed_descriptors_are_not_fido() {
        for bad in [
            &[][..],
            &[0x06, 0xD0],
            &[0x06, 0xD0, 0xF1, 0x09],
            &[0xFE, 0x10, 0x00],
            &[0xFE],
            // The FIDO usage only inside a collection does not count.
            &[0x05, 0x01, 0xA1, 0x01, 0x06, 0xD0, 0xF1, 0x09, 0x01],
        ] {
            assert!(
                !declares_usage(bad, FIDO_USAGE_PAGE, FIDO_USAGE_CTAPHID),
                "{bad:?}"
            );
        }
    }
}
