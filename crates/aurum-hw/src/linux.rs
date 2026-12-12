// SPDX-License-Identifier: GPL-3.0-only

//! Security keys on Linux through `/dev/hidraw*` (see `aurum_os::hid`).

use std::io;
use std::path::Path;

use aurum_os::hid::{HidDeviceInfo, HidRaw};

use crate::{DeviceId, DeviceInfo, HwError};

fn io_error(e: &io::Error) -> HwError {
    match e.kind() {
        io::ErrorKind::PermissionDenied => HwError::PermissionDenied,
        io::ErrorKind::NotFound => HwError::NotFound,
        _ if e.raw_os_error() == Some(libc_enodev()) => HwError::NotFound,
        _ => HwError::Protocol("security key I/O error"),
    }
}

/// ENODEV: the key was unplugged while open. The value is 19 on every
/// Linux architecture.
const fn libc_enodev() -> i32 {
    19
}

fn infos(list: Vec<HidDeviceInfo>) -> Vec<DeviceInfo> {
    list.into_iter()
        .map(|d| DeviceInfo {
            id: DeviceId::new(d.path.to_string_lossy().into_owned()),
            label: d.name,
        })
        .collect()
}

/// Opens `id` only if `list` (a fresh discovery) returned it.
fn open_listed(id: &DeviceId, list: io::Result<Vec<HidDeviceInfo>>) -> Result<HidRaw, HwError> {
    let path = Path::new(id.as_str());
    let known = list
        .map_err(|e| io_error(&e))?
        .into_iter()
        .any(|d| d.path == path);
    if !known {
        return Err(HwError::NotFound);
    }
    HidRaw::open(path).map_err(|e| io_error(&e))
}

#[cfg(feature = "fido2")]
mod fido {
    use std::time::Instant;

    use aurum_os::hid::{HidRaw, list_fido_devices};

    use super::{infos, io_error, open_listed};
    use crate::ctap::hid::{HidDevice, PACKET};
    use crate::fido2::HidBus;
    use crate::{DeviceId, DeviceInfo, HwError};

    /// The FIDO devices this user can see under `/dev/hidraw*`.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct LinuxHidBus;

    impl HidBus for LinuxHidBus {
        fn devices(&self) -> Result<Vec<DeviceInfo>, HwError> {
            Ok(infos(list_fido_devices().map_err(|e| io_error(&e))?))
        }

        fn open(&self, id: &DeviceId) -> Result<Box<dyn HidDevice>, HwError> {
            Ok(Box::new(Device(open_listed(id, list_fido_devices())?)))
        }
    }

    struct Device(HidRaw);

    impl HidDevice for Device {
        fn write(&mut self, report: &[u8; PACKET]) -> Result<(), HwError> {
            self.0.write_report(report).map_err(|e| io_error(&e))
        }

        fn read(&mut self, deadline: Instant) -> Result<Option<[u8; PACKET]>, HwError> {
            let mut buf = [0u8; PACKET];
            match self.0.read_report(&mut buf, deadline) {
                Ok(Some(n)) if n == PACKET => Ok(Some(buf)),
                Ok(Some(_)) => Err(HwError::Protocol("unexpected HID report size")),
                Ok(None) => Ok(None),
                Err(e) => Err(io_error(&e)),
            }
        }
    }
}

#[cfg(feature = "fido2")]
pub use fido::LinuxHidBus;

#[cfg(feature = "yubikey")]
mod yubikey {
    use aurum_os::hid::{HidRaw, list_yubikey_otp_devices};

    use super::{infos, io_error, open_listed};
    use crate::otp::{FeatureDevice, OtpBus, REPORT};
    use crate::{DeviceId, DeviceInfo, HwError};

    /// The YubiKey OTP interfaces this user can see under `/dev/hidraw*`.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct LinuxOtpBus;

    impl OtpBus for LinuxOtpBus {
        fn devices(&self) -> Result<Vec<DeviceInfo>, HwError> {
            Ok(infos(list_yubikey_otp_devices().map_err(|e| io_error(&e))?))
        }

        fn open(&self, id: &DeviceId) -> Result<Box<dyn FeatureDevice>, HwError> {
            Ok(Box::new(Device(open_listed(
                id,
                list_yubikey_otp_devices(),
            )?)))
        }
    }

    struct Device(HidRaw);

    impl FeatureDevice for Device {
        fn get(&mut self) -> Result<[u8; REPORT], HwError> {
            self.0.get_feature().map_err(|e| io_error(&e))
        }

        fn set(&mut self, report: &[u8; REPORT]) -> Result<(), HwError> {
            self.0.set_feature(report).map_err(|e| io_error(&e))
        }
    }
}

#[cfg(feature = "yubikey")]
pub use yubikey::LinuxOtpBus;
