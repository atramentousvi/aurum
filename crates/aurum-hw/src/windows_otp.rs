// SPDX-License-Identifier: GPL-3.0-only

//! YubiKey OTP interfaces on Windows (see `aurum_os::hid`).

use std::io;
use std::path::Path;

use aurum_os::hid::{HidFeature, list_yubikey_otp_devices};

use crate::otp::{FeatureDevice, OtpBus, REPORT};
use crate::{DeviceId, DeviceInfo, HwError};

/// The YubiKey OTP interfaces Windows reports.
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsOtpBus;

fn io_error(e: &io::Error) -> HwError {
    match e.kind() {
        io::ErrorKind::PermissionDenied => HwError::PermissionDenied,
        io::ErrorKind::NotFound => HwError::NotFound,
        _ => HwError::Protocol("security key I/O error"),
    }
}

impl OtpBus for WindowsOtpBus {
    fn devices(&self) -> Result<Vec<DeviceInfo>, HwError> {
        let list = list_yubikey_otp_devices().map_err(|e| io_error(&e))?;
        Ok(list
            .into_iter()
            .map(|d| DeviceInfo {
                id: DeviceId::new(d.path.to_string_lossy().into_owned()),
                label: d.name,
            })
            .collect())
    }

    fn open(&self, id: &DeviceId) -> Result<Box<dyn FeatureDevice>, HwError> {
        // `HidFeature::open` checks the device again.
        let dev = HidFeature::open(Path::new(id.as_str())).map_err(|e| io_error(&e))?;
        Ok(Box::new(Device(dev)))
    }
}

struct Device(HidFeature);

impl FeatureDevice for Device {
    fn get(&mut self) -> Result<[u8; REPORT], HwError> {
        self.0.get_feature().map_err(|e| io_error(&e))
    }

    fn set(&mut self, report: &[u8; REPORT]) -> Result<(), HwError> {
        self.0.set_feature(report).map_err(|e| io_error(&e))
    }
}
