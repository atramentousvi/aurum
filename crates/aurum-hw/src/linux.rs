// SPDX-License-Identifier: GPL-3.0-only

//! FIDO keys on Linux through `/dev/hidraw*` (see `aurum_os::hid`).

use std::io;
use std::path::Path;
use std::time::Instant;

use aurum_os::hid::{HidRaw, list_fido_devices};

use crate::ctap::hid::{HidDevice, PACKET};
use crate::fido2::HidBus;
use crate::{DeviceId, DeviceInfo, HwError};

/// The FIDO devices this user can see under `/dev/hidraw*`.
#[derive(Clone, Copy, Debug, Default)]
pub struct LinuxHidBus;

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

impl HidBus for LinuxHidBus {
    fn devices(&self) -> Result<Vec<DeviceInfo>, HwError> {
        let list = list_fido_devices().map_err(|e| io_error(&e))?;
        Ok(list
            .into_iter()
            .map(|d| DeviceInfo {
                id: DeviceId::new(d.path.to_string_lossy().into_owned()),
                label: d.name,
            })
            .collect())
    }

    fn open(&self, id: &DeviceId) -> Result<Box<dyn HidDevice>, HwError> {
        let path = Path::new(id.as_str());
        // Only hidraw nodes that discovery returned may be opened.
        let known = list_fido_devices()
            .map_err(|e| io_error(&e))?
            .into_iter()
            .any(|d| d.path == path);
        if !known {
            return Err(HwError::NotFound);
        }
        let dev = HidRaw::open(path).map_err(|e| io_error(&e))?;
        Ok(Box::new(Device(dev)))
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
