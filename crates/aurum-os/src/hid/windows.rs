// SPDX-License-Identifier: GPL-3.0-only

//! YubiKey OTP interfaces on Windows: found with the SetupAPI device
//! interface functions and spoken to with `HidD_GetFeature` and
//! `HidD_SetFeature` (Microsoft HID client documentation). Windows keeps
//! keyboards open for itself, so the device is opened for writing only,
//! sharing read and write access; feature reports need no more.

#![allow(unsafe_code)]

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, HDEVINFO, SP_DEVICE_INTERFACE_DATA,
    SP_DEVICE_INTERFACE_DETAIL_DATA_W, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInterfaces,
    SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW,
};
use windows_sys::Win32::Devices::HumanInterfaceDevice::{
    HIDD_ATTRIBUTES, HIDP_CAPS, HIDP_STATUS_SUCCESS, HidD_FreePreparsedData, HidD_GetAttributes,
    HidD_GetFeature, HidD_GetHidGuid, HidD_GetPreparsedData, HidD_SetFeature, HidP_GetCaps,
    PHIDP_PREPARSED_DATA,
};
use windows_sys::Win32::Foundation::{GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
use windows_sys::core::GUID;

use super::{HidDeviceInfo, KEYBOARD_USAGE, KEYBOARD_USAGE_PAGE, YUBICO_VENDOR_ID};

/// The report number byte plus the 8-byte report.
const FEATURE_BUFFER: usize = 9;
/// Longest device path accepted, in UTF-16 units.
const MAX_PATH_UNITS: usize = 4096;
/// Most HID interfaces examined in one listing.
const MAX_INTERFACES: u32 = 1024;

/// Destroys a device information set when dropped.
struct DeviceSet(HDEVINFO);

impl Drop for DeviceSet {
    fn drop(&mut self) {
        // SAFETY: the set came from `SetupDiGetClassDevsW` and is destroyed
        // exactly once, here.
        unsafe { SetupDiDestroyDeviceInfoList(self.0) };
    }
}

/// Paths of every present HID device interface.
fn hid_paths() -> io::Result<Vec<PathBuf>> {
    let mut guid = GUID::from_u128(0);
    // SAFETY: writes one GUID to a valid local.
    unsafe { HidD_GetHidGuid(&raw mut guid) };
    // SAFETY: `guid` is valid for the call; the enumerator and window are
    // optional and null.
    let set = unsafe {
        SetupDiGetClassDevsW(
            &raw const guid,
            std::ptr::null(),
            std::ptr::null_mut(),
            DIGCF_PRESENT | DIGCF_DEVICEINTERFACE,
        )
    };
    if set == INVALID_HANDLE_VALUE as HDEVINFO {
        return Err(io::Error::last_os_error());
    }
    let set = DeviceSet(set);
    let mut paths = Vec::new();
    for index in 0..MAX_INTERFACES {
        let mut data = SP_DEVICE_INTERFACE_DATA {
            cbSize: size_of::<SP_DEVICE_INTERFACE_DATA>() as u32,
            ..Default::default()
        };
        // SAFETY: `set` is a live device information set, `guid` and `data`
        // are valid locals, and `data.cbSize` is set as required.
        let ok = unsafe {
            SetupDiEnumDeviceInterfaces(
                set.0,
                std::ptr::null(),
                &raw const guid,
                index,
                &raw mut data,
            )
        };
        if ok == 0 {
            // ERROR_NO_MORE_ITEMS ends the list; anything else ends it too.
            break;
        }
        if let Some(path) = interface_path(&set, &data) {
            paths.push(path);
        }
    }
    Ok(paths)
}

/// The device path of one interface, or `None` if Windows will not give it.
fn interface_path(set: &DeviceSet, data: &SP_DEVICE_INTERFACE_DATA) -> Option<PathBuf> {
    let mut required = 0u32;
    // SAFETY: a size query: no output buffer, `required` receives the size.
    unsafe {
        SetupDiGetDeviceInterfaceDetailW(
            set.0,
            data,
            std::ptr::null_mut(),
            0,
            &raw mut required,
            std::ptr::null_mut(),
        )
    };
    let bytes = usize::try_from(required).ok()?;
    let fixed = size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>();
    if bytes <= 4 || bytes > 4 + 2 * MAX_PATH_UNITS {
        return None;
    }
    // A u32 buffer gives the structure the alignment it needs. "cbSize"
    // must be the size of the fixed part of the structure.
    let mut words = vec![0u32; bytes.div_ceil(4)];
    if let Some(first) = words.first_mut() {
        *first = u32::try_from(fixed).ok()?;
    }
    let detail = words
        .as_mut_ptr()
        .cast::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>();
    // SAFETY: `detail` points to `required` writable bytes, aligned for the
    // structure, with `cbSize` set; Windows writes at most `required` bytes.
    let ok = unsafe {
        SetupDiGetDeviceInterfaceDetailW(
            set.0,
            data,
            detail,
            required,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return None;
    }
    // The path starts after `cbSize`, in little-endian UTF-16 units.
    let units: Vec<u16> = words
        .iter()
        .skip(1)
        .flat_map(|w| [(*w & 0xffff) as u16, (*w >> 16) as u16])
        .take_while(|&u| u != 0)
        .collect();
    (!units.is_empty()).then(|| PathBuf::from(OsString::from_wide(&units)))
}

/// Opens a HID device for feature reports.
fn open(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(GENERIC_WRITE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(path)
}

fn handle(file: &File) -> HANDLE {
    file.as_raw_handle()
}

/// Whether the open device is a Yubico keyboard interface with an 8-byte
/// feature report.
fn is_yubikey_otp(file: &File) -> bool {
    let mut attributes = HIDD_ATTRIBUTES {
        Size: size_of::<HIDD_ATTRIBUTES>() as u32,
        ..Default::default()
    };
    // SAFETY: the handle is open for the call and `attributes` is a valid
    // local with `Size` set.
    if !unsafe { HidD_GetAttributes(handle(file), &raw mut attributes) } {
        return false;
    }
    if u32::from(attributes.VendorID) != YUBICO_VENDOR_ID {
        return false;
    }
    let mut preparsed: PHIDP_PREPARSED_DATA = 0;
    // SAFETY: the handle is open and `preparsed` receives a pointer that is
    // freed below.
    if !unsafe { HidD_GetPreparsedData(handle(file), &raw mut preparsed) } {
        return false;
    }
    let mut caps = HIDP_CAPS::default();
    // SAFETY: `preparsed` is live until freed below; `caps` is a valid local.
    let status = unsafe { HidP_GetCaps(preparsed, &raw mut caps) };
    // SAFETY: frees the data from `HidD_GetPreparsedData` exactly once.
    unsafe { HidD_FreePreparsedData(preparsed) };
    status == HIDP_STATUS_SUCCESS
        && u32::from(caps.UsagePage) == KEYBOARD_USAGE_PAGE
        && u32::from(caps.Usage) == KEYBOARD_USAGE
        && usize::from(caps.FeatureReportByteLength) == FEATURE_BUFFER
}

/// Lists Yubico keyboard interfaces with the 8-byte feature report: the
/// YubiKey OTP interface, which carries challenge-response.
pub fn list_yubikey_otp_devices() -> io::Result<Vec<HidDeviceInfo>> {
    let mut out = Vec::new();
    for path in hid_paths()? {
        let Ok(file) = open(&path) else {
            continue;
        };
        if is_yubikey_otp(&file) {
            out.push(HidDeviceInfo {
                path,
                name: "YubiKey".to_owned(),
            });
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

/// An open YubiKey OTP interface.
#[derive(Debug)]
pub struct HidFeature {
    file: File,
}

impl HidFeature {
    /// Opens a path that [`list_yubikey_otp_devices`] returned, checking
    /// again that it is a YubiKey OTP interface.
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = open(path)?;
        if !is_yubikey_otp(&file) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "not a YubiKey OTP interface",
            ));
        }
        Ok(Self { file })
    }

    /// Reads the unnumbered 8-byte feature report.
    pub fn get_feature(&mut self) -> io::Result<[u8; 8]> {
        let mut buf = [0u8; FEATURE_BUFFER];
        // SAFETY: the handle is open and `buf` is valid for writing
        // `FEATURE_BUFFER` bytes; its first byte is report number 0.
        let ok = unsafe {
            HidD_GetFeature(
                handle(&self.file),
                buf.as_mut_ptr().cast(),
                FEATURE_BUFFER as u32,
            )
        };
        if !ok {
            return Err(io::Error::last_os_error());
        }
        let [_, a, b, c, d, e, f, g, h] = buf;
        Ok([a, b, c, d, e, f, g, h])
    }

    /// Writes the unnumbered 8-byte feature report.
    pub fn set_feature(&mut self, report: &[u8; 8]) -> io::Result<()> {
        let [a, b, c, d, e, f, g, h] = *report;
        let buf = [0, a, b, c, d, e, f, g, h];
        // SAFETY: the handle is open and `buf` is valid for reading
        // `FEATURE_BUFFER` bytes.
        let ok = unsafe {
            HidD_SetFeature(
                handle(&self.file),
                buf.as_ptr().cast(),
                FEATURE_BUFFER as u32,
            )
        };
        if !ok {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
