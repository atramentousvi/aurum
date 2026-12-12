// SPDX-License-Identifier: GPL-3.0-only

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::{
    FIDO_USAGE_CTAPHID, FIDO_USAGE_PAGE, HidDeviceInfo, KEYBOARD_USAGE, KEYBOARD_USAGE_PAGE,
    MAX_REPORT_DESCRIPTOR, YUBICO_VENDOR_ID,
};

mod feature;

const SYS_HIDRAW: &str = "/sys/class/hidraw";
/// How long to sleep between polls of a non-blocking device.
const POLL: Duration = Duration::from_millis(5);

/// Lists hidraw devices whose report descriptor declares the FIDO CTAPHID
/// usage. Devices that cannot be inspected are skipped.
pub fn list_fido_devices() -> io::Result<Vec<HidDeviceInfo>> {
    list(|descriptor, _| super::declares_usage(descriptor, FIDO_USAGE_PAGE, FIDO_USAGE_CTAPHID))
}

/// Lists Yubico keyboard interfaces: the YubiKey OTP interface, which
/// carries challenge-response.
pub fn list_yubikey_otp_devices() -> io::Result<Vec<HidDeviceInfo>> {
    list(|descriptor, uevent| {
        vendor_id(uevent) == Some(YUBICO_VENDOR_ID)
            && super::declares_usage(descriptor, KEYBOARD_USAGE_PAGE, KEYBOARD_USAGE)
    })
}

/// The vendor ID in a uevent's `HID_ID=bus:vendor:product` line.
fn vendor_id(uevent: &[u8]) -> Option<u32> {
    let text = std::str::from_utf8(uevent).ok()?;
    let id = text.lines().find_map(|l| l.strip_prefix("HID_ID="))?;
    let vendor = id.split(':').nth(1)?;
    u32::from_str_radix(vendor, 16).ok()
}

fn list(keep: impl Fn(&[u8], &[u8]) -> bool) -> io::Result<Vec<HidDeviceInfo>> {
    let entries = match fs::read_dir(SYS_HIDRAW) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry?;
        let sys = entry.path();
        let Some(descriptor) =
            read_capped(&sys.join("device/report_descriptor"), MAX_REPORT_DESCRIPTOR)
        else {
            continue;
        };
        let uevent = read_capped(&sys.join("device/uevent"), 4096).unwrap_or_default();
        if !keep(&descriptor, &uevent) {
            continue;
        }
        let name = product_name(&uevent).unwrap_or_else(|| "Security key".to_owned());
        out.push(HidDeviceInfo {
            path: Path::new("/dev").join(entry.file_name()),
            name,
        });
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

/// Reads at most `cap` bytes of a small sysfs file.
fn read_capped(path: &Path, cap: usize) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    File::open(path)
        .ok()?
        .take(u64::try_from(cap).ok()?)
        .read_to_end(&mut buf)
        .ok()?;
    Some(buf)
}

/// The `HID_NAME=` line of a uevent file, limited to printable text.
fn product_name(uevent: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(uevent).ok()?;
    let name = text.lines().find_map(|l| l.strip_prefix("HID_NAME="))?;
    let clean: String = name.chars().filter(|c| !c.is_control()).take(64).collect();
    (!clean.is_empty()).then_some(clean)
}

/// An open hidraw device.
#[derive(Debug)]
pub struct HidRaw {
    file: File,
    path: PathBuf,
}

impl HidRaw {
    /// Opens a hidraw node for reading and writing without blocking.
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)?;
        Ok(Self {
            file,
            path: path.to_path_buf(),
        })
    }

    /// The device path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Writes one output report. Devices without numbered reports take a
    /// leading report ID of zero.
    pub fn write_report(&mut self, report: &[u8]) -> io::Result<()> {
        let mut buf = Vec::with_capacity(report.len() + 1);
        buf.push(0);
        buf.extend_from_slice(report);
        let n = self.file.write(&buf)?;
        if n != buf.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short HID write"));
        }
        Ok(())
    }

    /// Reads the device's unnumbered 8-byte feature report.
    pub fn get_feature(&mut self) -> io::Result<[u8; 8]> {
        let mut report = [0u8; 8];
        feature::get::<8, 9>(&self.file, &mut report)?;
        Ok(report)
    }

    /// Writes the device's unnumbered 8-byte feature report.
    pub fn set_feature(&mut self, report: &[u8; 8]) -> io::Result<()> {
        feature::set::<8, 9>(&self.file, report)
    }

    /// Reads one input report into `buf`, waiting until `deadline`.
    /// Returns `Ok(None)` on timeout.
    pub fn read_report(&mut self, buf: &mut [u8], deadline: Instant) -> io::Result<Option<usize>> {
        loop {
            match self.file.read(buf) {
                Ok(n) => return Ok(Some(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Ok(None);
                    }
                    std::thread::sleep(POLL);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn product_names_are_cleaned() {
        assert_eq!(
            product_name(b"DRIVER=hid-generic\nHID_NAME=Yubico YubiKey OTP+FIDO+CCID\n"),
            Some("Yubico YubiKey OTP+FIDO+CCID".to_owned())
        );
        assert_eq!(product_name(b"HID_NAME=a\x1bb\n"), Some("ab".to_owned()));
        assert_eq!(product_name(b"HID_NAME=\n"), None);
        assert_eq!(product_name(&[0xff]), None);
    }

    #[test]
    fn listing_never_fails_without_devices() {
        // Containers and CI runners have no security keys.
        assert!(list_fido_devices().is_ok());
        assert!(list_yubikey_otp_devices().is_ok());
    }

    #[test]
    fn vendor_ids_are_parsed() {
        assert_eq!(
            vendor_id(b"DRIVER=hid-generic\nHID_ID=0003:00001050:00000407\n"),
            Some(0x1050)
        );
        assert_eq!(vendor_id(b"HID_ID=0003\n"), None);
        assert_eq!(vendor_id(b"HID_ID=0003:zz:1\n"), None);
        assert_eq!(vendor_id(&[0xff]), None);
    }
}
