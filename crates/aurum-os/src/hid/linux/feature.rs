// SPDX-License-Identifier: GPL-3.0-only

//! HID feature reports through the hidraw ioctls `HIDIOCGFEATURE` and
//! `HIDIOCSFEATURE` (Linux `include/uapi/linux/hidraw.h` and
//! `Documentation/hid/hidraw.rst`). The buffer is the report number (0 for
//! devices without numbered reports) followed by the report.

#![allow(unsafe_code)]

use std::io;
use std::os::fd::AsRawFd;

/// The report number byte plus `N` report bytes.
fn ioctl<const B: usize>(file: &std::fs::File, nr: u32, buf: &mut [u8; B]) -> io::Result<usize> {
    let request = libc::_IOWR::<[u8; B]>(u32::from(b'H'), nr);
    // SAFETY: the request encodes `B` as its size, `buf` is valid for
    // reading and writing `B` bytes for the whole call, and the descriptor
    // belongs to an open hidraw file.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), request, buf.as_mut_ptr()) };
    usize::try_from(rc).map_err(|_| io::Error::last_os_error())
}

/// Reads the unnumbered feature report into `report`.
pub(super) fn get<const N: usize, const B: usize>(
    file: &std::fs::File,
    report: &mut [u8; N],
) -> io::Result<()> {
    debug_assert_eq!(B, N + 1);
    let mut buf = [0u8; B];
    let n = ioctl(file, 0x07, &mut buf)?;
    // Unnumbered reports come back after a zero report-number byte
    // (`usbhid_get_raw_report` in the kernel).
    match buf.split_first() {
        Some((0, data)) if n == B && data.len() == N => {
            report.copy_from_slice(data);
            Ok(())
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected feature report",
        )),
    }
}

/// Writes `report` as the unnumbered feature report.
pub(super) fn set<const N: usize, const B: usize>(
    file: &std::fs::File,
    report: &[u8; N],
) -> io::Result<()> {
    debug_assert_eq!(B, N + 1);
    let mut buf = [0u8; B];
    buf.get_mut(1..)
        .filter(|d| d.len() == N)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "report size"))?
        .copy_from_slice(report);
    let n = ioctl(file, 0x06, &mut buf)?;
    if n != B {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short feature report",
        ));
    }
    Ok(())
}
