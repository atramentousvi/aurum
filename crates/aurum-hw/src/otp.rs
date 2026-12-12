// SPDX-License-Identifier: GPL-3.0-only

//! YubiKey HMAC-SHA1 challenge-response over the OTP interface's 8-byte HID
//! feature reports, and the [`HardwareFactor`] built on it.
//!
//! Yubico publishes no prose specification of this protocol. With the
//! owner's approval (ADR 0018) the facts below were learned by reading
//! Yubico's BSD-licensed `yubikey-personalization` (`ykcore/ykcore.c`,
//! `ykcore/ykdef.h`) and `yubico-c` (`ykcrc.c`). This is an independent
//! implementation; no code was copied.
//!
//! - A feature report is 7 data bytes and a status byte.
//! - A command is a 70-byte frame: a 64-byte payload, the command byte, the
//!   payload's CRC (little-endian) and 3 zero bytes. It is sent as ten
//!   7-byte parts, each tagged with `0x80 | sequence`; all-zero parts other
//!   than the first and last may be skipped. Before each part the host waits
//!   for the key to clear `0x80` in the status byte.
//! - The answer is read part by part while the status byte has `0x40`
//!   (pending) set, until its low five bits return to 0. `0x20` means the
//!   key is waiting for a touch. The 20-byte HMAC is followed by a CRC whose
//!   residue over all 22 bytes is `0xF0B8`.
//! - Writing a report whose status byte is `0x8F` ends the read mode.
//! - Commands `0x30` and `0x38` send an HMAC-SHA1 challenge to slots 1 and 2.
//!   The payload is the challenge followed by zero bytes, as Yubico's own
//!   `ykchalresp` sends it, so its output can be checked with that tool.

use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::{
    DeriveRequest, DeviceId, DeviceInfo, EnrollRequest, Enrollment, FactorKind,
    HMAC_SHA1_RESPONSE_LEN, HardwareFactor, HardwareSecret, HwError, Interaction, OtpSlot, TIMEOUT,
};

#[cfg(test)]
pub(crate) mod sim;

/// Bytes in one feature report.
pub const REPORT: usize = 8;
/// Data bytes in one feature report.
const PART: usize = REPORT - 1;
/// The command frame's payload.
const PAYLOAD: usize = 64;
/// Payload, command byte, CRC and filler.
const FRAME: usize = PAYLOAD + 1 + 2 + 3;

const WRITE_FLAG: u8 = 0x80;
const PENDING_FLAG: u8 = 0x40;
const TOUCH_WAIT_FLAG: u8 = 0x20;
const SEQUENCE_MASK: u8 = 0x1f;
const RESET_READ: u8 = 0x8f;

const CMD_HMAC_SLOT1: u8 = 0x30;
const CMD_HMAC_SLOT2: u8 = 0x38;

/// Status bits in the "touch level" word, firmware 2.1 and later.
const CONFIG1_VALID: u16 = 0x01;
const CONFIG2_VALID: u16 = 0x02;

/// CRC residue of data followed by its complemented CRC.
const CRC_RESIDUE: u16 = 0xf0b8;

/// How long the key may take to accept one written part.
const WRITE_WAIT: Duration = Duration::from_millis(1150);
/// How long the key may take to start answering, unless it asks for a
/// touch. A slot not set up for challenge-response never answers.
const ANSWER_WAIT: Duration = Duration::from_millis(1000);
/// Poll interval while waiting for the key.
const POLL: Duration = Duration::from_millis(10);

/// One YubiKey OTP interface: get and set its single feature report.
pub trait FeatureDevice {
    /// Reads the feature report.
    fn get(&mut self) -> Result<[u8; REPORT], HwError>;
    /// Writes the feature report.
    fn set(&mut self, report: &[u8; REPORT]) -> Result<(), HwError>;
}

impl<T: FeatureDevice + ?Sized> FeatureDevice for Box<T> {
    fn get(&mut self) -> Result<[u8; REPORT], HwError> {
        (**self).get()
    }
    fn set(&mut self, report: &[u8; REPORT]) -> Result<(), HwError> {
        (**self).set(report)
    }
}

/// Where YubiKey OTP interfaces come from.
pub trait OtpBus {
    /// Lists connected YubiKey OTP interfaces.
    fn devices(&self) -> Result<Vec<DeviceInfo>, HwError>;
    /// Opens one.
    fn open(&self, id: &DeviceId) -> Result<Box<dyn FeatureDevice>, HwError>;
}

/// CRC-16 as the YubiKey computes it: reflected polynomial 0x8408, initial
/// value 0xFFFF, no final complement (the catalogued "CRC-16/MCRF4XX").
pub(crate) fn crc16(data: &[u8]) -> u16 {
    let mut crc = 0xffffu16;
    for &byte in data {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            let low = crc & 1;
            crc >>= 1;
            if low != 0 {
                crc ^= 0x8408;
            }
        }
    }
    crc
}

/// Firmware status, from the first feature report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Status {
    pub(crate) version: (u8, u8, u8),
    pub(crate) touch_level: u16,
}

impl Status {
    fn parse(report: &[u8; REPORT]) -> Self {
        let [_, major, minor, build, _seq, lo, hi, _] = *report;
        Self {
            version: (major, minor, build),
            touch_level: u16::from_le_bytes([lo, hi]),
        }
    }

    /// Whether the status reports `slot` as configured. Firmware before 2.1
    /// does not report this, and is treated as "maybe".
    pub(crate) fn may_have(&self, slot: OtpSlot) -> bool {
        if self.version < (2, 1, 0) {
            return true;
        }
        let bit = match slot {
            OtpSlot::One => CONFIG1_VALID,
            OtpSlot::Two => CONFIG2_VALID,
        };
        self.touch_level & bit != 0
    }
}

pub(crate) fn status<D: FeatureDevice + ?Sized>(dev: &mut D) -> Result<Status, HwError> {
    Ok(Status::parse(&dev.get()?))
}

fn status_byte(report: &[u8; REPORT]) -> u8 {
    report[PART]
}

/// The data bytes of a report.
fn data(report: &[u8; REPORT]) -> [u8; PART] {
    let [a, b, c, d, e, f, g, _] = *report;
    [a, b, c, d, e, f, g]
}

/// The ten reports that carry `payload` for `command`, all-zero middle
/// parts left out.
fn frame_reports(command: u8, payload: &[u8; PAYLOAD]) -> Zeroizing<Vec<[u8; REPORT]>> {
    let mut frame = Zeroizing::new(Vec::with_capacity(FRAME));
    frame.extend_from_slice(payload);
    frame.push(command);
    frame.extend_from_slice(&crc16(payload).to_le_bytes());
    frame.extend_from_slice(&[0; FRAME - PAYLOAD - 3]);
    let (parts, _) = frame.as_chunks::<PART>();
    let last = parts.len() - 1;
    let mut out = Zeroizing::new(Vec::with_capacity(parts.len()));
    for (seq, part) in parts.iter().enumerate() {
        if seq != 0 && seq != last && part.iter().all(|&b| b == 0) {
            continue;
        }
        let mut report = [0u8; REPORT];
        report[..PART].copy_from_slice(part);
        // `seq` is below 10.
        report[PART] = WRITE_FLAG | seq as u8;
        out.push(report);
    }
    out
}

fn reset_read<D: FeatureDevice + ?Sized>(dev: &mut D) {
    let mut report = [0u8; REPORT];
    report[PART] = RESET_READ;
    // Best effort: the key also leaves read mode on its own.
    let _ = dev.set(&report);
}

fn sleep_until(deadline: Instant) {
    let now = Instant::now();
    if now < deadline {
        std::thread::sleep(POLL.min(deadline - now));
    }
}

fn write_frame<D: FeatureDevice + ?Sized>(
    dev: &mut D,
    command: u8,
    payload: &[u8; PAYLOAD],
) -> Result<(), HwError> {
    for report in frame_reports(command, payload).iter() {
        let deadline = Instant::now() + WRITE_WAIT;
        while status_byte(&dev.get()?) & WRITE_FLAG != 0 {
            if Instant::now() >= deadline {
                return Err(HwError::Timeout);
            }
            sleep_until(deadline);
        }
        dev.set(report)?;
    }
    Ok(())
}

/// Reads the answer to an HMAC-SHA1 challenge, calling `ui.touch()` once if
/// the key waits for its button.
fn read_answer<D: FeatureDevice + ?Sized>(
    dev: &mut D,
    ui: &dyn Interaction,
    deadline: Instant,
) -> Result<Zeroizing<[u8; HMAC_SHA1_RESPONSE_LEN]>, HwError> {
    // At most four parts are accepted.
    let mut buf = Zeroizing::new(Vec::with_capacity(4 * PART));
    let mut wait_until = Instant::now() + ANSWER_WAIT;
    let mut touching = false;
    let first = loop {
        let report = dev.get()?;
        let status = status_byte(&report);
        if status & PENDING_FLAG != 0 {
            break report;
        }
        if status & TOUCH_WAIT_FLAG != 0 {
            if !touching {
                touching = true;
                wait_until = deadline;
                ui.touch();
            }
        } else if touching {
            // The key gave up waiting for the button.
            return Err(HwError::Timeout);
        }
        if Instant::now() >= wait_until {
            return Err(if touching {
                HwError::Timeout
            } else {
                // No answer at all: the slot does not do challenge-response.
                HwError::Unsupported
            });
        }
        sleep_until(wait_until);
    };
    buf.extend_from_slice(&data(&first));
    loop {
        let report = dev.get()?;
        let status = status_byte(&report);
        if status & PENDING_FLAG == 0 {
            return Err(HwError::Protocol("answer interrupted"));
        }
        if status & SEQUENCE_MASK == 0 {
            break;
        }
        if buf.len() >= 4 * PART {
            return Err(HwError::Protocol("answer too long"));
        }
        buf.extend_from_slice(&data(&report));
    }
    let checked = HMAC_SHA1_RESPONSE_LEN + 2;
    // 22 bytes arrive in four parts.
    if buf.len() != checked.div_ceil(PART) * PART {
        return Err(HwError::Protocol("answer length"));
    }
    let with_crc = buf
        .get(..checked)
        .ok_or(HwError::Protocol("answer length"))?;
    if crc16(with_crc) != CRC_RESIDUE {
        return Err(HwError::Protocol("answer checksum"));
    }
    let (hmac, _) = with_crc
        .split_first_chunk::<HMAC_SHA1_RESPONSE_LEN>()
        .ok_or(HwError::Protocol("answer length"))?;
    Ok(Zeroizing::new(*hmac))
}

/// Sends `challenge` to `slot` and returns the 20-byte HMAC-SHA1.
pub(crate) fn hmac_sha1<D: FeatureDevice + ?Sized>(
    dev: &mut D,
    slot: OtpSlot,
    challenge: &[u8],
    ui: &dyn Interaction,
) -> Result<Zeroizing<[u8; HMAC_SHA1_RESPONSE_LEN]>, HwError> {
    hmac_sha1_until(dev, slot, challenge, ui, Instant::now() + TIMEOUT)
}

fn hmac_sha1_until<D: FeatureDevice + ?Sized>(
    dev: &mut D,
    slot: OtpSlot,
    challenge: &[u8],
    ui: &dyn Interaction,
    deadline: Instant,
) -> Result<Zeroizing<[u8; HMAC_SHA1_RESPONSE_LEN]>, HwError> {
    let mut payload = Zeroizing::new([0u8; PAYLOAD]);
    payload
        .get_mut(..challenge.len())
        .ok_or(HwError::Protocol("challenge too long"))?
        .copy_from_slice(challenge);
    let command = match slot {
        OtpSlot::One => CMD_HMAC_SLOT1,
        OtpSlot::Two => CMD_HMAC_SLOT2,
    };
    let result = write_frame(dev, command, &payload).and_then(|()| read_answer(dev, ui, deadline));
    reset_read(dev);
    result
}

/// YubiKey HMAC-SHA1 challenge-response over an [`OtpBus`].
#[derive(Debug)]
pub struct YubiKeyFactor<B: OtpBus> {
    bus: B,
}

impl<B: OtpBus> YubiKeyFactor<B> {
    /// A factor that finds YubiKeys on `bus`.
    pub fn new(bus: B) -> Self {
        Self { bus }
    }
}

impl<B: OtpBus> HardwareFactor for YubiKeyFactor<B> {
    fn kind(&self) -> FactorKind {
        FactorKind::HmacSha1
    }

    fn enumerate(&self) -> Result<Vec<DeviceInfo>, HwError> {
        self.bus.devices()
    }

    fn enroll(
        &self,
        request: &EnrollRequest<'_>,
        ui: &dyn Interaction,
    ) -> Result<Enrollment, HwError> {
        let EnrollRequest::HmacSha1 { device, slot } = request else {
            return Err(HwError::Unsupported);
        };
        let mut dev = self.bus.open(device)?;
        if !status(&mut dev)?.may_have(*slot) {
            return Err(HwError::Unsupported);
        }
        // A trial challenge proves the slot answers; its output is dropped.
        let mut trial = [0u8; 32];
        getrandom::fill(&mut trial).map_err(|_| HwError::Protocol("random"))?;
        hmac_sha1(&mut dev, *slot, &trial, ui)?;
        Ok(Enrollment::HmacSha1 { slot: *slot })
    }

    fn derive(
        &self,
        request: &DeriveRequest<'_>,
        ui: &dyn Interaction,
    ) -> Result<HardwareSecret, HwError> {
        let DeriveRequest::HmacSha1 { slot, challenge } = request else {
            return Err(HwError::Unsupported);
        };
        // A YubiKey cannot say whether it is the enrolled one: the first key
        // with the slot configured answers, and a wrong key fails to unlock.
        for info in self.bus.devices()? {
            let Ok(mut dev) = self.bus.open(&info.id) else {
                continue;
            };
            if !status(&mut dev)?.may_have(*slot) {
                continue;
            }
            let out = hmac_sha1(&mut dev, *slot, &challenge[..], ui)?;
            return Ok(HardwareSecret::new(out.to_vec()));
        }
        Err(HwError::NotFound)
    }
}

#[cfg(test)]
mod tests {
    use super::sim::SimYubiKey;
    use super::*;
    use crate::NoInteraction;

    #[test]
    fn crc16_matches_the_catalogue_check_value() {
        // CRC-16/MCRF4XX check value over "123456789".
        assert_eq!(crc16(b"123456789"), 0x6f91);
        let data = [7u8; 20];
        let mut with_crc = data.to_vec();
        with_crc.extend_from_slice(&(!crc16(&data)).to_le_bytes());
        assert_eq!(crc16(&with_crc), CRC_RESIDUE);
    }

    #[test]
    fn frames_skip_zero_middle_parts() {
        let mut payload = [0u8; PAYLOAD];
        payload[..3].copy_from_slice(&[1, 2, 3]);
        let reports = frame_reports(CMD_HMAC_SLOT2, &payload);
        let seqs: Vec<u8> = reports.iter().map(|r| r[PART] & SEQUENCE_MASK).collect();
        // Part 9 holds the command and CRC.
        assert_eq!(seqs, vec![0, 9]);
        assert!(reports.iter().all(|r| r[PART] & WRITE_FLAG != 0));
        assert_eq!(reports[0][..3], [1, 2, 3]);
        // Frame byte 64 is the command: part 9, offset 1.
        assert_eq!(reports[1][1], CMD_HMAC_SLOT2);
    }

    #[test]
    fn challenge_response_round_trip() {
        let mut key = SimYubiKey::new((5, 4, 3), OtpSlot::Two);
        let out = hmac_sha1(&mut key, OtpSlot::Two, &[9; 32], &NoInteraction).unwrap();
        let mut want = [0u8; PAYLOAD];
        want[..32].copy_from_slice(&[9; 32]);
        assert_eq!(key.last_payload(), Some(want));
        assert_eq!(*out, SimYubiKey::answer(&want));
        assert!(key.idle(), "read mode was ended");
    }

    #[test]
    fn unconfigured_slot_and_touch_timeout() {
        let mut key = SimYubiKey::new((5, 4, 3), OtpSlot::Two);
        assert!(!status(&mut key).unwrap().may_have(OtpSlot::One));
        assert_eq!(
            hmac_sha1(&mut key, OtpSlot::One, &[1; 32], &NoInteraction),
            Err(HwError::Unsupported)
        );
        let mut key = SimYubiKey::new((5, 4, 3), OtpSlot::Two).touch(None);
        let soon = Instant::now() + Duration::from_millis(200);
        assert_eq!(
            hmac_sha1_until(&mut key, OtpSlot::Two, &[1; 32], &NoInteraction, soon),
            Err(HwError::Timeout)
        );
    }

    #[test]
    fn touch_is_requested_once() {
        use std::cell::Cell;
        struct Count(Cell<u32>);
        impl Interaction for Count {
            fn pin(&self, _: Option<u8>) -> Option<crate::Pin> {
                None
            }
            fn touch(&self) {
                self.0.set(self.0.get() + 1);
            }
        }
        let ui = Count(Cell::new(0));
        let mut key = SimYubiKey::new((5, 4, 3), OtpSlot::One).touch(Some(3));
        hmac_sha1(&mut key, OtpSlot::One, &[2; 32], &ui).unwrap();
        assert_eq!(ui.0.get(), 1);
    }

    #[test]
    fn corrupt_answers_are_rejected() {
        let mut key = SimYubiKey::new((5, 4, 3), OtpSlot::Two).corrupt();
        assert_eq!(
            hmac_sha1(&mut key, OtpSlot::Two, &[1; 32], &NoInteraction),
            Err(HwError::Protocol("answer checksum"))
        );
    }

    #[test]
    fn old_firmware_is_maybe() {
        let s = Status {
            version: (2, 0, 9),
            touch_level: 0,
        };
        assert!(s.may_have(OtpSlot::One));
    }

    /// A bus of simulated keys shared with the test.
    #[derive(Clone, Default)]
    struct SimBus(std::rc::Rc<std::cell::RefCell<Vec<SimYubiKey>>>);

    struct Handle(SimBus, usize);

    impl FeatureDevice for Handle {
        fn get(&mut self) -> Result<[u8; REPORT], HwError> {
            self.0.0.borrow_mut()[self.1].get()
        }
        fn set(&mut self, report: &[u8; REPORT]) -> Result<(), HwError> {
            self.0.0.borrow_mut()[self.1].set(report)
        }
    }

    impl OtpBus for SimBus {
        fn devices(&self) -> Result<Vec<DeviceInfo>, HwError> {
            Ok((0..self.0.borrow().len())
                .map(|i| DeviceInfo {
                    id: DeviceId::new(i.to_string()),
                    label: format!("sim {i}"),
                })
                .collect())
        }
        fn open(&self, id: &DeviceId) -> Result<Box<dyn FeatureDevice>, HwError> {
            let i = id.as_str().parse().map_err(|_| HwError::NotFound)?;
            Ok(Box::new(Handle(self.clone(), i)))
        }
    }

    #[test]
    fn enroll_and_derive_through_the_factor() {
        let bus = SimBus::default();
        let hw = YubiKeyFactor::new(bus.clone());
        let derive = |slot| {
            hw.derive(
                &DeriveRequest::HmacSha1 {
                    slot,
                    challenge: &[5; 32],
                },
                &NoInteraction,
            )
        };
        assert_eq!(derive(OtpSlot::Two).unwrap_err(), HwError::NotFound);

        bus.0
            .borrow_mut()
            .push(SimYubiKey::new((5, 4, 3), OtpSlot::One));
        bus.0
            .borrow_mut()
            .push(SimYubiKey::new((5, 4, 3), OtpSlot::Two));
        let dev = &hw.enumerate().unwrap()[1].id;
        let enroll =
            |device, slot| hw.enroll(&EnrollRequest::HmacSha1 { device, slot }, &NoInteraction);
        assert_eq!(enroll(dev, OtpSlot::One).unwrap_err(), HwError::Unsupported);
        assert_eq!(
            enroll(dev, OtpSlot::Two).unwrap(),
            Enrollment::HmacSha1 { slot: OtpSlot::Two }
        );

        // Slot 2 is found on the second key; the first is skipped.
        let mut want = [0u8; PAYLOAD];
        want[..32].copy_from_slice(&[5; 32]);
        let out = derive(OtpSlot::Two).unwrap();
        assert_eq!(out.expose(), SimYubiKey::answer(&want));
        assert_eq!(bus.0.borrow()[0].last_payload(), None);
    }
}
