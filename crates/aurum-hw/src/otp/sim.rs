// SPDX-License-Identifier: GPL-3.0-only

//! A software YubiKey OTP interface for tests: it follows the frame
//! protocol in the parent module. Its "HMAC" is a stand-in derived from the
//! payload; real HMAC-SHA1 is the key's job, not Aurum's.

use super::{
    CMD_HMAC_SLOT1, CMD_HMAC_SLOT2, CONFIG1_VALID, CONFIG2_VALID, FRAME, FeatureDevice, PART,
    PAYLOAD, PENDING_FLAG, REPORT, RESET_READ, TOUCH_WAIT_FLAG, WRITE_FLAG, crc16,
};
use crate::{HMAC_SHA1_RESPONSE_LEN, HwError, OtpSlot};

pub(crate) struct SimYubiKey {
    version: (u8, u8, u8),
    configured: OtpSlot,
    /// `None`: no touch needed. `Some(Some(n))`: touched after `n` polls.
    /// `Some(None)`: never touched.
    touch: Option<Option<u32>>,
    corrupt: bool,
    frame: [u8; FRAME],
    last_payload: Option<[u8; PAYLOAD]>,
    /// The answer being read, and the next part.
    answer: Option<(Vec<u8>, usize)>,
    /// Polls left before the touch, while waiting for one.
    waiting: Option<Option<u32>>,
}

impl SimYubiKey {
    pub(crate) fn new(version: (u8, u8, u8), configured: OtpSlot) -> Self {
        Self {
            version,
            configured,
            touch: None,
            corrupt: false,
            frame: [0; FRAME],
            last_payload: None,
            answer: None,
            waiting: None,
        }
    }

    pub(crate) fn touch(mut self, after: Option<u32>) -> Self {
        self.touch = Some(after);
        self
    }

    pub(crate) fn corrupt(mut self) -> Self {
        self.corrupt = true;
        self
    }

    pub(crate) fn last_payload(&self) -> Option<[u8; PAYLOAD]> {
        self.last_payload
    }

    pub(crate) fn idle(&self) -> bool {
        self.answer.is_none() && self.waiting.is_none()
    }

    /// The stand-in response for a payload.
    pub(crate) fn answer(payload: &[u8; PAYLOAD]) -> [u8; HMAC_SHA1_RESPONSE_LEN] {
        let mut out = [0u8; HMAC_SHA1_RESPONSE_LEN];
        for (i, b) in payload.iter().enumerate() {
            out[i % HMAC_SHA1_RESPONSE_LEN] ^= b.rotate_left(i as u32 % 8) ^ i as u8;
        }
        out
    }

    fn process(&mut self) {
        let payload: [u8; PAYLOAD] = self.frame[..PAYLOAD].try_into().unwrap();
        let crc = u16::from_le_bytes([self.frame[PAYLOAD + 1], self.frame[PAYLOAD + 2]]);
        let slot = match self.frame[PAYLOAD] {
            CMD_HMAC_SLOT1 => OtpSlot::One,
            CMD_HMAC_SLOT2 => OtpSlot::Two,
            _ => return,
        };
        self.frame = [0; FRAME];
        if crc != crc16(&payload) || slot != self.configured {
            // A real key ignores the command: nothing is ever pending.
            return;
        }
        self.last_payload = Some(payload);
        let mut answer = Self::answer(&payload).to_vec();
        answer.extend_from_slice(&(!crc16(&answer)).to_le_bytes());
        if self.corrupt {
            answer[0] ^= 1;
        }
        answer.resize(4 * PART, 0);
        self.waiting = self.touch;
        self.answer = Some((answer, 0));
    }
}

impl FeatureDevice for SimYubiKey {
    fn get(&mut self) -> Result<[u8; REPORT], HwError> {
        let mut report = [0u8; REPORT];
        if let Some(wait) = &mut self.waiting {
            match wait {
                Some(0) => self.waiting = None,
                Some(n) => {
                    *n -= 1;
                    report[PART] = TOUCH_WAIT_FLAG;
                    return Ok(report);
                }
                None => {
                    report[PART] = TOUCH_WAIT_FLAG;
                    return Ok(report);
                }
            }
        }
        if let Some((answer, next)) = &mut self.answer {
            let part = *next % 5;
            if part < 4 {
                report[..PART].copy_from_slice(&answer[part * PART..(part + 1) * PART]);
            }
            // Parts are numbered 0..3, then 0 again marks the end.
            report[PART] = PENDING_FLAG | (part % 4) as u8;
            *next += 1;
            return Ok(report);
        }
        let slots = match self.configured {
            OtpSlot::One => CONFIG1_VALID,
            OtpSlot::Two => CONFIG2_VALID,
        };
        let [lo, hi] = slots.to_le_bytes();
        report[1..7].copy_from_slice(&[self.version.0, self.version.1, self.version.2, 1, lo, hi]);
        Ok(report)
    }

    fn set(&mut self, report: &[u8; REPORT]) -> Result<(), HwError> {
        let status = report[PART];
        if status == RESET_READ {
            self.answer = None;
            self.waiting = None;
            return Ok(());
        }
        if status & WRITE_FLAG == 0 {
            return Err(HwError::Protocol("sim: write without flag"));
        }
        let seq = usize::from(status & 0x1f);
        let at = seq * PART;
        self.frame[at..at + PART].copy_from_slice(&report[..PART]);
        if seq == FRAME / PART - 1 {
            self.process();
        }
        Ok(())
    }
}
