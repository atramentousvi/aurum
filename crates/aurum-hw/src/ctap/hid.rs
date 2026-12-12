// SPDX-License-Identifier: GPL-3.0-only

//! CTAPHID message framing (CTAP 2.1 section 11.2).
//!
//! A message is split into one initialization packet and up to 128
//! continuation packets, each a fixed 64-byte HID report. The channel is
//! allocated with CTAPHID_INIT on the broadcast channel and a random nonce.

use std::time::Instant;

use crate::{HwError, Interaction};

/// HID report size for full-speed FIDO devices (section 11.2.4).
pub(crate) const PACKET: usize = 64;
const INIT_DATA: usize = PACKET - 7;
const CONT_DATA: usize = PACKET - 5;
/// Largest message: 57 + 128 × 59 (section 11.2.4).
pub(crate) const MAX_MESSAGE: usize = INIT_DATA + 128 * CONT_DATA;

const BROADCAST: [u8; 4] = [0xff; 4];
const TYPE_INIT: u8 = 0x80;
pub(crate) const CMD_INIT: u8 = 0x06;
pub(crate) const CMD_CBOR: u8 = 0x10;
pub(crate) const CMD_CANCEL: u8 = 0x11;
pub(crate) const CMD_KEEPALIVE: u8 = 0x3b;
pub(crate) const CMD_ERROR: u8 = 0x3f;
const STATUS_UPNEEDED: u8 = 2;

/// A raw HID device that exchanges 64-byte reports.
pub trait HidDevice {
    /// Sends one output report.
    fn write(&mut self, report: &[u8; PACKET]) -> Result<(), HwError>;
    /// Waits until `deadline` for one input report. `Ok(None)` on timeout.
    fn read(&mut self, deadline: Instant) -> Result<Option<[u8; PACKET]>, HwError>;
}

/// An allocated CTAPHID channel on one device.
pub(crate) struct Channel<D: HidDevice> {
    dev: D,
    cid: [u8; 4],
}

impl<D: HidDevice> Channel<D> {
    /// Allocates a channel (section 11.2.9.1.3).
    pub(crate) fn open(mut dev: D, nonce: [u8; 8], deadline: Instant) -> Result<Self, HwError> {
        send(&mut dev, BROADCAST, CMD_INIT, &nonce)?;
        loop {
            let (cmd, data) = receive(&mut dev, BROADCAST, deadline, &mut |_| {})?;
            if cmd != CMD_INIT {
                return Err(HwError::Protocol("unexpected reply to channel setup"));
            }
            // Responses to other applications' INIT carry other nonces.
            if data.get(..8) != Some(&nonce[..]) {
                continue;
            }
            if data.len() < 17 {
                return Err(HwError::Protocol("short channel setup reply"));
            }
            let mut cid = [0u8; 4];
            cid.copy_from_slice(data.get(8..12).ok_or(HwError::Protocol("channel"))?);
            if cid == BROADCAST || cid == [0; 4] {
                return Err(HwError::Protocol("reserved channel ID"));
            }
            return Ok(Self { dev, cid });
        }
    }

    /// Sends a CTAPHID_CBOR request and returns the CTAP status byte and the
    /// response body (section 11.2.9.1.2). Calls `ui.touch()` once when the
    /// key reports that it waits for user presence. On timeout the request
    /// is cancelled.
    pub(crate) fn cbor(
        &mut self,
        command: u8,
        params: &[u8],
        ui: &dyn Interaction,
        deadline: Instant,
    ) -> Result<(u8, Vec<u8>), HwError> {
        let mut msg = Vec::with_capacity(1 + params.len());
        msg.push(command);
        msg.extend_from_slice(params);
        send(&mut self.dev, self.cid, CMD_CBOR, &msg)?;
        let mut told = false;
        let mut on_keepalive = |status: u8| {
            if status == STATUS_UPNEEDED && !told {
                told = true;
                ui.touch();
            }
        };
        match receive(&mut self.dev, self.cid, deadline, &mut on_keepalive) {
            Ok((CMD_CBOR, data)) => {
                let (&status, body) = data
                    .split_first()
                    .ok_or(HwError::Protocol("empty response"))?;
                Ok((status, body.to_vec()))
            }
            Ok(_) => Err(HwError::Protocol("unexpected response command")),
            Err(HwError::Timeout) => {
                // Best effort: the key may already be gone.
                let _ = send(&mut self.dev, self.cid, CMD_CANCEL, &[]);
                Err(HwError::Timeout)
            }
            Err(e) => Err(e),
        }
    }
}

/// Splits `data` into packets and writes them (section 11.2.4).
fn send<D: HidDevice>(dev: &mut D, cid: [u8; 4], cmd: u8, data: &[u8]) -> Result<(), HwError> {
    if data.len() > MAX_MESSAGE {
        return Err(HwError::Protocol("request too large"));
    }
    let len = u16::try_from(data.len()).map_err(|_| HwError::Protocol("request too large"))?;
    let mut p = [0u8; PACKET];
    p[..4].copy_from_slice(&cid);
    p[4] = TYPE_INIT | cmd;
    p[5..7].copy_from_slice(&len.to_be_bytes());
    let (first, mut rest) = data.split_at(data.len().min(INIT_DATA));
    put(&mut p, 7, first)?;
    dev.write(&p)?;
    let mut seq = 0u8;
    while !rest.is_empty() {
        let (chunk, tail) = rest.split_at(rest.len().min(CONT_DATA));
        let mut p = [0u8; PACKET];
        p[..4].copy_from_slice(&cid);
        p[4] = seq;
        put(&mut p, 5, chunk)?;
        dev.write(&p)?;
        seq += 1;
        rest = tail;
    }
    Ok(())
}

/// Copies `data` into `p` at `at`.
fn put(p: &mut [u8; PACKET], at: usize, data: &[u8]) -> Result<(), HwError> {
    p.get_mut(at..at + data.len())
        .ok_or(HwError::Protocol("packet overflow"))?
        .copy_from_slice(data);
    Ok(())
}

/// The `n` data bytes of `p` from `at`.
fn data_of(p: &[u8; PACKET], at: usize, n: usize) -> Result<&[u8], HwError> {
    p.get(at..at + n)
        .ok_or(HwError::Protocol("packet overflow"))
}

/// Reads one complete message on `cid`, skipping packets for other
/// channels and passing keepalive statuses to `keepalive`.
fn receive<D: HidDevice>(
    dev: &mut D,
    cid: [u8; 4],
    deadline: Instant,
    keepalive: &mut dyn FnMut(u8),
) -> Result<(u8, Vec<u8>), HwError> {
    let next = |dev: &mut D| -> Result<[u8; PACKET], HwError> {
        loop {
            let p = dev.read(deadline)?.ok_or(HwError::Timeout)?;
            if p[..4] == cid {
                return Ok(p);
            }
        }
    };
    let (cmd, len, mut data) = loop {
        let p = next(dev)?;
        if p[4] & TYPE_INIT == 0 {
            // A stray continuation packet: ignore (section 11.2.5.4).
            continue;
        }
        let cmd = p[4] & !TYPE_INIT;
        let len = usize::from(u16::from_be_bytes([p[5], p[6]]));
        match cmd {
            CMD_KEEPALIVE => {
                keepalive(p[7]);
                continue;
            }
            CMD_ERROR => return Err(hid_error(p[7])),
            _ => {}
        }
        if len > MAX_MESSAGE {
            return Err(HwError::Protocol("response too large"));
        }
        let mut data = Vec::with_capacity(len);
        data.extend_from_slice(data_of(&p, 7, len.min(INIT_DATA))?);
        break (cmd, len, data);
    };
    let mut seq = 0u8;
    while data.len() < len {
        let p = next(dev)?;
        if p[4] != seq {
            return Err(HwError::Protocol("packet out of sequence"));
        }
        let take = (len - data.len()).min(CONT_DATA);
        data.extend_from_slice(data_of(&p, 5, take)?);
        seq += 1;
    }
    Ok((cmd, data))
}

/// Section 11.2.9.1.6.
fn hid_error(code: u8) -> HwError {
    match code {
        0x05 => HwError::Timeout,
        0x06 => HwError::Protocol("security key busy"),
        _ => HwError::Protocol("transport error"),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::NoInteraction;
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::time::Duration;

    /// A device that records writes and plays back queued reports.
    #[derive(Default)]
    pub(crate) struct Script {
        pub(crate) written: Vec<[u8; PACKET]>,
        pub(crate) replies: VecDeque<[u8; PACKET]>,
    }

    impl HidDevice for &mut Script {
        fn write(&mut self, report: &[u8; PACKET]) -> Result<(), HwError> {
            self.written.push(*report);
            Ok(())
        }
        fn read(&mut self, _deadline: Instant) -> Result<Option<[u8; PACKET]>, HwError> {
            Ok(self.replies.pop_front())
        }
    }

    impl Script {
        /// Queues a full message as the device would send it.
        pub(crate) fn reply(&mut self, cid: [u8; 4], cmd: u8, data: &[u8]) {
            let mut sink = Script::default();
            send(&mut &mut sink, cid, cmd, data).unwrap();
            self.replies.extend(sink.written);
        }
    }

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    const CID: [u8; 4] = [1, 2, 3, 4];

    fn init_reply(nonce: [u8; 8], cid: [u8; 4]) -> Vec<u8> {
        let mut d = nonce.to_vec();
        d.extend_from_slice(&cid);
        d.extend_from_slice(&[2, 5, 4, 3, 0x05]);
        d
    }

    fn open(script: &mut Script) -> Channel<&mut Script> {
        let nonce = [9u8; 8];
        script.reply(BROADCAST, CMD_INIT, &init_reply(nonce, CID));
        Channel::open(script, nonce, deadline()).unwrap()
    }

    #[test]
    fn init_packet_layout() {
        let mut s = Script::default();
        let nonce = [7u8; 8];
        // Another application's INIT reply comes first and is skipped.
        s.reply(BROADCAST, CMD_INIT, &init_reply([1u8; 8], [5, 5, 5, 5]));
        s.reply(BROADCAST, CMD_INIT, &init_reply(nonce, CID));
        let ch = Channel::open(&mut s, nonce, deadline()).unwrap();
        assert_eq!(ch.cid, CID);
        let w = s.written[0];
        assert_eq!(&w[..4], &[0xff; 4]);
        assert_eq!(w[4], 0x86);
        assert_eq!(&w[5..7], &[0, 8]);
        assert_eq!(&w[7..15], &nonce);
        assert!(w[15..].iter().all(|&b| b == 0));
    }

    #[test]
    fn rejects_reserved_channel() {
        for cid in [[0u8; 4], [0xff; 4]] {
            let mut s = Script::default();
            s.reply(BROADCAST, CMD_INIT, &init_reply([3; 8], cid));
            assert!(Channel::open(&mut s, [3; 8], deadline()).is_err());
        }
    }

    #[test]
    fn fragments_and_reassembles_every_size() {
        for len in [0, 1, 56, 57, 58, 116, 117, 1000, MAX_MESSAGE - 1] {
            let payload: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let mut s = Script::default();
            let mut ch = open(&mut s);
            ch.dev.written.clear();
            let mut reply = vec![0u8];
            reply.extend_from_slice(&payload);
            ch.dev.reply(CID, CMD_CBOR, &reply);
            let (status, body) = ch
                .cbor(
                    0x42,
                    &payload[..len.min(MAX_MESSAGE - 1)],
                    &NoInteraction,
                    deadline(),
                )
                .unwrap();
            assert_eq!(status, 0);
            assert_eq!(body, payload);
            // Request packets: 1 + ceil((len + 1 - 57) / 59).
            let total = len + 1;
            let want = 1 + total.saturating_sub(INIT_DATA).div_ceil(CONT_DATA);
            assert_eq!(ch.dev.written.len(), want, "len {len}");
            assert_eq!(ch.dev.written[0][4], 0x90);
            assert_eq!(ch.dev.written[0][7], 0x42);
            for (i, p) in ch.dev.written.iter().enumerate().skip(1) {
                assert_eq!(&p[..4], &CID);
                assert_eq!(usize::from(p[4]), i - 1);
            }
        }
    }

    #[test]
    fn refuses_oversized_request() {
        let mut s = Script::default();
        let mut ch = open(&mut s);
        let big = vec![0u8; MAX_MESSAGE];
        assert!(ch.cbor(1, &big, &NoInteraction, deadline()).is_err());
    }

    struct CountTouches(Cell<u32>);
    impl Interaction for CountTouches {
        fn pin(&self, _r: Option<u8>) -> Option<crate::Pin> {
            None
        }
        fn touch(&self) {
            self.0.set(self.0.get() + 1);
        }
    }

    #[test]
    fn keepalives_and_other_channels_are_skipped() {
        let mut s = Script::default();
        let mut ch = open(&mut s);
        ch.dev.reply(CID, CMD_KEEPALIVE, &[1]);
        ch.dev.reply([8, 8, 8, 8], CMD_CBOR, &[0, 1, 2]);
        ch.dev.reply(CID, CMD_KEEPALIVE, &[2]);
        ch.dev.reply(CID, CMD_KEEPALIVE, &[2]);
        ch.dev.reply(CID, CMD_CBOR, &[0x2e]);
        let ui = CountTouches(Cell::new(0));
        let (status, body) = ch.cbor(2, &[], &ui, deadline()).unwrap();
        assert_eq!((status, body.len()), (0x2e, 0));
        assert_eq!(ui.0.get(), 1, "one touch prompt");
    }

    #[test]
    fn timeout_cancels_and_errors_map() {
        let mut s = Script::default();
        let mut ch = open(&mut s);
        ch.dev.written.clear();
        assert_eq!(
            ch.cbor(2, &[], &NoInteraction, deadline()).unwrap_err(),
            HwError::Timeout
        );
        let last = ch.dev.written.last().unwrap();
        assert_eq!(last[4], 0x91, "CTAPHID_CANCEL sent");

        ch.dev.reply(CID, CMD_ERROR, &[0x06]);
        assert!(matches!(
            ch.cbor(2, &[], &NoInteraction, deadline()).unwrap_err(),
            HwError::Protocol(_)
        ));
    }

    #[test]
    fn rejects_bad_sequence_and_length() {
        let mut s = Script::default();
        let mut ch = open(&mut s);
        ch.dev.reply(CID, CMD_CBOR, &[0u8; 200]);
        // Swap two continuation packets.
        let n = ch.dev.replies.len();
        ch.dev.replies.swap(n - 1, n - 2);
        assert!(ch.cbor(2, &[], &NoInteraction, deadline()).is_err());

        let mut p = [0u8; PACKET];
        p[..4].copy_from_slice(&CID);
        p[4] = 0x90;
        p[5..7].copy_from_slice(&u16::MAX.to_be_bytes());
        ch.dev.replies.clear();
        ch.dev.replies.push_back(p);
        assert!(ch.cbor(2, &[], &NoInteraction, deadline()).is_err());
    }
}
