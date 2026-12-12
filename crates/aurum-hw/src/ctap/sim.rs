// SPDX-License-Identifier: GPL-3.0-only

//! A software FIDO2 authenticator for tests, written from the authenticator
//! side of the CTAP 2.1 specification. It speaks CTAPHID, so the client is
//! tested from the HID reports up.

use std::collections::VecDeque;
use std::time::Instant;

use hmac::{Hmac, KeyInit, Mac};
use p256::SecretKey;
use sha2::{Digest, Sha256};

use super::cbor::{self, Value};
use super::hid::{CMD_CBOR, CMD_INIT, CMD_KEEPALIVE, HidDevice, PACKET};
use super::pin::{self, Protocol};
use crate::{HwError, RP_ID};

const CID: [u8; 4] = [0, 0, 0, 7];

struct Credential {
    id: Vec<u8>,
    random_uv: [u8; 32],
    random_no_uv: [u8; 32],
}

/// A simulated key. Settings are public so tests can misconfigure it.
pub(crate) struct SimKey {
    pub(crate) pin: Option<Vec<u8>>,
    pub(crate) retries: u8,
    pub(crate) protocols: Vec<u64>,
    pub(crate) token_permissions: bool,
    pub(crate) hmac_secret: bool,
    /// Report "user verified" as false, as a faulty key might.
    pub(crate) lie_about_uv: bool,
    pub(crate) touches: u32,
    agreement: SecretKey,
    token: [u8; 32],
    credentials: Vec<Credential>,
    seed: u8,
    // Transport state.
    incoming: Vec<u8>,
    expected: usize,
    outgoing: VecDeque<[u8; PACKET]>,
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).unwrap();
    b
}

impl SimKey {
    pub(crate) fn new(seed: u8) -> Self {
        Self {
            pin: Some(b"1234".to_vec()),
            retries: 8,
            protocols: vec![2, 1],
            token_permissions: true,
            hmac_secret: true,
            lie_about_uv: false,
            touches: 0,
            agreement: pin::random_secret().unwrap(),
            token: random(),
            credentials: Vec::new(),
            seed,
            incoming: Vec::new(),
            expected: 0,
            outgoing: VecDeque::new(),
        }
    }

    fn queue(&mut self, cmd: u8, data: &[u8]) {
        let mut first = [0u8; PACKET];
        first[..4].copy_from_slice(&CID);
        first[4] = 0x80 | cmd;
        first[5..7].copy_from_slice(&(data.len() as u16).to_be_bytes());
        let (head, mut rest) = data.split_at(data.len().min(57));
        first[7..7 + head.len()].copy_from_slice(head);
        self.outgoing.push_back(first);
        let mut seq = 0;
        while !rest.is_empty() {
            let (c, t) = rest.split_at(rest.len().min(59));
            let mut p = [0u8; PACKET];
            p[..4].copy_from_slice(&CID);
            p[4] = seq;
            p[5..5 + c.len()].copy_from_slice(c);
            self.outgoing.push_back(p);
            seq += 1;
            rest = t;
        }
    }

    fn handle(&mut self, cmd: u8, data: &[u8]) {
        match cmd {
            CMD_INIT => {
                let mut r = data.to_vec();
                r.extend_from_slice(&CID);
                r.extend_from_slice(&[2, 1, 0, 0, 0x04]);
                // The INIT reply goes out on the broadcast channel.
                self.queue(CMD_INIT, &r);
                if let Some(p) = self.outgoing.back_mut() {
                    p[..4].copy_from_slice(&[0xff; 4]);
                }
            }
            CMD_CBOR => {
                let (status, body) = self.cbor(data[0], &data[1..]);
                let mut r = vec![status];
                if let Some(b) = body {
                    r.extend_from_slice(&b.encode());
                }
                self.queue(CMD_CBOR, &r);
            }
            _ => {}
        }
    }

    fn cbor(&mut self, command: u8, params: &[u8]) -> (u8, Option<Value>) {
        let p = if params.is_empty() {
            Value::Map(vec![])
        } else {
            cbor::decode(params).unwrap()
        };
        let r = match command {
            0x04 => Ok(self.get_info()),
            0x06 => self.client_pin(&p),
            0x01 => self.make_credential(&p),
            0x02 => self.get_assertion(&p),
            _ => Err(0x01),
        };
        match r {
            Ok(v) => (0, Some(v)),
            Err(status) => (status, None),
        }
    }

    fn get_info(&self) -> Value {
        let texts = |t: &[&str]| Value::Array(t.iter().map(|s| Value::text(s)).collect());
        let mut options = vec![
            (Value::text("rk"), Value::Bool(true)),
            (Value::text("clientPin"), Value::Bool(self.pin.is_some())),
        ];
        options.push((
            Value::text("pinUvAuthToken"),
            Value::Bool(self.token_permissions),
        ));
        let ext: &[&str] = if self.hmac_secret {
            &["hmac-secret"]
        } else {
            &[]
        };
        Value::Map(vec![
            (Value::int(1), texts(&["FIDO_2_0", "FIDO_2_1"])),
            (Value::int(2), texts(ext)),
            (Value::int(3), Value::Bytes(vec![0; 16])),
            (Value::int(4), Value::Map(options)),
            (
                Value::int(6),
                Value::Array(self.protocols.iter().map(|p| Value::Uint(*p)).collect()),
            ),
        ])
    }

    fn protocol(&self, n: Option<&Value>) -> Result<Protocol, u8> {
        let n = n.and_then(Value::as_int).unwrap_or(1);
        match n {
            1 if self.protocols.contains(&1) => Ok(Protocol::One),
            2 if self.protocols.contains(&2) => Ok(Protocol::Two),
            _ => Err(0x02),
        }
    }

    fn decapsulate(&self, protocol: Protocol, key: Option<&Value>) -> Result<pin::Shared, u8> {
        let peer = pin::parse_cose_key(key.ok_or(0x14u8)?).map_err(|_| 0x02u8)?;
        pin::agree(protocol, &self.agreement, &peer).map_err(|_| 0x02)
    }

    fn client_pin(&mut self, p: &Value) -> Result<Value, u8> {
        let protocol = self.protocol(p.get_int(1))?;
        match p.get_int(2).and_then(Value::as_int) {
            Some(1) => Ok(Value::Map(vec![(
                Value::int(3),
                Value::Uint(self.retries.into()),
            )])),
            Some(2) => Ok(Value::Map(vec![(
                Value::int(1),
                pin::cose_key(&self.agreement.public_key()).unwrap(),
            )])),
            Some(sub @ (5 | 9)) => {
                if sub == 9 && p.get_int(9).and_then(Value::as_int).unwrap_or(0) == 0 {
                    return Err(0x14);
                }
                let stored = self.pin.clone().ok_or(0x35u8)?;
                if self.retries == 0 {
                    return Err(0x32);
                }
                let shared = self.decapsulate(protocol, p.get_int(3))?;
                self.retries -= 1;
                let enc = p.get_int(6).and_then(Value::as_bytes).ok_or(0x14u8)?;
                let hash = shared.decrypt(enc).map_err(|_| 0x31u8)?;
                if hash[..] != Sha256::digest(&stored)[..16] {
                    self.agreement = pin::random_secret().unwrap();
                    return Err(if self.retries == 0 { 0x32 } else { 0x31 });
                }
                self.retries = 8;
                self.token = random();
                let enc = shared.encrypt(&self.token).unwrap();
                Ok(Value::Map(vec![(Value::int(2), Value::Bytes(enc))]))
            }
            _ => Err(0x3e),
        }
    }

    fn check_token(
        &self,
        p: &Value,
        cdh_key: i64,
        auth_key: i64,
        proto_key: i64,
    ) -> Result<(), u8> {
        let protocol = self.protocol(p.get_int(proto_key))?;
        let cdh = p.get_int(cdh_key).and_then(Value::as_bytes).ok_or(0x14u8)?;
        let auth = p
            .get_int(auth_key)
            .and_then(Value::as_bytes)
            .ok_or(0x36u8)?;
        let want = pin::authenticate(protocol, &self.token, cdh).unwrap();
        if auth != want.as_slice() {
            return Err(0x33);
        }
        Ok(())
    }

    fn auth_data(&self, flags: u8, tail: &[u8]) -> Vec<u8> {
        let mut d = Sha256::digest(RP_ID.as_bytes()).to_vec();
        d.push(flags);
        d.extend_from_slice(&[0, 0, 0, 1]);
        d.extend_from_slice(tail);
        d
    }

    fn make_credential(&mut self, p: &Value) -> Result<Value, u8> {
        let rp = p
            .get_int(2)
            .and_then(|r| r.get_text("id"))
            .and_then(Value::as_text);
        if rp != Some(RP_ID) {
            return Err(0x02);
        }
        self.check_token(p, 1, 8, 9)?;
        if let Some(list) = p.get_int(5).and_then(Value::as_array) {
            for d in list {
                let id = d.get_text("id").and_then(Value::as_bytes);
                if self.credentials.iter().any(|c| Some(c.id.as_slice()) == id) {
                    self.touches += 1;
                    return Err(0x19);
                }
            }
        }
        self.touches += 1;
        let mut id = random::<32>().to_vec();
        id[0] = self.seed;
        self.credentials.push(Credential {
            id: id.clone(),
            random_uv: random(),
            random_no_uv: random(),
        });
        let mut tail = vec![0u8; 16];
        tail.extend_from_slice(&(id.len() as u16).to_be_bytes());
        tail.extend_from_slice(&id);
        tail.extend_from_slice(&Value::Map(vec![(Value::int(1), Value::int(2))]).encode());
        let ext = Value::Map(vec![(
            Value::text("hmac-secret"),
            Value::Bool(self.hmac_secret),
        )]);
        tail.extend_from_slice(&ext.encode());
        let flags = 0x01 | if self.lie_about_uv { 0 } else { 0x04 } | 0x40 | 0x80;
        Ok(Value::Map(vec![
            (Value::int(1), Value::text("none")),
            (Value::int(2), Value::Bytes(self.auth_data(flags, &tail))),
            (Value::int(3), Value::Map(vec![])),
        ]))
    }

    fn get_assertion(&mut self, p: &Value) -> Result<Value, u8> {
        if p.get_int(1).and_then(Value::as_text) != Some(RP_ID) {
            return Err(0x2e);
        }
        let list = p.get_int(3).and_then(Value::as_array).ok_or(0x2eu8)?;
        let cred = self
            .credentials
            .iter()
            .find(|c| {
                list.iter()
                    .any(|d| d.get_text("id").and_then(Value::as_bytes) == Some(c.id.as_slice()))
            })
            .ok_or(0x2eu8)?;
        let descriptor = Value::Map(vec![
            (Value::text("id"), Value::Bytes(cred.id.clone())),
            (Value::text("type"), Value::text("public-key")),
        ]);
        let up = p
            .get_int(5)
            .and_then(|o| o.get_text("up"))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        if !up {
            return Ok(Value::Map(vec![
                (Value::int(1), descriptor),
                (Value::int(2), Value::Bytes(self.auth_data(0, &[]))),
                (Value::int(3), Value::Bytes(vec![0; 8])),
            ]));
        }
        self.check_token(p, 2, 6, 7)?;
        let uv = !self.lie_about_uv;
        let mut tail = Vec::new();
        let mut flags = 0x01 | if uv { 0x04 } else { 0 };
        if let Some(h) = p.get_int(4).and_then(|e| e.get_text("hmac-secret")) {
            let protocol = self.protocol(h.get_int(4))?;
            let shared = self.decapsulate(protocol, h.get_int(1))?;
            let salt_enc = h.get_int(2).and_then(Value::as_bytes).ok_or(0x14u8)?;
            let salt_auth = h.get_int(3).and_then(Value::as_bytes).ok_or(0x14u8)?;
            if shared.authenticate(salt_enc).unwrap() != salt_auth {
                return Err(0x33);
            }
            let salt = shared.decrypt(salt_enc).map_err(|_| 0x02u8)?;
            if salt.len() != 32 {
                return Err(0x02);
            }
            let key = if uv {
                cred.random_uv
            } else {
                cred.random_no_uv
            };
            let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&key).unwrap();
            mac.update(&salt);
            let out = mac.finalize().into_bytes();
            let enc = shared.encrypt(&out).unwrap();
            let ext = Value::Map(vec![(Value::text("hmac-secret"), Value::Bytes(enc))]);
            tail.extend_from_slice(&ext.encode());
            flags |= 0x80;
        }
        self.touches += 1;
        Ok(Value::Map(vec![
            (Value::int(1), descriptor),
            (Value::int(2), Value::Bytes(self.auth_data(flags, &tail))),
            (Value::int(3), Value::Bytes(vec![0; 8])),
        ]))
    }
}

impl HidDevice for &mut SimKey {
    fn write(&mut self, report: &[u8; PACKET]) -> Result<(), HwError> {
        if report[4] & 0x80 != 0 {
            let cmd = report[4] & 0x7f;
            if cmd == 0x11 {
                return Ok(()); // CANCEL
            }
            self.expected = usize::from(u16::from_be_bytes([report[5], report[6]]));
            self.incoming = report[7..7 + self.expected.min(57)].to_vec();
            self.incoming.reserve(self.expected);
            if self.incoming.len() == self.expected {
                let data = std::mem::take(&mut self.incoming);
                self.handle_with_keepalive(cmd, &data);
            } else {
                self.incoming.insert(0, cmd);
            }
        } else {
            let need = self.expected + 1 - self.incoming.len();
            self.incoming
                .extend_from_slice(&report[5..5 + need.min(59)]);
            if self.incoming.len() == self.expected + 1 {
                let data = std::mem::take(&mut self.incoming);
                self.handle_with_keepalive(data[0], &data[1..]);
            }
        }
        Ok(())
    }

    fn read(&mut self, _deadline: Instant) -> Result<Option<[u8; PACKET]>, HwError> {
        Ok(self.outgoing.pop_front())
    }
}

impl SimKey {
    fn handle_with_keepalive(&mut self, cmd: u8, data: &[u8]) {
        // Commands that test user presence first report that they wait.
        if cmd == CMD_CBOR && matches!(data.first(), Some(0x01 | 0x02)) {
            self.queue(CMD_KEEPALIVE, &[2]);
        }
        self.handle(cmd, data);
    }
}

#[cfg(test)]
#[allow(clippy::drop_non_drop)] // Drops end borrows of the simulated key.
mod tests {
    use super::*;
    use crate::ctap::client::{self, Info};
    use crate::ctap::hid::Channel;
    use crate::{Interaction, NoInteraction, Pin};
    use std::time::Duration;

    struct Ui(&'static [u8]);
    impl Interaction for Ui {
        fn pin(&self, _r: Option<u8>) -> Option<Pin> {
            Some(Pin::new(self.0.to_vec()))
        }
        fn touch(&self) {}
    }
    const PIN: Ui = Ui(b"1234");

    fn channel(key: &mut SimKey) -> Channel<&mut SimKey> {
        Channel::open(key, random(), Instant::now() + Duration::from_secs(5)).unwrap()
    }

    fn info(ch: &mut Channel<&mut SimKey>) -> Info {
        client::get_info(ch, &NoInteraction).unwrap()
    }

    fn enroll_and_derive(key: &mut SimKey) {
        let mut ch = channel(key);
        let i = info(&mut ch);
        let id = client::make_credential(&mut ch, &i, &[], &PIN).unwrap();
        let a = client::hmac_secret(&mut ch, &i, &id, &[1; 32], &PIN).unwrap();
        let b = client::hmac_secret(&mut ch, &i, &id, &[1; 32], &PIN).unwrap();
        let c = client::hmac_secret(&mut ch, &i, &id, &[2; 32], &PIN).unwrap();
        assert_eq!(a.expose().len(), 32);
        assert_eq!(a.expose(), b.expose());
        assert_ne!(a.expose(), c.expose());
        assert!(client::has_credential(&mut ch, &id, &NoInteraction).unwrap());
    }

    #[test]
    fn works_with_each_protocol_and_token_kind() {
        for (protocols, permissions) in [
            (vec![2, 1], true),
            (vec![1], true),
            (vec![2], false),
            (vec![1], false),
            (vec![], false),
        ] {
            let mut key = SimKey::new(1);
            key.protocols = if protocols.is_empty() {
                vec![1]
            } else {
                protocols.clone()
            };
            key.token_permissions = permissions;
            enroll_and_derive(&mut key);
            assert_eq!(key.touches, 4, "{protocols:?} {permissions}");
        }
    }

    #[test]
    fn pin_problems() {
        let mut key = SimKey::new(1);
        let mut ch = channel(&mut key);
        let i = info(&mut ch);
        assert_eq!(
            client::make_credential(&mut ch, &i, &[], &Ui(b"0000")).unwrap_err(),
            HwError::WrongPin
        );
        assert_eq!(
            client::make_credential(&mut ch, &i, &[], &NoInteraction).unwrap_err(),
            HwError::Cancelled
        );
        drop(ch);
        assert_eq!(key.retries, 7);
        key.retries = 1;
        let mut ch = channel(&mut key);
        assert_eq!(
            client::make_credential(&mut ch, &i, &[], &Ui(b"0000")).unwrap_err(),
            HwError::PinBlocked
        );
        assert_eq!(
            client::make_credential(&mut ch, &i, &[], &PIN).unwrap_err(),
            HwError::PinBlocked
        );
        drop(ch);

        let mut key = SimKey::new(1);
        key.pin = None;
        let mut ch = channel(&mut key);
        let i = info(&mut ch);
        assert_eq!(
            client::make_credential(&mut ch, &i, &[], &PIN).unwrap_err(),
            HwError::PinNotSet
        );
    }

    #[test]
    fn exclude_list_and_unknown_credentials() {
        let mut key = SimKey::new(1);
        let mut ch = channel(&mut key);
        let i = info(&mut ch);
        let id = client::make_credential(&mut ch, &i, &[], &PIN).unwrap();
        assert_eq!(
            client::make_credential(&mut ch, &i, &[&id], &PIN).unwrap_err(),
            HwError::AlreadyEnrolled
        );
        let other = [9u8; 40];
        assert!(!client::has_credential(&mut ch, &other, &NoInteraction).unwrap());
        assert_eq!(
            client::hmac_secret(&mut ch, &i, &other, &[1; 32], &PIN).unwrap_err(),
            HwError::NotFound
        );
    }

    #[test]
    fn refuses_keys_without_hmac_secret_or_user_verification() {
        let mut key = SimKey::new(1);
        key.hmac_secret = false;
        let mut ch = channel(&mut key);
        let i = info(&mut ch);
        assert_eq!(
            client::make_credential(&mut ch, &i, &[], &PIN).unwrap_err(),
            HwError::Unsupported
        );
        drop(ch);

        let mut key = SimKey::new(1);
        let mut ch = channel(&mut key);
        let i = info(&mut ch);
        let id = client::make_credential(&mut ch, &i, &[], &PIN).unwrap();
        drop(ch);
        key.lie_about_uv = true;
        let mut ch = channel(&mut key);
        assert!(matches!(
            client::hmac_secret(&mut ch, &i, &id, &[1; 32], &PIN).unwrap_err(),
            HwError::Protocol(_)
        ));
    }
}
