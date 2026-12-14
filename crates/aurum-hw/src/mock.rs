// SPDX-License-Identifier: GPL-3.0-only

//! A software stand-in for security keys, used by every automated test.
//!
//! Each mock device has a 32-byte seed. Its outputs are SHA-256 of a
//! domain label, the seed and the request, so they are deterministic,
//! differ between devices and between requests, and need no hardware. This
//! is test scaffolding, not a cryptographic design.

use std::cell::RefCell;
use std::fmt;

use sha2::{Digest, Sha256};

use crate::{
    DeriveRequest, DeviceId, DeviceInfo, EnrollRequest, Enrollment, FIDO2_SECRET_LEN, FactorKind,
    HMAC_SHA1_RESPONSE_LEN, HardwareFactor, HardwareSecret, HwError, Interaction, OtpSlot,
};

struct Device {
    id: DeviceId,
    seed: [u8; 32],
    pin: Option<Vec<u8>>,
    present: bool,
    credentials: Vec<Vec<u8>>,
    enrolled: u32,
    configured: Vec<OtpSlot>,
    fail_next: Option<HwError>,
    touches: u32,
}

/// A configurable fake security key collection.
///
/// ```
/// use aurum_hw::{MockFactor, HardwareFactor};
/// let hw = MockFactor::fido2();
/// let key = hw.add_device(1);
/// assert_eq!(hw.enumerate().unwrap().len(), 1);
/// hw.unplug(&key);
/// assert!(hw.enumerate().unwrap().is_empty());
/// ```
pub struct MockFactor {
    kind: FactorKind,
    devices: RefCell<Vec<Device>>,
}

impl fmt::Debug for MockFactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockFactor")
            .field("kind", &self.kind)
            .field("devices", &self.devices.borrow().len())
            .finish()
    }
}

impl MockFactor {
    /// An empty set of mock FIDO2 keys.
    pub fn fido2() -> Self {
        Self::new(FactorKind::Fido2HmacSecret)
    }

    /// An empty set of mock YubiKeys with HMAC-SHA1 configured in slot 2.
    pub fn hmac_sha1() -> Self {
        Self::new(FactorKind::HmacSha1)
    }

    fn new(kind: FactorKind) -> Self {
        Self {
            kind,
            devices: RefCell::new(Vec::new()),
        }
    }

    /// Plugs in a new device whose outputs derive from `seed`. FIDO2
    /// devices start with PIN `1234`.
    pub fn add_device(&self, seed: u8) -> DeviceId {
        let mut devices = self.devices.borrow_mut();
        let id = DeviceId::new(format!("mock-{}", devices.len()));
        devices.push(Device {
            id: id.clone(),
            seed: [seed; 32],
            pin: Some(b"1234".to_vec()),
            present: true,
            credentials: Vec::new(),
            enrolled: 0,
            configured: vec![OtpSlot::Two],
            fail_next: None,
            touches: 0,
        });
        id
    }

    /// Gives the device the first `count` credentials it would make, as if
    /// they had been enrolled earlier; the next enrollment still makes the
    /// first one again. A real key keeps its
    /// credentials between runs; this lets a fresh process stand in for
    /// one in end-to-end tests.
    pub fn remember_credentials(&self, id: &DeviceId, count: u32) {
        self.with(id, |d| {
            for n in 1..=count {
                let c = digest(&[b"aurum-mock/cred", &d.seed, &n.to_be_bytes()]);
                if !d.credentials.iter().any(|x| x.as_slice() == c) {
                    d.credentials.push(c.to_vec());
                }
            }
        });
    }

    /// Removes a device from the bus. Its credentials are kept.
    pub fn unplug(&self, id: &DeviceId) {
        self.with(id, |d| d.present = false);
    }

    /// Plugs a removed device back in.
    pub fn plug(&self, id: &DeviceId) {
        self.with(id, |d| d.present = true);
    }

    /// Sets or clears a device's PIN.
    pub fn set_pin(&self, id: &DeviceId, pin: Option<&[u8]>) {
        self.with(id, |d| d.pin = pin.map(<[u8]>::to_vec));
    }

    /// Makes the device's next operation fail with `err`, for example
    /// [`HwError::Timeout`] to simulate a missing touch.
    pub fn fail_next(&self, id: &DeviceId, err: HwError) {
        self.with(id, |d| d.fail_next = Some(err));
    }

    /// How many times the device has been touched.
    pub fn touches(&self, id: &DeviceId) -> u32 {
        self.devices
            .borrow()
            .iter()
            .find(|d| &d.id == id)
            .map_or(0, |d| d.touches)
    }

    fn with(&self, id: &DeviceId, f: impl FnOnce(&mut Device)) {
        if let Some(d) = self.devices.borrow_mut().iter_mut().find(|d| &d.id == id) {
            f(d);
        }
    }

    fn check_kind(&self, want: FactorKind) -> Result<(), HwError> {
        if self.kind == want {
            Ok(())
        } else {
            Err(HwError::Unsupported)
        }
    }
}

/// Runs the user-facing part of an operation on `d`: injected failure,
/// PIN check (when `uv`), then a touch.
fn interact(d: &mut Device, uv: bool, ui: &dyn Interaction) -> Result<(), HwError> {
    if let Some(e) = d.fail_next.take() {
        return Err(e);
    }
    if uv {
        let want = d.pin.as_deref().ok_or(HwError::PinNotSet)?;
        let got = ui.pin(Some(8)).ok_or(HwError::Cancelled)?;
        if got.expose() != want {
            return Err(HwError::WrongPin);
        }
    }
    ui.touch();
    d.touches = d.touches.saturating_add(1);
    Ok(())
}

fn digest(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p);
    }
    h.finalize().into()
}

impl HardwareFactor for MockFactor {
    fn kind(&self) -> FactorKind {
        self.kind
    }

    fn enumerate(&self) -> Result<Vec<DeviceInfo>, HwError> {
        Ok(self
            .devices
            .borrow()
            .iter()
            .filter(|d| d.present)
            .map(|d| DeviceInfo {
                id: d.id.clone(),
                label: format!("Mock key {}", d.id.as_str()),
            })
            .collect())
    }

    fn enroll(
        &self,
        request: &EnrollRequest<'_>,
        ui: &dyn Interaction,
    ) -> Result<Enrollment, HwError> {
        let mut devices = self.devices.borrow_mut();
        let find = |devices: &mut Vec<Device>, id: &DeviceId| -> Result<usize, HwError> {
            devices
                .iter()
                .position(|d| &d.id == id && d.present)
                .ok_or(HwError::NotFound)
        };
        match request {
            EnrollRequest::Fido2 { device, exclude } => {
                self.check_kind(FactorKind::Fido2HmacSecret)?;
                let i = find(&mut devices, device)?;
                let d = devices.get_mut(i).ok_or(HwError::NotFound)?;
                if exclude.iter().any(|c| d.credentials.iter().any(|x| x == c)) {
                    return Err(HwError::AlreadyEnrolled);
                }
                interact(d, true, ui)?;
                d.enrolled = d.enrolled.saturating_add(1);
                let id = digest(&[b"aurum-mock/cred", &d.seed, &d.enrolled.to_be_bytes()]);
                d.credentials.push(id.to_vec());
                Ok(Enrollment::Fido2 {
                    credential_id: id.to_vec(),
                })
            }
            EnrollRequest::HmacSha1 { device, slot } => {
                self.check_kind(FactorKind::HmacSha1)?;
                let i = find(&mut devices, device)?;
                let d = devices.get_mut(i).ok_or(HwError::NotFound)?;
                if !d.configured.contains(slot) {
                    return Err(HwError::Unsupported);
                }
                interact(d, false, ui)?;
                Ok(Enrollment::HmacSha1 { slot: *slot })
            }
        }
    }

    fn derive(
        &self,
        request: &DeriveRequest<'_>,
        ui: &dyn Interaction,
    ) -> Result<HardwareSecret, HwError> {
        let mut devices = self.devices.borrow_mut();
        match request {
            DeriveRequest::Fido2 {
                credential_id,
                salt,
            } => {
                self.check_kind(FactorKind::Fido2HmacSecret)?;
                let d = devices
                    .iter_mut()
                    .find(|d| d.present && d.credentials.iter().any(|c| c == credential_id))
                    .ok_or(HwError::NotFound)?;
                interact(d, true, ui)?;
                let out = digest(&[b"aurum-mock/fido2", &d.seed, credential_id, &salt[..]]);
                debug_assert_eq!(out.len(), FIDO2_SECRET_LEN);
                Ok(HardwareSecret::new(out.to_vec()))
            }
            DeriveRequest::HmacSha1 { slot, challenge } => {
                self.check_kind(FactorKind::HmacSha1)?;
                let d = devices
                    .iter_mut()
                    .find(|d| d.present)
                    .ok_or(HwError::NotFound)?;
                if !d.configured.contains(slot) {
                    return Err(HwError::Unsupported);
                }
                interact(d, false, ui)?;
                let out = digest(&[
                    b"aurum-mock/hmac-sha1",
                    &d.seed,
                    &[slot.number()],
                    &challenge[..],
                ]);
                let resp = out
                    .get(..HMAC_SHA1_RESPONSE_LEN)
                    .ok_or(HwError::Protocol("length"))?;
                Ok(HardwareSecret::new(resp.to_vec()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NoInteraction, Pin};

    struct Pins(&'static [u8]);
    impl Interaction for Pins {
        fn pin(&self, _retries: Option<u8>) -> Option<Pin> {
            Some(Pin::new(self.0.to_vec()))
        }
        fn touch(&self) {}
    }

    fn enroll(hw: &MockFactor, dev: &DeviceId, exclude: &[&[u8]]) -> Result<Vec<u8>, HwError> {
        match hw.enroll(
            &EnrollRequest::Fido2 {
                device: dev,
                exclude,
            },
            &Pins(b"1234"),
        )? {
            Enrollment::Fido2 { credential_id } => Ok(credential_id),
            Enrollment::HmacSha1 { .. } => Err(HwError::Protocol("kind")),
        }
    }

    fn fido_derive(hw: &MockFactor, cred: &[u8], salt: &[u8; 32]) -> Result<Vec<u8>, HwError> {
        let req = DeriveRequest::Fido2 {
            credential_id: cred,
            salt,
        };
        Ok(hw.derive(&req, &Pins(b"1234"))?.expose().to_vec())
    }

    #[test]
    fn fido2_outputs_are_deterministic_and_distinct() {
        let hw = MockFactor::fido2();
        let a = hw.add_device(1);
        let b = hw.add_device(2);
        let ca = enroll(&hw, &a, &[]).unwrap();
        let cb = enroll(&hw, &b, &[]).unwrap();
        assert_ne!(ca, cb);
        let s1 = [7u8; 32];
        let s2 = [8u8; 32];
        let x = fido_derive(&hw, &ca, &s1).unwrap();
        assert_eq!(x.len(), FIDO2_SECRET_LEN);
        assert_eq!(x, fido_derive(&hw, &ca, &s1).unwrap());
        assert_ne!(x, fido_derive(&hw, &ca, &s2).unwrap());
        assert_ne!(x, fido_derive(&hw, &cb, &s1).unwrap());
    }

    #[test]
    fn fido2_requires_pin_and_presence() {
        let hw = MockFactor::fido2();
        let a = hw.add_device(1);
        let c = enroll(&hw, &a, &[]).unwrap();
        let req = DeriveRequest::Fido2 {
            credential_id: &c,
            salt: &[0; 32],
        };
        assert_eq!(
            hw.derive(&req, &Pins(b"0000")).unwrap_err(),
            HwError::WrongPin
        );
        assert_eq!(
            hw.derive(&req, &NoInteraction).unwrap_err(),
            HwError::Cancelled
        );
        hw.set_pin(&a, None);
        assert_eq!(
            hw.derive(&req, &Pins(b"1234")).unwrap_err(),
            HwError::PinNotSet
        );
        hw.set_pin(&a, Some(b"1234"));
        hw.unplug(&a);
        assert_eq!(
            hw.derive(&req, &Pins(b"1234")).unwrap_err(),
            HwError::NotFound
        );
        hw.plug(&a);
        hw.fail_next(&a, HwError::Timeout);
        assert_eq!(
            hw.derive(&req, &Pins(b"1234")).unwrap_err(),
            HwError::Timeout
        );
        assert!(hw.derive(&req, &Pins(b"1234")).is_ok());
    }

    #[test]
    fn fido2_exclude_list_refuses_same_key() {
        let hw = MockFactor::fido2();
        let a = hw.add_device(1);
        let b = hw.add_device(2);
        let c = enroll(&hw, &a, &[]).unwrap();
        assert_eq!(
            enroll(&hw, &a, &[&c]).unwrap_err(),
            HwError::AlreadyEnrolled
        );
        assert!(enroll(&hw, &b, &[&c]).is_ok());
    }

    #[test]
    fn hmac_sha1_responses() {
        let hw = MockFactor::hmac_sha1();
        assert_eq!(
            hw.derive(
                &DeriveRequest::HmacSha1 {
                    slot: OtpSlot::Two,
                    challenge: &[1; 32]
                },
                &NoInteraction
            )
            .unwrap_err(),
            HwError::NotFound
        );
        let a = hw.add_device(1);
        let req = |c| DeriveRequest::HmacSha1 {
            slot: OtpSlot::Two,
            challenge: c,
        };
        let r1 = hw.derive(&req(&[1; 32]), &NoInteraction).unwrap();
        let r2 = hw.derive(&req(&[2; 32]), &NoInteraction).unwrap();
        assert_eq!(r1.expose().len(), HMAC_SHA1_RESPONSE_LEN);
        assert_ne!(r1.expose(), r2.expose());
        assert_eq!(hw.touches(&a), 2);
        let one = DeriveRequest::HmacSha1 {
            slot: OtpSlot::One,
            challenge: &[1; 32],
        };
        assert_eq!(
            hw.derive(&one, &NoInteraction).unwrap_err(),
            HwError::Unsupported
        );
    }

    #[test]
    fn wrong_kind_is_unsupported() {
        let hw = MockFactor::hmac_sha1();
        let a = hw.add_device(1);
        let req = EnrollRequest::Fido2 {
            device: &a,
            exclude: &[],
        };
        assert_eq!(
            hw.enroll(&req, &NoInteraction).unwrap_err(),
            HwError::Unsupported
        );
    }
}
