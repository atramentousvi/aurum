// SPDX-License-Identifier: GPL-3.0-only

//! [`HardwareFactor`] for FIDO2 keys spoken to directly over HID, with the
//! CTAP 2.1 client in [`crate::ctap`].

use std::time::Instant;

use crate::ctap::client;
use crate::ctap::hid::{Channel, HidDevice, PACKET};
use crate::{
    DeriveRequest, DeviceId, DeviceInfo, EnrollRequest, Enrollment, FactorKind, HardwareFactor,
    HardwareSecret, HwError, Interaction, TIMEOUT,
};

/// Where FIDO HID devices come from.
pub trait HidBus {
    /// Lists connected FIDO devices.
    fn devices(&self) -> Result<Vec<DeviceInfo>, HwError>;
    /// Opens one for exclusive use by the caller.
    fn open(&self, id: &DeviceId) -> Result<Box<dyn HidDevice>, HwError>;
}

impl<T: HidDevice + ?Sized> HidDevice for Box<T> {
    fn write(&mut self, report: &[u8; PACKET]) -> Result<(), HwError> {
        (**self).write(report)
    }
    fn read(&mut self, deadline: Instant) -> Result<Option<[u8; PACKET]>, HwError> {
        (**self).read(deadline)
    }
}

/// FIDO2 `hmac-secret` over raw HID.
#[derive(Debug)]
pub struct Fido2Factor<B: HidBus> {
    bus: B,
}

impl<B: HidBus> Fido2Factor<B> {
    /// A factor that finds keys on `bus`.
    pub fn new(bus: B) -> Self {
        Self { bus }
    }

    fn channel(&self, id: &DeviceId) -> Result<Channel<Box<dyn HidDevice>>, HwError> {
        let dev = self.bus.open(id)?;
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|_| HwError::Protocol("random"))?;
        Channel::open(dev, nonce, Instant::now() + TIMEOUT)
    }
}

impl<B: HidBus> HardwareFactor for Fido2Factor<B> {
    fn kind(&self) -> FactorKind {
        FactorKind::Fido2HmacSecret
    }

    fn enumerate(&self) -> Result<Vec<DeviceInfo>, HwError> {
        self.bus.devices()
    }

    fn enroll(
        &self,
        request: &EnrollRequest<'_>,
        ui: &dyn Interaction,
    ) -> Result<Enrollment, HwError> {
        let EnrollRequest::Fido2 { device, exclude } = request else {
            return Err(HwError::Unsupported);
        };
        let mut ch = self.channel(device)?;
        let info = client::get_info(&mut ch, ui)?;
        let credential_id = client::make_credential(&mut ch, &info, exclude, ui)?;
        Ok(Enrollment::Fido2 { credential_id })
    }

    fn derive(
        &self,
        request: &DeriveRequest<'_>,
        ui: &dyn Interaction,
    ) -> Result<HardwareSecret, HwError> {
        let DeriveRequest::Fido2 {
            credential_id,
            salt,
        } = request
        else {
            return Err(HwError::Unsupported);
        };
        // Ask each key silently whether it holds the credential, so the
        // user is asked for a PIN only by the right one.
        for dev in self.bus.devices()? {
            let Ok(mut ch) = self.channel(&dev.id) else {
                continue;
            };
            if !client::has_credential(&mut ch, credential_id, ui)? {
                continue;
            }
            let info = client::get_info(&mut ch, ui)?;
            return client::hmac_secret(&mut ch, &info, credential_id, salt, ui);
        }
        Err(HwError::NotFound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Pin;
    use crate::ctap::sim::SimKey;
    use std::cell::RefCell;
    use std::rc::Rc;

    /// A bus of simulated keys shared with the test.
    #[derive(Clone, Default)]
    struct SimBus(Rc<RefCell<Vec<Option<SimKey>>>>);

    struct Handle {
        bus: SimBus,
        index: usize,
    }

    impl HidDevice for Handle {
        fn write(&mut self, report: &[u8; PACKET]) -> Result<(), HwError> {
            let mut keys = self.bus.0.borrow_mut();
            let key = keys[self.index].as_mut().ok_or(HwError::NotFound)?;
            (&mut *key).write(report)
        }
        fn read(&mut self, deadline: Instant) -> Result<Option<[u8; PACKET]>, HwError> {
            let mut keys = self.bus.0.borrow_mut();
            let key = keys[self.index].as_mut().ok_or(HwError::NotFound)?;
            (&mut *key).read(deadline)
        }
    }

    impl HidBus for SimBus {
        fn devices(&self) -> Result<Vec<DeviceInfo>, HwError> {
            Ok(self
                .0
                .borrow()
                .iter()
                .enumerate()
                .filter(|(_, k)| k.is_some())
                .map(|(i, _)| DeviceInfo {
                    id: DeviceId::new(i.to_string()),
                    label: format!("sim {i}"),
                })
                .collect())
        }
        fn open(&self, id: &DeviceId) -> Result<Box<dyn HidDevice>, HwError> {
            let index: usize = id.as_str().parse().map_err(|_| HwError::NotFound)?;
            Ok(Box::new(Handle {
                bus: self.clone(),
                index,
            }))
        }
    }

    struct Ui;
    impl Interaction for Ui {
        fn pin(&self, _r: Option<u8>) -> Option<Pin> {
            Some(Pin::new(b"1234".to_vec()))
        }
        fn touch(&self) {}
    }

    #[test]
    fn enroll_and_derive_through_the_factor() {
        let bus = SimBus::default();
        bus.0.borrow_mut().push(Some(SimKey::new(1)));
        bus.0.borrow_mut().push(Some(SimKey::new(2)));
        let hw = Fido2Factor::new(bus.clone());
        let devices = hw.enumerate().unwrap();
        assert_eq!(devices.len(), 2);

        let enroll = |i: usize, exclude: &[&[u8]]| {
            hw.enroll(
                &EnrollRequest::Fido2 {
                    device: &devices[i].id,
                    exclude,
                },
                &Ui,
            )
        };
        let Enrollment::Fido2 { credential_id: a } = enroll(0, &[]).unwrap() else {
            panic!()
        };
        assert_eq!(enroll(0, &[&a]).unwrap_err(), HwError::AlreadyEnrolled);
        let Enrollment::Fido2 { credential_id: b } = enroll(1, &[&a]).unwrap() else {
            panic!()
        };

        let derive = |cred: &[u8]| {
            hw.derive(
                &DeriveRequest::Fido2 {
                    credential_id: cred,
                    salt: &[3; 32],
                },
                &Ui,
            )
        };
        // Key 1's credential is found on the second device; the first is
        // asked only silently.
        let before = bus.0.borrow()[0].as_ref().unwrap().touches;
        let out_b = derive(&b).unwrap();
        assert_eq!(bus.0.borrow()[0].as_ref().unwrap().touches, before);
        let out_a = derive(&a).unwrap();
        assert_ne!(out_a.expose(), out_b.expose());
        assert_eq!(derive(&a).unwrap().expose(), out_a.expose());

        // Unplug key 0: its credential is not found.
        bus.0.borrow_mut()[0] = None;
        assert_eq!(derive(&a).unwrap_err(), HwError::NotFound);
        assert!(derive(&b).is_ok());

        // Wrong request kind.
        let wrong = EnrollRequest::HmacSha1 {
            device: &devices[1].id,
            slot: crate::OtpSlot::Two,
        };
        assert_eq!(hw.enroll(&wrong, &Ui).unwrap_err(), HwError::Unsupported);
    }
}
