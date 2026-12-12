// SPDX-License-Identifier: GPL-3.0-only

//! [`HardwareFactor`] for FIDO2 keys through the Windows WebAuthn API
//! (ADR 0015, option A). Windows collects the PIN and asks for the touch
//! itself, so [`Interaction`] is not used here.
//!
//! Windows passes the `hmac-secret` salt to the key unchanged, so a
//! credential enrolled here gives the same secret as on Linux. Everything
//! Windows returns is checked again: our relying party, user presence and
//! verification, `hmac-secret` enabled, and the expected credential.

use aurum_os::webauthn::{self, Failure};

use crate::ctap::client::{check_asserted, check_created};
use crate::{
    DeriveRequest, DeviceId, DeviceInfo, EnrollRequest, Enrollment, FactorKind, HardwareFactor,
    HardwareSecret, HwError, Interaction, RP_ID, TIMEOUT,
};

/// The one "device" Windows exposes: it picks the key itself.
const DEVICE: &str = "windows-webauthn";

/// FIDO2 `hmac-secret` through `webauthn.dll`.
#[derive(Debug, Default)]
pub struct WebAuthnFactor {
    window: Option<isize>,
}

impl WebAuthnFactor {
    /// A factor whose prompts belong to the foreground window.
    pub fn new() -> Self {
        Self::default()
    }

    /// A factor whose prompts belong to the window with handle `hwnd`.
    pub fn with_window(hwnd: isize) -> Self {
        Self { window: Some(hwnd) }
    }

    fn timeout_ms() -> u32 {
        u32::try_from(TIMEOUT.as_millis()).unwrap_or(u32::MAX)
    }
}

fn hw_error(e: webauthn::Error) -> HwError {
    match e {
        webauthn::Error::Unavailable => HwError::Unsupported,
        webauthn::Error::InvalidInput => HwError::Protocol("request not accepted"),
        webauthn::Error::Malformed(what) => HwError::Protocol(what),
        webauthn::Error::Failed(f) => match f {
            Failure::Exists => HwError::AlreadyEnrolled,
            Failure::Cancelled => HwError::Cancelled,
            Failure::TimedOut => HwError::Timeout,
            Failure::NotFound => HwError::NotFound,
            Failure::NotSupported => HwError::Unsupported,
            Failure::InvalidParameter | Failure::Other(_) => {
                HwError::Protocol("Windows WebAuthn error")
            }
        },
    }
}

fn random<const N: usize>() -> Result<[u8; N], HwError> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| HwError::Protocol("random"))?;
    Ok(b)
}

/// Unpadded base64url (RFC 4648 section 5), for the client data challenge.
fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        for i in 0..=chunk.len() {
            let index = (n >> (18 - 6 * i)) & 63;
            if let Some(&c) = ALPHABET.get(index as usize) {
                out.push(char::from(c));
            }
        }
    }
    out
}

/// Client data in the shape WebAuthn section 5.8.1 describes. Aurum checks
/// no signatures, so the random challenge only keeps each request distinct.
fn client_data(kind: &str) -> Result<Vec<u8>, HwError> {
    let challenge = base64url(&random::<32>()?);
    Ok(format!(
        r#"{{"type":"{kind}","challenge":"{challenge}","origin":"https://{RP_ID}","crossOrigin":false}}"#
    )
    .into_bytes())
}

impl HardwareFactor for WebAuthnFactor {
    fn kind(&self) -> FactorKind {
        FactorKind::Fido2HmacSecret
    }

    fn enumerate(&self) -> Result<Vec<DeviceInfo>, HwError> {
        match webauthn::api_version() {
            Some(v) if v >= 4 => Ok(vec![DeviceInfo {
                id: DeviceId::new(DEVICE),
                label: String::from("Security key (chosen in the Windows prompt)"),
            }]),
            _ => Err(HwError::Unsupported),
        }
    }

    fn enroll(
        &self,
        request: &EnrollRequest<'_>,
        _ui: &dyn Interaction,
    ) -> Result<Enrollment, HwError> {
        let EnrollRequest::Fido2 { device, exclude } = request else {
            return Err(HwError::Unsupported);
        };
        if device.as_str() != DEVICE {
            return Err(HwError::NotFound);
        }
        let client_data = client_data("webauthn.create")?;
        // A random user handle: the key learns nothing about the vault.
        let user_id = random::<32>()?;
        let att = webauthn::make_credential(&webauthn::MakeCredential {
            rp_id: RP_ID,
            rp_name: "Aurum",
            user_id: &user_id,
            user_name: "Aurum vault",
            client_data_json: &client_data,
            exclude,
            timeout_ms: Self::timeout_ms(),
            window: self.window,
        })
        .map_err(hw_error)?;
        let credential_id = check_created(&att.authenticator_data)?;
        if credential_id != att.credential_id {
            return Err(HwError::Protocol("credential ID mismatch"));
        }
        Ok(Enrollment::Fido2 { credential_id })
    }

    fn derive(
        &self,
        request: &DeriveRequest<'_>,
        _ui: &dyn Interaction,
    ) -> Result<HardwareSecret, HwError> {
        let DeriveRequest::Fido2 {
            credential_id,
            salt,
        } = request
        else {
            return Err(HwError::Unsupported);
        };
        let client_data = client_data("webauthn.get")?;
        let assertion = webauthn::get_assertion(&webauthn::GetAssertion {
            rp_id: RP_ID,
            client_data_json: &client_data,
            allow: &[credential_id],
            salt,
            timeout_ms: Self::timeout_ms(),
            window: self.window,
        })
        .map_err(hw_error)?;
        check_asserted(&assertion.authenticator_data)?;
        if assertion.credential_id != *credential_id {
            return Err(HwError::Protocol("assertion for another credential"));
        }
        Ok(HardwareSecret::new(assertion.hmac_secret.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_matches_rfc4648_vectors() {
        // RFC 4648 section 10, without padding.
        for (input, want) in [
            ("", ""),
            ("f", "Zg"),
            ("fo", "Zm8"),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg"),
            ("fooba", "Zm9vYmE"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64url(input.as_bytes()), want);
        }
        assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn errors_map_to_user_errors() {
        use webauthn::Error;
        assert_eq!(
            hw_error(Error::Failed(Failure::Exists)),
            HwError::AlreadyEnrolled
        );
        assert_eq!(
            hw_error(Error::Failed(Failure::Cancelled)),
            HwError::Cancelled
        );
        assert_eq!(hw_error(Error::Unavailable), HwError::Unsupported);
    }
}
