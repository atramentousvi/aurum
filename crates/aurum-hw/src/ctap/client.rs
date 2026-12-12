// SPDX-License-Identifier: GPL-3.0-only

//! CTAP 2.1 commands over an open CTAPHID channel.

use std::time::Instant;

use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use super::cbor::{self, Value};
use super::hid::{Channel, HidDevice};
use super::pin::{self, Protocol};
use crate::{
    FIDO2_SECRET_LEN, HardwareSecret, HwError, Interaction, MAX_CREDENTIAL_ID_LEN, Pin, RP_ID,
    TIMEOUT,
};

// Command codes (sections 6.1, 6.2, 6.4, 6.5).
const MAKE_CREDENTIAL: u8 = 0x01;
const GET_ASSERTION: u8 = 0x02;
const GET_INFO: u8 = 0x04;
const CLIENT_PIN: u8 = 0x06;

// authenticatorClientPIN subcommands (section 6.5.5).
const GET_PIN_RETRIES: u64 = 0x01;
const GET_KEY_AGREEMENT: u64 = 0x02;
const GET_PIN_TOKEN: u64 = 0x05;
const GET_TOKEN_WITH_PERMISSIONS: u64 = 0x09;

// pinUvAuthToken permissions (section 6.5.5.7).
const PERMISSION_MC: u64 = 0x01;
const PERMISSION_GA: u64 = 0x02;

// Authenticator data flags (WebAuthn section 6.1).
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;

/// COSE algorithm ES256, the one every FIDO2 authenticator supports.
const ES256: i64 = -7;

/// Default maximum message size (section 8).
const DEFAULT_MAX_MSG: usize = 1024;

/// What `authenticatorGetInfo` reports (section 6.4), as far as Aurum
/// needs it.
#[derive(Debug)]
pub(crate) struct Info {
    pub(crate) hmac_secret: bool,
    /// The `clientPin` option: `None` if the key has no PIN support.
    pub(crate) client_pin: Option<bool>,
    pub(crate) pin_uv_auth_token: bool,
    pub(crate) protocols: Vec<u64>,
    pub(crate) max_msg_size: usize,
    pub(crate) max_cred_count: Option<usize>,
}

/// Maps a CTAP status code (section 8.2) to an error for the user.
pub(crate) fn status_error(status: u8) -> HwError {
    match status {
        0x2e => HwError::NotFound,
        0x19 => HwError::AlreadyEnrolled,
        0x31 => HwError::WrongPin,
        0x32 | 0x34 => HwError::PinBlocked,
        0x35 => HwError::PinNotSet,
        0x2f | 0x3a => HwError::Timeout,
        0x2d | 0x27 => HwError::Cancelled,
        0x01 | 0x26 | 0x2b | 0x2c => HwError::Unsupported,
        0x37 => HwError::Protocol("the security key requires a PIN change first"),
        _ => HwError::Protocol("the security key reported an error"),
    }
}

fn deadline() -> Instant {
    Instant::now() + TIMEOUT
}

/// Sends a command and decodes its CBOR response map.
fn call<D: HidDevice>(
    ch: &mut Channel<D>,
    command: u8,
    params: Option<&Value>,
    ui: &dyn Interaction,
) -> Result<Value, HwError> {
    let body = params.map(Value::encode).unwrap_or_default();
    let (status, data) = ch.cbor(command, &body, ui, deadline())?;
    if status != 0 {
        return Err(status_error(status));
    }
    if data.is_empty() {
        return Ok(Value::Map(Vec::new()));
    }
    let v = cbor::decode(&data).map_err(|e| HwError::Protocol(e.0))?;
    match v {
        Value::Map(_) => Ok(v),
        _ => Err(HwError::Protocol("response is not a map")),
    }
}

fn int_map(entries: Vec<(i64, Value)>) -> Value {
    Value::Map(
        entries
            .into_iter()
            .map(|(k, v)| (Value::int(k), v))
            .collect(),
    )
}

fn text_map(entries: Vec<(&str, Value)>) -> Value {
    Value::Map(
        entries
            .into_iter()
            .map(|(k, v)| (Value::text(k), v))
            .collect(),
    )
}

fn descriptor(id: &[u8]) -> Value {
    text_map(vec![
        ("id", Value::Bytes(id.to_vec())),
        ("type", Value::text("public-key")),
    ])
}

fn random<const N: usize>() -> Result<[u8; N], HwError> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| HwError::Protocol("random"))?;
    Ok(b)
}

/// Section 6.4.
pub(crate) fn get_info<D: HidDevice>(
    ch: &mut Channel<D>,
    ui: &dyn Interaction,
) -> Result<Info, HwError> {
    let r = call(ch, GET_INFO, None, ui)?;
    let texts = |key| -> Vec<&str> {
        r.get_int(key)
            .and_then(Value::as_array)
            .unwrap_or_default()
            .iter()
            .filter_map(Value::as_text)
            .collect()
    };
    let options = r.get_int(4);
    let option = |name: &str| {
        options
            .and_then(|o| o.get_text(name))
            .and_then(Value::as_bool)
    };
    let protocols = r
        .get_int(6)
        .and_then(Value::as_array)
        .unwrap_or_default()
        .iter()
        .filter_map(|v| match v {
            Value::Uint(u) => Some(*u),
            _ => None,
        })
        .collect();
    let size = |key| {
        r.get_int(key)
            .and_then(Value::as_int)
            .and_then(|n| usize::try_from(n).ok())
    };
    Ok(Info {
        hmac_secret: texts(2).contains(&"hmac-secret"),
        client_pin: option("clientPin"),
        pin_uv_auth_token: option("pinUvAuthToken") == Some(true),
        protocols,
        max_msg_size: size(5).unwrap_or(DEFAULT_MAX_MSG).max(DEFAULT_MAX_MSG),
        max_cred_count: size(7),
    })
}

/// The PIN as the authenticator expects it: Unicode NFC, UTF-8
/// (section 6.5.5.5).
fn normalized_pin(pin: &Pin) -> Result<Zeroizing<Vec<u8>>, HwError> {
    let text = std::str::from_utf8(pin.expose()).map_err(|_| HwError::WrongPin)?;
    let mut out = Zeroizing::new(Vec::with_capacity(text.len() * 3));
    let mut buf = [0u8; 4];
    for c in text.nfc() {
        out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
    }
    zeroize::Zeroize::zeroize(&mut buf);
    Ok(out)
}

/// A new key agreement (section 6.5.5.4).
fn key_agreement<D: HidDevice>(
    ch: &mut Channel<D>,
    protocol: Protocol,
    ui: &dyn Interaction,
) -> Result<(Value, pin::Shared), HwError> {
    let r = call(
        ch,
        CLIENT_PIN,
        Some(&int_map(vec![
            (1, Value::Uint(protocol.number())),
            (2, Value::Uint(GET_KEY_AGREEMENT)),
        ])),
        ui,
    )?;
    let theirs = r
        .get_int(1)
        .ok_or(HwError::Protocol("no key agreement key"))?;
    pin::encapsulate(protocol, theirs)
}

/// A pinUvAuthToken with `permissions` for [`RP_ID`]
/// (sections 6.5.5.7.1 and 6.5.5.7.2). The PIN is asked for before the key
/// agreement, as the specification recommends.
fn pin_token<D: HidDevice>(
    ch: &mut Channel<D>,
    info: &Info,
    permissions: u64,
    ui: &dyn Interaction,
) -> Result<(Protocol, Zeroizing<Vec<u8>>), HwError> {
    match info.client_pin {
        Some(true) => {}
        Some(false) => return Err(HwError::PinNotSet),
        None => return Err(HwError::Unsupported),
    }
    let supported = if info.protocols.is_empty() {
        vec![1]
    } else {
        info.protocols.clone()
    };
    let protocol = Protocol::choose(&supported).ok_or(HwError::Unsupported)?;

    let r = call(
        ch,
        CLIENT_PIN,
        Some(&int_map(vec![
            (1, Value::Uint(protocol.number())),
            (2, Value::Uint(GET_PIN_RETRIES)),
        ])),
        ui,
    )?;
    let retries = r.get_int(3).and_then(Value::as_int);
    if retries == Some(0) {
        return Err(HwError::PinBlocked);
    }
    let retries = retries.and_then(|n| u8::try_from(n).ok());
    let typed = ui.pin(retries).ok_or(HwError::Cancelled)?;
    let pin = normalized_pin(&typed)?;
    drop(typed);
    let hash = Zeroizing::new(Sha256::digest(&pin[..]));
    drop(pin);

    let (platform_key, shared) = key_agreement(ch, protocol, ui)?;
    let pin_hash_enc = shared.encrypt(hash.get(..16).unwrap_or_default())?;
    let mut params = vec![
        (1, Value::Uint(protocol.number())),
        (3, platform_key),
        (6, Value::Bytes(pin_hash_enc)),
    ];
    if info.pin_uv_auth_token {
        params.push((2, Value::Uint(GET_TOKEN_WITH_PERMISSIONS)));
        params.push((9, Value::Uint(permissions)));
        params.push((10, Value::text(RP_ID)));
    } else {
        params.push((2, Value::Uint(GET_PIN_TOKEN)));
    }
    let r = call(ch, CLIENT_PIN, Some(&int_map(params)), ui)?;
    let enc = r
        .get_int(2)
        .and_then(Value::as_bytes)
        .ok_or(HwError::Protocol("no PIN token"))?;
    let token = shared.decrypt(enc)?;
    if token.len() != 16 && token.len() != 32 {
        return Err(HwError::Protocol("PIN token length"));
    }
    Ok((protocol, token))
}

/// The parts of authenticator data Aurum checks (WebAuthn section 6.1).
struct AuthData {
    flags: u8,
    credential_id: Option<Vec<u8>>,
    extensions: Option<Value>,
}

fn parse_auth_data(data: &[u8]) -> Result<AuthData, HwError> {
    let bad = |why| HwError::Protocol(why);
    if data.len() < 37 {
        return Err(bad("authenticator data too short"));
    }
    let (rp_hash, rest) = data.split_at(32);
    if rp_hash != Sha256::digest(RP_ID.as_bytes()).as_slice() {
        return Err(bad("answer for another relying party"));
    }
    let (&flags, rest) = rest.split_first().ok_or(bad("flags"))?;
    let mut rest = rest.get(4..).ok_or(bad("counter"))?;
    let mut credential_id = None;
    if flags & FLAG_AT != 0 {
        let after_aaguid = rest.get(16..).ok_or(bad("attested data"))?;
        let (len, tail) = after_aaguid
            .split_at_checked(2)
            .ok_or(bad("credential length"))?;
        let len = usize::from(u16::from_be_bytes([
            *len.first().ok_or(bad("length"))?,
            *len.get(1).ok_or(bad("length"))?,
        ]));
        if len == 0 || len > MAX_CREDENTIAL_ID_LEN {
            return Err(bad("credential ID length"));
        }
        let (id, tail) = tail.split_at_checked(len).ok_or(bad("credential ID"))?;
        credential_id = Some(id.to_vec());
        // Skip the credential public key.
        let (_, tail) = cbor::decode_prefix(tail).map_err(|e| bad(e.0))?;
        rest = tail;
    }
    let extensions = if flags & FLAG_ED != 0 {
        Some(cbor::decode(rest).map_err(|e| bad(e.0))?)
    } else if rest.is_empty() {
        None
    } else {
        return Err(bad("trailing authenticator data"));
    };
    Ok(AuthData {
        flags,
        credential_id,
        extensions,
    })
}

/// Section 6.1: a non-discoverable ES256 credential with `hmac-secret`,
/// created with a PIN token, so the key verifies the user.
pub(crate) fn make_credential<D: HidDevice>(
    ch: &mut Channel<D>,
    info: &Info,
    exclude: &[&[u8]],
    ui: &dyn Interaction,
) -> Result<Vec<u8>, HwError> {
    if !info.hmac_secret {
        return Err(HwError::Unsupported);
    }
    if info.max_cred_count.is_some_and(|max| exclude.len() > max) {
        return Err(HwError::Protocol(
            "too many enrolled keys for this security key",
        ));
    }
    let (protocol, token) = pin_token(ch, info, PERMISSION_MC, ui)?;
    let client_data_hash = random::<32>()?;
    let mut params = vec![
        (1, Value::Bytes(client_data_hash.to_vec())),
        (
            2,
            text_map(vec![
                ("id", Value::text(RP_ID)),
                ("name", Value::text("Aurum")),
            ]),
        ),
        (
            3,
            text_map(vec![
                ("id", Value::Bytes(random::<16>()?.to_vec())),
                ("name", Value::text("Aurum vault")),
            ]),
        ),
        (
            4,
            Value::Array(vec![text_map(vec![
                ("alg", Value::int(ES256)),
                ("type", Value::text("public-key")),
            ])]),
        ),
        (6, text_map(vec![("hmac-secret", Value::Bool(true))])),
        (7, text_map(vec![("rk", Value::Bool(false))])),
        (
            8,
            Value::Bytes(pin::authenticate(protocol, &token, &client_data_hash)?),
        ),
        (9, Value::Uint(protocol.number())),
    ];
    if !exclude.is_empty() {
        params.push((
            5,
            Value::Array(exclude.iter().map(|c| descriptor(c)).collect()),
        ));
    }
    let request = int_map(params);
    if request.encode().len() + 1 > info.max_msg_size {
        return Err(HwError::Protocol(
            "too many enrolled keys for this security key",
        ));
    }
    let r = call(ch, MAKE_CREDENTIAL, Some(&request), ui)?;
    let auth = r
        .get_int(2)
        .and_then(Value::as_bytes)
        .ok_or(HwError::Protocol("no authenticator data"))?;
    check_created(auth)
}

/// Authenticator data from a user-verified operation for [`RP_ID`].
fn verified(data: &[u8]) -> Result<AuthData, HwError> {
    let auth = parse_auth_data(data)?;
    // The key keeps separate secrets for verified and unverified use
    // (CTAP 2.1 section 12.5); only the verified one is ever used.
    if auth.flags & FLAG_UP == 0 || auth.flags & FLAG_UV == 0 {
        return Err(HwError::Protocol("the key did not verify the user"));
    }
    Ok(auth)
}

/// Checks the authenticator data of a new credential: our relying party,
/// user verified, `hmac-secret` enabled. Returns the credential ID.
pub(crate) fn check_created(data: &[u8]) -> Result<Vec<u8>, HwError> {
    let auth = verified(data)?;
    let created = auth
        .extensions
        .as_ref()
        .and_then(|e| e.get_text("hmac-secret"))
        .and_then(Value::as_bool);
    if created != Some(true) {
        return Err(HwError::Unsupported);
    }
    auth.credential_id
        .ok_or(HwError::Protocol("no credential in response"))
}

/// Checks the authenticator data of an assertion: our relying party and
/// user verified.
#[cfg_attr(not(windows), allow(dead_code))] // Used by the Windows factor.
pub(crate) fn check_asserted(data: &[u8]) -> Result<(), HwError> {
    verified(data).map(drop)
}

/// A silent check that this key holds `credential_id`: an assertion request
/// without user presence or verification (section 6.2, "pre-flight").
/// `Ok(false)` only when the key says it has no such credential; other
/// answers are treated as "maybe".
pub(crate) fn has_credential<D: HidDevice>(
    ch: &mut Channel<D>,
    credential_id: &[u8],
    ui: &dyn Interaction,
) -> Result<bool, HwError> {
    let request = int_map(vec![
        (1, Value::text(RP_ID)),
        (2, Value::Bytes(random::<32>()?.to_vec())),
        (3, Value::Array(vec![descriptor(credential_id)])),
        (5, text_map(vec![("up", Value::Bool(false))])),
    ]);
    match call(ch, GET_ASSERTION, Some(&request), ui) {
        Ok(_) => Ok(true),
        Err(HwError::NotFound) => Ok(false),
        Err(HwError::Timeout) => Err(HwError::Timeout),
        Err(_) => Ok(true),
    }
}

/// Section 6.2 with the `hmac-secret` extension (section 12.5), with user
/// verification by PIN. Returns `output1`.
pub(crate) fn hmac_secret<D: HidDevice>(
    ch: &mut Channel<D>,
    info: &Info,
    credential_id: &[u8],
    salt: &[u8; FIDO2_SECRET_LEN],
    ui: &dyn Interaction,
) -> Result<HardwareSecret, HwError> {
    if !info.hmac_secret {
        return Err(HwError::Unsupported);
    }
    let (protocol, token) = pin_token(ch, info, PERMISSION_GA, ui)?;
    let (platform_key, shared) = key_agreement(ch, protocol, ui)?;
    let salt_enc = shared.encrypt(salt)?;
    let salt_auth = shared.authenticate(&salt_enc)?;
    let mut ext = vec![
        (1, platform_key),
        (2, Value::Bytes(salt_enc)),
        (3, Value::Bytes(salt_auth)),
    ];
    if protocol != Protocol::One {
        ext.push((4, Value::Uint(protocol.number())));
    }
    let client_data_hash = random::<32>()?;
    let request = int_map(vec![
        (1, Value::text(RP_ID)),
        (2, Value::Bytes(client_data_hash.to_vec())),
        (3, Value::Array(vec![descriptor(credential_id)])),
        (4, text_map(vec![("hmac-secret", int_map(ext))])),
        (
            6,
            Value::Bytes(pin::authenticate(protocol, &token, &client_data_hash)?),
        ),
        (7, Value::Uint(protocol.number())),
    ]);
    drop(token);
    let r = call(ch, GET_ASSERTION, Some(&request), ui)?;
    if let Some(cred) = r.get_int(1)
        && cred.get_text("id").and_then(Value::as_bytes) != Some(credential_id)
    {
        return Err(HwError::Protocol("assertion for another credential"));
    }
    let auth = r
        .get_int(2)
        .and_then(Value::as_bytes)
        .ok_or(HwError::Protocol("no authenticator data"))?;
    let auth = verified(auth)?;
    let enc = auth
        .extensions
        .as_ref()
        .and_then(|e| e.get_text("hmac-secret"))
        .and_then(Value::as_bytes)
        .ok_or(HwError::Unsupported)?;
    let out = shared.decrypt(enc)?;
    if out.len() != FIDO2_SECRET_LEN {
        return Err(HwError::Protocol("hmac-secret output length"));
    }
    Ok(HardwareSecret::new(out.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_codes_map_to_user_errors() {
        assert_eq!(status_error(0x2e), HwError::NotFound);
        assert_eq!(status_error(0x19), HwError::AlreadyEnrolled);
        assert_eq!(status_error(0x31), HwError::WrongPin);
        assert_eq!(status_error(0x32), HwError::PinBlocked);
        assert_eq!(status_error(0x35), HwError::PinNotSet);
        assert_eq!(status_error(0x2f), HwError::Timeout);
        assert!(matches!(status_error(0x7f), HwError::Protocol(_)));
    }

    fn auth_data(flags: u8, tail: &[u8]) -> Vec<u8> {
        let mut d = Sha256::digest(RP_ID.as_bytes()).to_vec();
        d.push(flags);
        d.extend_from_slice(&[0, 0, 0, 1]);
        d.extend_from_slice(tail);
        d
    }

    #[test]
    fn created_and_asserted_checks() {
        let ext = text_map(vec![("hmac-secret", Value::Bool(true))]).encode();
        let mut attested = vec![0; 16];
        attested.extend_from_slice(&[0, 2, 7, 7]);
        attested.extend(int_map(vec![(1, Value::int(2))]).encode());
        attested.extend_from_slice(&ext);
        let all = FLAG_UP | FLAG_UV | FLAG_AT | FLAG_ED;
        assert_eq!(
            check_created(&auth_data(all, &attested)).unwrap(),
            vec![7, 7]
        );
        assert!(check_created(&auth_data(all & !FLAG_UV, &attested)).is_err());
        let no_ext = &attested[..attested.len() - ext.len()];
        assert_eq!(
            check_created(&auth_data(FLAG_UP | FLAG_UV | FLAG_AT, no_ext)),
            Err(HwError::Unsupported)
        );
        check_asserted(&auth_data(FLAG_UP | FLAG_UV, &[])).unwrap();
        assert!(check_asserted(&auth_data(FLAG_UP, &[])).is_err());
    }

    #[test]
    fn auth_data_checks() {
        // Assertion with extensions.
        let ext = text_map(vec![("hmac-secret", Value::Bytes(vec![1; 32]))]).encode();
        let a = parse_auth_data(&auth_data(FLAG_UP | FLAG_UV | FLAG_ED, &ext)).unwrap();
        assert!(a.extensions.is_some() && a.credential_id.is_none());

        // Attested credential data.
        let mut tail = vec![0u8; 16];
        tail.extend_from_slice(&[0, 3, 7, 8, 9]);
        tail.extend_from_slice(&int_map(vec![(1, Value::Uint(2))]).encode());
        let a = parse_auth_data(&auth_data(FLAG_UP | FLAG_AT, &tail)).unwrap();
        assert_eq!(a.credential_id.unwrap(), vec![7, 8, 9]);

        // Wrong RP, truncation, bad lengths, trailing bytes.
        let mut wrong = auth_data(FLAG_UP, &[]);
        wrong[0] ^= 1;
        assert!(parse_auth_data(&wrong).is_err());
        assert!(parse_auth_data(&auth_data(FLAG_UP, &[])[..36]).is_err());
        let mut zero = vec![0u8; 16];
        zero.extend_from_slice(&[0, 0]);
        assert!(parse_auth_data(&auth_data(FLAG_AT, &zero)).is_err());
        let mut long = vec![0u8; 16];
        long.extend_from_slice(&[0x04, 0x00]);
        long.extend(std::iter::repeat_n(1, 1024));
        assert!(parse_auth_data(&auth_data(FLAG_AT, &long)).is_err());
        assert!(parse_auth_data(&auth_data(FLAG_UP, &[1])).is_err());
        assert!(parse_auth_data(&auth_data(FLAG_ED, &[0xff])).is_err());
    }

    #[test]
    fn pins_are_nfc_normalized() {
        let a = normalized_pin(&Pin::new("caf\u{e9}".as_bytes().to_vec())).unwrap();
        let b = normalized_pin(&Pin::new("cafe\u{301}".as_bytes().to_vec())).unwrap();
        assert_eq!(&a[..], &b[..]);
    }
}
