// SPDX-License-Identifier: GPL-3.0-only

//! FIDO2 on Windows through the system WebAuthn API (`webauthn.dll`).
//!
//! Windows reserves raw FIDO HID access for administrators. Applications use
//! this API instead: Windows shows its own prompts for the PIN and the touch.
//! The functions here are thin, safe wrappers. Everything they return is
//! checked again by the caller (`aurum-hw`), which owns the policy.
//!
//! `webauthn.dll` is loaded on first use from the System32 directory only
//! (`LOAD_LIBRARY_SEARCH_SYSTEM32`), never from the application directory or
//! the search path, so a planted DLL cannot stand in for it. On Windows
//! releases without it, or with an API older than version 4, every call
//! returns [`Error::Unavailable`].
//!
//! Source: Microsoft `webauthn.h` (github.com/microsoft/webauthn), and the
//! `windows-sys` 0.61 bindings of the same structures.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{
    ERROR_CANCELLED, ERROR_NOT_SUPPORTED, ERROR_TIMEOUT, FARPROC, HWND, NTE_DEVICE_NOT_FOUND,
    NTE_EXISTS, NTE_INVALID_PARAMETER, NTE_NOT_FOUND, NTE_NOT_SUPPORTED,
    NTE_TOKEN_KEYSET_STORAGE_FULL, NTE_USER_CANCELLED,
};
use windows_sys::Win32::Networking::WindowsWebServices::{
    WEBAUTHN_API_VERSION_4, WEBAUTHN_ASSERTION, WEBAUTHN_ASSERTION_VERSION_3,
    WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
    WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM, WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS,
    WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_6,
    WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG, WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS,
    WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_5, WEBAUTHN_CLIENT_DATA,
    WEBAUTHN_CLIENT_DATA_CURRENT_VERSION, WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256,
    WEBAUTHN_COSE_CREDENTIAL_PARAMETER, WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
    WEBAUTHN_COSE_CREDENTIAL_PARAMETERS, WEBAUTHN_CREDENTIAL, WEBAUTHN_CREDENTIAL_ATTESTATION,
    WEBAUTHN_CREDENTIAL_CURRENT_VERSION, WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY, WEBAUTHN_CREDENTIALS,
    WEBAUTHN_CTAP_ONE_HMAC_SECRET_LENGTH, WEBAUTHN_EXTENSION, WEBAUTHN_EXTENSIONS,
    WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET, WEBAUTHN_HASH_ALGORITHM_SHA_256,
    WEBAUTHN_HMAC_SECRET_SALT, WEBAUTHN_HMAC_SECRET_SALT_VALUES, WEBAUTHN_RP_ENTITY_INFORMATION,
    WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION, WEBAUTHN_USER_ENTITY_INFORMATION,
    WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
    WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow;
use windows_sys::core::{BOOL, HRESULT, PCWSTR};
use zeroize::Zeroizing;

/// The `hmac-secret` output length.
pub const HMAC_SECRET_LEN: usize = WEBAUTHN_CTAP_ONE_HMAC_SECRET_LENGTH as usize;

/// Longest credential ID accepted from Windows (WebAuthn Level 3, 6.1).
const MAX_CREDENTIAL_ID: usize = 1023;

/// Longest authenticator data accepted from Windows: far above anything a
/// non-resident ES256 credential produces.
const MAX_AUTH_DATA: usize = 4096;

/// Why a WebAuthn call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// `webauthn.dll` is missing or older than API version 4.
    Unavailable,
    /// The request could not be expressed (a string with a NUL, a list too
    /// long for a `DWORD`).
    InvalidInput,
    /// Windows answered with a structure Aurum does not accept.
    Malformed(&'static str),
    /// The call failed.
    Failed(Failure),
}

/// What a failed call means, from the `HRESULT` values `webauthn.h` lists
/// for `WebAuthNGetErrorName`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// `NTE_EXISTS`: the key holds an excluded credential.
    Exists,
    /// The user cancelled (`NTE_USER_CANCELLED`, `ERROR_CANCELLED`).
    Cancelled,
    /// `ERROR_TIMEOUT`.
    TimedOut,
    /// No key, or no key holding the credential (`NTE_NOT_FOUND`,
    /// `NTE_DEVICE_NOT_FOUND`).
    NotFound,
    /// The key or platform lacks a required feature (`NTE_NOT_SUPPORTED`,
    /// `ERROR_NOT_SUPPORTED`, `NTE_TOKEN_KEYSET_STORAGE_FULL`).
    NotSupported,
    /// `NTE_INVALID_PARAMETER`.
    InvalidParameter,
    /// Any other result code.
    Other(HRESULT),
}

/// `HRESULT_FROM_WIN32` from `winerror.h`, for positive Win32 codes.
const fn from_win32(code: u32) -> HRESULT {
    ((code & 0xFFFF) | 0x8007_0000) as HRESULT
}

/// Classifies a failed `HRESULT`.
pub fn classify(hr: HRESULT) -> Failure {
    match hr {
        NTE_EXISTS => Failure::Exists,
        NTE_USER_CANCELLED => Failure::Cancelled,
        x if x == from_win32(ERROR_CANCELLED) => Failure::Cancelled,
        x if x == from_win32(ERROR_TIMEOUT) => Failure::TimedOut,
        NTE_NOT_FOUND | NTE_DEVICE_NOT_FOUND => Failure::NotFound,
        NTE_NOT_SUPPORTED | NTE_TOKEN_KEYSET_STORAGE_FULL => Failure::NotSupported,
        x if x == from_win32(ERROR_NOT_SUPPORTED) => Failure::NotSupported,
        NTE_INVALID_PARAMETER => Failure::InvalidParameter,
        other => Failure::Other(other),
    }
}

/// A new credential with `hmac-secret`.
#[derive(Debug)]
pub struct MakeCredential<'a> {
    /// The relying party ID.
    pub rp_id: &'a str,
    /// The relying party name shown by Windows.
    pub rp_name: &'a str,
    /// The user handle, at most 64 bytes.
    pub user_id: &'a [u8],
    /// The user name shown by Windows.
    pub user_name: &'a str,
    /// Client data; Windows hashes it with SHA-256.
    pub client_data_json: &'a [u8],
    /// Credential IDs the key must not already hold.
    pub exclude: &'a [&'a [u8]],
    /// A hint for how long Windows waits.
    pub timeout_ms: u32,
    /// The window Windows' prompts belong to; `None` for the foreground one.
    pub window: Option<isize>,
}

/// What Windows returned for a new credential.
#[derive(Debug)]
pub struct Attestation {
    /// The raw authenticator data, for the caller to check.
    pub authenticator_data: Vec<u8>,
    /// The credential ID Windows extracted.
    pub credential_id: Vec<u8>,
}

/// An assertion with an `hmac-secret` salt, passed to the key unchanged.
#[derive(Debug)]
pub struct GetAssertion<'a> {
    /// The relying party ID.
    pub rp_id: &'a str,
    /// Client data; Windows hashes it with SHA-256.
    pub client_data_json: &'a [u8],
    /// The credentials to try.
    pub allow: &'a [&'a [u8]],
    /// The raw `hmac-secret` salt.
    pub salt: &'a [u8; HMAC_SECRET_LEN],
    /// A hint for how long Windows waits.
    pub timeout_ms: u32,
    /// The window Windows' prompts belong to; `None` for the foreground one.
    pub window: Option<isize>,
}

/// What Windows returned for an assertion.
pub struct Assertion {
    /// The raw authenticator data, for the caller to check.
    pub authenticator_data: Vec<u8>,
    /// The credential that answered.
    pub credential_id: Vec<u8>,
    /// The decrypted `hmac-secret` output.
    pub hmac_secret: Zeroizing<[u8; HMAC_SECRET_LEN]>,
}

impl std::fmt::Debug for Assertion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Assertion")
            .field("authenticator_data", &self.authenticator_data)
            .field("credential_id", &self.credential_id)
            .field("hmac_secret", &"[REDACTED]")
            .finish()
    }
}

// Function types, as `webauthn.h` declares them (and `windows-sys` binds them).
type VersionFn = unsafe extern "system" fn() -> u32;
type MakeFn = unsafe extern "system" fn(
    HWND,
    *const WEBAUTHN_RP_ENTITY_INFORMATION,
    *const WEBAUTHN_USER_ENTITY_INFORMATION,
    *const WEBAUTHN_COSE_CREDENTIAL_PARAMETERS,
    *const WEBAUTHN_CLIENT_DATA,
    *const WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS,
    *mut *mut WEBAUTHN_CREDENTIAL_ATTESTATION,
) -> HRESULT;
type GetFn = unsafe extern "system" fn(
    HWND,
    PCWSTR,
    *const WEBAUTHN_CLIENT_DATA,
    *const WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS,
    *mut *mut WEBAUTHN_ASSERTION,
) -> HRESULT;
type FreeAttestationFn = unsafe extern "system" fn(*const WEBAUTHN_CREDENTIAL_ATTESTATION);
type FreeAssertionFn = unsafe extern "system" fn(*const WEBAUTHN_ASSERTION);

/// The resolved entry points. The module is never unloaded.
struct Api {
    make: MakeFn,
    get: GetFn,
    free_attestation: FreeAttestationFn,
    free_assertion: FreeAssertionFn,
}

static API: OnceLock<Option<Api>> = OnceLock::new();

fn api() -> Result<&'static Api, Error> {
    API.get_or_init(load).as_ref().ok_or(Error::Unavailable)
}

/// The WebAuthn API version, or `None` when `webauthn.dll` is missing.
pub fn api_version() -> Option<u32> {
    let module = module()?;
    let version = symbol(module, c"WebAuthNGetApiVersionNumber")?;
    // SAFETY: the symbol has the signature `webauthn.h` declares for
    // `WebAuthNGetApiVersionNumber`, which `VersionFn` repeats.
    let version: VersionFn = unsafe { std::mem::transmute::<_, VersionFn>(version) };
    // SAFETY: takes no arguments and only returns a number.
    Some(unsafe { version() })
}

fn module() -> Option<windows_sys::Win32::Foundation::HMODULE> {
    let name = wide("webauthn.dll").ok()?;
    // SAFETY: `name` is a NUL-terminated UTF-16 string that outlives the
    // call; the file handle argument must be null.
    let module = unsafe {
        LoadLibraryExW(
            name.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    (!module.is_null()).then_some(module)
}

type RawFn = unsafe extern "system" fn() -> isize;

fn symbol(module: windows_sys::Win32::Foundation::HMODULE, name: &std::ffi::CStr) -> Option<RawFn> {
    // SAFETY: `module` is a loaded module handle and `name` a NUL-terminated
    // ANSI string that outlives the call.
    let f: FARPROC = unsafe { GetProcAddress(module, name.as_ptr().cast::<u8>()) };
    f
}

fn load() -> Option<Api> {
    if api_version()? < WEBAUTHN_API_VERSION_4 {
        return None;
    }
    let module = module()?;
    let make = symbol(module, c"WebAuthNAuthenticatorMakeCredential")?;
    let get = symbol(module, c"WebAuthNAuthenticatorGetAssertion")?;
    let free_attestation = symbol(module, c"WebAuthNFreeCredentialAttestation")?;
    let free_assertion = symbol(module, c"WebAuthNFreeAssertion")?;
    Some(Api {
        // SAFETY: each symbol has the signature `webauthn.h` declares for
        // the function of that name; the type aliases above repeat them.
        make: unsafe { std::mem::transmute::<RawFn, MakeFn>(make) },
        // SAFETY: as above, for `WebAuthNAuthenticatorGetAssertion`.
        get: unsafe { std::mem::transmute::<RawFn, GetFn>(get) },
        // SAFETY: as above, for `WebAuthNFreeCredentialAttestation`.
        free_attestation: unsafe {
            std::mem::transmute::<RawFn, FreeAttestationFn>(free_attestation)
        },
        // SAFETY: as above, for `WebAuthNFreeAssertion`.
        free_assertion: unsafe { std::mem::transmute::<RawFn, FreeAssertionFn>(free_assertion) },
    })
}

/// A NUL-terminated UTF-16 copy of `s`.
fn wide(s: &str) -> Result<Vec<u16>, Error> {
    if s.contains('\0') {
        return Err(Error::InvalidInput);
    }
    Ok(s.encode_utf16().chain(Some(0)).collect())
}

fn dword(n: usize) -> Result<u32, Error> {
    u32::try_from(n).map_err(|_| Error::InvalidInput)
}

fn parent(window: Option<isize>) -> HWND {
    match window {
        Some(handle) => handle as HWND,
        // SAFETY: takes no arguments; may return null, which WebAuthn then
        // rejects with an error rather than misbehaving.
        None => unsafe { GetForegroundWindow() },
    }
}

/// Copies `len` bytes Windows returned, after checking the bound.
fn copy_out(p: *const u8, len: u32, max: usize, what: &'static str) -> Result<Vec<u8>, Error> {
    let len = usize::try_from(len).map_err(|_| Error::Malformed(what))?;
    if len == 0 || len > max || p.is_null() {
        return Err(Error::Malformed(what));
    }
    // SAFETY: Windows documents `p` as pointing to `len` readable bytes
    // owned by the result structure, which is alive until we free it.
    let bytes = unsafe { std::slice::from_raw_parts(p, len) };
    Ok(bytes.to_vec())
}

/// Credential descriptors that borrow `ids`.
fn credentials(ids: &[&[u8]]) -> Result<Vec<WEBAUTHN_CREDENTIAL>, Error> {
    ids.iter()
        .map(|id| {
            Ok(WEBAUTHN_CREDENTIAL {
                dwVersion: WEBAUTHN_CREDENTIAL_CURRENT_VERSION,
                cbId: dword(id.len())?,
                // Windows only reads the ID; the API type is not const.
                pbId: id.as_ptr().cast_mut(),
                pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
            })
        })
        .collect()
}

fn client_data(json: &[u8]) -> Result<WEBAUTHN_CLIENT_DATA, Error> {
    Ok(WEBAUTHN_CLIENT_DATA {
        dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
        cbClientDataJSON: dword(json.len())?,
        pbClientDataJSON: json.as_ptr().cast_mut(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    })
}

/// Frees an attestation when dropped.
struct AttestationGuard<'a>(&'a Api, *mut WEBAUTHN_CREDENTIAL_ATTESTATION);

impl Drop for AttestationGuard<'_> {
    fn drop(&mut self) {
        if !self.1.is_null() {
            // SAFETY: the pointer came from `WebAuthNAuthenticatorMakeCredential`
            // and is freed exactly once, here.
            unsafe { (self.0.free_attestation)(self.1) }
        }
    }
}

/// Frees an assertion when dropped.
struct AssertionGuard<'a>(&'a Api, *mut WEBAUTHN_ASSERTION);

impl Drop for AssertionGuard<'_> {
    fn drop(&mut self) {
        if !self.1.is_null() {
            // SAFETY: the pointer came from `WebAuthNAuthenticatorGetAssertion`
            // and is freed exactly once, here.
            unsafe { (self.0.free_assertion)(self.1) }
        }
    }
}

/// Creates a non-resident ES256 credential with `hmac-secret` on a
/// roaming key, with user verification required.
pub fn make_credential(req: &MakeCredential<'_>) -> Result<Attestation, Error> {
    let api = api()?;
    let rp_id = wide(req.rp_id)?;
    let rp_name = wide(req.rp_name)?;
    let user_name = wide(req.user_name)?;
    let rp = WEBAUTHN_RP_ENTITY_INFORMATION {
        dwVersion: WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
        pwszId: rp_id.as_ptr(),
        pwszName: rp_name.as_ptr(),
        pwszIcon: std::ptr::null(),
    };
    let user = WEBAUTHN_USER_ENTITY_INFORMATION {
        dwVersion: WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
        cbId: dword(req.user_id.len())?,
        pbId: req.user_id.as_ptr().cast_mut(),
        pwszName: user_name.as_ptr(),
        pwszIcon: std::ptr::null(),
        pwszDisplayName: user_name.as_ptr(),
    };
    let mut param = WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
        dwVersion: WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
        pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
        lAlg: WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256,
    };
    let params = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS {
        cCredentialParameters: 1,
        pCredentialParameters: &raw mut param,
    };
    let data = client_data(req.client_data_json)?;
    // "pvExtension must point to a BOOL with the value TRUE" (webauthn.h).
    let mut enable: BOOL = 1;
    let mut extension = WEBAUTHN_EXTENSION {
        pwszExtensionIdentifier: WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET,
        cbExtension: dword(size_of::<BOOL>())?,
        pvExtension: (&raw mut enable).cast::<c_void>(),
    };
    let mut exclude = credentials(req.exclude)?;
    let options = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
        dwVersion: WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_5,
        dwTimeoutMilliseconds: req.timeout_ms,
        CredentialList: WEBAUTHN_CREDENTIALS {
            cCredentials: dword(exclude.len())?,
            pCredentials: exclude.as_mut_ptr(),
        },
        Extensions: WEBAUTHN_EXTENSIONS {
            cExtensions: 1,
            pExtensions: &raw mut extension,
        },
        dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
        bRequireResidentKey: 0,
        dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
        dwAttestationConveyancePreference: WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
        ..Default::default()
    };
    let mut out: *mut WEBAUTHN_CREDENTIAL_ATTESTATION = std::ptr::null_mut();
    // SAFETY: every pointer refers to a live local above with the layout
    // `webauthn.h` declares; Windows only reads the inputs and writes the
    // result pointer, which the guard below frees.
    let hr = unsafe {
        (api.make)(
            parent(req.window),
            &raw const rp,
            &raw const user,
            &raw const params,
            &raw const data,
            &raw const options,
            &raw mut out,
        )
    };
    let guard = AttestationGuard(api, out);
    if hr != 0 {
        return Err(Error::Failed(classify(hr)));
    }
    if guard.1.is_null() {
        return Err(Error::Malformed("no attestation"));
    }
    // SAFETY: Windows returned a valid attestation, alive until `guard`
    // frees it; only plain fields are copied out.
    let att = unsafe { guard.1.read() };
    Ok(Attestation {
        authenticator_data: copy_out(
            att.pbAuthenticatorData,
            att.cbAuthenticatorData,
            MAX_AUTH_DATA,
            "authenticator data",
        )?,
        credential_id: copy_out(
            att.pbCredentialId,
            att.cbCredentialId,
            MAX_CREDENTIAL_ID,
            "credential ID",
        )?,
    })
}

/// Gets an assertion with user verification, passing `salt` to the key's
/// `hmac-secret` extension unchanged
/// (`WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG`).
pub fn get_assertion(req: &GetAssertion<'_>) -> Result<Assertion, Error> {
    let api = api()?;
    let rp_id = wide(req.rp_id)?;
    let data = client_data(req.client_data_json)?;
    let mut allow = credentials(req.allow)?;
    let mut salt = *req.salt;
    let mut global = WEBAUTHN_HMAC_SECRET_SALT {
        cbFirst: dword(salt.len())?,
        pbFirst: salt.as_mut_ptr(),
        cbSecond: 0,
        pbSecond: std::ptr::null_mut(),
    };
    let mut salts = WEBAUTHN_HMAC_SECRET_SALT_VALUES {
        pGlobalHmacSalt: &raw mut global,
        cCredWithHmacSecretSaltList: 0,
        pCredWithHmacSecretSaltList: std::ptr::null_mut(),
    };
    let options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
        dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_6,
        dwTimeoutMilliseconds: req.timeout_ms,
        CredentialList: WEBAUTHN_CREDENTIALS {
            cCredentials: dword(allow.len())?,
            pCredentials: allow.as_mut_ptr(),
        },
        dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
        dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
        dwFlags: WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG,
        pHmacSecretSaltValues: &raw mut salts,
        ..Default::default()
    };
    let mut out: *mut WEBAUTHN_ASSERTION = std::ptr::null_mut();
    // SAFETY: every pointer refers to a live local above with the layout
    // `webauthn.h` declares; Windows only reads the inputs and writes the
    // result pointer, which the guard below frees.
    let hr = unsafe {
        (api.get)(
            parent(req.window),
            rp_id.as_ptr(),
            &raw const data,
            &raw const options,
            &raw mut out,
        )
    };
    let guard = AssertionGuard(api, out);
    if hr != 0 {
        return Err(Error::Failed(classify(hr)));
    }
    if guard.1.is_null() {
        return Err(Error::Malformed("no assertion"));
    }
    // SAFETY: Windows returned a valid assertion, alive until `guard` frees
    // it; only plain fields are copied out.
    let assertion = unsafe { guard.1.read() };
    if assertion.dwVersion < WEBAUTHN_ASSERTION_VERSION_3 || assertion.pHmacSecret.is_null() {
        return Err(Error::Malformed("no hmac-secret output"));
    }
    // SAFETY: `pHmacSecret` is non-null and, from assertion version 3, points
    // to a salt structure owned by the assertion.
    let output = unsafe { assertion.pHmacSecret.read() };
    if usize::try_from(output.cbFirst) != Ok(HMAC_SECRET_LEN) || output.pbFirst.is_null() {
        return Err(Error::Malformed("hmac-secret output length"));
    }
    let mut hmac_secret = Zeroizing::new([0u8; HMAC_SECRET_LEN]);
    // SAFETY: `pbFirst` is non-null and points to `cbFirst` bytes, checked
    // above to be `HMAC_SECRET_LEN`, owned by the assertion.
    let first = unsafe { std::slice::from_raw_parts(output.pbFirst, HMAC_SECRET_LEN) };
    hmac_secret.copy_from_slice(first);
    // Wipe Windows' copy of the secret before it is freed.
    // SAFETY: the same `HMAC_SECRET_LEN` bytes, writable and owned by the
    // assertion; `first` is not used after this point.
    unsafe { output.pbFirst.write_bytes(0, HMAC_SECRET_LEN) };
    Ok(Assertion {
        authenticator_data: copy_out(
            assertion.pbAuthenticatorData,
            assertion.cbAuthenticatorData,
            MAX_AUTH_DATA,
            "authenticator data",
        )?,
        credential_id: copy_out(
            assertion.Credential.pbId,
            assertion.Credential.cbId,
            MAX_CREDENTIAL_ID,
            "credential ID",
        )?,
        hmac_secret,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_strings_are_terminated_and_reject_nul() {
        assert_eq!(wide("ab").unwrap(), vec![0x61, 0x62, 0]);
        assert_eq!(wide("a\0b"), Err(Error::InvalidInput));
    }

    #[test]
    fn result_codes_are_classified() {
        assert_eq!(from_win32(ERROR_CANCELLED), 0x8007_04C7_u32 as HRESULT);
        assert_eq!(classify(NTE_EXISTS), Failure::Exists);
        assert_eq!(classify(0x8007_04C7_u32 as HRESULT), Failure::Cancelled);
        assert_eq!(classify(0x8007_05B4_u32 as HRESULT), Failure::TimedOut);
        assert_eq!(classify(NTE_NOT_FOUND), Failure::NotFound);
        assert_eq!(classify(1), Failure::Other(1));
    }

    #[test]
    fn copy_out_checks_bounds() {
        let bytes = [1u8, 2, 3];
        assert_eq!(copy_out(bytes.as_ptr(), 3, 3, "x").unwrap(), bytes);
        assert!(copy_out(bytes.as_ptr(), 0, 3, "x").is_err());
        assert!(copy_out(bytes.as_ptr(), 3, 2, "x").is_err());
        assert!(copy_out(std::ptr::null(), 3, 3, "x").is_err());
    }

    #[test]
    fn assertion_debug_hides_the_secret() {
        let a = Assertion {
            authenticator_data: vec![],
            credential_id: vec![],
            hmac_secret: Zeroizing::new([7; HMAC_SECRET_LEN]),
        };
        assert!(format!("{a:?}").contains("[REDACTED]"));
        assert!(!format!("{a:?}").contains('7'));
    }
}
