# ADR 0017: FIDO2 on Windows through webauthn.dll

- **Status:** Accepted
- **Date:** 2026-12-12
- **Phase:** 1b

## Context

ADR 0015 (option A) puts Windows FIDO2 on the system WebAuthn API, because
raw FIDO HID access on Windows needs administrator rights. This ADR records
how `aurum-os` binds that API and how `aurum-hw` uses it.

## Decision

- `aurum-os::webauthn` loads `webauthn.dll` on first use with
  `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)` and resolves the
  functions with `GetProcAddress`. It does not link the DLL at load time.
  This has two effects:
  - A DLL planted in the application directory or on the search path is
    never loaded.
  - On a Windows release without the API, Aurum still starts, and only
    FIDO2 reports "unsupported".
- API version 4 or later is required. It is the first version with
  `hmac-secret` salt inputs on assertions (`pHmacSecretSaltValues`,
  get-assertion options version 6, assertion version 3).
- Make-credential has the following settings:
  - Options version 5.
  - A cross-platform (roaming) authenticator.
  - User verification required.
  - No resident key.
  - No attestation.
  - ES256 only.
  - The `hmac-secret` extension set to TRUE.
  - The vault's existing credential IDs as the exclude list.
  - A random 32-byte user handle, so the key learns nothing about the
    vault.
- Get-assertion has the following settings:
  - Options version 6.
  - User verification required.
  - The slot's credential as the only allowed one.
  - The slot's salt as the global `hmac-secret` salt.
  - `WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG` set, so Windows passes
    the salt to the key raw instead of applying the WebAuthn PRF hash. A
    credential then gives the same secret on Windows and Linux.
- The safe wrapper bounds and copies everything Windows returns, frees
  results exactly once through drop guards, and overwrites Windows' copy of
  the `hmac-secret` output with zeros before freeing it.
- `aurum-hw::WebAuthnFactor` checks the following again, with the same
  code the Linux client uses:
  - The rpIdHash.
  - The UP and UV flags.
  - `hmac-secret` enabled at creation.
  - That the returned credential ID matches.
- Failure `HRESULT`s are classified from the values `webauthn.h` lists for
  `WebAuthNGetErrorName`. `NTE_EXISTS` means already enrolled. Cancel,
  timeout, not found and not supported map to the matching `HwError`.

## Sources

- Microsoft `webauthn.h` (github.com/microsoft/webauthn): API version
  history, structure versions, the `hmac-secret` extension input, the raw
  salt flag, and the error-name list.
- `windows-sys` 0.61.2 bindings (`Win32_Networking_WindowsWebServices`,
  `Win32_System_LibraryLoader`, `Win32_UI_WindowsAndMessaging`).
- Microsoft documentation for `LoadLibraryExW` and
  `LOAD_LIBRARY_SEARCH_SYSTEM32`, and `HRESULT_FROM_WIN32` in `winerror.h`.
- WebAuthn Level 3, sections 5.8.1 (client data) and 6.1 (authenticator
  data). RFC 4648 section 5 (base64url), with its test vectors.

## Consequences

- No administrator rights and no C library on Windows. The PIN and touch
  prompts are Windows' own, so `Interaction` is not used there.
- The code is checked by clippy for the Windows target in CI. Its unit tests
  cover the pure logic only. The real API path needs manual testing on
  Windows with real keys (`docs/hardware-testing.md`).

## Not verified

- That Windows accepts the RP ID `aurum.invalid` from a desktop
  application, and does not validate `clientDataJSON` beyond hashing it.
  Manual test on Windows with a real key before release.
- Which Windows 10 and 11 builds ship API version 4. Older builds get
  `HwError::Unsupported`.
- Whether every key's assertion through Windows sets the UV flag when a PIN
  is used. The CTAP specification says it must; Aurum refuses the
  assertion if it does not.

## New dependencies

- `zeroize` (MIT OR Apache-2.0) in `aurum-os`, Windows only: wipes the
  `hmac-secret` output copied from Windows. Already in the tree.
- New `windows-sys` features only (`Win32_Networking_WindowsWebServices`,
  `Win32_System_LibraryLoader`, `Win32_UI_WindowsAndMessaging`); no new
  crate.
