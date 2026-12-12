# ADR 0015: How Aurum talks to real security keys

- **Status:** Accepted (option A)
- **Date:** 2026-12-11
- **Phase:** 1b

## Context

The brief asks for an evaluation of `ctap-hid-fido2` and
`challenge-response` (maintenance, license, quality) before either is
adopted, and for our own HID layer only if neither is acceptable. It also
asks whether the Windows WebAuthn API supports `hmac-secret`, because raw
FIDO HID access on Windows may need administrator rights. This ADR records
the findings and a recommendation. Nothing is adopted until the owner
decides.

## Findings

Registry figures are from the crates.io API on 2026-12-11.

| Crate | Version, last release | Downloads (90 days) | License | Native code pulled in |
| --- | --- | --- | --- | --- |
| `ctap-hid-fido2` | 3.6.1, 38 days ago (since 2020) | 250,635 | MIT | `hidapi` (C, with libudev on Linux) and `ring` or `aws-lc-rs` (C and assembly) |
| `challenge_response` | 0.5.46, 237 days ago (since 2024) | 25,267 | MIT OR Apache-2.0 | `rusb` (libusb, C) on Windows; `nusb` (pure Rust) on Linux, marked experimental |
| `authenticator` (Mozilla) | 0.5.0, 414 days ago | 108,274 | MPL-2.0 | `libudev` on Linux; crypto through NSS or `openssl` (banned) |

**`ctap-hid-fido2`** implements CTAP 2.0 to 2.2 over HID, including
`hmac-secret`. Against it:

- Its README says that on Windows "the security key via HID cannot be
  accessed unless the executing exe has administrator privileges". It does
  not solve the Windows problem.
- Runtime dependencies include `anyhow`, `x509-parser`, `num`, `strum`,
  `base64`, `hex`, `pad`, `ciborium` (which ADR 0009 replaced), `hidapi`
  and a C crypto backend. That is a large new audit surface and two
  bundles of C code, against the brief's preference for RustCrypto.
- Its code unwraps optional input on the `hmac-secret` path
  (`n.unwrap()` in `create_hmacext`), which can panic on caller input.
  Aurum's own code forbids that.

**`challenge_response`** handles YubiKey HMAC-SHA1. Against it: it uses
libusb on Windows, its pure-Rust Linux backend is called experimental by
its own README, it is young with few users, and it adds `rand`, `aes`,
`hmac`, `bitflags` and `structure`.

**Windows WebAuthn API.** Microsoft's `webauthn.h` (github.com/microsoft/
webauthn) and the `windows-sys` bindings Aurum already uses
(feature `Win32_Networking_WindowsWebServices`) both expose:

- `WebAuthNAuthenticatorMakeCredential` and
  `WebAuthNAuthenticatorGetAssertion`, the documented interface browsers
  use, which needs no administrator rights;
- `hmac-secret` salt inputs on assertions (`pHmacSecretSaltValues`, from
  assertion options version 6, API version 4);
- `WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG`, which passes salts to
  the key raw. Without the flag Windows hashes them first as the WebAuthn
  PRF extension does: SHA-256("WebAuthn PRF" ‖ 0x00 ‖ value).

So `hmac-secret` works on Windows without administrator rights, and with
the raw flag a vault enrolled on Windows gives the same output as one
enrolled on Linux.

**Linux.** FIDO keys appear as `/dev/hidraw*`. CTAPHID framing is plain
64-byte reads and writes on that file, so FIDO2 needs no `ioctl` and no
`unsafe`. Access needs a udev rule (or a distribution that already grants
seat users access to security keys). YubiKey HMAC-SHA1 goes through the
OTP interface's HID feature reports, which on Linux need the
`HIDIOCSFEATURE` and `HIDIOCGFEATURE` ioctls, and on Windows `HidD_SetFeature`
and `HidD_GetFeature`. Both are FFI and belong in `aurum-os`.

## Options

**A. Own thin layer, no C libraries (recommended).**

- Windows FIDO2: call `webauthn.dll` through `windows-sys`, in a new
  `aurum-os` module (the only crate allowed `unsafe`). No new crate.
- Linux FIDO2: our own CTAPHID and CTAP2 client over `/dev/hidraw*`, using
  the existing CBOR codec. The PIN protocol needs P-256 ECDH, AES-256-CBC
  and HMAC-SHA-256. New RustCrypto crates: `p256`, `aes`, `cbc`, `hmac`
  (`hmac` is already planned for TOTP in Phase 1c).
- YubiKey HMAC-SHA1 on both platforms: feature reports through `aurum-os`
  (Linux ioctls via `libc`, which is already trusted; Windows
  `HidD_*` via `windows-sys`). No new crate.
- Cost: about 1,500 to 2,500 lines of protocol code to write, test and
  review, plus manual testing on real keys.

**B. Adopt the two crates on Linux and use WebAuthn on Windows.** Less code
of our own. But it adds two bundles of C code (`hidapi`, `ring` or
`aws-lc-rs`), libusb on Windows if `challenge_response` is used there, a
large dependency tree to vet, and library code that panics on input.

**C. Defer real devices.** Finish 1b with the trait, format, policy and
mock only, and add real devices in a later phase. Hardware unlock would not
be usable until then.

## Recommendation

Option A. Neither evaluated crate is acceptable as it stands: one needs
administrator rights on Windows, C libraries on Linux and panics on input;
the other is experimental on Linux and needs libusb on Windows. The brief
allows our own HID layer in exactly this case. The protocol surface Aurum
needs is small: make-credential, get-assertion with `hmac-secret`,
get-PIN-token and HMAC-SHA1 challenge-response.

## Decision

On 2026-12-12 the owner chose option A: "Go with our own layer, no C
libraries". The crates this adds are listed in ADR 0016.

## Sources

- `docs/BRIEF.md`, "Hardware abstraction" and "Known risks".
- crates.io API records for the crates above, 2026-12-11.
- `ctap-hid-fido2` README and `src/fidokey/get_assertion/mod.rs`
  (github.com/gebogebogebo/ctap-hid-fido2), read for evaluation only.
- `challenge-response` README (github.com/louib/challenge-response).
- Microsoft `webauthn.h` (github.com/microsoft/webauthn), read on
  2026-12-11.
- `windows-sys` 0.61.2 source,
  `Win32/Networking/WindowsWebServices/mod.rs`.

## Not verified

- Which Windows releases ship WebAuthn API version 4 or later. Older
  Windows 10 builds would get `HwError::Unsupported`.
- Whether `webauthn.dll` accepts the RP ID `aurum.invalid` from a desktop
  application.
- The CTAPHID and CTAP2 message details for option A. Update 2026-12-12:
  checked against the CTAP 2.1 Proposed Standard (2021-06-15) once the
  owner added fidoalliance.org to the network allow list.
- The YubiKey HMAC-SHA1 feature-report protocol, for which Yubico's public
  documentation must be found and cited before implementation.
- Whether common Linux distributions already grant seat users access to
  FIDO hidraw devices without a custom udev rule.

## New dependencies

None in this ADR. ADR 0016 lists the crates option A adds.
