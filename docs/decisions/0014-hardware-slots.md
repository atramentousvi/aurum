# ADR 0014: Hardware key slots and the HardwareFactor trait

- **Status:** Accepted
- **Date:** 2026-12-11
- **Phase:** 1b

## Context

Phase 1b adds FIDO2 `hmac-secret` and YubiKey HMAC-SHA1 unlock. The brief
fixes the outline (slot contents, policy, a `HardwareFactor` trait with a
mock). This ADR records the details the brief leaves open. Which library or
OS interface talks to real keys is a separate decision (ADR 0015).

## Decision

**Trait.** `aurum-hw` defines `HardwareFactor { kind, enumerate, enroll,
derive }`. `derive` takes one stored challenge and returns a
`HardwareSecret` (wiped on drop, redacted in `Debug`, not `Clone`). PIN and
touch prompts go through an `Interaction` callback, because platforms that
show their own dialogs (Windows) never call it. `aurum-hw` knows nothing of
the vault format; `aurum-core` depends on it, not the other way round.

**Mock.** `MockFactor` sits behind the `mock` feature, which only
`aurum-core`'s dev-dependencies enable, so it never ships. Its outputs are
SHA-256 over a domain label, a per-device seed and the request. It can
unplug devices, change PINs and inject any `HwError`, and it counts touches.

**Format.** Slot types 3 and 4 are specified in `docs/format-v1.md`
sections 6.5 to 6.8:

- One `parts` bit set for all slot types: bit 0 password, bit 1 key file,
  bit 2 hardware. Type 3 allows 4, 5 and 7; type 4 allows 5 and 7. A key
  file only ever comes with the password, which keeps the combinations few
  and the UI simple.
- Parts are concatenated in the brief's fixed order (password, key file,
  hardware), each 32 bytes, and the KEK info is `aurum/v1/kek/` plus the
  slot type name, as the brief requires.
- The YubiKey's 20-byte response is expanded with HKDF, salted with the
  slot's challenge, info `aurum/v1/hw/yubikey-hmac-sha1`.
- Credential IDs are capped at 1023 bytes (the WebAuthn limit) and must be
  non-empty. The writer runs the same checks as the reader, so Aurum can
  never write a slot it would refuse to read.
- The FIDO2 relying party ID is the fixed string `aurum.invalid`. The
  `.invalid` top-level domain is reserved and never resolves, so no
  website can request assertions for Aurum's credentials.
- The `hmac-secret` salt goes to the key raw, with no PRF hashing. ADR 0015
  shows that the Windows API can do this, so a vault enrolled on one
  platform opens on the other.
- A hand-made vector (section 6.8) is computed by
  `docs/format-v1-hw-reference.py`, which uses only the Python standard
  library and was written from the spec, and matched by a Rust test.

**Policy** (format section 6.7):

- "At least two slots, or a recovery slot, before hardware-only unlock" is
  enforced as an invariant checked on every add and remove: if a
  hardware-only slot exists, the vault has another slot. A recovery slot is
  itself another slot, so in practice this means "never alone".
- A new FIDO2 slot passes the vault's existing credential IDs as the
  authenticator's exclude list. A key that already holds one refuses, so a
  second slot is always a second physical key. A duplicate ID returned by
  a misbehaving key is refused as well.
- Enrolling, removing and rekeying need an unlocked vault. This holds by
  construction: those are methods on `Vault`, which exists only unlocked.

**Errors.** Hardware problems are reported as `Error::Hardware(HwError)`:
key not found, timeout, cancelled, wrong PIN, PIN not set, PIN blocked,
already enrolled, unsupported, permission denied. The brief allows
reporting a missing key, and its UX section asks for "wrong PIN" and
"touch required" messages. The PIN belongs to the key, not the vault, so
naming it reveals nothing about the vault's secrets. A wrong vault password
alongside a working key is still the generic `UnlockFailed`.

**Unlock order.** The key is asked first. Argon2 runs only after a key has
answered, so a missing key fails at once. With several YubiKey slots each
slot needs its own touch, because an HMAC-SHA1 key cannot say which
challenge is its own. With several FIDO2 slots, a key that lacks a
credential answers "not found" and the next slot is tried.

**Enrollment** needs two touches for FIDO2, one to create the credential
and one for the first `hmac-secret` output, because creation alone does not
return the output on all authenticators.

**Out of scope for now.** Hardware slots have no "change password" call.
To change one, enroll a new slot and remove the old. Programming a YubiKey
slot is left to the vendor's tools.

## Sources

- `docs/BRIEF.md`, sections "Unlock methods and YubiKey" and "Key
  hierarchy".
- CTAP 2.1 specification (FIDO Alliance), `hmac-secret` extension and the
  exclude list of `authenticatorMakeCredential`.
- RFC 6761 section 6.4 (`.invalid`).
- RFC 5869 (HKDF).
- W3C Web Authentication: the 1023-byte credential ID limit.

## Consequences

- Every hardware path is tested in CI without hardware (10 end-to-end tests
  plus format tests).
- Real-key behaviour cannot be tested in CI. Manual tests are documented in
  `docs/hardware-testing.md`.
- The FIDO2 hardware-only slot is labelled lower assurance through
  `SlotKind::is_hardware_only`, so the UI can show the label.

## Not verified

- The CTAP and WebAuthn details above (exclude list behaviour, two
  per-credential secrets selected by user verification, the 1023-byte
  limit) come from memory of the specifications. They could not be checked
  in this session because fidoalliance.org and w3.org are not on the
  network allow list. They will be checked against the specifications
  before a real FIDO2 implementation is merged.
  Update 2026-12-12: all three were checked against the CTAP 2.1 Proposed
  Standard (2021-06-15) and WebAuthn Level 3. The authenticator keeps
  CredRandomWithUV and CredRandomWithoutUV and picks one by the UV bit; an
  excluded credential returns CTAP2_ERR_CREDENTIAL_EXCLUDED; credential IDs
  are at most 1023 bytes.
- Whether every common authenticator accepts `aurum.invalid` as an RP ID.
  This will be tested by hand with real keys.

## New dependencies

- `sha2` (MIT OR Apache-2.0) in `aurum-hw`, optional, `mock` feature only:
  derives mock outputs. Already in the tree and vetted for `aurum-core`.
- `zeroize` (MIT OR Apache-2.0) in `aurum-hw`: wipes PINs and hardware
  secrets. Already in the tree.
