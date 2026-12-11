# ADR 0002: Cryptographic primitives

- **Status:** Accepted
- **Date:** 2026-12-11
- **Phase:** 0 (crates are added in Phase 1)

## Context

The primitives must be fixed before the format spec is written, and each
must have a public specification with test vectors.

## Decision

| Purpose | Primitive | Planned crate |
| --- | --- | --- |
| Vault and slot encryption | XChaCha20-Poly1305, 32-byte key, 24-byte random nonce | `chacha20poly1305` |
| Password KDF | Argon2id v1.3 | `argon2` |
| Key derivation | HKDF-SHA-256 | `hkdf`, `sha2` |
| Key file digest | BLAKE2b-256 | `blake2` |
| Constant-time comparison | n/a | `subtle` |
| Randomness | OS CSPRNG | `getrandom` |

- Every encryption uses a fresh random 24-byte nonce. Every save re-encrypts
  with a new nonce. The 192-bit nonce is what makes random nonces safe
  without a counter.
- Argon2id starts from 256 MiB, 3 passes, 4 lanes and is calibrated to about
  one second. Floors are 64 MiB and 3 passes: creation below them is
  refused, opening below them warns. Parameters read from a file are capped
  (for example 1 GiB) before use.
- `KEK = HKDF-SHA-256(salt = slot salt, ikm = parts in fixed order,
  info = "aurum/v1/kek/" + slot type)`.
- Authenticity rests on AEAD tag verification. Secrets are compared only
  with `subtle`.
- No `openssl`, no hand-written primitives. HOTP and TOTP are composed from
  `hmac`, `sha1` and `sha2` later, which is composition, not a new primitive.
- SHA-1 appears only where a protocol fixes it (TOTP, YubiKey
  challenge-response, the Pwned Passwords list format), never as a security
  choice of Aurum's.

## Sources

RFC 8439 (ChaCha20-Poly1305); draft-irtf-cfrg-xchacha (XChaCha20 and its
test vectors); RFC 9106 (Argon2); RFC 5869 (HKDF); RFC 7693 (BLAKE2);
`docs/BRIEF.md`.

## Consequences

- No AES, so no dependence on hardware AES for constant-time behaviour.
- XChaCha20-Poly1305 is specified in an expired Internet-Draft, not an RFC.
  It is widely implemented and has published test vectors, which the
  known-answer tests will use.
- Argon2id at 256 MiB may be too much for low-memory machines. Calibration
  behaviour there is an open item for a Phase 1 ADR.

## Not verified

- The crates in the table are named by the brief. Their current versions,
  licenses, feature flags (including `argon2`'s `zeroize` feature),
  maintenance status and audit history have **not** been checked yet. Each is
  verified and recorded in its own ADR line and `cargo vet` entry when it is
  added in Phase 1.
- RFC 7693 is cited for BLAKE2 from memory of its number; confirm when the
  key-file digest is specified.
- Whether the HKDF input "parts in fixed order" need length or presence
  framing to stay unambiguous is to be settled in the Phase 1a spec. Parts
  are fixed at 32 bytes and the slot parameters declare which are present,
  which should suffice, but it must be argued in the spec.

## New dependencies

None yet.
