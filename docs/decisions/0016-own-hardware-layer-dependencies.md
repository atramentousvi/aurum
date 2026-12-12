# ADR 0016: Dependencies for Aurum's own hardware layer

- **Status:** Accepted
- **Date:** 2026-12-12
- **Phase:** 1b

## Context

The owner chose option A of ADR 0015: "Go with our own layer, no C
libraries". On Linux, Aurum talks CTAPHID and CTAP2 to FIDO2 keys over
`/dev/hidraw*`. PIN protocols one and two and the `hmac-secret` extension
need P-256 ECDH, AES-256-CBC, HMAC-SHA-256 and HKDF-SHA-256. This ADR lists
the crates that adds and how they were vetted.

## Decision

- All new crates in `aurum-hw` are optional, behind the `fido2` feature.
  The core vault crate does not depend on them.
- Only RustCrypto crates are used for the cryptography. No C code, no
  `openssl` and no `ring`.
- `aurum-os` reads `/sys/class/hidraw` and opens hidraw nodes with
  `O_NONBLOCK | O_CLOEXEC` through `libc` constants. It needs no `unsafe`
  for FIDO2; it uses plain file reads and writes.
- cargo vet: we trust `cuviper` for `autocfg` and `num-traits`, and
  `ebfull` for `ff` and `group`. They are the long-standing publishers,
  and the trust is limited to those crates and expires on 2027-12-12. The
  RustCrypto crates not yet covered by an imported audit (`aes`, `cbc`,
  `p256` and its support crates) get tracked exemptions, as ADR 0010
  allows. They will be replaced by audits when an import covers them.
- CI runs clippy and tests with `--all-features`, so the real hardware
  code is linted and tested on every push.

## Sources

- CTAP 2.1 Proposed Standard, 2021-06-15 (fidoalliance.org): CTAPHID
  framing, clientPIN, PIN protocols 1 and 2, the `hmac-secret` extension.
- NIST SP 800-38A F.2.5 (the CBC-AES256 test vector) and RFC 4231 (the
  HMAC-SHA-256 test vector), used in the unit tests.
- Crate documentation on docs.rs for the versions listed below.
- `docs/decisions/0004-dependency-policy.md` and ADR 0010.

## Consequences

- FIDO2 works on Linux without hidapi, libudev or a C crypto library.
- Aurum owns about 2,000 lines of protocol code. A software authenticator
  (`ctap/sim.rs`, test-only) exercises it end to end. Real keys still need
  manual testing (`docs/hardware-testing.md`).
- Building without `fido2` keeps the dependency tree unchanged from
  Phase 1a.

## Not verified

- The tracked exemptions are not audits. Nobody has reviewed those crate
  versions line by line for this project.
- The README's udev rule relies on systemd's `60-fido-id.rules`, checked
  in the systemd source and NEWS (version 244). That `TAG+="uaccess"`
  grants the active seat's user access is standard logind behaviour, but
  it has not been tested on each distribution here
  (`docs/hardware-testing.md`, FIDO2 step 11).

## New dependencies

In `aurum-hw`, optional, `fido2` feature:

- `p256` 0.14.0 (Apache-2.0 OR MIT): P-256 ECDH for the PIN and
  `hmac-secret` key agreement.
- `aes` 0.9.4 (MIT OR Apache-2.0): AES-256 for the PIN protocol
  encryption.
- `cbc` 0.2.1 (MIT OR Apache-2.0): the CBC mode the PIN protocols use.
- `hmac` 0.13.0 (MIT OR Apache-2.0): pinUvAuthParam and saltAuth. Also
  planned for TOTP.
- `hkdf` 0.13.0 (MIT OR Apache-2.0): PIN protocol two key derivation.
  Already used by `aurum-core`.
- `sha2` 0.11 (MIT OR Apache-2.0): SHA-256 for the PIN hash, the shared
  secret and the rpIdHash. Already in the tree.
- `getrandom` 0.4.3 (MIT OR Apache-2.0): ephemeral keys, IVs and nonces
  from the OS CSPRNG. Already in the tree.
- `unicode-normalization` 0.1.26 (MIT OR Apache-2.0): CTAP requires the
  PIN in NFC. Already in the tree (ADR 0013).
- `aurum-os` (this workspace, Linux only): the hidraw transport.

Transitive crates pulled in by `p256`, all from RustCrypto or its
long-standing contributors: `elliptic-curve`, `primeorder`, `primefield`,
`crypto-bigint`, `ff`, `group`, `wnaf`, `sec1`, `der`, `base16ct`,
`const-oid`, `cpubits`, `rand_core`, `num-traits` and `autocfg`. All are
MIT and/or Apache-2.0 and on the `deny.toml` allow list.

In `aurum-os`, Linux only:

- `libc` 0.2.189 (MIT OR Apache-2.0, no default features): the
  `O_NONBLOCK`, `O_CLOEXEC` and `ENODEV` constants now, and the HID
  feature-report ioctls later. Its publisher is already trusted (ADR 0010).
