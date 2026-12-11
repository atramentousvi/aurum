# ADR 0011: Phase 1a dependencies

- **Status:** Accepted
- **Date:** 2026-12-11
- **Phase:** 1a

## Context

Phase 1a needs the primitives chosen in ADR 0002. Each crate was checked on
2026-12-11 for its current version, release age (the 7-day rule), license
and default features, and its API was compiled against before use.

## Decision

Direct dependencies, all with default features off unless noted:

| Crate | Version | License | Features | Why |
| --- | --- | --- | --- | --- |
| `chacha20poly1305` | 0.11.0 | Apache-2.0 OR MIT | `zeroize` | XChaCha20-Poly1305 for the payload and key slots |
| `argon2` | 0.6.0 | MIT OR Apache-2.0 | `zeroize` | Argon2id password KDF |
| `hkdf` | 0.13.0 | MIT OR Apache-2.0 | (none) | KEK derivation |
| `sha2` | 0.11.3 | MIT OR Apache-2.0 | `zeroize` | SHA-256 for HKDF and the recovery-code check |
| `blake2` | 0.11.0 | MIT OR Apache-2.0 | `zeroize` | BLAKE2b-256 key-file digest |
| `subtle` | 2.6.1 | BSD-3-Clause | (none) | Constant-time comparison |
| `getrandom` | 0.4.3 | MIT OR Apache-2.0 | (none) | OS CSPRNG |
| `zeroize` | 1.9.2 | Apache-2.0 OR MIT | `alloc` | Wiping secrets on drop |
| `windows-sys` | 0.61.2 | MIT OR Apache-2.0 | Win32 file, security, threading | Windows only, in `aurum-os`: user-only file ACL and write-through rename |
| `tempfile` | 3.27.0 | MIT OR Apache-2.0 | default | Tests only |

Not added:

- **`secrecy`.** `Zeroizing` with Aurum's own redacting newtypes
  (`SecretBytes`, `Key32`, `RecoveryCode`) covers the brief's requirement
  ("`Zeroizing` or `SecretBox`") with one crate fewer.
- **`ciborium`.** See ADR 0009.
- **`argon2`'s `alloc` feature.** Its allocating entry point frees the
  Argon2 working memory without wiping it, even with `zeroize` enabled
  (checked in `argon2` 0.6.0 `src/block.rs`: `Blocks` has a `Drop` that
  deallocates without zeroizing). Aurum allocates that memory itself, in a
  `Zeroizing<Vec<Block>>`, and calls `hash_password_into_with_memory`.
- **`proptest`.** Deferred to Phase 1c, when the entry model gives it
  something worth generating. Phase 1a uses exhaustive deterministic tests
  instead: every single-bit flip of a vault file, and every single-character
  change of a recovery code.
- **A directories crate.** `aurum-core` takes the state-file path from its
  caller; the CLI chooses it in Phase 2.
- **A file-locking crate.** `std::fs::File::try_lock`, stable since Rust
  1.89, provides the advisory lock.

Lock-file pins for the 7-day rule: `getrandom` 0.4.3 (0.4.4 was 3 days
old), `block-buffer` 0.12.1, `cpufeatures` 0.3.1, `ctutils` 0.4.8 and
`hybrid-array` 0.4.15 (their newest releases were 1 to 4 days old). `libc`
is pinned to 0.2.189 for ADR 0010.

## Sources

crates.io API (versions, dates, licenses, publishers), 2026-12-11. Each
crate's `Cargo.toml` and source in the local registry. A compile probe of
every API used.

## Consequences

36 third-party crates in the lock file, all MIT, Apache-2.0, BSD-3-Clause
or compatible dual licenses; `cargo deny` passes.

## Not verified

`windows-sys` behaviour is verified only by the Windows CI job, which checks
the created file's ACL with `icacls`.

## New dependencies

As in the table above.
