# CLAUDE.md

Guidance for AI coding agents working on Aurum. The full specification is
`docs/BRIEF.md`; it is the source of truth and wins over this summary.

## Mission

Aurum is an offline-only desktop password manager in Rust, GPL-3.0-only, with
its own vault format. Security outranks features and convenience.

- **Offline:** no networking code, no telemetry, no update checks.
- **Own format:** no KDBX reading or writing.
- **Safe Rust:** `#![forbid(unsafe_code)]` everywhere except `aurum-os`.
- **Secrets:** zeroized on drop, never logged, never printed by `Debug`,
  never accepted as command-line arguments.
- **Platforms:** Windows and Linux first, macOS later.

## Provenance

- Do not copy, paste, port or translate KeePassXC code. Do not mirror its
  module structure, naming or file layout. Reading its code, docs and issue
  history to understand features and security lessons is allowed.
- All code, UI text, icons and artwork are original. No KDBX. No borrowed
  assets or strings.
- The names KeePass and KeePassXC appear in one README sentence and nowhere
  else in code, UI text or user-facing docs. Governance documents that state
  this rule (this file, `CONTRIBUTING.md`, `docs/`) are the only exception.
  `ci/check-source-rules.sh` enforces it.
- Allowed sources: the brief; RFC 9106, RFC 5869, RFC 8439, the XChaCha20
  draft, RFC 4226, RFC 6238; the CTAP2 specification; the OpenSSH agent
  protocol; crate documentation.
- Every source file starts with `SPDX-License-Identifier: GPL-3.0-only`.
- Each ADR names the standard or document its decision came from.
- Do not invent facts about crates, APIs or standards. Check the
  documentation; record anything unverified in an ADR.

## Security requirements (summary of the brief)

- **Memory:** secrets live only in `Zeroizing` or `SecretBox` types, are not
  `Clone`, print `[REDACTED]` in `Debug`, and are never held in `String`.
  On lock, zeroize all decrypted state before dropping it.
- **Crypto:** OS CSPRNG only, through `getrandom`. A fresh random 24-byte
  nonce for every encryption. Compare secrets with `subtle` only. Unlock
  failure returns one generic error that never says which secret was wrong.
- **Files:** vaults are created `0600` (user-only ACL on Windows). Saves are
  atomic: temp file in the same directory, fsync, rename, fsync directory,
  keep one `.bak`. An advisory lock file prevents two writers.
- **Parsers treat all input as hostile:** size caps, entry-count caps,
  bounded recursion, rejection of unknown critical flags.
- **Clipboard:** auto-clear after 20 seconds by default, and only if the
  clipboard still holds Aurum's value.
- **Logging:** off by default. No secrets in logs. No crash reporting.
- **Dependencies:** prefer RustCrypto; no `openssl`; each new crate needs a
  one-line ADR justification, a `cargo vet` entry, and a license on the
  `deny.toml` allow list. `Cargo.lock` is committed; builds use `--locked`.
- **Never weaken a security requirement** to make a feature or test easier.

## How to work

- Work in the phases in the brief's "Delivery phases". Do not start a phase
  until the previous gate passes. Report to the owner at every gate.
- Write tests before code for crypto, format and parsing. Use the RFC
  known-answer vectors.
- Make small commits that each build and pass CI.
- Run `cargo review --strict` before opening any pull request.
- If something is ambiguous or conflicts with a security requirement, stop
  and ask the owner. Record each decision as an ADR in `docs/decisions/`
  using `0000-template.md`.

## Lints

- Workspace lints forbid `unsafe_code` and deny clippy `unwrap_used`,
  `expect_used`, `panic` and `indexing_slicing` outside tests.
- `aurum-os` has its own lint table (unsafe denied by default, opt-in per
  module with a `SAFETY:` comment on every block). Keep its clippy
  restrictions identical to the workspace table.

## Commands

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
bash ci/no-network.sh && bash ci/no-network.sh --self-test
bash ci/check-source-rules.sh
bash ci/dep-tree-check.sh
cargo deny check advisories bans licenses sources
cargo audit
cargo vet --locked
```
