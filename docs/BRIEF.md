# Aurum build brief for Claude Code

Dec 11, 2026 · @Matthew

## Mission and non-negotiables

Aurum is an offline-only desktop password manager written in Rust, released under GPL-3.0, with its own vault format. It is inspired by KeePassXC's feature set and shares no code with it. Security outranks features and convenience.

- **Offline:** no networking code, no telemetry, no update checks.
- **Own format:** no KDBX reading or writing.
- **Safe Rust:** `#![forbid(unsafe_code)]` everywhere except one reviewed crate, `aurum-os`.
- **Secrets:** zeroized on drop, never logged, never printed by `Debug`.
- **Public from the first commit,** under GPL-3.0.
- **Platforms:** Windows and Linux first, macOS later.

### How to work from this brief

- Work in the phases under Delivery phases. Do not start a phase until the previous gate passes.
- Write tests before code for crypto, format and parsing.
- Make small commits that each build and pass CI.
- When something is ambiguous or conflicts with a security requirement, stop and ask. Record each decision as a short ADR in `docs/decisions/`.
- Never weaken a security requirement to make a feature or test easier.
- Add a short `CLAUDE.md` at the repo root that restates Mission, Provenance and Security requirements.

## Provenance and licensing

Aurum has its own design and its own code. These rules keep it that way and keep the history clear.

- **Do not** copy or translate KeePassXC code. Reading its code, docs and issue history to understand features and learn from its security lessons is allowed. Never paste it, port it line by line, or mirror its module structure, naming or file layout. Write original code and design the architecture from this brief. If anything is ever deliberately adapted, keep the original copyright notice and list it in a NOTICE file.
- **Allowed sources:** this brief; RFC 9106 (Argon2), RFC 5869 (HKDF), RFC 8439 (ChaCha20-Poly1305), the XChaCha20 draft, RFC 4226 and RFC 6238 (HOTP, TOTP); the CTAP2 specification; the OpenSSH agent protocol; crate documentation; KeePassXC's documentation, source and issue history, for understanding only.
- **No KDBX.** Aurum neither reads nor writes it.
- **No KeePassXC assets:** no icons, layouts, strings or branding. All UI text and artwork are original. The names KeePass and KeePassXC appear in one README sentence crediting inspiration, nowhere else.
- **License:** GPL-3.0-only. Every source file starts with `SPDX-License-Identifier: GPL-3.0-only`.
- **Dependencies:** only GPL-3.0-compatible licenses. `cargo-deny` allows MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, Unicode-3.0 and MPL-2.0, and fails on anything else.
- **ADRs record provenance:** each design decision names the standard or document it came from.
- **Contributions:** `CONTRIBUTING.md` states the same no-copying rule and requires a DCO sign-off.

## Repository, toolchain and CI

A Cargo workspace with five crates and strict, enforced rules on dependencies.

```text
aurum/
  Cargo.toml  rust-toolchain.toml  deny.toml  Cargo.lock
  README.md  LICENSE  CLAUDE.md  SECURITY.md  THREAT_MODEL.md  CONTRIBUTING.md
  docs/            format-v1.md, decisions/ (ADRs)
  crates/
    aurum-core/    vault format, crypto, data model; no UI, no network
    aurum-os/      the only crate allowed unsafe: mlock, core-dump off, clipboard, capture protection
    aurum-hw/      YubiKey and FIDO2 behind a HardwareFactor trait, plus a mock
    aurum-cli/     command-line app
    aurum-gui/     iced desktop app
    aurum-keyd/    key-holding helper process (added in Phase 4)
    aurum-ipc/     message types shared by the GUI, agent and helper (added in Phase 4)
  fuzz/            cargo-fuzz targets
  ci/              no-network.sh and other CI scripts
  .github/workflows/
```

**Toolchain and lints**

- Pinned stable toolchain in `rust-toolchain.toml`; document the minimum supported version.
- Workspace lints: `unsafe_code = forbid` (except `aurum-os`), and clippy `deny` for `unwrap_used`, `expect_used`, `panic`, `indexing_slicing` outside tests.
- Release profile: `panic = "abort"`, `overflow-checks = true`, `lto = true`, `codegen-units = 1`.

**Dependencies.** Prefer RustCrypto. Add a crate only with a one-line ADR justification. No `openssl`.

- Crypto: `chacha20poly1305`, `argon2` (with its `zeroize` feature), `hkdf`, `sha2`, `sha1`, `hmac`, `blake2`, `subtle`, `getrandom`
- Secrets and format: `zeroize`, `secrecy`, `ciborium` (CBOR), `uuid`
- Features: `ssh-key`, `zxcvbn`, `clap` (CLI), `iced` (GUI)

**Network ban**

- `deny.toml` bans `reqwest`, `hyper`, `hyper-util`, `h2`, `ureq`, `isahc`, `curl`, `surf`, `attohttpc`, `tonic`, `openssl`, `openssl-sys`, `native-tls` and `rustls`.
- `ci/no-network.sh` fails if any source file uses `std::net`, `TcpStream`, `UdpSocket`, or `tokio::net`. The ssh-agent uses Unix sockets and Windows named pipes, which are local IPC and do not trip this check.
- A CI job reviews `cargo tree -e features` output for transitive network crates pulled in by the GUI stack.

**CI (GitHub Actions, public repo)**

- Matrix: `ubuntu-latest` and `windows-latest`.
- Steps: `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test --locked`, `cargo deny check` (advisories, bans, licenses, sources), `cargo audit`, the no-network script, and a short fuzz smoke run.
- Actions pinned by commit SHA; workflow permissions limited to `contents: read`; branch protection requires CI to pass.

**Supply chain**

- **Dependency audits:** `cargo vet` with the audits file in the repo. A new or updated dependency needs an audit entry, or a recorded import from a trusted source, reviewed in the pull request.
- **Update policy:** no auto-merge. Wait about 7 days before adopting a new release unless it fixes a security advisory.
- **Vendoring:** release builds use vendored sources, and CI checks that the vendored copy matches `Cargo.lock`.
- **SBOM:** generate a CycloneDX file with `cargo-cyclonedx` for every release and attach it.
- **Signed history:** branch protection on `main` requires signed commits and passing CI, and blocks force-pushes. Release tags are signed. The GitHub account uses 2FA with a hardware key.
- **Build provenance:** release binaries carry GitHub artifact attestations, and the verification script checks them.
- **Repo health:** run OpenSSF Scorecard in CI and review its findings.

## Security requirements

These apply to every crate and every phase.

**Memory**

- Secrets live only in `Zeroizing` or `SecretBox` types. Secret types are not `Clone` and print `[REDACTED]` in `Debug`.
- Do not hold secrets in `String`. Use byte buffers that zeroize on drop, and keep copies to a minimum.
- `aurum-os` locks the vault key and decrypted entry pages in memory (`mlock` or `VirtualLock`). Failure produces a warning; a strict mode refuses to unlock when locking fails.
- On lock, zeroize all decrypted state before dropping it.

**Process hardening (best effort, documented in the threat model)**

- Linux: `prctl(PR_SET_DUMPABLE, 0)` and `RLIMIT_CORE = 0` at startup.
- Windows: disable crash dumps for the process and apply available process mitigation policies.
- `panic = abort` in release builds.

**Cryptographic hygiene**

- OS CSPRNG only, through `getrandom`.
- A fresh random 24-byte nonce for every encryption; re-encrypt with a new nonce on every save.
- Compare secrets with `subtle` only. Rely on AEAD tag verification for authenticity.
- Unlock failure returns one generic error. It never says which secret was wrong. Reporting a missing hardware key is fine.

**Files**

- Vault files are created with `0600` on Unix and a user-only ACL on Windows.
- Atomic save: write a temp file in the same directory, fsync it, rename over the vault, fsync the directory. Keep one previous version as `.bak`.
- An advisory lock file prevents two writers.
- Parsers treat all input as hostile: size caps (default 256 MiB vault), entry-count caps, bounded recursion, and rejection of unknown critical flags.

**Clipboard**

- Auto-clear after 20 seconds by default, configurable. Clear only if the clipboard still holds the value Aurum put there.
- On Windows, set the formats that keep the value out of clipboard history and cloud sync.
- On Linux, document that clipboard managers on X11 and Wayland may retain the value.

**Locking**

- Idle auto-lock (default 5 minutes), optional lock on minimize, and lock on suspend and on session lock where the OS reports them.

**Logging and supply chain**

- No logging of secrets. Logging is off by default. No crash reporting.
- `Cargo.lock` committed, builds use `--locked`, and `deny.toml` allows only crates.io as a source.

**Process isolation (Phase 4)**

- Add a small helper process, `aurum-keyd`, that holds the vault key, the decrypted entries and the SSH private keys. The GUI and the ssh-agent talk to it over local IPC and never hold keys themselves. Shared message types live in a small `aurum-ipc` crate.
- Transport: a Unix domain socket with `0600` permissions on Linux, a named pipe with a user-only ACL on Windows. Authenticate the peer (`SO_PEERCRED` on Linux, the pipe ACL on Windows) and require a random per-session token.
- The protocol is small and length-prefixed, with caps on message size, and its parser is fuzzed.
- The helper returns only the fields the user asks to see. The GUI still holds a field in memory while it is displayed, so record this limit in `THREAT_MODEL.md`.
- Sandbox the helper by default. Linux: Landlock limits file access to the vault and state directories, and seccomp denies network sockets while allowing Unix sockets. Windows: investigate a restricted token with a job object, or AppContainer, and record the result in an ADR.
- Until Phase 4 the GUI and CLI call `aurum-core` in process. Keep that API clean enough to move behind the helper.

## Vault format and cryptography

A single binary file: a plaintext header and an encrypted body. Specify it in `docs/format-v1.md` with test vectors before implementing.

| Purpose | Primitive | Crate |
| --- | --- | --- |
| Vault encryption | XChaCha20-Poly1305, 32-byte key, 24-byte random nonce | `chacha20poly1305` |
| Password KDF | Argon2id v1.3 | `argon2` |
| Key derivation | HKDF-SHA-256 | `hkdf`, `sha2` |
| Key file digest | BLAKE2b-256 | `blake2` |
| Randomness | OS CSPRNG | `getrandom` |
| Serialization | CBOR | `ciborium` |

**File layout**

1. Magic `AURUMVLT` (8 bytes), format version `u16` (starts at 1), flags `u16`, header length `u32`.
2. Header (CBOR, stored bytes authenticated as-is): vault ID (16 random bytes), cipher ID, KDF ID, KDF parameters (memory KiB, passes, lanes, 32-byte salt), the key slots, the payload nonce, the padding scheme. The header holds no entry data and no timestamps.
3. Payload: the vault body (CBOR) encrypted with the vault key. Associated data is the magic, version and exact header bytes.

**Vault key and slots**

- The vault key is 32 random bytes. It never derives directly from a password.
- Each key slot holds the vault key wrapped with XChaCha20-Poly1305 under that slot's key-encryption key (KEK), with its own random nonce. Associated data covers the magic, version, vault ID, slot type and slot parameters, so slots cannot be moved between vaults.
- Changing the master password rewraps its slot. A separate `rekey` operation creates a new vault key and re-encrypts the payload.

**KEK derivation**

- `KEK = HKDF-SHA-256(salt = slot salt, ikm = parts in fixed order, info = "aurum/v1/kek/" + slot type)`.
- Parts, each 32 bytes: the Argon2id output (password slots), the key-file digest (BLAKE2b-256 of the file, if the slot uses one), the hardware secret (if the slot uses one). The slot parameters declare which parts are present.

**KDF parameters**

- Argon2id v1.3. Calibrate at creation to about 1 second on the machine, starting from 256 MiB, 3 passes, 4 lanes.
- Floors: at least 64 MiB and 3 passes. Refuse to create below them; warn when opening a vault that is below them.
- Caps on parse (for example 1 GiB memory) so a hostile file cannot exhaust memory.

**Payload details**

- Pad plaintext to the next multiple of 4 KiB, with a length prefix, to reduce size leakage.
- No compression.
- Timestamps, entries, groups, attachments and settings live inside the encrypted body.

**Versioning**

- Refuse unknown versions. Older versions open read-only or upgrade through an explicit `aurum upgrade`.
- Any change to the header or payload must fail authentication. Test it by flipping every bit.

**Rollback detection**

- The encrypted body holds a monotonic `save_counter` (`u64`) that increases on every save, plus a random `save_id`.
- Aurum records the highest counter seen per vault ID in a small local state file in the OS app-data directory. It is outside the vault, holds no secrets, is written atomically, and is readable only by the user.
- On open, if the vault's counter is lower than the recorded one, warn clearly. The CLI exits with code 4 unless `--accept-rollback` is given; the GUI shows a dialog and offers read-only mode.
- After a legitimate restore from backup, the user accepts the rollback explicitly and the marker resets.
- Limits to document in the threat model: it only detects a rollback on a device that has seen the newer version, and an attacker with local access could delete the state file. Detection happens after unlock, because the counter is inside the encrypted body.

## Unlock methods and YubiKey

Each unlock method is a key slot that wraps the same vault key.

| Slot type | Inputs | Notes |
| --- | --- | --- |
| Password | Password, optional key file | Argon2id, then HKDF. The default slot. |
| FIDO2 hmac-secret | Optional password, plus a key's hmac-secret output | Primary hardware factor. PIN (user verification) required. |
| YubiKey HMAC-SHA1 | Password plus the key's slot 2 response | Compatibility factor. Never hardware-only. |
| Recovery code | A 160-bit or longer random code | Shown once at setup, never stored. |

**FIDO2 hmac-secret slot**

- Enroll: create a credential with the hmac-secret extension and a fixed relying party ID, user verification required, no resident key needed. Store the credential ID and a random 32-byte salt in the slot parameters.
- Unlock: request an assertion with the hmac-secret input set to the stored salt. The 32-byte output is the hardware secret.
- A slot may combine the hardware secret with the password. This is the recommended default. A hardware-only slot is allowed because the key's PIN is the second factor, and the UI labels it as lower assurance.

**HMAC-SHA1 challenge-response slot**

- The challenge is a random 32-byte value stored in the slot parameters. The 20-byte response is expanded through HKDF into the hardware secret.
- Always combined with a password. The key should be configured to require a touch.

**Recovery slot**

- Generate at least 160 bits, show it once as Base32 groups with a checksum, and require the user to retype it before the vault is saved.
- The KEK derives from the code through HKDF. It is never stored anywhere.

**Policy**

- A vault needs at least two slots, or a recovery slot, before hardware-only unlock is enabled.
- Enrolling a second key means a distinct credential. Removing the last slot is refused.
- Enrolling, removing and rekeying require an unlocked vault.

**Hardware abstraction** (`aurum-hw`)

- `trait HardwareFactor { enumerate, enroll, derive }`, with a `MockFactor` used by all tests and CI. Real implementations sit behind the `fido2` and `hmac-sha1` features.
- Evaluate `ctap-hid-fido2` and `challenge-response` for maintenance, license and code quality, and record an ADR before adopting either. Write our own HID layer only if neither is acceptable.

**Known risks to investigate and record in an ADR**

- Windows may require administrator rights for raw FIDO2 HID access. Check whether the Windows WebAuthn API supports hmac-secret and use it if so.
- Linux needs udev rules for hidraw access. Document them in the README.
- UX: touch prompts, a 30-second timeout, and clear messages for key not detected, touch required and wrong PIN.

## Data model and features

**Model**

- **Group:** ID, name, notes, parent. One root group and a recycle bin.
- **Entry:** ID (UUID v4), title, username, password, URL, notes, tags, custom fields (name, value, protected flag), attachments (default 10 MiB cap each), expiry, created and modified times, and a history of previous versions (default 10).
- **TOTP:** secret, algorithm (SHA-1, SHA-256, SHA-512), digits (6 or 8), period.
- **SSH key:** private key, public key, comment, fingerprint, optional passphrase, add-to-agent flag, confirm-on-use flag.

**Password generator**

- Random characters by class, and passphrases from an embedded word list. Use rejection sampling so every choice is uniform. Show entropy in bits.
- Choose a word list with a compatible license, such as the EFF large list. Verify the license and attribute it.

**TOTP**

- Implement RFC 4226 and RFC 6238 ourselves on `hmac` with `sha1` and `sha2`, and test against the RFC vectors. Parse `otpauth://` URIs. Show a countdown.

**Search.** Case-insensitive across title, username, URL, tags and notes. Never search passwords.

**Password health (local only)**

- Flags: reused, weak (estimated with `zxcvbn`, verify its license and offline behavior), old, and missing TOTP.

**Breach check (offline)**

- The user downloads the Pwned Passwords SHA-1 list with HIBP's downloader and imports it from a local path. Aurum never downloads it and never bundles it.
- Import builds a Bloom filter of the top N hashes by prevalence (default N = 10 million, false-positive rate no higher than 0.1%). An optional full index stores every hash.
- Check by hashing the password locally. Store no plaintext and no per-entry hashes outside the index. Show the import date.
- Verify the exact file format and dataset terms before writing the importer.

**SSH keys and agent**

- Store ed25519, ECDSA and RSA keys using the `ssh-key` crate.
- `aurum ssh-agent` implements the OpenSSH agent protocol (identity listing and signing only) on a Unix socket with `0600` permissions on Linux, and on a named pipe with a configurable name on Windows. No TCP.
- Keys load only while the vault is unlocked and unload on lock. Optional confirm-on-use prompts. No key export through the agent. Idle timeout.
- Test against the real OpenSSH client and fuzz the message parser.

**Import and export**

- Generic CSV import with column mapping.
- Encrypted backup uses the vault format.
- Plaintext CSV export only behind an explicit flag with a warning, written `0600`.

**Settings.** A separate non-secret TOML config file. It never holds secrets.

## aurum-cli

Stateless commands plus an interactive `aurum shell`. Every command unlocks the vault itself, so each pays the KDF cost once.

| Command | Purpose |
| --- | --- |
| `init <path>` | Create a vault, calibrate the KDF, enroll factors, show the recovery code |
| `info <path>` | Print version, KDF parameters and slot types without unlocking |
| `verify <path>` | Check integrity |
| `add`, `edit`, `rm`, `mv`, `ls`, `search` | Manage entries and groups |
| `get <entry>` | Show fields. Secrets print only with `--show`; `--copy` uses the clipboard with auto-clear |
| `totp <entry>` | Show the current code |
| `gen` | Generate a password or passphrase |
| `health` | Run the local password health report |
| `breach import <file>`, `breach check` | Build and use the offline breach index |
| `key list`, `key add`, `key remove` | Manage unlock slots, YubiKeys and the recovery slot |
| `passwd`, `rekey` | Change the master password; rotate the vault key |
| `backup`, `import`, `export` | Encrypted backup, CSV import, guarded plaintext export |
| `ssh-agent` | Run the local SSH agent while the vault is unlocked |
| `upgrade` | Migrate an older vault format version |

**Behavior rules**

- Passwords and secrets are never accepted as command-line arguments. Use no-echo prompts or stdin.
- Machine-readable output (`--json`) never includes secrets unless `--show` is also given.
- Stable exit codes: 0 success, 1 general error, 2 usage error, 3 unlock failed, 4 vault integrity error.
- Error messages never include secret values.

## aurum-gui and theme

Built with iced (pure Rust, no webview). The GUI calls `aurum-core` for all key and crypto work and never implements any itself. After Phase 4, those calls go to the key-holding helper over local IPC instead of in process.

**Screens:** unlock; vault view (group tree, entry list, entry detail); entry editor; generator dialog; TOTP view; SSH keys; password health and breach report; unlock methods (YubiKeys, recovery); settings.

**Secret input widget**

- A custom widget holds the secret in a zeroizing buffer. Do not use iced's `String`-based text input for passwords.
- Masked by default. Hold to reveal, auto-hide after 10 seconds.
- Revealed text passes through text layout buffers that may not zeroize. Keep reveal short and opt-in, and record this limit in `THREAT_MODEL.md`.
- On lock, drop all views holding decrypted data and clear the clipboard if it holds an Aurum value.

**Window behavior**

- Optional lock on minimize. Idle lock from Security requirements.
- Windows: exclude the window from screen capture where supported (`WDA_EXCLUDEFROMCAPTURE`), as an option.
- Keyboard-first navigation. Check screen reader basics and note the limits.

**Palette: obsidian black and gold**

| Token | Hex | Use |
| --- | --- | --- |
| `bg` | `#0A0A0C` | Window background |
| `surface` | `#111115` | Panels |
| `surface-raised` | `#1A1A20` | Cards and inputs |
| `border` | `#2A2A32` | Dividers |
| `text` | `#ECE8DF` | Primary text |
| `text-muted` | `#A09C92` | Secondary text |
| `gold` | `#C9A24B` | Accents, primary buttons, focus ring |
| `gold-bright` | `#E3BC5F` | Hover and active |
| `gold-dim` | `#7A6330` | Disabled accents |
| `danger` | `#D9534F` | Destructive actions, weak passwords |
| `success` | `#5FA777` | Strong passwords, success states |

- Primary buttons: `bg` text on a `gold` fill. Verify with a contrast checker that body text meets 4.5:1 and UI elements 3:1.
- Typography: system UI font for text; an embedded monospace font for secrets (verify its license).
- Icons and the app logo are original, with no shapes borrowed from any existing password manager.

## Testing and fuzzing

- **Known-answer tests** for each primitive: RFC 8439 and the XChaCha20 draft vectors, RFC 9106 for Argon2, RFC 5869 for HKDF, RFC 4226 and RFC 6238 for HOTP and TOTP.
- **Property tests** (`proptest`): encrypt then decrypt round trips; flipping any single bit of the header or payload fails authentication; slots from one vault never unlock another.
- **Crash-safety tests:** simulate a failure at each step of the atomic save and check the vault still opens as either the old or the new version.
- **Hardware slots** are tested with `MockFactor` in CI. Real-key tests are manual and documented.
- **CLI integration tests** run the real binary with `assert_cmd`, including `--json` output that must not leak secrets.
- **Fuzz targets** (`cargo-fuzz`): vault header parser, payload parser, CSV importer, `otpauth://` parser, SSH agent message parser, HIBP list importer. CI runs 30 to 60 seconds per target; a scheduled job runs each for longer.
- **Memory:** unit tests confirm secret types zeroize on drop where observable, and run Miri on the non-crypto parts of `aurum-core`.
- **Coverage:** at least 90% line coverage in `aurum-core`.
- **Unsafe audit:** run `cargo geiger` and publish the report with each release.

## Delivery phases

Complete each gate before starting the next phase, and report to the owner at every gate.

**Phase 0: Foundations.** Gate: CI is green on an empty workspace, and the network ban is proven by a throwaway branch that adds `reqwest` and fails CI.

- Workspace, toolchain, lints, `deny.toml`, CI, no-network script
- `LICENSE`, `README.md`, `CLAUDE.md`, `CONTRIBUTING.md`, `SECURITY.md`, `THREAT_MODEL.md`
- ADR template and the first ADRs: format, crypto choices, serialization, dependency policy, supply-chain controls

**Phase 1: aurum-core and aurum-hw.** Gate: a vault can be created, saved, reopened and edited by tests; tamper and crash tests pass; known-answer tests pass.

- 1a: format spec with test vectors, Argon2id and HKDF, the password and recovery slots, atomic saves, rollback counter and last-seen marker
- 1b: `aurum-hw` with `MockFactor`, FIDO2 and HMAC-SHA1 slots, the hardware ADRs
- 1c: entry model, history, TOTP, SSH key data, generator

**Phase 2: aurum-cli.** Gate: you can use Aurum on a copy of real data from a terminal, and all CLI integration tests pass.

- All commands in the CLI table, health report, breach import, ssh-agent tested against OpenSSH

**Phase 3: aurum-gui.** Gate: every CLI feature works in the GUI, and the theme matches the palette.

**Phase 4: Hardening.** Gate: fuzzing runs clean for a sustained period, and the audit package is complete.

- Memory protection, the process split with \`aurum-keyd\` and default sandboxing, the clipboard and screen-capture review, constant-time review, dependency review

**Phase 5: Release.** Gate: someone else rebuilds the binary from source and gets the same hash.

**First session task list (Phase 0 only)**

1. Create the workspace skeleton with the five crates and all lints.
2. Add `LICENSE` (GPL-3.0), SPDX headers, `README.md` with the KeePassXC credit sentence, and `CLAUDE.md`.
3. Add `deny.toml`, the CI workflow, and `ci/no-network.sh`.
4. Draft `SECURITY.md` and `THREAT_MODEL.md` from the Security requirements section.
5. Add the ADR template and the first four ADRs.
6. Open the first commit, confirm CI is green, then stop and report. Do not begin Phase 1.

## Release and open items

**Release requirements**

- Reproducible builds: committed `Cargo.lock`, pinned toolchain, `--locked`, remapped path prefixes, a documented build container, and a verification script.
- Signed releases: SHA-256 checksums plus a detached signature from a key kept offline. No auto-update.
- Packaging: Windows zip and installer, Linux tarball and AppImage or Flatpak.
- README states that Aurum is unaudited until an independent review is complete.
- Vulnerability reports go through GitHub private security advisories; document this in `SECURITY.md`.

**Open items for Claude Code to resolve by ADR and report back**

- Windows access path for FIDO2 hmac-secret: administrator rights versus the WebAuthn API.
- Quality, license and maintenance of `ctap-hid-fido2` and `challenge-response`.
- Passphrase word list license and `zxcvbn` license and offline behavior.
- Exact HIBP download format and dataset terms.
- Whether iced's text pipeline allows a zeroizable reveal.
- Argon2 calibration on low-memory machines.

**Owner's tasks (not for Claude Code):** search USPTO for "Aurum" in software classes; tell Claude Code the weekly hours available so dates can be added.

**Explicitly out of scope:** network features of any kind, browser extension, KDBX, cloud sync, duress vault, auto-type (after 1.0), mobile apps, and a plugin system.
