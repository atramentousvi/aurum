# Aurum roadmap

Dec 11, 2026 · @Matthew

## Vision and scope

Aurum is an offline-only desktop password manager written in Rust, released under GPL-3.0, inspired by KeePassXC's feature set with no shared code and its own vault format.

- **Security first:** every design choice is judged by attack surface before convenience.
- **Offline by construction:** no networking code, no telemetry, no update checks. CI fails if a network crate appears.
- **Own format:** a versioned vault with XChaCha20-Poly1305 and Argon2id. No KDBX compatibility.
- **Obsidian black and gold:** a distinct look, with no KeePassXC icons, layout copies or strings.
- **Out of scope for 1.0:** browser integration, cloud sync, mobile apps, post-quantum key exchange (nothing to protect while offline).

## Phase 0: Foundations

Gate: an empty workspace builds in CI, and the threat model is written down before any crypto code exists.

- [ ] Cargo workspace: `aurum-core`, `aurum-cli`, `aurum-gui`; pinned toolchain
- [ ] GPL-3.0 `LICENSE`, SPDX headers, README crediting KeePassXC as inspiration only; repo public from the first commit, so CI is free and unlimited
- [ ] Provenance rule: no copying or translating KeePassXC code (reading it for understanding is fine); design notes kept in the repo
- [ ] `deny.toml` banning networking crates; supply-chain controls (cargo-vet, SBOM, signed commits and tags, 2FA, build attestations); `cargo-audit` and `cargo-deny` in CI
- [ ] `#![forbid(unsafe_code)]` everywhere except one reviewed OS module
- [ ] `SECURITY.md` and `THREAT_MODEL.md`: what Aurum defends against and what it does not
- [ ] Name check: search USPTO software classes for "Aurum"; crate name `aurum-vault`

## Phase 1: aurum-core

Gate: a vault can be created, saved, reopened and edited by a test suite, and corrupted files fail safely.

- [ ] Vault format spec (versioned header with algorithm IDs, KDF parameters, authenticated as associated data)
- [ ] Argon2id key derivation with tunable cost and a calibration helper
- [ ] XChaCha20-Poly1305 encryption with a random vault key wrapped per unlock method: password, key file, YubiKey (FIDO2 hmac-secret or HMAC-SHA1 slot 2) and a recovery code; hardware-only unlock needs a second key or a recovery code
- [ ] Entry model: groups, entries, custom fields, tags, attachments, history, TOTP secrets, SSH keys
- [ ] Secret handling with `zeroize` and `secrecy`; no secrets in logs or `Debug` output
- [ ] Atomic saves: temp file, fsync, rename, keep previous version as backup; rollback counter and last-seen marker
- [ ] Property tests for round trips; known-answer tests for each primitive
- [ ] Format migration path: old versions open read-only or upgrade explicitly

## Phase 2: aurum-cli

Gate: you can use Aurum for real passwords from a terminal, on a copy of your data.

- [ ] Commands: `init`, `add`, `get`, `edit`, `rm`, `ls`, `search`, `lock`
- [ ] Password and passphrase generator with entropy shown; offline password health and breach check (built-in Bloom filter, optional full HIBP index imported by the user)
- [ ] TOTP code generation
- [ ] Clipboard copy with auto-clear timer; SSH key storage with an offline ssh-agent
- [ ] Encrypted backup export and import; CSV import from other managers, with a plaintext warning
- [ ] Master password prompt without echo; passwords never accepted as command-line arguments
- [ ] Integration tests that run the binary end to end

## Phase 3: aurum-gui

Gate: every CLI feature works in the GUI, and the app looks finished in the obsidian and gold theme.

- [ ] iced toolkit (pure Rust, no webview); password field is a custom widget holding the secret in a zeroizing buffer
- [ ] Theme: obsidian black surfaces, gold accents, contrast checked for accessibility
- [ ] Unlock screen, entry list, group tree, entry editor, search
- [ ] Idle auto-lock, lock on minimize, lock on suspend
- [ ] Screenshot protection where the OS allows it; masked fields by default
- [ ] Original icon set, name and logo; no KeePassXC assets
- [ ] Keyboard-first navigation and screen reader basics
- [ ] Windows and Linux builds first; macOS if feasible

## Phase 4: Hardening

Gate: fuzzing runs clean for a sustained period, and an outside reviewer has what they need to audit.

- [ ] `cargo-fuzz` targets for the vault parser and importers
- [ ] Memory protection: `mlock` secret pages, disable core dumps, block ptrace where possible
- [ ] Process split: a key-holding helper with default sandboxing (Landlock and seccomp on Linux, restricted token on Windows, no network access); the GUI and ssh-agent talk to it over local IPC
- [ ] Clipboard and auto-type leakage review
- [ ] Side-channel review of comparison and parsing code; constant-time where needed
- [ ] Dependency review and vendoring decision
- [ ] Audit package: spec, threat model, test results, reproducible build instructions
- [ ] Seek an independent security review before calling it 1.0

## Phase 5: Release

Gate: someone else can rebuild the binary from source and get the same hash.

- [ ] Reproducible builds with a documented build environment
- [ ] Signed releases and published checksums; Ed25519 signing key kept offline
- [ ] Packaging: Windows installer and portable zip, Linux AppImage or Flatpak, tarball
- [ ] Public GitHub repo with `CONTRIBUTING.md`, issue templates and a vulnerability reporting address
- [ ] Docs: user guide, vault format spec, threat model
- [ ] Beta period with an "unaudited" notice, then 1.0

## Open decisions and post-1.0

| Decision | Choice |
| --- | --- |
| GUI toolkit | iced, with a custom zeroizing password widget |
| Vault format | Custom single-file binary with a versioned header |
| Hardware key | FIDO2 hmac-secret first, HMAC-SHA1 slot 2 for older keys; second key or recovery code required for hardware-only unlock |
| License | GPL-3.0 |
| Provenance | No copying or translating KeePassXC code; reading it is fine |
| Breach check | Bloom filter by default; optional full HIBP import |
| Platforms | Windows and Linux first, macOS later |
| SSH key storage | In 1.0 |
| Auto-type | After 1.0 |
| Duress vault | Cut |
| Repo | Public from the first commit |
| Pace | Open: weekly hours not yet given, so no dates |

Post-1.0 candidates: auto-type, an optional hybrid post-quantum export to a recipient, a read-only emergency kit, localization, mobile, and a published security audit report.
