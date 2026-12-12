# Aurum

Aurum is an offline-only, security-first desktop password manager written in
Rust, with its own vault format.

> **Status: pre-alpha and unaudited.** Nothing here can store a password yet.
> Aurum has had no independent security review. Do not trust it with real
> secrets until a review is complete and this notice is removed.

## What it is

- **Offline by construction.** No networking code, no telemetry, no update
  checks. CI fails if a networking crate or socket API appears.
- **Its own format.** A versioned single-file vault using XChaCha20-Poly1305
  and Argon2id, with one key slot per unlock method. Aurum does not read or
  write any other password manager's database format.
- **Safe Rust.** `unsafe` is forbidden everywhere except one small, reviewed
  operating-system crate.
- **Careful with secrets.** Zeroized on drop, never logged, never printed by
  `Debug`, never accepted as command-line arguments.

Aurum is inspired by the feature set of KeePassXC and shares no code, assets or file format with it.

## Layout

| Path | Purpose |
| --- | --- |
| `crates/aurum-core` | Vault format, cryptography, data model. No UI, no network. |
| `crates/aurum-os` | The only crate allowed `unsafe`: memory locking, core-dump control, clipboard, capture protection. |
| `crates/aurum-hw` | Hardware unlock factors behind one trait, plus a mock. |
| `crates/aurum-cli` | The `aurum` command-line app. |
| `crates/aurum-gui` | The desktop app. |
| `ci/` | Scripts run by CI, including the network ban. |
| `docs/BRIEF.md` | The full specification. Source of truth. |
| `docs/ROADMAP.md` | Phases and gates. |
| `docs/decisions/` | Architecture decision records. |

The vault format, the cryptography and the FIDO2 hardware layer exist; the
command-line and desktop apps do not yet. See the roadmap for what comes
next.

## Building

The toolchain is pinned in `rust-toolchain.toml`; `rustup` installs it on
first use. The minimum supported Rust version is the pinned version.

```sh
cargo build --workspace --locked
cargo test --workspace --locked
```

The checks CI runs can be run locally:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
bash ci/no-network.sh
bash ci/check-source-rules.sh
bash ci/dep-tree-check.sh
cargo deny check advisories bans licenses sources
cargo audit
cargo vet --locked
```

All of these, and an end-to-end review of every feature, run with one
command, which every pull request needs (see `docs/review.md`):

```sh
cargo review --strict
```

## Security keys on Linux

Aurum talks to FIDO2 security keys and YubiKeys directly through
`/dev/hidraw*`. On Windows, FIDO2 uses the system's WebAuthn service and
needs no setup.

On Linux your user needs read and write access to the key's hidraw node.
Since systemd 244, udev identifies FIDO keys by their HID report descriptor
(`60-fido-id.rules` sets `ID_SECURITY_TOKEN=1`), and many distributions
already grant the logged-in user access. If Aurum reports "permission
denied" for a connected key, add this rule as
`/etc/udev/rules.d/70-aurum-fido.rules`:

```
ACTION!="remove", SUBSYSTEM=="hidraw", ENV{ID_SECURITY_TOKEN}=="1", TAG+="uaccess"
```

Then reload the rules and plug the key in again:

```sh
sudo udevadm control --reload-rules
```

The rule gives the user at the active local seat access to security keys
only, not to other HID devices such as keyboards.

YubiKey challenge-response uses the YubiKey's keyboard interface, which
udev does not mark as a security token. To let Aurum use it, add
`/etc/udev/rules.d/70-aurum-yubikey.rules`:

```
ACTION!="remove", SUBSYSTEM=="hidraw", ATTRS{idVendor}=="1050", TAG+="uaccess"
```

This covers every HID interface of Yubico devices (vendor ID 1050),
including the keyboard interface that types one-time passwords.

## Security

Read [THREAT_MODEL.md](THREAT_MODEL.md) for what Aurum is designed to defend
against and what it is not. Report vulnerabilities privately as described in
[SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). All contributions must be original
work and carry a DCO sign-off.

## License

GPL-3.0-only. See [LICENSE](LICENSE).
