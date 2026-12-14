# ADR 0023: Phase 2 dependencies, own code and vet exemptions

- **Status:** Accepted
- **Date:** 2026-12-14
- **Phase:** 2

## Context

Phase 2 builds `aurum-cli`: every command in the brief's CLI table, the
health report, the offline breach check and the SSH agent. The brief names
`clap`, `zxcvbn`, `ssh-key` and `assert_cmd`, and the CLI also needs a
no-echo prompt, a CSV reader, a settings file and the clipboard. No
imported `cargo vet` audit covers the current versions of the crates
involved, and no one could record audits on a computer at the time.

## Decision

**Crates.** Each is added in the sub-phase that first uses it, with
default features off:

| Crate | For | Brought in |
| --- | --- | --- |
| `clap` 4 (builder only, no derive) | argument parsing and help | 2a |
| ~~`zxcvbn` 3~~ | dropped; see ADR 0026 | — |
| `ssh-key` 0.7 with `ed25519`, `p256`, `p384`, `rsa`, `encryption` | parsing keys for the agent and fingerprints | 2c |
| `signature` 3 (already brought in by `ssh-key`) | the `Signer` trait `ssh-key` implements | 2c |

`ssh-key` 0.7 is the release built on the same RustCrypto generation as
Aurum (`sha2` 0.11, `p256` 0.14). Its `rsa` 0.10 has no open advisory;
`rsa` 0.9, which `ssh-key` 0.6 uses, has RUSTSEC-2023-0071 (Marvin), and
`crypto-bigint` 0.5 has RUSTSEC-2026-0387. Neither older version is
allowed.

**Own code instead of a crate** (owner decision, 2026-12-14):

- **No-echo prompt** in `aurum-os`: termios on Unix, console mode on
  Windows, read straight into a zeroizing buffer. `rpassword` returns a
  `String`, which the brief forbids for secrets.
- **CSV reader** for import, following RFC 4180, with size and field caps.
  RFC 4180 is added to the allowed sources.
- **Settings file**: a strict, documented subset of TOML (comments,
  `[table]` headers, `key = value` with basic strings, integers and
  booleans). Anything else is refused with the line number.
- **CLI test helper** around `std::process::Command` instead of
  `assert_cmd`. It runs the real binary, feeds stdin, and checks stdout,
  stderr and exit codes the same way. This departs from the brief, which
  names `assert_cmd`, to avoid twelve test-only crates.

**Clipboard** (owner decision): own code in `aurum-os` for Windows, using
the Win32 clipboard with the formats that keep the value out of clipboard
history and cloud sync. On Linux, the value is passed on standard input to
`wl-copy` (Wayland) or `xclip` or `xsel` (X11) when installed, and read
back through the same tool before clearing, so the clipboard is cleared
only if it still holds Aurum's value. Without such a tool, `--copy` fails
with a clear message.

**Vetting** (owner decision): every crate these bring in that no import
covers is a `cargo vet` exemption, approved by the owner on 2026-12-14 and
listed below as it is added. Like the exemptions of ADR 0010, each is
unaudited debt and must be cleared by an audit or an import before the
Phase 4 gate.

## Exemptions added

Filled in by the commit that adds each crate.

| Crate | Version | License | Pulled in by |
| --- | --- | --- | --- |
| clap | 4.6.10 | MIT OR Apache-2.0 | aurum-cli |
| clap_builder | 4.6.10 | MIT OR Apache-2.0 | clap |
| clap_lex | 1.1.2 | MIT OR Apache-2.0 | clap_builder |
| anstyle | 1.0.15 | MIT OR Apache-2.0 | clap_builder |
| aes-gcm | 0.11.1 | Apache-2.0 OR MIT | ssh-key |
| bcrypt-pbkdf | 0.11.0 | MIT OR Apache-2.0 | ssh-key |
| blowfish | 0.10.0 | MIT OR Apache-2.0 | ssh-key |
| byteorder | 1.5.1 | Unlicense OR MIT | ssh-key |
| crypto-primes | 0.7.2 | Apache-2.0 OR MIT | ssh-key |
| ctr | 0.10.1 | MIT OR Apache-2.0 | ssh-key |
| curve25519-dalek | 5.1.0 | BSD-3-Clause | ssh-key |
| curve25519-dalek-derive | 0.1.1 | MIT/Apache-2.0 | ssh-key |
| des | 0.9.0 | MIT OR Apache-2.0 | ssh-key |
| ecdsa | 0.17.1 | Apache-2.0 OR MIT | ssh-key |
| ed25519 | 3.0.0 | Apache-2.0 OR MIT | ssh-key |
| ed25519-dalek | 3.0.0 | BSD-3-Clause | ssh-key |
| fiat-crypto | 0.3.0 | MIT OR Apache-2.0 OR BSD-1-Clause | ssh-key |
| ghash | 0.6.0 | Apache-2.0 OR MIT | ssh-key |
| keccak | 0.2.2 | Apache-2.0 OR MIT | ssh-key |
| ml-dsa | 0.1.3 | Apache-2.0 OR MIT | ssh-key |
| module-lattice | 0.2.7 | Apache-2.0 OR MIT | ssh-key |
| p384 | 0.14.0 | Apache-2.0 OR MIT | ssh-key |
| pbkdf2 | 0.13.0 | MIT OR Apache-2.0 | ssh-key |
| pem-rfc7468 | 1.0.0 | Apache-2.0 OR MIT | ssh-key |
| pkcs8 | 0.11.0 | Apache-2.0 OR MIT | ssh-key |
| polyval | 0.7.3 | Apache-2.0 OR MIT | ssh-key |
| proc-macro2 | 1.0.107 | MIT OR Apache-2.0 | ssh-key |
| quote | 1.0.47 | MIT OR Apache-2.0 | ssh-key |
| rfc6979 | 0.6.0 | Apache-2.0 OR MIT | ssh-key |
| rsa | 0.10.0 | MIT OR Apache-2.0 | ssh-key |
| rustc_version | 0.4.1 | MIT OR Apache-2.0 | ssh-key |
| semver | 1.0.28 | MIT OR Apache-2.0 | ssh-key |
| serde | 1.0.230 | MIT OR Apache-2.0 | ssh-key |
| serde_core | 1.0.230 | MIT OR Apache-2.0 | ssh-key |
| serde_derive | 1.0.230 | MIT OR Apache-2.0 | ssh-key |
| serdect | 0.4.3 | Apache-2.0 OR MIT | ssh-key |
| shake | 0.1.0 | MIT OR Apache-2.0 | ssh-key |
| signature | 3.0.0 | Apache-2.0 OR MIT | ssh-key |
| spki | 0.8.1 | Apache-2.0 OR MIT | ssh-key |
| sponge-cursor | 0.1.0 | MIT OR Apache-2.0 | ssh-key |
| ssh-cipher | 0.4.0 | Apache-2.0 OR MIT | ssh-key |
| ssh-derive | 0.4.1 | Apache-2.0 OR MIT | ssh-key |
| ssh-encoding | 0.4.1 | Apache-2.0 OR MIT | ssh-key |
| ssh-key | 0.7.0 | Apache-2.0 OR MIT | ssh-key |
| syn | 2.0.119 | MIT OR Apache-2.0 | ssh-key |
| syn | 3.0.10 | MIT OR Apache-2.0 | ssh-key |
| unicode-ident | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 | ssh-key |

`ssh-key` brought 43 crates into `Cargo.lock`, more than the 35
estimated: 31 are built with the features chosen, and the other 12 belong
to features that are off but are still locked and vetted. Build-time
crates (`proc-macro2`, `quote`, `syn`, `serde_derive`) are among them.

## Sources

- The brief: "aurum-cli", "Data model and features", "Memory", "Clipboard",
  "Dependencies".
- RFC 4180 (CSV).
- The TOML 1.0 specification, for the subset the settings file accepts.
- `cargo audit` with the RustSec database of 2026-12-14, for the `rsa` and
  `crypto-bigint` advisories.
- Crate metadata from crates.io for licenses and dependency trees.

## Consequences

- About 55 crates join the exemption list. Clearing them is part of the
  Phase 4 dependency review.
- The own-code parts (prompt, CSV, settings, clipboard) are Aurum's to
  maintain, and CSV and settings join the fuzz targets in Phase 4.
- On Linux, `--copy` depends on an external clipboard tool, and the value
  passes through that tool's process. Clipboard managers may keep a copy;
  `THREAT_MODEL.md` records this, as the brief asks.

## Not verified

- The Windows clipboard format names that exclude a value from clipboard
  history and cloud sync are taken from Microsoft's documentation, which
  this environment cannot reach. To be checked before the Windows clipboard
  code is merged.

## New dependencies

`clap` and `ssh-key` (zxcvbn was dropped, ADR 0026), with the crates they bring in; see the
exemption table.
