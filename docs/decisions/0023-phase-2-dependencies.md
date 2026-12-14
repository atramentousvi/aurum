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
