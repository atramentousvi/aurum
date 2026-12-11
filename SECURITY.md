# Security policy

## Status

Aurum is **pre-alpha and unaudited**. It has had no independent security
review. No version is supported for real use yet, and no release exists.
This notice stays until an independent review is complete.

## Reporting a vulnerability

Please report security problems privately through
**GitHub private security advisories**: on the repository page choose
*Security*, then *Report a vulnerability*.

Do not open a public issue, pull request or discussion for a suspected
vulnerability.

A useful report includes:

- the commit or version affected, and your platform;
- what an attacker needs (local access, a crafted vault file, a hostile
  clipboard manager, and so on) and what they gain;
- steps or a file that reproduces the problem. Use a throwaway vault. Never
  send a real vault, password, key file or recovery code.

Aurum is maintained by one person in their spare time. Reports are read and
answered on a best-effort basis; no response time is promised yet. Fixes are
credited to the reporter unless they ask otherwise.

## Scope

In scope: anything that breaks a property claimed in
[THREAT_MODEL.md](THREAT_MODEL.md), for example recovering secrets from a
locked vault, undetected tampering with a vault file, secrets reaching logs,
command lines or `Debug` output, memory-safety bugs, parser crashes or
resource exhaustion from a crafted file, and any way to make Aurum open a
network connection.

Out of scope: the limits the threat model lists explicitly, such as malware
already running as the same user on an unlocked vault, or a clipboard manager
retaining a copied value.

## How Aurum is built to limit risk

- **No network code at all.** There is no update check and nothing to phone
  home. CI rejects networking crates and socket APIs.
- **Supply chain.** `Cargo.lock` is committed and builds use `--locked`.
  crates.io is the only allowed source. CI runs `cargo deny`, `cargo audit`
  and `cargo vet`. CI actions are pinned by commit SHA and run with read-only
  permissions.
- **No auto-update.** Releases will ship with SHA-256 checksums and a
  detached signature from a key kept offline. Verify before installing.
- **No crash reporting and no logging by default.**

## Verifying a release

No releases exist yet. Reproducible-build and signature verification
instructions will be added here with the first one.
