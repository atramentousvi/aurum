# ADR 0007: GitHub account two-factor authentication

- **Status:** Accepted
- **Date:** 2026-12-11
- **Phase:** 0

## Context

The brief's supply-chain section says the GitHub account uses 2FA with a
hardware key. The owner decided on 2026-12-11 that this is not required for
the repository's GitHub account. Hardware-key unlock remains a feature of
Aurum itself.

## Decision

- 2FA on the maintainer's GitHub account is not a project requirement.
- The other repository controls stand: branch protection on `main` with
  required CI, required signed commits, no force-pushes, no deletion, and
  signed release tags.
- Nothing in Aurum's own unlock design changes. Hardware keys, FIDO2 and
  HMAC-SHA1 slots remain as specified in the brief.

## Sources

Owner decision, 2026-12-11. `docs/BRIEF.md`, "Repository, toolchain and CI:
Supply chain".

## Consequences

- If the GitHub account's password is stolen, an attacker can change
  repository settings, remove branch protection and push code to a public
  password manager's repository. Required signed commits limit this only
  while protection is in place, because the account owner can turn it off.
- Users who build from source or download releases depend on release
  signatures from the offline key (Phase 5) more than on the repository
  itself. `SECURITY.md` should say so when releases begin.
- The owner may revisit this before the first public release.

## Not verified

Nothing.

## New dependencies

None.
