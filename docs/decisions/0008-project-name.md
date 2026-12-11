# ADR 0008: Project name check

- **Status:** Accepted
- **Date:** 2026-12-11
- **Phase:** 0

## Context

The roadmap and brief list a USPTO search for "Aurum" in software classes
as an owner task. The official search could not be run from the
development environment, which is blocked by the search site's bot check.
Public trademark-tracking sites, which copy USPTO data and may be out of
date, showed no "Aurum" mark for password or security software. They did
show live marks containing "Aurum" in Class 9 (downloadable software),
including a bare AURUM registration (no. 6669741, Aurum Management
Limited, Classes 9 and 38) whose exact goods were not confirmed.

## Decision

The owner closed the name check on 2026-12-11 and keeps the name Aurum.
Reason given: Aurum is free, open-source software that will not be sold.

## Sources

Owner decision, 2026-12-11. Third-party trademark-tracking sites (Justia
Trademarks, Trademarkia, Trademarkdir, Markinton), searched 2026-12-11.

## Consequences

- No further name work before 1.0.
- Trademark conflicts turn on likelihood of confusion, not on whether the
  product is sold, so a non-commercial project is not exempt. If a mark
  holder objects, the expected remedy is a rename. Keeping the name out of
  crate names published to crates.io (all crates are `publish = false`)
  and out of code identifiers where practical keeps a rename cheap.

## Not verified

The official USPTO record was not searched, and the goods listed for
registration 6669741 were not seen.

## New dependencies

None.
