# ADR 0019: A review harness run before every pull request

- **Status:** Accepted
- **Date:** 2026-12-12
- **Phase:** 1b (applies to every later phase)

## Context

The owner asked for a review that tests every front-end and back-end
feature and runs before every pull request. CI already runs the lints,
tests and supply-chain tools, but nothing drove the vault end to end the
way the apps will, checked the built programs from outside, or reported
which features were not covered at all.

## Decision

- A workspace crate, `aurum-review`, run as `cargo review` (alias in
  `.cargo/config.toml`). It is never shipped (`publish = false`, no
  release artifact).
- Statuses PASS, FAIL, SKIP, NOT RUN and BLOCKED, each defined in
  `docs/review.md`. Only PASS is a pass. `--strict` turns every SKIP into a
  failure; CI and pull requests use it. There are no retries.
- Every check names feature IDs from `docs/review-matrix.md`. A coverage
  audit fails the review if a listed feature has no check. Features not
  built yet are BLOCKED checks, so every report shows what is missing.
- A negative control runs every time and must catch a failing check, a
  strict SKIP, a planted secret, a raw path and a failing command.
- Every command's output is kept as a transcript; reports and transcripts
  are scanned for the review's test secrets (plain, hex, byte list) and for
  machine paths.
- Offline is checked from outside the code too: imported symbols (ELF via
  `nm`, PE via a small reader written from the PE specification) and, on
  Linux, the system calls of a full vault life cycle under `strace`.
- Reports are written by hand (text, Markdown, JSON): no serialization
  crate.
- Since this is a development tool that never ships, its own dependencies
  are vetted to `safe-to-run`, the criterion already used for test-only
  dependencies (policy entry in `supply-chain/config.toml`).
- A CI job runs `cargo review --strict` on Linux and Windows and uploads
  the results, pass or fail. The pull request template asks for the
  verdict.

## Sources

- The owner's request, and four review harnesses in the owner's own
  repositories, read for method only (no code taken): a Rust review crate
  with strict mode, spec-tagged checks and a coverage audit; a Node review
  with an allowed-skip list and a CI job summary; a Playwright review that
  classifies console errors; and a script that measures timings and scans
  saved files for planted needles. `docs/review.md` lists what came from
  which.
- Microsoft PE/COFF format specification (import and delay-import
  directories).
- `strace(1)` (`-e trace=%network`), `nm(1)` (`-D --undefined-only`).
- cargo-vet documentation, policy table (`criteria` per first-party crate).

## Consequences

- A pull request needs one command and its verdict, and the report says
  what was not checked as well as what was.
- The review takes several minutes, mostly the Argon2 work at the security
  floor and the release builds.
- The review cannot press a security key or look at a screen; it lists
  those manual checks in `manual-checks.md`.

## Not verified

- That `strace -e trace=%network` reports every network-related system
  call on every kernel; the man page groups them under that class. The
  symbol check is the second line of defence.

## New dependencies

None. `aurum-review` uses `sha2` and `tempfile`, both already in the tree
(ADR 0011), and the workspace crates.
