# ADR 0026: Password health with an estimator written here

- **Status:** Accepted
- **Date:** 2026-12-14
- **Phase:** 2

## Context

The brief's health report flags reused, weak, old and missing-TOTP
passwords, and names `zxcvbn` for the weak check, subject to checking its
license and offline behavior. Reading `zxcvbn` 3.1.2's source showed that
it copies the password into a `Vec<char>` and pieces of it into `String`
fields (`Match::token` and others) that are never wiped. The brief forbids
holding secrets in `String`. The owner chose, on 2026-12-14, to write an
estimator here instead of using `zxcvbn`, in or out of process.

## Decision

1. **Estimator** (`aurum_core::strength`). The password is split into the
   pieces an attacker would guess as units, each with a cost in bits, and
   the cheapest split is found by dynamic programming:
   - one character: log2 of the alphabet the password uses (26 lower, 26
     upper, 10 digits, 33 ASCII symbols, 100 for anything else);
   - a run of three or more with one step (the same character, code
     points rising or falling by one, or neighbours along a US keyboard
     row): one character's cost, plus log2 of the length, plus one bit
     unless it is a repeat;
   - a year from 1900 to 2049: log2 150;
   - a word from the EFF long list (already in the generator, ADR 0021):
     log2 7776, plus one bit for a capital first letter or all capitals
     (more for other mixes), plus one bit per symbol standing for a letter
     (`@` for a, `0` for o and so on).
   A password is **weak below 50 bits**. Only the first 256 characters are
   examined. The characters are held in a zeroizing buffer; word lookups
   use a wiped stack buffer.
2. **Reuse.** Each password is turned into a tag with HKDF-SHA256 under a
   key drawn fresh for the run; the tags are sorted and neighbours compared
   with a constant-time comparison. Tags and key are wiped and never
   stored.
3. **Old.** A password's age is counted from the oldest unbroken run of
   history versions that hold the same password. The default limit is 365
   days, changed with `--max-age-days`.
4. **Missing TOTP** is reported as a count with a hint, not a per-entry
   warning, since many sites offer no one-time codes. Expired entries are
   listed too.
5. **Breach** results stay in `aurum breach check` (ADR 0024), which the
   report points to.

## Sources

- docs/BRIEF.md, "Password health (local only)" and "Memory".
- `zxcvbn` 3.1.2 source, `src/matching/mod.rs` and `src/lib.rs`, read from
  the crates.io package: `Match::token: String`, `password.chars().collect()`.
- EFF long word list (ADR 0021).
- RFC 5869 (HKDF) for the reuse tags.

## Consequences

- No new crates; the 17 crates `zxcvbn` would have brought are not needed.
- Scores are not comparable with `zxcvbn`'s, and the model is simpler: no
  list of common passwords, names or other languages. Common passwords are
  caught by the breach check instead, and the estimator errs towards
  calling a password weak.
- The 50-bit line is a judgment, not a standard. It can be revised without
  a format change.

## Not verified

- The bit costs are modelling choices checked by the unit tests' examples,
  not measured against real cracking data.

## New dependencies

None.
