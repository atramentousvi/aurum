# ADR 0012: Phase 1a implementation choices

- **Status:** Accepted
- **Date:** 2026-12-11
- **Phase:** 1a

## Context

Implementing the vault format raised choices the brief does not settle.
They are recorded here; none weakens a requirement.

## Decision

1. **Payload associated data covers the whole 16-byte prefix**, as the
   owner approved (ADR 0001).
2. **Unlock failure versus integrity failure.** Wrong factors give
   `UnlockFailed`, one variant for every slot type and cause. If a slot
   unwraps but the payload fails authentication, the error is
   `IntegrityFailed`, which maps to the CLI's exit code 4. This reveals
   nothing about the factors: a slot has already accepted them.
3. **Rollback.** The rollback check runs after unlock. A rollback, or a
   divergence (same counter, different save ID), opens the vault read-only
   until the user calls `accept_rollback`, which resets the device record.
   Divergence detection is an addition the brief does not mention; it uses
   the `save_id` the brief asks for.
4. **Save counter.** 0 for an unsaved vault; the first file written holds 1.
5. **Recovery codes.** 160-bit secret plus a 15-bit SHA-256 check, written as
   35 Crockford Base32 characters in seven groups of five. Crockford's
   alphabet drops I, L, O and U and maps lookalikes, which helps people
   typing a code. A new code must be retyped (`confirm_recovery`) before the
   vault can be saved; the core refuses to save otherwise.
6. **Files.** `aurum-os` creates every file Aurum writes with `0600` on Unix,
   and on Windows with the user as owner and a protected DACL granting only
   that user full access (SDDL `O:<sid>D:P(A;;FA;;;<sid>)`). Renames use
   `MoveFileExW` with write-through on Windows, and on Unix a rename followed
   by flushing the directory.
7. **Backups.** The previous vault is copied to a private temporary file,
   flushed, and renamed over `<vault>.bak` before the new vault replaces the
   old one, so the vault path never points at a partial file.
8. **Key files** are streamed through an 8 KiB wiped buffer, so any size
   works and no copy of the file stays in memory.
9. **Argon2 memory** is allocated fallibly; a machine without enough memory
   gets an error, not an abort. `calibrate` halves memory down to the 64 MiB
   floor when allocation fails or a run takes over twice the target, then
   scales passes (3 to 64) towards the target. This settles the brief's open
   item on low-memory machines: below 64 MiB of free memory, creation is
   refused.
10. **Debug builds optimize dependencies** (`[profile.dev.package."*"]
    opt-level = 3`) so tests can use Argon2 at its real 64 MiB floor. No
    test lowers a security parameter.
11. **Password bytes are used as given.** Unicode normalization is an open
    item, to be decided by ADR before the CLI accepts passwords in Phase 2.
    A vault created on one OS may otherwise fail to open on another if the
    keyboard produces a different Unicode normalization.
12. **`rekey`** is not in Phase 1a. Re-encrypting under a new vault key
    needs every slot's factors, or re-enrolling slots; that design goes with
    the CLI's `rekey` command in Phase 2.

## Sources

`docs/BRIEF.md`; `docs/format-v1.md`; Crockford's Base32 specification
(crockford.com/base32.html); Microsoft documentation for SDDL,
`CreateFileW` and `MoveFileExW` as reflected in `windows-sys` 0.61.2.

## Consequences

The public API is `Vault::{create, open, save, ...}`, `StateFile`,
`Unlock`, `CreateOptions` and `calibrate`. It holds no UI or I/O policy
beyond files, so it can move behind the Phase 4 helper process.

## Not verified

- Crockford's specification was not fetched in this session; the alphabet
  and lookalike mapping are from memory and are self-consistent in the
  tests. Verify before the format is frozen.
- Whether `FlushFileBuffers` on a directory handle would add durability on
  Windows beyond `MOVEFILE_WRITE_THROUGH` was not investigated.

## New dependencies

None beyond ADR 0011.
