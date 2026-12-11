# ADR 0013: Normalize passwords to Unicode NFC

- **Status:** Accepted (settles open item 11 of ADR 0012)
- **Date:** 2026-12-11
- **Phase:** 1a

## Context

The same password can arrive as different bytes. `é` is either U+00E9 or
U+0065 U+0301, depending on the keyboard, input method and operating
system. Hashing raw bytes would lock a user out of their own vault when
they move between systems. The owner chose NFC on 2026-12-11.

## Decision

- Passwords must be valid UTF-8. Other input is refused with
  `Error::InvalidPassword`.
- Before Argon2id, the password is converted to Unicode Normalization Form
  C and encoded as UTF-8. This applies when creating slots and when
  unlocking.
- The normalized text is written character by character straight into a
  wiped buffer (`SecretBuf`); no `String` is built.
- NFC, not NFKC: compatibility folding (for example full-width letters to
  ASCII, or the ligature `ﬁ` to `fi`) would merge characters a user may have
  chosen on purpose, and NFC is enough to fix the composed/decomposed
  mismatch.
- Recovery codes and key files are not affected: recovery codes are
  ASCII, and key files are hashed as raw bytes.

## Sources

Unicode Standard Annex #15, Unicode Normalization Forms. `unicode-normalization`
0.1.26 documentation and source.

## Consequences

- A vault whose password was set before this change and contained
  non-NFC text would no longer open. No such vault exists: the format is
  pre-release.
- Normalization results depend on the Unicode version of the
  `unicode-normalization` tables. Unicode guarantees that NFC of
  already-assigned characters stays stable between versions (its
  normalization stability policy), so upgrading the crate should not change
  existing passwords. This guarantee is stated from memory and should be
  checked against the Unicode stability policy before 1.0.
- `unicode-normalization` keeps a small internal buffer of pending
  characters (a `tinyvec`) that is not wiped. It holds at most a few
  characters of the password at a time, and only on the stack or in a small
  heap block. This is recorded as a memory limit in `THREAT_MODEL.md`.

## Not verified

- The Unicode normalization stability policy (see above).
- The crate contains some `unsafe` code (in `src/normalize.rs`); it has not
  been reviewed by Aurum. Its audit comes from the imports below.

## New dependencies

- `unicode-normalization` 0.1.26, (MIT OR Apache-2.0) AND Unicode-3.0, 55
  days old: NFC normalization of passwords. Default features off. Covered
  by imported audits, as is its dependency `tinyvec`; no exemption added.
