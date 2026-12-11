# ADR 0001: Vault file format

- **Status:** Accepted
- **Date:** 2026-12-11
- **Phase:** 0 (detailed in `docs/format-v1.md` during Phase 1a)

## Context

Aurum needs an on-disk format. Reusing an existing password-manager format
would import its history and constraints and blur provenance. The brief
requires an original format.

## Decision

Aurum uses its own single-file binary format, version 1:

1. A fixed 16-byte prefix: magic `AURUMVLT` (8 bytes), format version `u16`
   (starting at 1), flags `u16`, header length `u32`.
2. A plaintext header encoded as CBOR: vault ID, cipher ID, KDF ID, KDF
   parameters, key slots, payload nonce, padding scheme. No entry data and no
   timestamps.
3. An encrypted payload: the CBOR vault body, padded to a multiple of 4 KiB
   with a length prefix, uncompressed, sealed with the vault key.

Rules:

- The vault key is 32 random bytes and never derives from a password. Each
  unlock method is a key slot that wraps it under that slot's own
  key-encryption key, with associated data binding the slot to its vault.
- The header bytes are authenticated exactly as stored. They are never
  re-encoded before verification.
- Unknown versions and unknown critical flags are refused. All lengths and
  counts are capped before allocation.
- Aurum does not read or write KDBX or any other manager's format.
- A written specification with test vectors (`docs/format-v1.md`) comes
  before the implementation.

One point is tightened relative to the brief's wording. The brief lists the
payload's associated data as "the magic, version and exact header bytes",
and also requires that flipping any bit of the header fails authentication.
The flags and header-length fields sit in the prefix. To satisfy the
bit-flip requirement the associated data will be the **entire 16-byte prefix
followed by the exact header bytes**. This only adds authenticated data. It
is flagged for the owner to confirm when the Phase 1a spec is reviewed.

## Sources

`docs/BRIEF.md`, "Vault format and cryptography". RFC 8439 section 2.8 for
the AEAD construction and associated data. Byte order and field encodings are
fixed in the Phase 1a spec.

## Consequences

- No import path from other managers except CSV.
- The format must be specified, versioned and migrated by this project
  alone, and its parser must be fuzzed.
- Header metadata (slot types, KDF cost) is visible without the key. This is
  required to unlock and is recorded in the threat model.

## Not verified

Nothing is implemented. Integer byte order, the exact CBOR schema, the
padding encoding and the test vectors are open until Phase 1a.

## New dependencies

None.
