# ADR 0022: Entry model and the vault body

- **Status:** Proposed (the owner is asked to confirm the SSH key point)
- **Date:** 2026-12-12
- **Phase:** 1c

## Context

Until Phase 1c the vault body held one opaque byte string. The brief's
"Data model" section lists what the body must hold: groups with a root and
a recycle bin, entries with history, custom fields, attachments, TOTP and
SSH key data. Its "Parsers" section asks for size caps, entry-count caps
and bounded recursion.

## Decision

- **Body.** `docs/format-v1.md` section 7 defines the body as a CBOR map
  with settings, groups and entries, with a limit on every count and size.
  `body_version` stays 1: no vault with the provisional body was ever
  released, and section 7 was marked provisional.
- **Ids** are UUID version 4 (RFC 9562 section 5.4) from the OS random
  number generator. A reader rejects an id without the version and variant
  bits.
- **Groups** form a tree: one root, a recycle bin directly under it, and at
  most 64 levels. The decoder rejects duplicate ids, a second root, a
  missing parent and cycles, so a hostile file cannot make the apps loop.
- **History.** Every edit through `Model::update_entry` keeps the previous
  version, oldest first, up to `history_max` (default 10, at most 100).
  Lowering the limit drops the oldest versions at once.
- **Delete** moves an entry or group to the recycle bin. Deleting it again
  from the bin removes it for good.
- **Search** ignores case and looks at titles, user names, URLs, notes and
  tags. It never looks at passwords, custom field values, attachments, TOTP
  secrets or SSH keys, so a search box cannot be used to confirm a guess.
- **Secrets in memory.** All decrypted text is held in `model::Text`, which
  is zeroized on drop, prints `[REDACTED]` in `Debug` and is not `Clone`.
  Binary secrets are `SecretBytes`. Copies are made only through the
  explicit `duplicate` methods.
- **Times** are passed in by the caller, not read from the clock inside
  the model, so tests and the documented vector are deterministic.
- **SSH key data** is stored as given: the private key file, the public key
  line, comment, passphrase and the two agent flags. The key is not parsed
  in Phase 1c and its fingerprint is not stored; Phase 2 adds the `ssh-key`
  crate, which parses the key for the agent and computes the fingerprint
  when it is shown. **This differs from the brief**, which lists a
  fingerprint among the SSH key's fields and says keys are stored "using
  the `ssh-key` crate". Storing a derived value would let it disagree with
  the key, and adding `ssh-key` now would bring in more unvetted crates
  before the agent that needs them. The owner is asked to confirm.
- The documented test vector (section 13) now includes a full model. The
  independent Python implementation in `docs/format-v1-reference.py`
  reproduces it byte for byte.

## Sources

- The brief: "Data model", "Parsers", "Delivery phases" (1c).
- RFC 9562 section 5.4 (UUID version 4).
- RFC 8949 (CBOR), through the codec of ADR 0009.

## Consequences

- The vault now has real content, so the review harness places its test
  needles in every kind of entry data and checks that none appears at rest,
  in `Debug` output or in the reports.
- Attachments are capped at 10 MiB each in format v1. The brief calls this
  a default; making it a setting would be a later, compatible change.
- Phase 2 must parse SSH keys before the agent uses them; a key that does
  not parse is shown as an error, not loaded.

## Not verified

Nothing. The UUID bit layout was checked against RFC 9562; the body
encoding was checked by the independent Python implementation.

## New dependencies

None.
