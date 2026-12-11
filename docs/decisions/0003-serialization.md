# ADR 0003: Serialization with CBOR

- **Status:** Accepted; the choice of `ciborium` is superseded by ADR 0009
- **Date:** 2026-12-11
- **Phase:** 0 (crate is added in Phase 1)

## Context

The header and the vault body need an encoding. It must be a public
standard, handle binary data natively, allow fields to be added in later
format versions, and be parsed safely from hostile input.

## Decision

- The header and the vault body are CBOR (RFC 8949), using the `ciborium`
  crate named in the brief.
- **Bytes are authenticated as stored.** The header is authenticated over
  the exact bytes read from disk, never over a re-encoding. Aurum therefore
  does not depend on canonical or deterministic CBOR for security.
- Only the fixed 16-byte prefix is hand-parsed.
- Parsing is bounded: total size, header length, item counts and nesting
  depth are capped before or during decoding, and the body is decoded only
  after its AEAD tag verifies. The header is the one structure parsed before
  authentication, so its parser is the first fuzz target.
- Unknown fields in a known format version are an error unless the spec
  marks them as ignorable.
- Settings live in a separate non-secret TOML file, not in CBOR.

## Sources

RFC 8949 (CBOR). `docs/BRIEF.md`, "Vault format and cryptography" and
"Security requirements: Files".

## Consequences

- Binary fields (keys, nonces, attachments) need no Base64.
- CBOR is self-describing, which makes hostile-input handling more work
  than a fixed layout: depth and size limits must be enforced explicitly.
- Secrets pass through a deserializer. The decode path must land them in
  zeroizing buffers and must not leave copies in intermediate values.

## Not verified

- `ciborium`'s current version, license and maintenance status.
- Whether `ciborium` offers a configurable recursion limit and whether it
  can decode without unbounded allocation driven by declared lengths.
- Whether its `serde` path can deserialize into zeroizing types without
  intermediate `String` or `Vec` copies of secrets.

These three are checked against the crate documentation and source at the
start of Phase 1a, before any format code. If `ciborium` cannot meet the
bounded-parsing or zeroization requirements, this ADR is superseded.

## New dependencies

None yet.
