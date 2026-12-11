# ADR 0009: Own minimal CBOR codec instead of ciborium

- **Status:** Accepted (supersedes the crate choice in ADR 0003)
- **Date:** 2026-12-11
- **Phase:** 1a

## Context

ADR 0003 chose CBOR and the `ciborium` crate, with three checks left open:
a recursion limit, bounded allocation, and decoding secrets without
intermediate copies. Reading `ciborium` 0.2.2's source settled them:

- **Recursion limit:** yes. `from_reader_with_recursion_limit` exists; the
  default is 256.
- **Bounded allocation:** yes. Byte strings are built by appending chunks
  read from the input, never by pre-allocating a declared length, so memory
  is bounded by the input size.
- **No copies of secrets:** no. The serde path builds byte strings in a
  `Vec<u8>` that grows by reallocation, and old buffers are freed without
  being wiped. Its 4 KiB scratch buffer is not wiped either. Secrets
  therefore leave copies in freed memory, against the brief's "keep copies
  to a minimum, zeroize on drop".

`ciborium`'s last release was 0.2.2, about 1 051 days before this ADR. Its
low-level layer, `ciborium-ll`, avoids serde but still accepts
non-shortest encodings and pulls in `half`.

The owner chose an own codec on 2026-12-11.

## Decision

`aurum-core` has its own codec, `src/cbor.rs`, for the profile in
`docs/format-v1.md` section 4:

- Major types 0, 2, 3, 4, 5 and the simple values `false` and `true`.
- Shortest encodings only. Indefinite lengths, tags, floats, `null` and
  negative integers are rejected.
- Map keys are unsigned integers that the schema code reads in increasing
  order, which rejects unknown, duplicate and misordered keys.
- Lengths are checked against the remaining input before use.
- Strings are returned as borrowed slices of the input. Secrets are copied
  once, from the decrypted buffer (itself wiped) into their final wiped
  buffer.
- No recursion: schema code walks a fixed structure.
- Encoding of secret data goes into a buffer that wipes old allocations
  when it grows (`SecretBuf`).

## Sources

RFC 8949, sections 3 and 4.2.1, and appendix A for the encoding tests.
`ciborium` 0.2.2 and `ciborium-ll` 0.2.2 source, read on 2026-12-11.

## Consequences

- No CBOR dependency, and no unsafe code in the decoder.
- About 300 lines of parser code that Aurum must maintain and fuzz. It is
  the first fuzz target in Phase 4, together with the header parser.
- The codec covers only Aurum's profile; it is not a general CBOR library.

## Not verified

Nothing beyond the tests in `src/cbor.rs`: the RFC 8949 appendix A
encodings for the supported types, rejection of each forbidden form, and
round trips. Fuzzing comes in Phase 4.

## New dependencies

None. (`ciborium` is not added.)
