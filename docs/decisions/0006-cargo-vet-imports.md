# ADR 0006: Trusted cargo-vet audit imports

- **Status:** Accepted
- **Date:** 2026-12-11
- **Phase:** 0

## Context

`cargo vet` requires every third-party crate to have an audit. Aurum can
write all audits itself or import audits published by other organisations.
Writing every audit alone is not realistic once the GUI stack arrives in
Phase 3. Importing too widely hands trust to parties who do not share
Aurum's threat model. The owner asked for a recommendation and accepted it.

## Decision

Import the published audits of three organisations, by their names in the
cargo-vet registry:

| Peer | Audits file |
| --- | --- |
| `mozilla` | `https://raw.githubusercontent.com/mozilla/supply-chain/main/audits.toml` |
| `google` | `https://raw.githubusercontent.com/google/supply-chain/main/audits.toml` |
| `bytecode-alliance` | `https://raw.githubusercontent.com/bytecodealliance/wasmtime/main/supply-chain/audits.toml` |

Rules for using them:

- An import counts only for the criteria it states. Aurum relies on
  `safe-to-deploy` for anything linked into a shipped binary.
- **Cryptography is always audited by Aurum itself.** The RustCrypto
  primitives, `getrandom`, `subtle`, `zeroize`, `secrecy`, the CBOR parser
  and anything in `aurum-os`'s dependency set get an Aurum audit entry even
  when an import covers them. Imports are a second opinion there, not a
  substitute.
- No other peers are added without a new ADR. No `trusted` entries
  (blanket trust in a publisher) without a new ADR.
- `CI runs cargo vet --locked`, which uses the committed
  `supply-chain/imports.lock` and does not fetch. Imports are refreshed only
  with `cargo vet` run deliberately, and the resulting `imports.lock` diff is
  reviewed in the pull request like any other dependency change.

Why these three: each runs a public, long-standing cargo-vet audit program
over crates it ships in security-sensitive products (a browser, Android and
Chrome OS, a WebAssembly runtime), and together they cover much of the
common Rust ecosystem, including parts of the GUI stack.

## Sources

`cargo vet import --help` (cargo-vet 0.10.3), which resolves peer names
through the cargo-vet registry. The three URLs were written into
`supply-chain/config.toml` by that command and each returned HTTP 200 on
2026-12-11.

## Consequences

- Fewer audits to write for widely used crates.
- Aurum inherits these organisations' judgement for non-crypto crates. Their
  threat models are not Aurum's; a crate safe in a browser sandbox is not
  automatically fine in a process holding a vault key. The rule above keeps
  the most sensitive crates under Aurum's own review.

## Not verified

- How much of Aurum's eventual dependency graph the imports cover. That is
  measured when the first crates land in Phase 1.
- The quality of individual imported audits. Each is reviewed when it is
  first relied on.

## New dependencies

None.
