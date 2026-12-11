# ADR 0010: More audit imports, trusted libc publisher, tracked exemptions

- **Status:** Accepted (amends ADR 0004 and ADR 0006)
- **Date:** 2026-12-11
- **Phase:** 1a

## Context

Adding the Phase 1a crates left an audit backlog that `cargo vet` estimated
at about 228 000 lines, 136 000 of them in `libc`. The current RustCrypto
releases (`chacha20poly1305` 0.11, `argon2` 0.6, `hkdf` 0.13 and others) are
almost absent from the audits of the three peers imported under ADR 0006.
Writing honest line-by-line audits of all of them before any code lands
was not practical. The owner chose this option on 2026-12-11.

## Decision

1. **Two more imports**, both from crypto-focused organisations:
   - `isrg`: `https://raw.githubusercontent.com/divviup/libprio-rs/main/supply-chain/audits.toml`
   - `zcash`: `https://raw.githubusercontent.com/zcash/rust-ecosystem/main/supply-chain/audits.toml`
2. **Trust the Rust project's publisher for `libc`** (`rust-lang-owner`,
   crates.io user 55123), `safe-to-deploy`, as Mozilla, ISRG and Bytecode
   Alliance already do. libc 0.2.190 and 0.2.191 were not published by that
   account, so the lock file pins **libc 0.2.189**, which was.
3. **Every other unaudited crate is a `cargo vet` exemption.** An exemption
   is recorded, unaudited debt, not an audit. The full list is in
   `supply-chain/config.toml`.
4. **All exemptions must be cleared by the Phase 4 gate**, by an audit
   entry, an import, or replacing the crate. The order is: the AEAD,
   Argon2, HKDF, BLAKE2, SHA-2 and `subtle` crates first, then
   `getrandom`, `zeroize` and their supporting crates, then `windows-sys`
   and the test-only crates.
5. Exemptions are not a way in for new crates. Any crate added after this
   ADR needs an audit entry or an import, or its own ADR justifying an
   exemption.

No other publishers are trusted. `windows-sys` (Kenny Kerr) and `cfg-if`
(also `rust-lang-owner`) were suggested by `cargo vet` and not trusted,
because the owner approved trust for `libc` only.

## Sources

`cargo vet` 0.10.3 output on 2026-12-11. crates.io API for publishers of
libc versions. Owner decision, 2026-12-11.

## Consequences

- At the end of Phase 1a: 8 crates fully audited by imports or trust, 3
  partly audited, 25 exempted (`cargo vet` summary).
- Aurum ships unaudited crypto dependencies until Phase 4. This is
  consistent with the README's "unaudited" notice, and recorded in
  `THREAT_MODEL.md` under supply chain.

## Not verified

The quality of individual imported audits.

## New dependencies

None.
