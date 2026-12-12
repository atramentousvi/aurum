# Contributing to Aurum

Thank you for considering a contribution. Aurum is a password manager, so
the bar for changes is deliberately high. Please read this page fully before
opening a pull request.

## Original work only

Aurum has its own design and its own code, and its history must stay clear.

- **Do not copy, paste, port or translate code from KeePassXC or any other
  password manager.** Do not mirror another project's module structure,
  naming or file layout. Reading other projects to understand a feature or to
  learn from a security lesson is fine; reproducing their code is not.
- Do not contribute icons, artwork, layouts or interface text taken from
  another project.
- Aurum does not read or write KDBX. Pull requests adding it will be closed.
- If you deliberately adapt third-party material that its license permits,
  say so in the pull request, keep the original copyright notice, and list it
  in a `NOTICE` file. Expect this to be rare and closely reviewed.
- Design decisions cite a public standard or document (an RFC, a
  specification, crate documentation) in an ADR under `docs/decisions/`.

## Developer Certificate of Origin

Every commit must carry a `Signed-off-by` line, certifying the
[Developer Certificate of Origin 1.1](https://developercertificate.org/):
that you wrote the change or otherwise have the right to submit it under
GPL-3.0-only.

```sh
git commit -s
```

Commits on `main` must also be cryptographically signed.

## Hard rules

These are not negotiable in review.

- **No networking.** No sockets, no HTTP, no telemetry, no update checks.
  Unix domain sockets and Windows named pipes are local IPC and are allowed
  where the design calls for them.
- **No `unsafe`** outside `crates/aurum-os`. Inside it, each unsafe block
  needs a `SAFETY:` comment and a reviewer.
- **Secrets** are held only in zeroizing types, are never `Clone`, never
  logged, never shown by `Debug`, never placed in a `String`, and never
  accepted as command-line arguments.
- **No weakening a security requirement** to make a feature or a test easier.
- Every source file starts with `SPDX-License-Identifier: GPL-3.0-only`.

## Dependencies

Each dependency is attack surface.

- Prefer the RustCrypto crates. `openssl` is banned.
- A new crate needs a one-line justification in an ADR, a `cargo vet` audit
  entry or a recorded import, and a license on the allow list in `deny.toml`
  (MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, Unicode-3.0,
  MPL-2.0).
- Do not adopt a new release for about 7 days unless it fixes a security
  advisory. Dependency updates are never auto-merged.
- crates.io is the only permitted source. No git dependencies.

## Code and tests

- Write tests before code for cryptography, the vault format and every
  parser. Use the known-answer vectors from the relevant RFC.
- Parsers treat input as hostile: cap sizes and counts, bound recursion.
- Shipped code may not use `unwrap`, `expect`, `panic!` or unchecked
  indexing; the lints enforce this. Tests may.
- Keep commits small. Each one must build and pass CI.

## Before every pull request: the review

Commit your change, then run the review:

```sh
cargo review --strict
```

It drives every feature end to end, runs every check CI runs, checks the
built programs from outside, and writes a report under `review-results/`.
Paste its verdict and counts into the pull request template. A pull request
without a review result, or with a FAIL, is not ready. CI runs the same
review on Linux and Windows. `docs/review.md` explains the statuses and
what to do about each.

A new feature comes with its row in `docs/review-matrix.md` and a check in
`crates/aurum-review` in the same pull request.

## Reporting vulnerabilities

Do not open a public issue for a security problem. Follow
[SECURITY.md](SECURITY.md).
