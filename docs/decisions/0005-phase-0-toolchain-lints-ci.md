# ADR 0005: Phase 0 toolchain, lints and CI choices

- **Status:** Accepted
- **Date:** 2026-12-11
- **Phase:** 0

## Context

Setting up the workspace required several small decisions the brief leaves
open or states in a way that needs interpreting. They are collected here.

## Decision

1. **Toolchain.** Rust 1.100.1, pinned in `rust-toolchain.toml`. It was the
   current stable release on the date above and was 16 days old. The
   minimum supported Rust version equals the pin (`rust-version = "1.100"`);
   older compilers are not tested. Edition 2024, resolver 3.

2. **Unsafe policy for `aurum-os`.** Cargo cannot override one inherited
   workspace lint, so `aurum-os` has its own lint table instead of
   inheriting. Unsafe is still `deny` there, so each module that needs it
   must opt in with `#[allow(unsafe_code)]`. `unsafe_op_in_unsafe_fn`,
   `clippy::undocumented_unsafe_blocks` and
   `clippy::multiple_unsafe_ops_per_block` are denied. Every other crate
   has both the workspace `forbid` and an explicit
   `#![forbid(unsafe_code)]`. `ci/check-source-rules.sh` checks all of this.

3. **Clippy restrictions outside tests.** `unwrap_used`, `expect_used`,
   `panic` and `indexing_slicing` are denied; `clippy.toml` exempts test
   code, as the brief specifies.

4. **SPDX headers.** "Every source file" is read as Rust, shell, TOML and
   YAML files. Markdown, `LICENSE`, `Cargo.lock` and the generated
   `supply-chain/` files carry none. CI checks it.

5. **The naming rule.** The brief says the names KeePass and KeePassXC
   appear in one README sentence and nowhere else. The brief itself,
   `CLAUDE.md` and `CONTRIBUTING.md` must name the project in order to state
   the no-copying rule. The rule is therefore applied to code, scripts,
   interface text and user-facing documentation, and CI enforces it there.
   Governance documents (`CLAUDE.md`, `CONTRIBUTING.md`, `docs/`) are
   exempt. The owner confirmed this reading on 2026-12-11.

6. **Fuzz smoke run deferred.** The brief lists a short fuzz run among the
   CI steps. There is nothing to fuzz in an empty workspace, and a
   placeholder target would be theatre. The `fuzz/` directory and the CI job
   are added with the first parser in Phase 1a. `cargo-fuzz` needs a nightly
   compiler; how to pin that nightly is decided then.

7. **Line endings.** `.gitattributes` forces LF so the shell scripts run
   unchanged on the Windows runner.

8. **CI triggers.** The workflow runs on every push and pull request. Cargo
   subcommand tools run only on Linux; build, lint, test and the source
   scans run on Linux and Windows.

9. **License text.** `LICENSE` is the GPL-3.0 text from the SPDX
   license-list-data repository (`text/GPL-3.0-only.txt`).

10. **Crate set.** Five crates now, as the first-session task list says.
    `aurum-keyd` and `aurum-ipc` arrive in Phase 4. The roadmap mentions a
    crate name `aurum-vault`; the brief's `aurum-core` is used, and all
    crates are `publish = false` until the owner decides on publishing.

## Sources

`docs/BRIEF.md`. The Cargo reference on workspace lint inheritance. Stable
channel manifest at static.rust-lang.org for the toolchain version. Clippy
configuration keys were checked by running clippy 1.100.1 against code that
violates each lint, in and out of tests.

## Consequences

- The `aurum-os` clippy table duplicates the workspace one and must be kept
  in step by hand.
- Any new file type that can carry a comment should be added to the SPDX
  check.

## Not verified

- The SPDX copy of the license was not compared byte for byte with the
  text on gnu.org, which this environment cannot reach. It contains the full
  terms and the "How to Apply" appendix.
- Windows behaviour of the CI scripts is verified only by the CI run
  itself.

## New dependencies

None.
