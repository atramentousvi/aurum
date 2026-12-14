# The Aurum review

`cargo review` is the review every change gets before a pull request is
opened. It drives every Aurum feature that exists through the same public
API the apps use, runs the repository's own checks, checks the built
programs from outside, lists the features not built yet, and writes a
report with a transcript of every command it ran.

```sh
cargo review --strict          # what pull requests and CI use
cargo review                   # a SKIP is reported but does not fail
cargo review --suite vault,robustness
cargo review --skip supply
cargo review --list            # the suites
```

Exit code 0 means the review passed, 1 that it failed, and 2 that it could
not start. Results go to `review-results/Aurum_Review_<UTC time>/` (ignored
by git), with a `.tar.gz` of the same folder next to it.

## Before every pull request

1. Commit your change. The review records the commit and a hash of every
   tracked file; uncommitted changes make SET-CLEAN a SKIP, so a strict
   review of a dirty tree fails.
2. Run `cargo review --strict`.
3. Paste the verdict line and the counts into the pull request, and note
   anything SKIP, NOT RUN or BLOCKED that your change touches.
4. If your change touches hardware code, do the steps in `manual-checks.md`.

CI runs the same command on Linux and Windows and uploads the results
whether it passes or not.

## Statuses

| Status | Meaning | Counts as a pass? |
|---|---|---|
| PASS | The check ran and its expectation held. | Yes |
| FAIL | The check ran and its expectation did not hold. | No |
| SKIP | The check could run here, but a tool it needs is missing. | No; fails the review in strict mode |
| NOT RUN | The check does not apply here (a Linux check on Windows), or its suite was left out. | No |
| BLOCKED | The feature is not built yet. | No |

The verdict is PASSED only when every check passed. With no failures but
something not passed, it is "PASSED WHAT RAN; REVIEW NOT COMPLETE". While
the apps are unbuilt, that is the best verdict possible: the BLOCKED
front-end checks keep the gap visible.

There are no retries. A check that only passes on a second attempt is a
finding.

## Suites

| Suite | What it checks |
|---|---|
| setup | Commit, uncommitted changes, tree hash, `Cargo.lock` hash, toolchain, OS |
| build | `cargo fmt`; clippy with default features, every feature, and for the other platform; every test, with counts (no test may be ignored) |
| policy | `ci/no-network.sh` and its self-test; `ci/check-source-rules.sh`; an independent scan that unsafe code is only in aurum-os, opted in per module, with a `SAFETY:` comment over every block; aurum-os keeps every workspace clippy restriction |
| supply | `ci/dep-tree-check.sh`, `cargo deny`, `cargo audit`, `cargo vet` |
| vault | The back end end to end: create (floor enforced), reopen, wrong password and wrong key file give one generic error whose text names no secret, key file, recovery code (confirm first, mistyped refused), atomic save with one `.bak` and no temporary files, owner-only file mode, write lock, rollback, one-bit tampering at three places, the size cap, slot add/change/remove, no secret in the vault/backup/state files (plain, hex, UTF-16, reversed), no secret in `Debug` output, FIDO2 and YubiKey slots with the mock keys |
| format | The independent Python implementations in `docs/` reproduce every reference value printed in `docs/format-v1.md` |
| robustness | 160 deterministic mutations of a valid vault (bit flips, truncation, insertion, boundary bytes, padding, overwrites), opened by a child process so a crash is caught; none may open |
| hardware | Security key discovery on this system returns an answer (no key needed) |
| offline | Release binaries import no networking function (ELF: `nm`; Windows: the PE import tables); on Linux, a full vault life cycle under `strace` makes no network system call |
| frontend | The command-line and desktop apps: BLOCKED until built |
| planned | The rest of the roadmap: BLOCKED until built |
| audit | Negative control; coverage against `docs/review-matrix.md`; no test secret and no machine path in any report or transcript; the work folder is removed |

## Coverage

`docs/review-matrix.md` lists every feature and project rule by ID. Each
check names the IDs it covers. AUD-COVERAGE fails if an ID has no check or
a check names an ID not in the matrix, so adding a feature without a check,
or a check without a row, fails the review. A new feature's row and check
come in the same change; until the feature exists its check is BLOCKED.

## Reports

| File | Contents |
|---|---|
| `report.txt` | The console view: verdict, environment, every check |
| `report.md` | Verdict, counts, environment, every check not passed, every check with links to its transcripts, measurements |
| `report.json` | The same, for tools |
| `environment.json` | What was reviewed and with what |
| `manual-checks.md` | What a person must still do |
| `transcripts/` | Every command: arguments, folder, exit code, duration, output |

Paths are replaced by `<repo>`, `<work>`, `<out>` and `<home>`. Vault files,
keys and the strace log live in a temporary work folder that is removed at
the end; if the robustness check fails, its inputs are copied to
`mutations/` so the failure can be reproduced.

## Where the method came from

The owner pointed to four review harnesses in their own repositories. This
one was written for Aurum from what each does well; no code was taken.

| Idea | From | Here |
|---|---|---|
| A review crate run through a cargo alias; strict mode; no retries; PASSED vs "PASSED WHAT RAN" | VUForge | `cargo review`, statuses, verdicts |
| Checks tagged with spec IDs and a coverage audit | VUForge | `docs/review-matrix.md`, AUD-COVERAGE |
| A negative control in every run | VUForge | AUD-NEGATIVE |
| Transcripts, path sanitizing, secret scan of the output | VUForge | `transcripts/`, AUD-PATHS, AUD-SECRETS |
| Import-table checks and strace for "offline" | VUForge | OFF-IMPORTS, OFF-SYSCALLS, OFF-AGENT |
| Fault injection, recorded in this document | VUForge, Cinnavault | "Fault injection" below |
| Suites with allowed skips explained; job summary in CI | Cinnavault | SKIP details; `ci/review-summary.sh` |
| Nothing unexplained may pass silently | Something to Remember | every non-PASS carries a reason; BLOCKED rows |
| Measurements with limits only where a document sets one | Dreamkey | `measure`; the Measurements table |
| Planted needles searched for in saved files | Dreamkey | VLT-AT-REST, VLT-DEBUG |

Deliberately not taken: retries (Cinnavault offers them; a flaky check is a
finding here) and timeout scaling (no check here depends on a UI's speed).

## Fault injection

Each row is a fault put into the source on purpose, the review run, and the
source restored. A review that stayed green would be a hole in it.

Run on Linux on 2026-12-12, one fault at a time, with `cargo review`.

| Fault | Checks that failed |
|---|---|
| `use std::net::TcpStream` added to aurum-core (unused-import lint allowed) | POL-NONET |
| `Unlock`'s `Debug` prints the password | VLT-DEBUG (the unit tests did not catch it) |
| The unlock error text says "wrong password" | VLT-GENERIC-TEXT, BLD-TEST |
| Argon2 memory floor lowered to a quarter | VLT-FLOOR, BLD-TEST |
| Saves stop keeping a backup | VLT-ATOMIC, VLT-BACKUP, VLT-PRIVATE, VLT-AT-REST, BLD-TEST |
| Vault files created with mode 0644 | VLT-PRIVATE, BLD-TEST |
| A `SAFETY:` comment removed in aurum-os | POL-SAFETY, BLD-CLIPPY, BLD-CLIPPY-ALL |
| A feature added to the matrix with no check | AUD-COVERAGE |
| A test marked `#[ignore]` | BLD-TEST-COUNT |

The review also found a real defect on its first run: `CreateOptions`
derived `Debug`, which printed the master password as a byte list
(VLT-DEBUG). It was fixed in aurum-core with a test written first.

Rerun these after changing the harness: a check that no longer fails for
its fault is broken.

## Limits

- It cannot touch a real security key or look at a screen;
  `manual-checks.md` lists what a person must do.
- The strace check runs on Linux only; on Windows the import check is the
  only outside view of networking.
- File modes are a Unix check. The Windows owner-only ACL is covered by
  aurum-os's own tests.
- The robustness suite is a smoke test for crashes, not a fuzzer. Fuzzing
  is Phase 4 (HRD-01).
- A green review is not a security audit.
