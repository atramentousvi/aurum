# ADR 0025: Command-line app design

- **Status:** Accepted
- **Date:** 2026-12-14
- **Phase:** 2

## Context

Phase 2 builds `aurum`, the command-line app. The brief fixes its command
table, its exit codes and the rule that secrets never arrive as arguments.
Several details were left open: how entries are named on the command line,
how secrets reach the program from a script, what `--json` contains, where
settings and the rollback record live, and what `rekey` does with slots
that need hardware (ADR 0012, item 12, deferred that to this phase).

## Decision

1. **Secret input.** Every secret (master password, entry password, PIN,
   recovery code, TOTP secret, secret field value) is read by
   `aurum_os::term::secret`. On a terminal it reads from the terminal
   device with echo off; otherwise it reads one line from standard input,
   so scripts pipe secrets in, one per line, in the order the prompts
   appear. No option takes a secret as its value; the review harness
   checks every help page for one (CLI-02-ARGV). A new secret is asked for
   twice only on a terminal, and the two are compared with `subtle`.
   Input stops at 4 KiB, held in a fixed buffer that never reallocates.
2. **Exit codes.** 0 success, 1 general error, 2 usage error, 3 unlock
   failed, 4 integrity error. Code 3 covers any failure to open a slot and
   always prints the same message. Code 4 covers a damaged or malformed
   file, an unknown critical flag, and a rollback or diverged copy without
   `--accept-rollback`. A security key that holds none of the vault's
   credentials is code 1 ("no matching security key"): no secret was
   tried.
3. **Naming entries.** An entry argument is, in this order: a hexadecimal
   prefix of its id of at least 8 digits; a path `Group/Sub/Title`; or a
   title that is unique outside the recycle bin. A name that matches more
   than one entry is refused with a list of the matching ids.
4. **JSON.** `--json` prints one JSON value on standard output. Passwords,
   protected field values, TOTP codes and generated passwords appear only
   with `--show`; without it the output says whether they are set. A TOTP
   code counts as a secret here because it unlocks an account for its
   period.
5. **Where state lives.** The settings file is `settings.toml` in the
   config folder; the rollback record (ADR 0001's last-seen counters) is
   `seen` in the state folder. On Linux these follow the XDG base
   directory variables (`~/.config/aurum`, `~/.local/state/aurum`); on
   Windows `%APPDATA%\Aurum` and `%LOCALAPPDATA%\Aurum`. `AURUM_HOME`
   replaces both, for tests and portable use. Folders are created `0700`.
   The vault comes from `--vault`, then `AURUM_VAULT`, then the settings
   file's `vault` key.
6. **Settings.** A strict subset of TOML 1.0: comments, tables, basic
   strings, decimal integers and booleans. Unknown keys and duplicate keys
   are errors, the file is capped at 64 KiB, and it never holds secrets.
   Keys: `vault`, `clipboard_clear_seconds` (default 20, 5 to 600),
   `kdf_target_ms` (default 1000, 250 to 10000) and `lock_after_minutes`
   (default 5, 1 to 120).
7. **`init`** refuses an existing file, calibrates Argon2id to
   `kdf_target_ms` unless the cost is given, and adds a recovery code
   unless `--no-recovery`. With `--fido2` or `--yubikey` it also enrolls
   that key in a second slot together with the master password, so the
   password slot alone still opens the vault.
8. **`rekey`** makes a new vault key and a new KDF salt at the same cost,
   and replaces every slot with one password slot and, if the vault had
   one or `--add-recovery` is given, a new recovery code. Hardware slots
   are removed and must be enrolled again with `key add`, because a slot
   can only be made by the factor it wraps; `rekey` asks for `--yes` when
   it would remove one. It saves twice, so the `.bak` copy is also under
   the new key and the old key no longer opens anything Aurum wrote.
9. **`aurum shell`** unlocks once, holding the write lock, and runs
   commands typed without `aurum` against the open vault; each change is
   saved as the stand-alone command would save it. Lines split on spaces,
   with single and double quotes. `init`, `shell` and `ssh-agent`, and the
   options that choose how to unlock (`--vault`, `--key-file`,
   `--recovery`, `--fido2`, `--yubikey`, `--accept-rollback`), are refused
   inside it. It locks (drops and wipes the vault) and exits on `exit`, at
   end of input, or after `lock_after_minutes` without input; lines are
   read on a separate thread so the wait can time out.
10. **Mock security keys.** The `mock-hardware` feature lets the tests use
   `AURUM_MOCK_KEY=<seed>` in place of a real key. It is off by default;
   the review harness checks that the release binary does not contain it
   (CLI-04-NOMOCK).

## Sources

- docs/BRIEF.md: "aurum-cli" (command table, behavior rules), the rollback
  rule (exit code 4 unless `--accept-rollback`), and "Settings".
- TOML v1.0.0 specification (toml.io/en/v1.0.0): strings, integers,
  booleans, tables.
- XDG Base Directory Specification 0.8 (specifications.freedesktop.org):
  `XDG_CONFIG_HOME`, `XDG_STATE_HOME`, and that relative paths are
  ignored.
- POSIX termios (pubs.opengroup.org, General Terminal Interface) and the
  Win32 console API documentation (`SetConsoleMode`, `ReadConsoleW`) for
  the no-echo prompt.

## Consequences

- Scripts can drive every command with standard input and parse `--json`
  without ever seeing a secret by accident.
- A rekeyed vault needs its security keys enrolled again; the command says
  so and refuses without `--yes`.
- The settings parser accepts less than full TOML; a file using other
  TOML features is refused with a line number rather than misread.

## Not verified

- The TOML and XDG specifications are cited from memory: neither site is
  reachable from the build environment. The parser follows the stricter
  reading where unsure (it refuses rather than guesses). To check against
  the published texts before the Phase 2 gate.

- The Windows console path of the no-echo prompt was checked with clippy
  against the Windows target but not run on Windows here; CI's Windows
  runner builds it, and it needs a manual check before the Phase 2 gate.
- `ReadConsoleW` returning one UTF-16 unit per call when asked for one
  was read from the documentation, not observed.

## New dependencies

None beyond ADR 0023.
