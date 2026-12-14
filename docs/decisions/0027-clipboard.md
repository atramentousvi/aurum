# ADR 0027: Clipboard copy and clear

- **Status:** Accepted
- **Date:** 2026-12-14
- **Phase:** 2

## Context

The brief asks that a copied secret be cleared after 20 seconds by default,
only if the clipboard still holds it, and that on Windows it be kept out
of clipboard history and cloud sync. ADR 0023 settled on code written here
(Win32 on Windows, command-line tools on Linux). A command-line program
exits at once, so something must stay behind to clear the clipboard.

## Decision

1. **A helper process.** `--copy` (on `get`, `totp` and `gen`) starts the
   same program as a hidden `aurum __clipboard --seconds N`, detached from
   the terminal (its own process group on Unix; `DETACHED_PROCESS` and
   `CREATE_NEW_PROCESS_GROUP` on Windows), and writes the value to its
   standard input. The helper reads it through an unbuffered handle into
   wiped memory, sets the clipboard, answers `ok` or `error: ...` on one
   line, waits N seconds (the settings file's `clipboard_clear_seconds`,
   default 20), clears the clipboard if it is unchanged, and exits. The
   value never appears in arguments or the environment.
2. **Linux.** With `WAYLAND_DISPLAY` set, `wl-copy --type text/plain`;
   with `DISPLAY` set, `xclip -selection clipboard`, else `xsel
   --clipboard`. The value goes on standard input. Before clearing, the
   helper reads the clipboard back (`wl-paste --no-newline`, `xclip -out`,
   `xsel --output`), at most one byte longer than the value, and compares
   in constant time with `subtle`. Clearing is `wl-copy --clear`, an empty
   `xclip` selection, or `xsel --clear`.
3. **Windows.** Within one `OpenClipboard` session: `EmptyClipboard`, the
   text as `CF_UNICODETEXT`, and three registered formats, each with a
   32-bit zero: `ExcludeClipboardContentFromMonitorProcessing`,
   `CanIncludeInClipboardHistory` and `CanUploadToCloudClipboard`. The
   helper records `GetClipboardSequenceNumber` after setting, and clears
   only if the number has not changed, so the clipboard is never read.
4. CI checks the Linux path under Xvfb with `xclip` (`ci/clipboard-check.sh`,
   review check CLI-03): copy, clear after the set time, and a value the
   user copied meanwhile left alone.

## Sources

- docs/BRIEF.md, "Clipboard".
- Microsoft Learn, "Clipboard Formats" (the cloud clipboard and clipboard
  history formats) and the `OpenClipboard`, `EmptyClipboard`,
  `SetClipboardData`, `RegisterClipboardFormatW`,
  `GetClipboardSequenceNumber`, `GlobalAlloc` and `GlobalLock` reference
  pages; windows-sys 0.61.2 for the signatures and the process creation
  flag values.
- The manual pages of `wl-copy`/`wl-paste` (wl-clipboard), `xclip` 0.13
  and `xsel` 1.2.

## Consequences

- `get --copy` returns immediately and the terminal stays usable.
- The helper holds the value for the clear time; killing it, or ending the
  session, leaves the value on the clipboard. THREAT_MODEL.md records this.
- Linux needs one of the three tools installed; without them, or without a
  graphical session, `--copy` fails with a message saying so.

## Not verified

- The Windows path compiles against the Windows target but has not been run
  here: the format names, and that a 32-bit zero is the value the history
  and cloud formats expect, come from Microsoft's documentation as recalled
  and must be checked on Windows before the Phase 2 gate (carried over from
  ADR 0023).
- The Wayland path was not run here; the X11 path was, under Xvfb.

## New dependencies

None. `aurum-os` now also uses `subtle` (already in the workspace) on Unix,
and two more `windows-sys` features: `Win32_System_DataExchange` and
`Win32_System_Memory`.
