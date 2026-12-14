# ADR 0028: SSH agent

- **Status:** Accepted
- **Date:** 2026-12-14
- **Phase:** 2

## Context

The brief asks for `aurum ssh-agent`: the OpenSSH agent protocol, listing
and signing only, on a `0600` Unix socket on Linux and a named pipe with a
configurable name on Windows, no TCP. Keys load only while the vault is
unlocked and unload on lock, with optional confirm-on-use and an idle
timeout, and the agent is tested against the real OpenSSH client. ADR 0023
chose the `ssh-key` crate for parsing and signing.

## Decision

1. **Storing keys.** `aurum add`/`edit` take `--ssh-key FILE` (an OpenSSH
   private key file, at most 64 KiB). The key must parse; if it is
   encrypted, Aurum asks for its passphrase on the terminal, checks that it
   opens the key, and stores it with the key. `--ssh-confirm` and
   `--ssh-no-agent` set the confirm-on-use and add-to-agent flags;
   `--remove-ssh-key` removes the key. `get` shows the SHA-256 fingerprint
   and the flags, never the private key.
2. **What "unlocked" means for the agent.** `aurum ssh-agent` unlocks the
   vault once, decrypts the keys marked for the agent (skipping the recycle
   bin, duplicate public keys and keys that fail to open, each with a
   warning), and then drops the vault. From then on the agent holds only
   those keys. It locks after `--lock-after` minutes without a request
   (default 60, 1 to 1440): it wipes the keys, removes its socket and
   exits. Ctrl-C or a signal ends the process: the operating system frees
   its memory, but the keys are not wiped first and the socket file is
   left behind (a later start replaces a stale socket).
3. **Protocol subset** (draft-miller-ssh-agent): `REQUEST_IDENTITIES` and
   `SIGN_REQUEST`. Every other message, including adding, removing and
   locking keys and every extension, gets `FAILURE`; nothing leaves the
   agent but public keys and signatures. Frames are capped at 256 KiB and
   a zero length is refused. RSA signs only with `rsa-sha2-512` or
   `rsa-sha2-256` (flags 4 or 2); a request for SHA-1 `ssh-rsa` is refused.
4. **Confirm-on-use.** For a key with the flag, the agent asks on its own
   terminal, `Allow a program to use the SSH key "comment" (fingerprint)?
   [y/N]`, before each signature. Anything but yes refuses. With no
   terminal and no input the answer is no.
5. **Unix socket.** `--socket PATH`, else `$XDG_RUNTIME_DIR/aurum/agent.sock`
   (when that variable is an absolute path), else `agent.sock` in Aurum's
   state folder. The folder is created `0700` and must not be reachable by
   group or others; the socket is set `0600`. A stale socket is replaced; a
   live one (a connection succeeds) is refused. The agent prints
   `SSH_AUTH_SOCK=...; export SSH_AUTH_SOCK;` on standard output.
6. **Windows pipe.** `--pipe NAME`, default `\\.\pipe\aurum-ssh-agent`. The
   first instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, so a
   second agent or a squatting process makes the start fail;
   `PIPE_REJECT_REMOTE_CLIENTS`; and a protected DACL granting generic
   access to the current user only.
7. **One client at a time.** Connections are served in turn. On Unix a
   client silent for 30 seconds is dropped.
8. **A program of its own.** The agent is the `aurum-ssh-agent` program,
   installed next to `aurum`. `aurum ssh-agent` runs it with the same
   arguments: on Unix by `exec`, so the process id and signals are the
   agent's; on Windows as a child sharing the console, passing on its
   exit code. `aurum` itself then links no socket function, and the
   offline evidence for it is unchanged. The review's OFF-IMPORTS check
   allows `aurum-ssh-agent` only `socket`, `connect`, `bind`, `listen`,
   `accept` and `accept4` (resolver functions, `sendto` and `recvfrom` stay
   forbidden), and OFF-AGENT (`ci/ssh-agent-check.sh`, also run in CI)
   runs it under `strace` while OpenSSH lists and signs, failing on any
   socket or address that is not `AF_UNIX`. Decided by the owner: a
   separate program rather than an exception for `aurum`.
9. **Tests.** `aurum-core` has known-answer and malformed-input tests for
   the parser, including 20,000 random messages. The CLI integration test
   (review check CLI-06) stores Ed25519, RSA and passphrase-protected
   ECDSA P-384 keys, runs the agent, and drives OpenSSH's `ssh-add -l` and
   `ssh-keygen -Y sign`/`-Y verify` against it, including a refusal and an
   approval of a confirm-on-use key, a key kept out of the agent, a P-521
   key refused when stored, a
   non-private socket folder and a second agent on a live socket. The idle
   lock was run by hand (1 minute: keys wiped, socket removed, exit 0).

## Sources

- draft-miller-ssh-agent (the OpenSSH agent protocol), message numbers and
  the RSA signature flags.
- OpenSSH 9.6p1's `ssh-add` and `ssh-keygen -Y sign`/`-Y verify`, as test
  clients.
- `ssh-key` 0.7 documentation: `PrivateKey::from_openssh`, `decrypt`,
  `fingerprint`, and its `Signer` implementations.
- Microsoft documentation for `CreateNamedPipeW`
  (`FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`) and SDDL.
- XDG Base Directory Specification for `XDG_RUNTIME_DIR`.

## Consequences

- No program can extract a key from the agent or add one to it.
- Any process running as the user can ask for signatures while the agent
  runs, as with any SSH agent. Confirm-on-use limits this for the keys that
  need it. The agent does not check the peer's credentials; the folder and
  socket modes, or the pipe's DACL, keep other users out. Peer checks come
  with the helper process in Phase 4.
- A client that holds the connection open delays others for up to 30
  seconds on Unix; on Windows the pipe has no timeout yet, so a stuck local
  client can stall the agent until it disconnects.
- The agent's keys are not refreshed: after editing keys, restart it.
- Packages must ship both programs side by side (Phase 5); without
  `aurum-ssh-agent`, `aurum ssh-agent` says it cannot start it.
- Ed25519, ECDSA P-256/P-384 and RSA are served. Other types (P-521,
  security-key `sk-` types and the rest that `ssh-key` parses) are refused
  when stored and skipped with a warning if found in a vault.

## Not verified

- **Windows:** the pipe listener and the agent were compiled for
  `x86_64-pc-windows-gnu` but not run. Whether the Windows OpenSSH client
  connects to it, and whether the DACL refuses another user, are to be
  checked by hand before the Phase 2 gate is signed off or recorded as
  open.
- **Copies inside `ssh-key`:** its private key types wipe themselves on
  drop, but whether signing makes temporary copies of key material that are
  not wiped was not checked in its source; to be reviewed in Phase 4.
- **Fuzzing:** the brief asks for a `cargo-fuzz` target on the message
  parser; that is part of the Phase 4 hardening work (HRD-01). Until then
  the random-message test stands in for it.

## New dependencies

None beyond ADR 0023 (`ssh-key`, `signature`). `aurum-os` gains the
windows-sys features `Win32_System_IO` and `Win32_System_Pipes`.
