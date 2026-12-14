# Aurum threat model

Status: draft. Written in Phase 0 and updated in Phase 1a. Nothing has
been independently reviewed. Each phase updates this file as mitigations
land.

Implemented in Phase 1a (`aurum-core`, `aurum-os`): the vault format,
Argon2id and HKDF key derivation, password, key-file and recovery slots,
authenticated header and payload, padding, atomic saves with a backup,
the advisory write lock, owner-only file permissions on Unix and Windows,
and rollback detection. Not yet implemented: memory locking, process
hardening, the clipboard, auto-lock, hardware keys and the helper process.

## What Aurum protects

- **The vault contents:** passwords, usernames, URLs, notes, custom fields,
  attachments, TOTP secrets, SSH private keys, entry history and all
  timestamps and metadata inside the encrypted body.
- **The key material:** the master password, key files, hardware-derived
  secrets, the recovery code, the key-encryption keys and the vault key.
- **Integrity of the vault:** a vault that opens is the vault that was saved.

## Assumptions

- The operating system, its CSPRNG, the CPU and the firmware are honest while
  Aurum runs.
- The primitives are sound: XChaCha20-Poly1305, Argon2id, HKDF-SHA-256,
  BLAKE2b.
- The user chooses a master password with real entropy. Argon2id slows
  guessing; it cannot rescue a guessable password.
- The binary the user runs is the one that was built from this source.
  Reproducible builds, signed releases and build attestations (Phase 5) are
  how a user can check that.

## Adversaries and what Aurum does about them

### 1. Someone who obtains the vault file

A stolen laptop, a copied backup, a file on a shared or synced folder.

- The body is encrypted with XChaCha20-Poly1305 under a random 32-byte vault
  key that never derives directly from a password.
- Each unlock method wraps the vault key in its own slot. Password slots go
  through Argon2id (calibrated to about one second, floors of 64 MiB and 3
  passes) and then HKDF-SHA-256.
- The plaintext header holds only what is needed to unlock: IDs, KDF
  parameters, slots, nonce, padding scheme. It holds no entry data and no
  timestamps.
- The body is padded to a multiple of 4 KiB and is not compressed, so file
  size reveals little and compression side channels do not apply.

**Limits.** The header reveals which unlock methods exist and the KDF cost.
File size still reveals the approximate amount of data. An attacker can run
an offline guessing attack limited only by Argon2id cost and password
strength. A slot protected only by a hardware key rests on that key and its
PIN; the interface labels it as lower assurance. A slot that combines a
hardware key with the password cannot be attacked offline at all without the
key, because the key's secret never leaves it. The header stores FIDO2
credential IDs in plaintext. They are random to an outsider, but someone
holding both the vault file and a candidate key could check whether that key
is enrolled. A hardware-only slot is never a vault's only slot, so losing the
key does not lose the vault.
A vault is only as strong as its weakest slot: a hardware slot adds nothing
while a password-only slot remains beside it.

### 2. Someone who modifies the vault file

- Header and body are authenticated. Any changed bit must make opening fail;
  tests flip every bit to prove it.
- Slot associated data binds each slot to its vault, so a slot cannot be
  moved to another vault.
- Parsers treat the file as hostile: size caps, entry-count caps, bounded
  recursion, caps on KDF parameters so a crafted file cannot exhaust memory,
  and rejection of unknown versions and unknown critical flags.
- Saves are atomic, with one previous version kept as `.bak`, so a crash
  leaves either the old vault or the new one.

**Limits.** An attacker who can write the file can always destroy it. Keep
backups.

### 3. Someone who replaces the vault with an older copy (rollback)

- The encrypted body carries a monotonic save counter and a random save ID.
  Aurum records the highest counter seen per vault in a local state file and
  warns clearly when a vault is older than the one last seen.

**Limits.** Detection works only on a device that has already seen the newer
version. An attacker with local access can delete the state file. Detection
happens after unlock, because the counter is inside the encrypted body.

### 4. Another local user, or a process running as a different user

- Vault files, the state file, IPC sockets and exported files are created
  readable by the owner only (`0600`, or a user-only ACL on Windows).
- Secrets are never accepted as command-line arguments, so they do not show
  in process listings or shell history.
- Core dumps and crash dumps are disabled for the process where the OS
  allows it.
- The SSH agent's socket is `0600` inside a folder only the user can open;
  on Windows its pipe refuses remote clients and grants access to the
  user alone, and a second process cannot take over the pipe name.

**Limits of the SSH agent.** Any process running as the user can ask the
agent to sign while it runs, as with any SSH agent; confirm-on-use asks
first for the keys that have it. The agent does not check the client's
credentials beyond the socket and pipe permissions until the Phase 4
helper. While it runs it holds the decrypted keys it serves; it wipes them
when it locks after its idle time, but a process killed by a signal or
Ctrl-C leaves them to the system to free without wiping.

### 5. Disclosure of memory after the fact

Swap files, hibernation images, crash dumps, memory reuse.

- Secrets live only in zeroizing buffers and are wiped on drop and on lock.
  Secret types cannot be cloned and print `[REDACTED]` in debug output.
- The vault key and decrypted pages are locked in memory (`mlock`,
  `VirtualLock`). If locking fails Aurum warns; strict mode refuses to
  unlock.
- Release builds abort on panic and do not unwind through secret-holding
  frames.

**Limits.** These are best-effort. As of Phase 1a, secrets are wiped on
drop, including Argon2's working memory, and buffers that grow wipe their
old allocation; memory locking and core-dump control are not implemented
yet. Password normalization (ADR 0013) keeps a few characters at a time
in an internal buffer that is not wiped. Hibernation can write locked pages to
disk on some systems. The compiler, allocator, GUI toolkit and OS may make
copies Aurum cannot reach. In the GUI, a revealed secret passes through
text-layout buffers that may not zeroize; reveal is opt-in and short. A field
being displayed is, necessarily, in the GUI's memory.

### 6. Leaks through the clipboard and the screen

- The clipboard auto-clears after 20 seconds by default, and only if it
  still holds the value Aurum put there.
- On Windows, Aurum sets the clipboard formats that keep a value out of
  clipboard history and cloud sync, and can exclude its window from screen
  capture.
- Fields are masked by default. Aurum locks when idle (default 5 minutes),
  and on suspend, session lock and optionally minimize.

**Limits.** Any program running as the user can read the clipboard while the
value is there. Clipboard managers on X11 and Wayland may retain it. Screen
capture exclusion depends on the OS and is not available everywhere.
From the command line, `--copy` leaves a small `aurum` process holding the
value, in wiped memory, until it clears the clipboard; if that process is
killed or the session ends first, nothing clears it. On Linux the value
passes through `wl-copy`, `xclip` or `xsel`, which keep their own copy
while it is the clipboard's, and the clipboard's memory on any system is
freed by the system without being wiped.

### 7. Supply-chain compromise

- The dependency set is small, RustCrypto-first, and restricted to
  crates.io. Each crate needs an ADR justification and a `cargo vet` entry.
- `Cargo.lock` is committed and builds use `--locked`. CI runs `cargo deny`
  (advisories, bans, licenses, sources) and `cargo audit`.
- New releases are adopted after about 7 days unless they fix an advisory.
- Planned for release: vendored sources, an SBOM, signed tags, artifact
  attestations and reproducible builds.

**Limits.** Audits reduce risk; they do not remove it. A malicious
dependency or compiler that slips through runs with full access to secrets.
As of Phase 1a, most dependencies, including every cryptographic crate, are
recorded `cargo vet` exemptions: tracked but not yet audited. They must be
audited or replaced before the Phase 4 gate (ADR 0010).

### 8. The network

Aurum contains no networking code: no sync, no telemetry, no update check,
no breach-check lookups. There is no remote attack surface of Aurum's own,
and nothing to exfiltrate through Aurum itself. CI enforces this three ways:
banned crates in `deny.toml`, a source scan for socket APIs, and a review of
the resolved dependency tree. From Phase 4 the key-holding helper is also
sandboxed with network sockets denied.

## Not defended against

- **Malware running as the user while the vault is unlocked.** It can read
  process memory, log keystrokes, capture the screen or drive the interface.
  Process hardening (non-dumpable process, ptrace restrictions, and from
  Phase 4 a sandboxed key-holding helper) raises the cost but does not stop
  it.
- **A compromised operating system, kernel, firmware or hardware**, including
  hardware keyloggers and cold-boot or DMA attacks on a running machine.
- **An administrator or root user** on the same machine.
- **Coercion.** There is no duress vault or deniability feature.
- **A weak or reused master password**, or a recovery code stored carelessly.
- **Loss of all unlock methods.** There is no backdoor. Without a working
  slot the data is gone.
- **Leaks by other programs** after a secret leaves Aurum: a terminal's
  scrollback after `--show`, a clipboard manager, a browser, a plaintext CSV
  export the user asked for.
- **Quantum adversaries** recording key exchanges: Aurum performs none. The
  symmetric primitives use 256-bit keys.

## Known limits of the design before Phase 4

Until the process split in Phase 4, the CLI and GUI call `aurum-core` in
process, so the user-interface process holds the vault key and the decrypted
entries while unlocked. After Phase 4 a separate helper holds them and the
GUI receives only the fields the user asks to see.
