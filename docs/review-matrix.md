# Review matrix

Every feature and requirement the review covers, by ID. Each check in
`cargo review` names the IDs it covers, and the review's coverage audit
(AUD-COVERAGE) fails if an ID below has no check or a check names an ID
that is not here. A feature not built yet still has a row; its check is
BLOCKED until the feature exists, so the gap stays in every report.

When you add a feature, add its row here and its check in
`crates/aurum-review` in the same change.

## Back end

| ID | Feature | Source |
|---|---|---|
| VLT-01 | Create a vault; Argon2 cost below the floor refused | brief: Vault format; format-v1 §4 |
| VLT-02 | Reopen with the password; contents round-trip | brief: Phase 1 gate |
| VLT-03 | One generic unlock error, whichever secret was wrong | brief: Crypto |
| VLT-04 | Password combined with a key file | brief: Unlock methods |
| VLT-05 | Recovery code: confirm before saving, unlock with it | brief: Unlock methods |
| VLT-06 | Tampering anywhere in the file is refused | brief: Phase 1 gate (tamper tests) |
| VLT-07 | Atomic save; one `.bak`; no temporary files left | brief: Files |
| VLT-08 | Vault files readable by the owner only | brief: Files |
| VLT-09 | Advisory lock: one writer at a time | brief: Files |
| VLT-10 | Rollback detected; vault opens read-only | brief: rollback counter |
| VLT-11 | Slots: add, change password, last slot kept | format-v1 §6 |
| VLT-12 | No secret (including any entry field) in the vault, backup or state file | brief: Memory |
| VLT-13 | No secret in `Debug` output | brief: Memory |
| VLT-14 | Hostile files refused without a crash | brief: Parsers |
| FMT-01 | Reference vectors reproduced independently | format-v1 §8, docs/*.py |
| FMT-02 | Size cap checked before reading | brief: Parsers |
| HW-01 | FIDO2 hmac-secret slots (mock key) | ADR 0014 |
| HW-02 | YubiKey HMAC-SHA1 slots (mock key) | ADR 0014, ADR 0018 |
| HW-03 | Security key discovery on this system | ADR 0015 to 0018 |
| ENT-01 | Groups, entries, history, recycle bin; search skips secrets | brief: Phase 1c; format-v1 §7; ADR 0022 |
| ENT-02 | TOTP codes and otpauth links | RFC 6238 App. B; RFC 4648; ADR 0020 |
| ENT-03 | SSH key data kept exactly; size limit | brief: Phase 1c; ADR 0022 |
| ENT-04 | Password and passphrase generator | brief: Phase 1c; ADR 0021 |

## Front end

| ID | Feature | Source |
|---|---|---|
| CLI-01 | Every command in the CLI table | brief: Phase 2 |
| CLI-02 | Secrets prompted without echo, never in argv | brief: Mission |
| CLI-03 | Clipboard cleared after 20 s if unchanged | brief: Clipboard |
| CLI-04 | Hardware unlock prompts | brief: Phase 2 |
| CLI-05 | Health report and offline breach import | brief: Phase 2 |
| CLI-06 | ssh-agent, tested against OpenSSH | brief: Phase 2 |
| GUI-01 | Create and unlock screens | brief: Phase 3 |
| GUI-02 | Every CLI feature in the desktop app | brief: Phase 3 gate |
| GUI-03 | Auto-lock | brief: Phase 3 |
| GUI-04 | Theme matches the palette; contrast | brief: Phase 3 gate |
| GUI-05 | Keyboard use and screen-reader labels | brief: Phase 3 |

## Later phases

| ID | Feature | Source |
|---|---|---|
| HRD-01 | Fuzzing | brief: Phase 4 |
| HRD-02 | Memory locking, core dumps, capture protection | brief: Phase 4 |
| HRD-03 | Process split and sandboxing | brief: Phase 4 |
| REL-01 | Reproducible build | brief: Phase 5 |
| REL-02 | Signed checksums and packages | brief: Release |

## Project rules

| ID | Requirement | Source |
|---|---|---|
| SEC-01 | Offline: no network code, imports or system calls | brief: Mission |
| SEC-02 | Unsafe code only in aurum-os, each block justified | brief: Toolchain and lints |
| SEC-03 | Provenance and source rules; no secrets in output | brief: Provenance; Logging |
| SUP-01 | Supply chain: deny, audit, vet, dependency tree | brief: Dependencies |
| QA-01 | Format and lints clean on both platforms | CLAUDE.md: Commands |
| QA-02 | Every test passes | CLAUDE.md: Commands |
