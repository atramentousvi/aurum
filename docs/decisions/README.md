# Architecture decision records

One short file per decision, numbered in order, never renumbered. Copy
`0000-template.md`. An accepted ADR is not edited to change its meaning; a
new ADR supersedes it.

Every ADR names the standard or document the decision came from, and lists
anything that could not be verified when it was written.

| No. | Title | Status |
| --- | --- | --- |
| [0001](0001-vault-format.md) | Vault file format | Accepted |
| [0002](0002-cryptographic-primitives.md) | Cryptographic primitives | Accepted |
| [0003](0003-serialization.md) | Serialization with CBOR | Accepted; crate choice superseded by 0009 |
| [0004](0004-dependency-policy.md) | Dependency and supply-chain policy | Accepted |
| [0005](0005-phase-0-toolchain-lints-ci.md) | Phase 0 toolchain, lints and CI choices | Accepted |
| [0006](0006-cargo-vet-imports.md) | Trusted cargo-vet audit imports | Accepted |
| [0007](0007-github-account-2fa.md) | GitHub account two-factor authentication | Accepted |
| [0008](0008-project-name.md) | Project name check | Accepted |
| [0009](0009-own-cbor-codec.md) | Own minimal CBOR codec instead of ciborium | Accepted |
| [0010](0010-audit-imports-and-exemptions.md) | More audit imports, trusted libc publisher, tracked exemptions | Accepted |
| [0011](0011-phase-1a-dependencies.md) | Phase 1a dependencies | Accepted |
| [0012](0012-phase-1a-implementation.md) | Phase 1a implementation choices | Accepted |
| [0013](0013-password-normalization.md) | Normalize passwords to Unicode NFC | Accepted |
| [0014](0014-hardware-slots.md) | Hardware key slots and the HardwareFactor trait | Accepted |
| [0015](0015-hardware-access.md) | How Aurum talks to real security keys | Accepted (option A) |
| [0016](0016-own-hardware-layer-dependencies.md) | Dependencies for Aurum's own hardware layer | Accepted |
| [0017](0017-windows-webauthn.md) | FIDO2 on Windows through webauthn.dll | Accepted |
| [0018](0018-yubikey-protocol-source.md) | YubiKey challenge-response protocol and its source | Accepted |
| [0019](0019-review-harness.md) | A review harness run before every pull request | Accepted |
| [0020](0020-totp.md) | TOTP codes, Base32 secrets and otpauth links | Accepted |
| [0021](0021-generator-and-wordlist.md) | Password generator and the EFF word list | Accepted |
| [0022](0022-entry-model.md) | Entry model and the vault body | Accepted |
| [0023](0023-phase-2-dependencies.md) | Phase 2 dependencies, own code and vet exemptions | Accepted |
| [0024](0024-offline-breach-check.md) | Offline breach check from the Pwned Passwords list | Accepted |
| [0025](0025-cli-design.md) | Command-line app design | Accepted |
| [0026](0026-password-health.md) | Password health with an estimator written here | Accepted |
| [0027](0027-clipboard.md) | Clipboard copy and clear | Accepted |
| [0028](0028-ssh-agent.md) | SSH agent | Accepted |
