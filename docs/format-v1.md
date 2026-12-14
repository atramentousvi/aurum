# Aurum vault format, version 1

Status: **draft**, implemented in Phase 1a. The format is not frozen until the 1.0 release. Until
then it may change without a version bump, because no real vault exists.
The vault body (section 7) was defined in Phase 1c.

This document is the source of truth for the file layout. The
implementation in `aurum-core` follows it, and the test vector in section 13
is checked by the test suite.

Key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. Overview

A vault is one file:

```text
+------------------+----------------------+--------------------------------+
| prefix (16 B)    | header (CBOR)        | payload (ciphertext || tag)    |
+------------------+----------------------+--------------------------------+
```

- The **prefix** identifies the file and gives the header length.
- The **header** is plaintext CBOR holding only what is needed to unlock:
  IDs, KDF parameters, key slots, the payload nonce, the padding scheme. It
  holds no entry data and no timestamps.
- The **payload** is the vault body, padded and sealed with
  XChaCha20-Poly1305 under the 32-byte vault key.

Each unlock method is a **key slot** that wraps the same vault key under its
own key-encryption key (KEK). The vault key is random and never derives from
a password.

All multi-byte integers outside CBOR are unsigned big-endian.

## 2. Primitives and identifiers

| Name | Definition |
| --- | --- |
| `AEAD` | AEAD_XChaCha20_Poly1305 (draft-irtf-cfrg-xchacha-03): 32-byte key, 24-byte nonce, 16-byte tag. Cipher ID **1**. |
| `Argon2id` | Argon2id version 0x13 (RFC 9106), no secret value, no associated data, 32-byte output. KDF ID **1**. |
| `HKDF` | HKDF with SHA-256 (RFC 5869), extract then expand, 32-byte output. |
| `BLAKE2b-256` | Unkeyed BLAKE2b with a 32-byte digest length parameter (RFC 7693). Not a truncation of BLAKE2b-512. |
| `random(n)` | `n` bytes from the operating system CSPRNG. |
| `‖` | Byte-string concatenation. |
| `u16be(x)`, `u32be(x)`, `u64be(x)` | Fixed-width big-endian encodings. |

## 3. Prefix

| Offset | Size | Field | Value |
| --- | --- | --- | --- |
| 0 | 8 | magic | ASCII `AURUMVLT` (`41 55 52 55 4D 56 4C 54`) |
| 8 | 2 | version | `u16be`, **1** for this document |
| 10 | 2 | flags | `u16be` |
| 12 | 4 | header_len | `u32be`, length of the header in bytes |

Rules:

- A reader MUST reject a file whose magic differs.
- A reader MUST reject any version it does not implement. Older versions are
  opened read-only or upgraded by an explicit `upgrade` operation; that path
  is defined when version 2 exists.
- Flags: bits 0 to 7 are **critical**, bits 8 to 15 are **non-critical**.
  Version 1 defines no flags. A reader MUST reject a file with any unknown
  critical bit set and MUST ignore unknown non-critical bits. A writer MUST
  write 0.
- `header_len` MUST be between 1 and 65 536 inclusive.

## 4. CBOR profile

The header, the vault body and the local state file (section 11) are CBOR
(RFC 8949) restricted to this profile. Writers MUST produce it and readers
MUST reject anything outside it.

- Allowed major types: 0 (unsigned integer), 2 (byte string), 3 (text
  string, valid UTF-8), 4 (array), 5 (map), and from major type 7 only
  `false` (0xF4) and `true` (0xF5).
- Not allowed: negative integers, tags, floating point, `null`,
  `undefined`, other simple values, and indefinite lengths.
- Every integer and length uses the shortest encoding (RFC 8949 section
  4.2.1, preferred serialization).
- Map keys are unsigned integers in strictly increasing order. This is the
  RFC 8949 core deterministic ordering for such keys, and it forbids
  duplicates.
- Unknown map keys are an error unless this document says otherwise.
- A declared length MUST NOT exceed the bytes remaining in the input.
- The CBOR item MUST span its input exactly: trailing bytes are an error.

Every byte string and text string with a fixed size in this document MUST
have exactly that size.

## 5. Header

The header is one CBOR map:

| Key | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | vault_id | bstr (16) | `random(16)` at creation; never changes |
| 2 | cipher_id | uint | **1** (XChaCha20-Poly1305) |
| 3 | kdf | map | section 5.1 |
| 4 | slots | array of map | section 6; 1 to 32 entries |
| 5 | payload_nonce | bstr (24) | `random(24)`, fresh on every save |
| 6 | padding | uint | **1** (section 8) |

A reader MUST reject unknown `cipher_id`, `kdf.id` and `padding` values.

The header bytes are authenticated exactly as stored (section 9). A reader
MUST NOT re-encode the header before verifying it.

### 5.1 KDF parameters

| Key | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | id | uint | **1** (Argon2id v1.3) |
| 2 | memory_kib | uint | Argon2 `m` in KiB |
| 3 | passes | uint | Argon2 `t` |
| 4 | lanes | uint | Argon2 `p` |
| 5 | salt | bstr (32) | `random(32)` at creation |

| Bound | memory_kib | passes | lanes |
| --- | --- | --- | --- |
| Starting point for calibration | 262 144 (256 MiB) | 3 | 4 |
| Floor: creation is refused below it, opening warns | 65 536 (64 MiB) | 3 | |
| Hard cap: reading is refused above it | 1 048 576 (1 GiB) | 64 | 64 |
| Hard minimum: reading is refused below it | 8 × lanes | 1 | 1 |

The hard minimum comes from RFC 9106 section 3.1 (`m >= 8p`). The caps stop
a hostile file from exhausting memory or time before any authentication is
possible.

## 6. Key slots

Each slot is a CBOR map:

| Key | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | type | uint | table below |
| 2 | params | map | depends on type |
| 3 | nonce | bstr (24) | `random(24)`, fresh whenever the slot is (re)wrapped |
| 4 | wrapped_key | bstr (48) | AEAD ciphertext of the vault key (32) ‖ tag (16) |

| Type | Name | Defined in |
| --- | --- | --- |
| 1 | `password` | 6.1 |
| 2 | `recovery` | 6.2 |
| 3 | `fido2-hmac-secret` | 6.5 |
| 4 | `yubikey-hmac-sha1` | 6.6 |

A reader MUST reject unknown slot types. (A later version may relax this.)

### 6.1 Password slot (type 1)

Params:

| Key | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | salt | bstr (32) | HKDF salt, `random(32)` per slot |
| 2 | parts | uint | Bit set: bit 0 password (MUST be set), bit 1 key file. Other bits MUST be 0. |

KEK derivation:

```text
pw_part  = Argon2id(NFC(password), salt = kdf.salt, m = kdf.memory_kib,
                    t = kdf.passes, p = kdf.lanes, taglen = 32)
kf_part  = BLAKE2b-256(entire key file contents)      if parts bit 1
ikm      = pw_part ‖ kf_part                          (kf_part omitted if absent)
KEK      = HKDF(salt = params.salt, ikm = ikm,
                info = "aurum/v1/kek/password", L = 32)
```

The password MUST be valid UTF-8; anything else is refused. `NFC(password)`
is its Unicode Normalization Form C (Unicode Standard Annex #15), encoded
as UTF-8. Normalizing means a password typed on systems that compose
characters differently (for example `é` as U+00E9 or as U+0065 U+0301)
derives the same key. Every part is exactly 32 bytes and the
authenticated `parts` field fixes which are present, so the concatenation is
unambiguous.

### 6.2 Recovery slot (type 2)

Params:

| Key | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | salt | bstr (32) | HKDF salt, `random(32)` per slot |

```text
secret = the 20-byte recovery secret (section 6.3)
KEK    = HKDF(salt = params.salt, ikm = secret,
              info = "aurum/v1/kek/recovery", L = 32)
```

The secret is 160 random bits, so no password stretching is applied.

### 6.3 Recovery code

- `secret = random(20)`.
- `check = first 15 bits of SHA-256("aurum/v1/recovery-check" ‖ secret)`.
- The code is the 175-bit string `secret ‖ check`, written in Crockford
  Base32 (35 characters) in 7 groups of 5 separated by `-`.
- Alphabet: `0123456789ABCDEFGHJKMNPQRSTVWXYZ`. Input is case-insensitive;
  `O` reads as `0`; `I` and `L` read as `1`; `-` and spaces are ignored.
- The check only catches typing mistakes. It adds no security.
- The code is shown once at creation and never stored.

### 6.4 Wrapping

```text
slot_ad = "aurum/v1/slot" ‖ magic ‖ u16be(version) ‖ vault_id
          ‖ u16be(type) ‖ u32be(len(params_bytes)) ‖ params_bytes
wrapped_key = AEAD-Seal(key = KEK, nonce = slot.nonce,
                        ad = slot_ad, plaintext = vault_key)
```

`params_bytes` are the exact stored CBOR bytes of the slot's `params` map.
Binding the vault ID, type and params means a slot cannot be moved to
another vault, retyped, or have its parts changed.

Unlocking tries every slot whose type and parts match the supplied
factors. Failure of all of them is reported as one generic error that never
says which factor was wrong. For hardware slots, software may also report
problems that belong to the security key itself: no matching key connected,
no touch in time, or a wrong key PIN.

### 6.5 FIDO2 hmac-secret slot (type 3)

Params:

| Key | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | salt | bstr (32) | HKDF salt, `random(32)` per slot |
| 2 | parts | uint | Bit set: bit 0 password, bit 1 key file, bit 2 hardware (MUST be set). Allowed values: 4, 5, 7. |
| 3 | credential_id | bstr (1..1023) | The FIDO2 credential ID returned at enrollment |
| 4 | hmac_salt | bstr (32) | `random(32)`, the `hmac-secret` salt input |

The credential is created for the fixed relying party ID `aurum.invalid`,
with the `hmac-secret` extension, user verification required and no
resident key. Unlocking requests an assertion for `credential_id` with user
verification and `salt1 = hmac_salt`; the 32-byte `hmac-secret` output is
`hw_part`. User verification is always requested, so the authenticator
always uses the same one of its two per-credential secrets.

```text
ikm = pw_part ‖ kf_part ‖ hw_part     (pw_part, kf_part present per parts)
KEK = HKDF(salt = params.salt, ikm = ikm,
           info = "aurum/v1/kek/fido2-hmac-secret", L = 32)
```

`parts = 4` is a hardware-only slot. Its second factor is the key's PIN,
and software MUST label it as lower assurance than a slot that also needs
the password.

### 6.6 YubiKey HMAC-SHA1 slot (type 4)

Params:

| Key | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | salt | bstr (32) | HKDF salt, `random(32)` per slot |
| 2 | parts | uint | As 6.5, but bit 0 MUST be set. Allowed values: 5, 7. |
| 3 | challenge | bstr (32) | `random(32)` |
| 4 | otp_slot | uint | YubiKey configuration slot, 1 or 2 (2 is the default) |

```text
response = HMAC-SHA1 response of the key in otp_slot to challenge (20 bytes)
hw_part  = HKDF(salt = params.challenge, ikm = response,
                info = "aurum/v1/hw/yubikey-hmac-sha1", L = 32)
ikm      = pw_part ‖ kf_part ‖ hw_part
KEK      = HKDF(salt = params.salt, ikm = ikm,
                info = "aurum/v1/kek/yubikey-hmac-sha1", L = 32)
```

This slot is never hardware-only. The key should be configured to require
a touch.

### 6.7 Slot policy

These rules are enforced when slots are added or removed, not when a file is
read:

- A vault keeps at least one slot.
- A hardware-only slot is never the only slot: a vault that has one also
  has at least one other slot.
- No two type 3 slots share a `credential_id`. Enrollment passes the vault's
  existing credential IDs as the authenticator's exclude list, so a second
  type 3 slot is always a different physical key.

### 6.8 Hardware test vector

Computed independently by `docs/format-v1-hw-reference.py`
(standard library only). All values hex; a long value continues on the
following lines. `seq(a, n)` is the `n` bytes `a, a+1, ...` modulo 256.

```text
pw_part      = seq(0x00, 32)                (stands in for Argon2id output)
kf_part      = seq(0x20, 32)
type 3, parts 7, salt = seq(0x40, 32), credential_id = seq(0x60, 40),
        hmac_salt = seq(0x90, 32), hmac-secret output = seq(0xB0, 32)
params_bytes = a4015820404142434445464748494a4b4c4d4e4f505152535455565758595a5b
               5c5d5e5f0207035828606162636465666768696a6b6c6d6e6f70717273747576
               7778797a7b7c7d7e7f8081828384858687045820909192939495969798999a9b
               9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf
KEK          = 314a862feb50c3995693407dc049706bdbc2123e83132bf6138697550f414b1c
type 4, parts 5, salt = seq(0x40, 32), challenge = seq(0xD0, 32), otp_slot 2,
        response = seq(0xF0, 20)
params_bytes = a4015820404142434445464748494a4b4c4d4e4f505152535455565758595a5b
               5c5d5e5f0205035820d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6
               e7e8e9eaebecedeeef0402
hw_part      = 2bcb89467dbbeebde638d22cf5396a59467a0765d137db7d8a65030b3b994177
KEK          = 17d5272fddfa906f649a2cfa5f6daef985fb565f102ef0a4259e7547403b3373
```

## 7. Vault body

The plaintext body is one CBOR map. All timestamps, groups, entries,
attachments and vault settings live here, encrypted; none are in the
header.

| Key | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | body_version | uint | **1** |
| 2 | save_counter | uint (u64) | 0 for a vault not yet saved; every save adds exactly 1, so the first file written holds 1 |
| 3 | save_id | bstr (16) | `random(16)` on every save |
| 4 | settings | map | section 7.1 |
| 5 | groups | array of map | section 7.2; 2 to 10 000 |
| 6 | entries | array of map | section 7.3; 0 to 100 000 |

Types used below:

- **id**: bstr (16), a UUID version 4 (RFC 9562 section 5.4): the high
  4 bits of byte 6 are `0100` and the high 2 bits of byte 8 are `10`. The
  other 122 bits are `random`. A reader MUST reject an id without those
  bits.
- **time**: uint, whole seconds since 1970-01-01T00:00:00Z.
- **text**: tstr of at most 1 MiB (1 048 576 bytes) unless stated.

### 7.1 Settings

| Key | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | name | text | at most 256 bytes; may be empty |
| 2 | history_max | uint | 0 to 100; default 10 |
| 3 | root | id | the root group |
| 4 | recycle_bin | id | the recycle bin group |

### 7.2 Group

| Key | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | id | id | |
| 2 | parent | bstr (0 or 16) | empty for the root, otherwise an id |
| 3 | name | text | at most 64 KiB |
| 4 | notes | text | |
| 5 | created | time | |
| 6 | modified | time | |

A reader MUST reject the body unless all of these hold:

- Group ids are unique.
- `settings.root` names a group whose `parent` is empty, and it is the only
  such group.
- `settings.recycle_bin` names a different group whose parent is the root.
- Every other `parent` names an existing group, and following parents from
  any group reaches the root in at most 64 steps (so there are no cycles).

### 7.3 Entry

| Key | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | id | id | |
| 2 | group | id | an existing group |
| 3 | title | text | at most 64 KiB |
| 4 | username | text | at most 64 KiB |
| 5 | password | text | |
| 6 | url | text | at most 64 KiB |
| 7 | notes | text | |
| 8 | tags | array of text | at most 64; each at most 256 bytes |
| 9 | fields | array of map | at most 256; section 7.4 |
| 10 | attachments | array of map | at most 64; section 7.5 |
| 11 | totp | array of map | 0 or 1; section 7.6 |
| 12 | ssh_key | array of map | 0 or 1; section 7.7 |
| 13 | expires | time | 0 means never |
| 14 | created | time | |
| 15 | modified | time | |
| 16 | history | array of map | previous versions, oldest first; at most `settings.history_max` |

Entry ids are unique. Each history item is an entry map (this table) whose
`id` equals the entry's own and whose `history` is empty; its `group` names
an existing group. An entry is in the recycle bin when its group is the
recycle bin or a group below it.

### 7.4 Custom field

| Key | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | name | text | at most 64 KiB |
| 2 | value | text | |
| 3 | protected | bool | hidden by default in the apps |

### 7.5 Attachment

| Key | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | name | text | at most 64 KiB |
| 2 | data | bstr | at most 10 MiB (10 485 760 bytes) |

### 7.6 TOTP

| Key | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | secret | bstr | 1 to 256 bytes |
| 2 | algorithm | uint | 1 HMAC-SHA-1, 2 HMAC-SHA-256, 3 HMAC-SHA-512 |
| 3 | digits | uint | 6 or 8 |
| 4 | period | uint | 1 to 86 400 seconds |

### 7.7 SSH key

| Key | Field | Type | Notes |
| --- | --- | --- | --- |
| 1 | private_key | bstr | the key file as given, at most 64 KiB |
| 2 | public_key | text | at most 64 KiB; may be empty |
| 3 | comment | text | at most 64 KiB |
| 4 | passphrase | bstr | at most 1 KiB; empty means none |
| 5 | add_to_agent | bool | |
| 6 | confirm_on_use | bool | |

The key's fingerprint is computed from the key when needed and is not
stored.

## 8. Padding (scheme 1)

```text
plaintext = u64be(len(body)) ‖ body ‖ zero bytes
```

The number of zero bytes is the smallest that makes `len(plaintext)` a
multiple of 4096. The plaintext is therefore at least 4096 bytes. There is
no compression.

On reading, after decryption: the length prefix MUST NOT exceed
`len(plaintext) - 8`, every padding byte MUST be zero, and `len(plaintext)`
MUST be a multiple of 4096.

## 9. Payload

```text
payload_ad = prefix (all 16 bytes) ‖ header_bytes
payload    = AEAD-Seal(key = vault_key, nonce = header.payload_nonce,
                       ad = payload_ad, plaintext = plaintext)
```

The payload is everything after the header to the end of the file. Its
length minus 16 MUST be a positive multiple of 4096.

The associated data covers the whole prefix, including flags and
`header_len`, and the exact header bytes. Changing any bit of the file
therefore makes decryption fail, which the test suite checks bit by bit.
(This covers more than the brief's wording of "magic, version and header
bytes"; the owner approved it.)

A writer MUST draw a fresh `payload_nonce` for every save.

## 10. Size limits

| Limit | Default |
| --- | --- |
| Whole vault file | 256 MiB |
| Header | 64 KiB |
| Slots per vault | 32 |
| FIDO2 credential ID | 1023 bytes |
| Groups | 10 000 |
| Entries | 100 000 |
| Text string in the body | 1 MiB (section 7 sets lower limits for some) |
| Attachment | 10 MiB |
| History versions per entry | 100 |
| Group depth | 64 |

## 11. Local rollback state file

Not part of the vault. One file per user, in the OS application-data
directory, readable only by the user, written atomically. It holds no
secrets.

```text
magic "AURUMSTA" (8) ‖ u16be(1) ‖ CBOR map
```

| Key | Field | Type |
| --- | --- | --- |
| 1 | vaults | array of `[vault_id bstr(16), save_counter uint, save_id bstr(16)]`, at most 4096 entries, sorted by `vault_id`, no duplicates |

On open, after unlock:

- `save_counter` below the recorded one: **rollback**.
- Equal counter but a different `save_id`: **diverged** (two different saves
  claim the same counter). Treated like a rollback.
- Otherwise the record is raised to the vault's values.

After a save, the record is raised to the new counter. After a legitimate
restore the user accepts the rollback explicitly and the record is reset to
the opened vault's values.

## 12. Atomic save

1. Write the new file to a fresh temporary file in the vault's directory,
   created with owner-only permissions.
2. Flush it to stable storage.
3. If a vault exists, copy it to `<vault>.bak` through a temporary file in
   the same way, flush, and rename it over any old `.bak`.
4. Rename the temporary file over the vault (on Windows with write-through).
5. Flush the directory where the platform allows it.

A failure at any step leaves the vault as either the complete old file or
the complete new file. An advisory lock on `<vault>.lock` is held while the
vault is open for writing. The lock file is not deleted on release, because
deleting it would race with another process acquiring it.

## 13. Test vector

A complete file built from the fixed inputs below. `seq(n, s)` means the
`n` bytes `s, s+1, s+2, ...` (mod 256).

| Input | Value |
| --- | --- |
| vault_id | `seq(16, 0x00)` |
| kdf | memory_kib 65 536, passes 3, lanes 1, salt `seq(32, 0x10)` |
| vault key | `seq(32, 0x40)` |
| Slot 1 | password, parts 3 (password and key file) |
| password | ASCII `correct horse battery staple` |
| key file contents | ASCII `aurum key file` followed by one LF byte (15 bytes) |
| slot 1 salt, nonce | `seq(32, 0x60)`, `seq(24, 0x80)` |
| Slot 2 | recovery |
| recovery secret | `seq(20, 0xA0)` |
| slot 2 salt, nonce | `seq(32, 0xC0)`, `seq(24, 0xE0)` |
| payload_nonce | `seq(24, 0x30)` |
| body | save_counter 1, save_id `seq(16, 0xF0)`, and the model below |

`uuid4(b)` is `b` with byte 6 set to `(b[6] & 0x0F) | 0x40` and byte 8 to
`(b[8] & 0x3F) | 0x80`. Every time is 1 700 000 000.

| Model | Value |
| --- | --- |
| settings | name `Test vault`, history_max 10, root R, recycle_bin B |
| group R | `uuid4(seq(16, 0x50))`, no parent, name `Vault`, notes empty |
| group B | `uuid4(seq(16, 0x70))`, parent R, name `Recycle bin`, notes empty |
| entry | `uuid4(seq(16, 0x90))`, group R, title `Example`, username `alice`, password `hunter2`, url `https://example.com`, notes empty, tags [`demo`], one field (name `PIN`, value `1234`, protected), no attachments, TOTP (secret ASCII `12345678901234567890`, algorithm 1, digits 6, period 30), no SSH key, expires 0, no history |

Intermediate values:

| Value | Hex |
| --- | --- |
| Argon2id(password) | `d1612bfcd9818b88068c262e66bc6608fc057ac6f72666cbe9bd98954fa3bf5e` |
| BLAKE2b-256(key file) | `8a9af96aee16787301bbfdb78aedf95893a59c7e6a9f1469610e592253e6d950` |
| slot 1 KEK | `65b138a82c0f57f0e5a9f47b9eeac315771daa7e1e7f403e006cf1dc792d607b` |
| slot 2 KEK | `35e2d3f03167d58c59b5087d6d80c67ec839e611c3f52729df1c1cf544a43bf1` |

The resulting 4 467-byte file is in
`crates/aurum-core/tests/data/format-v1-vector.hex`. It begins:

```text
415552554d564c540001000000000153a60150000102030405060708090a0b0c
```

It was produced twice, by `aurum-core` and by `docs/format-v1-reference.py`,
an independent Python implementation of this document that uses libsodium
for XChaCha20-Poly1305 and the Argon2 reference C code; the two outputs are
identical. The test suite checks that `aurum-core` reproduces the file and
that each slot unlocks it.
