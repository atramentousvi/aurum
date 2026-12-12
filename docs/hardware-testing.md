# Manual tests with real security keys

Continuous integration tests every hardware path with `MockFactor`. Real
keys cannot be attached to CI runners, so the tests below are run by hand
before any release that changes hardware code, on both Windows and Linux.
Record the date, operating system, key model and firmware, and the result
of each step in the release notes.

FIDO2 uses Aurum's own CTAP 2.1 client over hidraw on Linux (ADR 0016) and
`webauthn.dll` on Windows (ADR 0017). YubiKey HMAC-SHA1 uses Aurum's own
feature-report protocol (ADR 0018).

## FIDO2 hmac-secret

1. Enroll a key with a PIN set, combined with a password. Expect two touch
   prompts. Lock and unlock with key, PIN and password.
2. Unlock with the wrong password and the right key: generic "unlock
   failed".
3. Unlock with the key unplugged: "no matching security key is connected".
4. Enter a wrong PIN: "the security key PIN is wrong", with retries left if
   the key reports them.
5. Do not touch the key: after 30 seconds, "the security key was not
   touched in time".
6. Enroll the same key a second time: "this security key is already
   enrolled". Enroll a second, different key: both unlock alone.
7. Enroll a key with no PIN set: "set a PIN on the security key first".
8. Add a hardware-only slot. Check that the interface labels it lower
   assurance, and that removing every other slot is refused.
9. Enroll on Linux, unlock on Windows, and the reverse.
10. Windows: check that the Windows prompt accepts the relying party
    `aurum.invalid`, and that unlocking on a Windows build without WebAuthn
    API version 4 reports "not supported" instead of failing to start.
11. Linux: on a fresh install of each supported distribution, check
    whether the key is usable without the README's udev rule, and that it
    is usable with it.
12. Test both PIN protocols if the key offers a choice, and a key whose
    firmware only supports `getPinToken` (CTAP 2.0).

## YubiKey HMAC-SHA1

1. Configure slot 2 for HMAC-SHA1 challenge-response with touch required,
   using the vendor's tools. Enroll it with a password. Unlock.
2. Unlock with the wrong password: generic "unlock failed".
3. Unlock with the key unplugged: "no matching security key is connected".
4. Try to enroll slot 1 when it is not configured for challenge-response:
   "the security key does not support this unlock method".
5. Enroll two keys. Unlock with each alone. With the second key, expect a
   touch for each YubiKey slot until the right one is found.
6. Once the command-line app exists, compare a slot's response with
   Yubico's tool: `ykchalresp -2 -x` with the 32-byte challenge in hex
   must print the same 20 bytes.
7. Test a YubiKey with firmware older than 3.0 if one is available, and a
   slot programmed for variable-length challenges.
