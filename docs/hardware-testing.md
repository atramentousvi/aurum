# Manual tests with real security keys

Continuous integration tests every hardware path with `MockFactor`. Real
keys cannot be attached to CI runners, so the tests below are run by hand
before any release that changes hardware code, on both Windows and Linux.
Record the date, operating system, key model and firmware, and the result
of each step in the release notes.

Real device support is not built yet: it waits for the decision in
ADR 0015. Until then this list is the acceptance plan for that work.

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

## YubiKey HMAC-SHA1

1. Configure slot 2 for HMAC-SHA1 challenge-response with touch required,
   using the vendor's tools. Enroll it with a password. Unlock.
2. Unlock with the wrong password: generic "unlock failed".
3. Unlock with the key unplugged: "no matching security key is connected".
4. Try to enroll slot 1 when it is not configured for challenge-response:
   "the security key does not support this unlock method".
5. Enroll two keys. Unlock with each alone. With the second key, expect a
   touch for each YubiKey slot until the right one is found.
