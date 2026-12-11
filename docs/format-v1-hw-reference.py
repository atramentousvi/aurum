# SPDX-License-Identifier: GPL-3.0-only
#
# Run with: python3 docs/format-v1-hw-reference.py   (standard library only)
"""Independent computation of the hardware slot vector, docs/format-v1.md 6.8.

Written from the spec, not from the Rust code. Prints the values that the
spec lists and that crates/aurum-core/src/format.rs checks.
"""
import hashlib, hmac, struct

def seq(start, n): return bytes((start + i) & 0xFF for i in range(n))

def head(major, arg):
    m = major << 5
    if arg < 24: return bytes([m | arg])
    if arg <= 0xFF: return bytes([m | 24, arg])
    if arg <= 0xFFFF: return bytes([m | 25]) + struct.pack(">H", arg)
    return bytes([m | 26]) + struct.pack(">I", arg)
def uint(v): return head(0, v)
def bstr(b): return head(2, len(b)) + b
def cmap(pairs):
    keys = [k for k, _ in pairs]; assert keys == sorted(set(keys))
    return head(5, len(pairs)) + b"".join(uint(k) + v for k, v in pairs)

def hkdf(salt, ikm, info, L=32):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < L:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest(); out += t; i += 1
    return out[:L]

pw_part, kf_part, salt = seq(0x00, 32), seq(0x20, 32), seq(0x40, 32)

# Type 3 (section 6.5), parts 7
cred, hmac_salt, hs_out = seq(0x60, 40), seq(0x90, 32), seq(0xB0, 32)
fido_params = cmap([(1, bstr(salt)), (2, uint(7)), (3, bstr(cred)), (4, bstr(hmac_salt))])
fido_kek = hkdf(salt, pw_part + kf_part + hs_out, b"aurum/v1/kek/fido2-hmac-secret")

# Type 4 (section 6.6), parts 5
challenge, response = seq(0xD0, 32), seq(0xF0, 20)
yk_params = cmap([(1, bstr(salt)), (2, uint(5)), (3, bstr(challenge)), (4, uint(2))])
yk_hw = hkdf(challenge, response, b"aurum/v1/hw/yubikey-hmac-sha1")
yk_kek = hkdf(salt, pw_part + yk_hw, b"aurum/v1/kek/yubikey-hmac-sha1")

for name, v in [("FIDO_PARAMS", fido_params), ("FIDO_KEK", fido_kek),
                ("YK_PARAMS", yk_params), ("YK_HW", yk_hw), ("YK_KEK", yk_kek)]:
    print(name, v.hex())
