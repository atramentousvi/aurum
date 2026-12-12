# SPDX-License-Identifier: GPL-3.0-only
#
# Run with: pip install pynacl==1.6.2 argon2-cffi==25.1.0; python3 docs/format-v1-reference.py
# Output must equal crates/aurum-core/tests/data/format-v1-vector.hex.
"""Independent implementation of docs/format-v1.md, written from the spec.

Uses libsodium (PyNaCl) for XChaCha20-Poly1305, the Argon2 reference C code
(argon2-cffi) for Argon2id, and Python's hashlib/hmac for BLAKE2b, SHA-256
and HKDF. Prints the test vector file as hex.
"""
import hashlib, hmac, struct, sys
from argon2.low_level import hash_secret_raw, Type
from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt as xc_enc

def seq(n, start): return bytes((start + i) & 0xFF for i in range(n))

# --- CBOR profile (section 4) ---
def head(major, arg):
    m = major << 5
    if arg < 24: return bytes([m | arg])
    if arg <= 0xFF: return bytes([m | 24, arg])
    if arg <= 0xFFFF: return bytes([m | 25]) + struct.pack(">H", arg)
    if arg <= 0xFFFFFFFF: return bytes([m | 26]) + struct.pack(">I", arg)
    return bytes([m | 27]) + struct.pack(">Q", arg)
def uint(v): return head(0, v)
def bstr(b): return head(2, len(b)) + b
def arr(items): return head(4, len(items)) + b"".join(items)
def tstr(t): b = t.encode("utf-8"); return head(3, len(b)) + b
def cbool(v): return b"\xf5" if v else b"\xf4"
def cmap(pairs):  # pairs: list of (int key, encoded value), keys increasing
    keys = [k for k, _ in pairs]; assert keys == sorted(set(keys))
    return head(5, len(pairs)) + b"".join(uint(k) + v for k, v in pairs)

# --- primitives (section 2) ---
def hkdf(salt, ikm, info, L=32):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < L:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest(); out += t; i += 1
    return out[:L]
def argon2id(pw, salt, m, t, p):
    return hash_secret_raw(pw, salt, time_cost=t, memory_cost=m, parallelism=p, hash_len=32, type=Type.ID, version=19)
def seal(key, nonce, ad, pt): return xc_enc(pt, ad, nonce, key)  # ciphertext || tag

MAGIC, VERSION = b"AURUMVLT", 1

# --- inputs (section 13) ---
vault_id = seq(16, 0x00)
m, t, p = 65536, 3, 1
kdf_salt = seq(32, 0x10)
vault_key = seq(32, 0x40)
password = b"correct horse battery staple"
key_file = b"aurum key file\n"
pw_salt, pw_nonce = seq(32, 0x60), seq(24, 0x80)
rec_secret, rec_salt, rec_nonce = seq(20, 0xA0), seq(32, 0xC0), seq(24, 0xE0)
payload_nonce = seq(24, 0x30)
save_counter, save_id = 1, seq(16, 0xF0)

def uuid4(b):
    b = bytearray(b)
    b[6] = (b[6] & 0x0F) | 0x40
    b[8] = (b[8] & 0x3F) | 0x80
    return bytes(b)

T = 1_700_000_000
root_id, bin_id, entry_id = uuid4(seq(16, 0x50)), uuid4(seq(16, 0x70)), uuid4(seq(16, 0x90))

def slot(type_id, params, kek, nonce):
    # Section 6.4
    ad = (b"aurum/v1/slot" + MAGIC + struct.pack(">H", VERSION) + vault_id
          + struct.pack(">H", type_id) + struct.pack(">I", len(params)) + params)
    wrapped = seal(kek, nonce, ad, vault_key)
    assert len(wrapped) == 48
    return cmap([(1, uint(type_id)), (2, params), (3, bstr(nonce)), (4, bstr(wrapped))])

# Password slot with key file (section 6.1)
pw_part = argon2id(password, kdf_salt, m, t, p)
kf_part = hashlib.blake2b(key_file, digest_size=32).digest()
pw_kek = hkdf(pw_salt, pw_part + kf_part, b"aurum/v1/kek/password")
pw_params = cmap([(1, bstr(pw_salt)), (2, uint(0b11))])
# Recovery slot (section 6.2)
rec_kek = hkdf(rec_salt, rec_secret, b"aurum/v1/kek/recovery")
rec_params = cmap([(1, bstr(rec_salt))])

header = cmap([
    (1, bstr(vault_id)),
    (2, uint(1)),
    (3, cmap([(1, uint(1)), (2, uint(m)), (3, uint(t)), (4, uint(p)), (5, bstr(kdf_salt))])),
    (4, arr([slot(1, pw_params, pw_kek, pw_nonce), slot(2, rec_params, rec_kek, rec_nonce)])),
    (5, bstr(payload_nonce)),
    (6, uint(1)),
])
prefix = MAGIC + struct.pack(">HHI", VERSION, 0, len(header))

# Body (section 7) and padding (section 8)
def group(gid, parent, name):
    return cmap([(1, bstr(gid)), (2, bstr(parent)), (3, tstr(name)), (4, tstr("")), (5, uint(T)), (6, uint(T))])

settings = cmap([(1, tstr("Test vault")), (2, uint(10)), (3, bstr(root_id)), (4, bstr(bin_id))])
groups = arr([group(root_id, b"", "Vault"), group(bin_id, root_id, "Recycle bin")])
entry = cmap([
    (1, bstr(entry_id)),
    (2, bstr(root_id)),
    (3, tstr("Example")),
    (4, tstr("alice")),
    (5, tstr("hunter2")),
    (6, tstr("https://example.com")),
    (7, tstr("")),
    (8, arr([tstr("demo")])),
    (9, arr([cmap([(1, tstr("PIN")), (2, tstr("1234")), (3, cbool(True))])])),
    (10, arr([])),
    (11, arr([cmap([(1, bstr(b"12345678901234567890")), (2, uint(1)), (3, uint(6)), (4, uint(30))])])),
    (12, arr([])),
    (13, uint(0)),
    (14, uint(T)),
    (15, uint(T)),
    (16, arr([])),
])
body = cmap([(1, uint(1)), (2, uint(save_counter)), (3, bstr(save_id)), (4, settings), (5, groups), (6, arr([entry]))])
pt = struct.pack(">Q", len(body)) + body
pt += b"\x00" * ((-len(pt)) % 4096)
assert len(pt) % 4096 == 0
# Payload (section 9)
payload = seal(vault_key, payload_nonce, prefix + header, pt)

f = prefix + header + payload
for i in range(0, len(f), 32):
    print(f[i:i+32].hex())
print("argon2:", pw_part.hex(), "kf:", kf_part.hex(), "pw_kek:", pw_kek.hex(), "rec_kek:", rec_kek.hex(), file=sys.stderr)
