"""
Pure-Python AES-256-GCM (encrypt/decrypt, 96-bit nonce), stdlib only.

Needed only because docs/CRYPTO-CORE.md 3.7.3 wraps the per-object DEK with
AES-256-GCM and the V3 row has to demonstrate that wrap/unwrap actually works
for every recipient (and that the wrapped blob is 48 bytes: 32 B ciphertext
+ 16 B tag).

Correctness is anchored on two published AES-256-GCM vectors (all-zero key,
all-zero 96-bit IV): empty plaintext -> tag 530f8afbc74536b9a963b4f1c4cb738b,
and 16 zero bytes -> ct cea7403d4d606b6e074ec5d3baf39d18 /
tag d0d1c8a799996bf0265b98b5d48ab919.  These are checked by self_test().
"""


# ---------------------------------------------------------------------------
# GF(2^8) arithmetic and S-box (computed, not transcribed)
# ---------------------------------------------------------------------------
def _xtime(a):
    a <<= 1
    if a & 0x100:
        a ^= 0x11B
    return a & 0xFF


def _gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _build_sbox():
    inv = [0] * 256
    for a in range(1, 256):
        # a^254 == a^-1 in GF(2^8)
        r, base, e = 1, a, 254
        while e:
            if e & 1:
                r = _gmul(r, base)
            base = _gmul(base, base)
            e >>= 1
        inv[a] = r
    sbox = [0] * 256
    for a in range(256):
        b = inv[a]
        s = b
        for k in range(1, 5):
            s ^= ((b << k) | (b >> (8 - k))) & 0xFF
        sbox[a] = s ^ 0x63
    return sbox


SBOX = _build_sbox()
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40]


# ---------------------------------------------------------------------------
# AES-256 block cipher (encryption direction only; GCM needs nothing else)
# ---------------------------------------------------------------------------
def _expand_key(key):
    assert len(key) == 32
    w = [list(key[4 * i:4 * i + 4]) for i in range(8)]
    for i in range(8, 60):
        t = list(w[i - 1])
        if i % 8 == 0:
            t = t[1:] + t[:1]
            t = [SBOX[x] for x in t]
            t[0] ^= RCON[i // 8 - 1]
        elif i % 8 == 4:
            t = [SBOX[x] for x in t]
        w.append([w[i - 8][j] ^ t[j] for j in range(4)])
    return w


def _mix_column(a):
    a0, a1, a2, a3 = a
    return [
        _gmul(a0, 2) ^ _gmul(a1, 3) ^ a2 ^ a3,
        a0 ^ _gmul(a1, 2) ^ _gmul(a2, 3) ^ a3,
        a0 ^ a1 ^ _gmul(a2, 2) ^ _gmul(a3, 3),
        _gmul(a0, 3) ^ a1 ^ a2 ^ _gmul(a3, 2),
    ]


def aes256_encrypt_block(w, block):
    s = [block[i] ^ w[i // 4][i % 4] for i in range(16)]
    for rnd in range(1, 15):
        s = [SBOX[x] for x in s]
        # ShiftRows: state[r + 4c] <- state[r + 4*((c+r) % 4)]
        t = [0] * 16
        for r in range(4):
            for c in range(4):
                t[r + 4 * c] = s[r + 4 * ((c + r) % 4)]
        s = t
        if rnd != 14:
            for c in range(4):
                s[4 * c:4 * c + 4] = _mix_column(s[4 * c:4 * c + 4])
        s = [s[i] ^ w[rnd * 4 + i // 4][i % 4] for i in range(16)]
    return bytes(s)


# ---------------------------------------------------------------------------
# GHASH over GF(2^128)
# ---------------------------------------------------------------------------
_R = 0xE1000000000000000000000000000000


def _gf128_mul(x, y):
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ _R
        else:
            v >>= 1
    return z


def _ghash(h, aad, ct):
    y = 0
    for data in (aad, ct):
        for off in range(0, len(data), 16):
            blk = data[off:off + 16]
            if len(blk) < 16:
                blk = blk + b"\x00" * (16 - len(blk))
            y = _gf128_mul(y ^ int.from_bytes(blk, "big"), h)
    lens = (len(aad) * 8) << 64 | (len(ct) * 8)
    y = _gf128_mul(y ^ lens, h)
    return y


def _ctr(w, j0, data):
    out = bytearray()
    ctr = int.from_bytes(j0[12:16], "big")
    prefix = j0[:12]
    for off in range(0, len(data), 16):
        ctr = (ctr + 1) & 0xFFFFFFFF
        ks = aes256_encrypt_block(w, prefix + ctr.to_bytes(4, "big"))
        blk = data[off:off + 16]
        out += bytes(x ^ y for x, y in zip(blk, ks))
    return bytes(out)


def _gcm_state(key, nonce):
    assert len(nonce) == 12
    w = _expand_key(key)
    h = int.from_bytes(aes256_encrypt_block(w, b"\x00" * 16), "big")
    j0 = nonce + b"\x00\x00\x00\x01"
    return w, h, j0


def _tag_of(key, nonce, ct, aad):
    """GCM tag over an *already produced* ciphertext (encrypt or decrypt)."""
    w, h, j0 = _gcm_state(key, nonce)
    s = _ghash(h, aad, ct)
    return bytes(a ^ b for a, b in
                 zip(aes256_encrypt_block(w, j0), s.to_bytes(16, "big")))


def gcm_encrypt(key, nonce, plaintext, aad=b""):
    w, _, j0 = _gcm_state(key, nonce)
    ct = _ctr(w, j0, plaintext)
    return ct + _tag_of(key, nonce, ct, aad)


def gcm_decrypt(key, nonce, blob, aad=b""):
    """Returns plaintext, or None on tag mismatch (constant-time-ish compare)."""
    ct, tag = blob[:-16], blob[-16:]
    exp = _tag_of(key, nonce, ct, aad)
    diff = 0
    for x, y in zip(tag, exp):
        diff |= x ^ y
    if diff != 0:
        return None
    w, _, j0 = _gcm_state(key, nonce)
    return _ctr(w, j0, ct)


# ---------------------------------------------------------------------------
def self_test():
    k = b"\x00" * 32
    n = b"\x00" * 12
    r1 = gcm_encrypt(k, n, b"")
    r2 = gcm_encrypt(k, n, b"\x00" * 16)
    ok1 = r1.hex() == "530f8afbc74536b9a963b4f1c4cb738b"
    ok2 = r2.hex() == ("cea7403d4d606b6e074ec5d3baf39d18"
                       "d0d1c8a799996bf0265b98b5d48ab919")
    # round-trip and tamper behaviour (decrypt path)
    import os as _os
    k3 = _os.urandom(32)
    n3 = _os.urandom(12)
    pt = _os.urandom(32)
    aad = b"aad"
    bl = gcm_encrypt(k3, n3, pt, aad)
    rt = gcm_decrypt(k3, n3, bl, aad)
    tampered = bl[:-1] + bytes([bl[-1] ^ 1])
    ok3 = (rt == pt) and (len(bl) == 48) and (gcm_decrypt(k3, n3, tampered, aad) is None)
    return ok1, ok2, ok3, r1.hex(), r2.hex()


if __name__ == "__main__":
    print(self_test())
