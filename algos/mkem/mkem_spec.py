"""
The docs/CRYPTO-CORE.md 3.7 variant: mMLKEM768-X25519.

Two things live here:

1. A *faithful* mode that implements 3.7.1 / 3.7.2 / 3.7.3 literally:
     - A_hat is a GLOBAL public parameter from a global RHO (shared by every
       public key), cached once;
     - one shared random m, one shared c1, one shared ephemeral X25519 key;
     - per-recipient e2_i = CBD_eta2(PRF(sigma_r, "e2" || H(pk_i)));
     - K_pq = J("mkem/K", m, H(c1), ctx)  -- note: no recipient-set binding;
     - ss_i = Comb(K_pq, ss_x_i, i) with the recipient index i bound in.

2. A *diagnostic* mode ("shared e2") used only by V9, where every recipient
   uses the same e2, so that the algebraic relation
        c2_i - c2_j == INTT((t_hat_i - t_hat_j)^T o r_hat)
   can be exhibited and measured.

Everything lattice-shaped is imported from mlkem768.py (my own independent
FIPS 203 code); this module only adds the multi-recipient construction, the
labelled KDF/combiner, X25519, and AES-256-GCM wrapping.

LABEL / KDF INSTANTIATION
-------------------------
The document writes G / H / PRF / J "with labelled inputs" but does not pin a
concrete byte encoding.  I fix one, and say so, because the byte-exact claims
in 3.7.6 are only meaningful relative to a concrete instantiation:

    KDF(label, x1..xn ; L, salt=None) =
        SHAKE256( [salt-prefixed]  "mMLKEM768-X25519/v1|" || label || "|"
                   || ||_i len4(x_i) || x_i , L )

    H_l(label, ..) = KDF(.., L=32)      G_l(label, ..) = KDF(.., L=64)
    PRF(s, b)      = SHAKE256(s || b, 64*eta)     (identical to FIPS 203)
    H(x) = SHA3-256(x)   G(x) = SHA3-512(x)   J(x) = SHAKE256(x, 32)
"""

import hashlib
import os

import mlkem768 as M
from mlkem768 import (Q, N, K, ETA1, ETA2, DU, DV,
                      byte_encode, byte_decode, compress, decompress,
                      compress_poly, decompress_poly, cbd, sample_cbd,
                      ntt, intt, poly_basemul, poly_add, poly_sub, poly_dot,
                      H, G, J)

LABEL_PREFIX = b"mMLKEM768-X25519/v1"
PK_LEN = 384 * K + 32        # 1184
C1_LEN = 320 * K             # 960
C2_LEN = 128
SHARED_LEN = C1_LEN + 32     # 992


class MKEMError(Exception):
    pass


# ---------------------------------------------------------------------------
# labelled KDF
# ---------------------------------------------------------------------------
def KDF(label, *parts, L, salt=None):
    h = hashlib.shake_256()
    if salt is not None:
        h.update(b"S")
        h.update(len(salt).to_bytes(2, "little"))
        h.update(salt)
    h.update(LABEL_PREFIX + b"|" + label.encode() + b"|")
    for p in parts:
        h.update(len(p).to_bytes(4, "little"))
        h.update(p)
    return h.digest(L)


def H_l(label, *parts):
    return KDF(label, *parts, L=32)


def G_l(label, *parts):
    return KDF(label, *parts, L=64)


def J_l(label, *parts):
    return KDF(label, *parts, L=32)


# ---------------------------------------------------------------------------
# X25519 (RFC 7748), pure Python
# ---------------------------------------------------------------------------
P25519 = 2 ** 255 - 19
A24 = 121665
BASE_U = (9).to_bytes(32, "little")


def x25519(scalar32, u32):
    """RFC 7748 X25519.  Returns 32 raw bytes (all-zero on low-order input)."""
    M.C["scalarmult"] += 1
    k = bytearray(scalar32)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    kk = int.from_bytes(k, "little")
    x1 = int.from_bytes(u32, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3 = 1, 0, x1, 1
    swap = 0
    P = P25519
    for t in range(254, -1, -1):
        kt = (kk >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        a = (x2 + z2) % P
        aa = a * a % P
        b = (x2 - z2) % P
        bb = b * b % P
        e = (aa - bb) % P
        c = (x3 + z3) % P
        d = (x3 - z3) % P
        da = d * a % P
        cb = c * b % P
        x3 = (da + cb) ** 2 % P
        z3 = x1 * (da - cb) ** 2 % P
        x2 = aa * bb % P
        z2 = e * (aa + A24 * e) % P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def clamp(x32):
    k = bytearray(x32)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return bytes(k)


# ---------------------------------------------------------------------------
# global RHO / A_hat
# ---------------------------------------------------------------------------
_A_CACHE = {}


def set_global_rho(rho):
    if len(rho) != 32:
        raise ValueError("rho must be 32 bytes")
    _A_CACHE.clear()
    _A_CACHE["rho"] = rho
    _A_CACHE["A"] = M.gen_matrix(rho)
    return _A_CACHE["A"]


def global_rho():
    if "rho" not in _A_CACHE:
        raise MKEMError("global RHO not initialised")
    return _A_CACHE["rho"]


def a_hat():
    if "A" not in _A_CACHE:
        raise MKEMError("global RHO not initialised")
    return _A_CACHE["A"]


# ---------------------------------------------------------------------------
# key generation
# ---------------------------------------------------------------------------
class KEMKey:
    __slots__ = ("seed", "sigma", "z", "sk_x", "pk_x", "t_hat", "pk", "s_hat")

    def __repr__(self):
        return "<KEMKey pk=%s..>" % self.pk[:8].hex()


def keygen_from_parts(sigma, z, x_seed):
    """3.7.1 kem_from_seed body, with (sigma, z, x) supplied directly."""
    A = a_hat()
    s = [sample_cbd(sigma, i, ETA1) for i in range(K)]
    e = [sample_cbd(sigma, K + i, ETA1) for i in range(K)]
    s_hat = [ntt(v) for v in s]
    e_hat = [ntt(v) for v in e]
    t_hat = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            p = poly_basemul(A[i][j], s_hat[j])
            acc = [(u + v) % Q for u, v in zip(acc, p)]
        t_hat.append([(u + v) % Q for u, v in zip(acc, e_hat[i])])
    sk_x = clamp(x_seed)
    pk_x = x25519(sk_x, BASE_U)
    pk = byte_encode([c for poly in t_hat for c in poly], 12) + pk_x
    k = KEMKey()
    k.seed = None
    k.sigma, k.z, k.sk_x, k.pk_x = sigma, z, sk_x, pk_x
    k.t_hat, k.pk, k.s_hat = t_hat, pk, s_hat
    return k


def kem_from_seed(seed):
    """3.7.1: (sigma, z, x) = KDF(seed, "mkem/kg"; L=96)."""
    parts = KDF("mkem/kg", seed, L=96)
    sigma, z, x = parts[:32], parts[32:64], parts[64:96]
    k = keygen_from_parts(sigma, z, x)
    k.seed = seed
    return k


def rederive_from_seed(seed):
    """What 3.7.2 decap must do on every call: recompute s_hat, z, sk_x, pk."""
    return kem_from_seed(seed)


def parse_pk(pk):
    """3.7.2: parse pk and run the modulus check on every t_hat coefficient."""
    if len(pk) != PK_LEN:
        raise MKEMError("bad pk length %d" % len(pk))
    t_hat = [byte_decode(pk[384 * i:384 * (i + 1)], 12) for i in range(K)]
    for poly in t_hat:
        for c in poly:
            if c >= Q:
                raise MKEMError("t_hat coefficient >= q")
    return t_hat, pk[384 * K:]


# ---------------------------------------------------------------------------
# combiner
# ---------------------------------------------------------------------------
def Comb(K_pq, ss_x_i, index, hc1, c2_i, epk, hpk, ctx):
    salt = H_l("mkem-rho", global_rho())
    return KDF("mkem/comb", K_pq, ss_x_i,
               index.to_bytes(4, "little"),
               hc1, c2_i, epk, hpk, ctx, L=32, salt=salt)


# ---------------------------------------------------------------------------
# encapsulation
# ---------------------------------------------------------------------------
class EncapResult:
    __slots__ = ("shared", "c1", "epk", "c2", "ss", "K_pq", "hp", "sigma_r",
                 "per_recipient", "esk", "trace")


def encap(pks, ctx, m=None, coins=None, e2_mode="per_recipient",
          esk=None, trace=False):
    """
    pks        : list of 1184-byte public keys (N >= 1)
    ctx        : caller-supplied context bytes
    m          : 32-byte shared message (random if None)
    coins      : (sigma_r, e1_list, e2) -- test hook to force the coins; when
                 given, e2_mode is forced to "override" for e2.
    e2_mode    : "per_recipient" (faithful 3.7.2) | "shared" (V9 diagnostic)
    """
    if not pks:
        raise MKEMError("no recipients")
    if m is None:
        m = os.urandom(32)
    if len(m) != 32:
        raise MKEMError("m must be 32 bytes")

    A = a_hat()

    # --- parse + modulus-check every recipient key first (all-or-nothing) ---
    parsed = [parse_pk(pk) for pk in pks]

    hp = H_l("mkem/pks", b"".join(H(pk) for pk in pks))

    if coins is None:
        sigma_r = G_l("mkem/coins", m, ctx)[:32]
        rvec = [sample_cbd(sigma_r, i, ETA1) for i in range(K)]
        e1 = [sample_cbd(sigma_r, K + i, ETA2) for i in range(K)]
    else:
        sigma_r, e1, e2_fixed = coins
        rvec = [sample_cbd(sigma_r, i, ETA1) for i in range(K)]
        if e2_fixed is not None:
            e2_mode = "override"

    r_hat = [ntt(v) for v in rvec]

    # --- shared c1 = Compress_10(INTT(A_hat^T o r_hat) + e1) ---------------
    u = []
    for j in range(K):
        col = [A[i][j] for i in range(K)]
        acc = poly_dot(col, r_hat)
        u.append(poly_add(intt(acc), e1[j]))
    c1 = byte_encode([c for poly in (compress_poly(x, DU) for x in u)
                      for c in poly], DU)

    # --- shared ephemeral X25519 -------------------------------------------
    if esk is None:
        esk = os.urandom(32)
    epk = x25519(esk, BASE_U)

    m_poly = decompress_poly(byte_decode(m, 1), 1)

    c2_list = []
    ss_x_list = []
    v_pre = []
    for idx, (t_hat_i, pk_x_i) in enumerate(parsed):
        if e2_mode == "per_recipient":
            e2_i = cbd(M.prf(sigma_r, b"e2" + H(pks[idx]), 64 * ETA2), ETA2)
        elif e2_mode == "shared":
            if idx == 0:
                e2_shared = cbd(M.prf(sigma_r, b"e2", 64 * ETA2), ETA2)
            e2_i = e2_shared
        elif e2_mode == "override":
            e2_i = e2_fixed
        else:
            raise MKEMError("bad e2_mode")

        acc = poly_dot(t_hat_i, r_hat)
        v = poly_add(poly_add(intt(acc), e2_i), m_poly)
        if trace:
            v_pre.append(v)
        c2_list.append(byte_encode(compress_poly(v, DV), DV))

        ss_x = x25519(esk, pk_x_i)
        if ss_x == b"\x00" * 32:
            raise MKEMError("X25519 all-zero shared secret")
        ss_x_list.append(ss_x)

    K_pq = J_l("mkem/K", m, H(c1), ctx)
    hc1 = H(c1)
    ss = [Comb(K_pq, ss_x_list[i], i + 1, hc1, c2_list[i], epk,
               H(pks[i]), ctx) for i in range(len(pks))]

    r = EncapResult()
    r.shared = c1 + epk
    r.c1, r.epk, r.c2, r.ss = c1, epk, c2_list, ss
    r.K_pq, r.hp, r.sigma_r, r.esk = K_pq, hp, sigma_r, esk
    r.per_recipient = list(zip(c2_list, ss))
    if trace:
        r.trace = (u, v_pre, r_hat, e1)
    return r


# ---------------------------------------------------------------------------
# decapsulation
# ---------------------------------------------------------------------------
def decap(seed, shared, c2, ctx, self_index, faithful_self=True):
    """
    3.7.2 mkem_decap.  self_index is the Comb index (1-based, matching encap);
    the document's signature writes Comb(..., self), so this is the value a
    decapsulator must know.  faithful_self=False is the V6 probe: use a wrong
    index while everything else is correct.
    """
    if len(shared) != SHARED_LEN:
        raise MKEMError("bad shared length")
    if len(c2) != C2_LEN:
        raise MKEMError("bad c2 length")
    c1 = shared[:C1_LEN]
    epk = shared[C1_LEN:]

    # 3.7.2 line 1: recompute s_hat, z, sk_x, pk from the 32-byte seed
    key = rederive_from_seed(seed)
    s_hat = key.s_hat

    # m' = Compress_1(Decompress_4(c2) - INTT(s_hat^T o NTT(Decompress_10(c1))))
    u = [decompress_poly(byte_decode(c1[320 * i:320 * (i + 1)], DU), DU)
         for i in range(K)]
    v = decompress_poly(byte_decode(c2, DV), DV)
    u_hat = [ntt(x) for x in u]
    acc = poly_dot(s_hat, u_hat)
    w = poly_sub(v, intt(acc))
    m_prime = byte_encode(compress_poly(w, 1), 1)

    # re-encrypt with m', ctx and *my own* pk
    sigma_r = G_l("mkem/coins", m_prime, ctx)[:32]
    rvec = [sample_cbd(sigma_r, i, ETA1) for i in range(K)]
    e1 = [sample_cbd(sigma_r, K + i, ETA2) for i in range(K)]
    r_hat = [ntt(x) for x in rvec]
    A = a_hat()
    u2 = []
    for j in range(K):
        col = [A[i][j] for i in range(K)]
        acc = poly_dot(col, r_hat)
        u2.append(poly_add(intt(acc), e1[j]))
    c1p = byte_encode([c for poly in (compress_poly(x, DU) for x in u2)
                       for c in poly], DU)

    e2_i = cbd(M.prf(sigma_r, b"e2" + H(key.pk), 64 * ETA2), ETA2)
    m_poly = decompress_poly(byte_decode(m_prime, 1), 1)
    acc = poly_dot(key.t_hat, r_hat)
    v2 = poly_add(poly_add(intt(acc), e2_i), m_poly)
    c2p = byte_encode(compress_poly(v2, DV), DV)

    ok = (c1p == c1) and (c2p == c2)
    if ok:
        K_pq = J_l("mkem/K", m_prime, H(c1), ctx)
    else:
        K_pq = J_l("mkem/reject", key.z, c1, c2, ctx)

    ss_x = x25519(key.sk_x, epk)
    ss = Comb(K_pq, ss_x, self_index, H(c1), c2, epk, H(key.pk), ctx)
    return ss, ok, K_pq, m_prime


# ---------------------------------------------------------------------------
# wrapping (3.7.3)
# ---------------------------------------------------------------------------
def wrap_key(ss_i, ctx_obj, obj_id):
    return KDF("mkem/wrap", ss_i, ctx_obj, obj_id, L=32)


def wrap(ss_i, ctx_obj, obj_id, dek, aad):
    from aesgcm import gcm_encrypt
    return gcm_encrypt(wrap_key(ss_i, ctx_obj, obj_id), b"\x00" * 12, dek, aad)


def unwrap(ss_i, ctx_obj, obj_id, blob, aad):
    from aesgcm import gcm_decrypt
    return gcm_decrypt(wrap_key(ss_i, ctx_obj, obj_id), b"\x00" * 12, blob, aad)


# ---------------------------------------------------------------------------
# self test: RFC 7748 vectors
# ---------------------------------------------------------------------------
def x25519_self_test():
    a = bytes.fromhex("a546e36bf0527c9d3b16154b82465edd"
                      "62144c0ac1fc5a18506a2244ba449ac4")
    u = bytes.fromhex("e6db6867583030db3594c1a424b15f7c"
                      "726624ec26b3353b10a903a6d0ab1c4c")
    e1 = bytes.fromhex("c3da55379de9c6908e94ea4df28d084f"
                       "32eccf03491c71f754b4075577a28552")
    r1 = x25519(a, u)
    s = bytes.fromhex("09000000000000000000000000000000"
                      "00000000000000000000000000000000")
    r2 = x25519(s, BASE_U)
    e2 = bytes.fromhex("422c8e7a6227d7bca1350b3e2bb7279f"
                       "7897b87bb6854b783c60e80311ae3079")
    # RFC 7748 6.1 Diffie-Hellman vector
    a1 = bytes.fromhex("77076d0a7318a57d3c16c17251b26645"
                       "df4c2f87ebc0992ab177fba51db92c2a")
    b1 = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee6"
                       "6f3bb1292618b6fd1c2f8b27ff88e0eb")
    ap = x25519(a1, BASE_U)
    bp = x25519(b1, BASE_U)
    k1 = x25519(a1, bp)
    k2 = x25519(b1, ap)
    e3 = bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25"
                       "e07e21c947d19e3376f09b3c1e161742")
    return {"v1": r1 == e1, "v2": r2 == e2, "dh": k1 == k2 == e3,
            "v1_hex": r1.hex(), "v2_hex": r2.hex(), "dh_hex": k1.hex()}
