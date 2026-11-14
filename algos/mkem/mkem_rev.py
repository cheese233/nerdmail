"""
Reference implementation of the REVISED mMLKEM768-X25519 (CRYPTO-CORE.md
section 3.7, revision after docs/reviews/CRYPTO-CORE-mKyber-review.md).

This file is written by the spec author, not the reviewers; the reviewers'
independent code (mlkem768.py, mkem_spec.py, test_matrix.py) is left untouched
as evidence.  Only the FIPS 203 lattice core is imported from mlkem768.py.

Changes against the reviewed draft (review finding in brackets):
  * Comb has no recipient index; recipients are located by kid       [F1]
  * the dead `hp` value is gone; K_pq = J(m, H(c1), ctx) as in KKPP20 [F2]
  * esk is drawn from the CSPRNG, never derived from m / sigma_r      [F4]
  * every group header carries rho_id; RHO is looked up, not assumed  [F5]
  * public keys carry the 2-byte kem_id prefix 0xFF01 (1186 B)        [F6]
  * decapsulation handles keep the expanded key (s_hat, t_hat, H(pk)) [F7]
  * shared segment + c2_i stored once per group (group header)        [F8 / review 2.5]
  * both secrets are HKDF input keying material in Comb               [F11]
  * wrap keys are single-use; nonce 0^12 is documented as such        [F12]
  * N <= N_MAX = 64; duplicate keys rejected; same-kid entries are
    all tried by the reader                                           [F13]

Byte-level instantiation (pinned in the spec, section 3.7.1):
  CBOR          deterministic, RFC 8949 4.2.1 (only bstr/tstr/uint/nint/array)
  KDF(ikm, label, f..; salt)  HKDF-SHA256(salt, ikm, CBOR(["nm/v3/"+label, f..]), 32)
  Hs(type, x)   SHA-256(CBOR(["nm/v3/h/"+type, x]))
  G_l(label, x..)  SHA3-512(CBOR(["nm/v3/mkem/"+label, x..]))
  J_l(label, x..)  SHAKE256(CBOR(["nm/v3/mkem/"+label, x..]), 32)
  PRF(s, b)     SHAKE256(s || b, 64*eta)            (FIPS 203, 1-byte nonce)
  PRF_e2(s, h)  SHAKE256(s || 0xE2 || h, 64*eta2)   (h = SHA3-256(pk_i))
  H(x)          SHA3-256(x)                          (FIPS 203)
"""

import hashlib
import hmac
import os

import mlkem768 as M
from mlkem768 import (Q, N, K, ETA1, ETA2, DU, DV, byte_encode, byte_decode,
                      compress_poly, decompress_poly, cbd, sample_cbd, ntt,
                      intt, poly_basemul, poly_add, poly_sub, poly_dot, H)
from mkem_spec import x25519, clamp, BASE_U
from aesgcm import gcm_encrypt, gcm_decrypt

KEM_ID = 0xFF01
PREFIX = KEM_ID.to_bytes(2, "big")
PK_LEN = 2 + 384 * K + 32          # 1186
C1_LEN = 32 * DU * K               # 960
C2_LEN = 32 * DV                   # 128
N_MAX = 64


class MKEMError(Exception):
    pass


# ---------------------------------------------------------------------------
# deterministic CBOR (subset) and the spec's KDF / hash notation
# ---------------------------------------------------------------------------
def _head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for ai, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * width):
            return bytes([major << 5 | ai]) + n.to_bytes(width, "big")
    raise ValueError("too large")


def cbor(x):
    if isinstance(x, bool):
        raise TypeError("bool not used")
    if isinstance(x, int):
        return _head(0, x) if x >= 0 else _head(1, -1 - x)
    if isinstance(x, (bytes, bytearray)):
        return _head(2, len(x)) + bytes(x)
    if isinstance(x, str):
        b = x.encode()
        return _head(3, len(b)) + b
    if isinstance(x, (list, tuple)):
        return _head(4, len(x)) + b"".join(cbor(i) for i in x)
    raise TypeError(type(x))


def hkdf(salt, ikm, info, L=32):
    prk = hmac.new(salt or b"\x00" * 32, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < L:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:L]


def KDF(ikm, label, *fields, salt=None, L=32):
    return hkdf(salt, ikm, cbor(["nm/v3/" + label] + list(fields)), L)


def Hs(typ, obj):
    return hashlib.sha256(cbor(["nm/v3/h/" + typ, obj])).digest()


def G_l(label, *x):
    return hashlib.sha3_512(cbor(["nm/v3/mkem/" + label] + list(x))).digest()


def J_l(label, *x):
    return hashlib.shake_256(cbor(["nm/v3/mkem/" + label] + list(x))).digest(32)


def prf_e2(sigma, hpk):
    M.C["prf"] += 1
    return hashlib.shake_256(sigma + b"\xe2" + hpk).digest(64 * ETA2)


# ---------------------------------------------------------------------------
# RHO registry (F5): rho_id -> A_hat, history kept, never silently replaced
# ---------------------------------------------------------------------------
class RhoRegistry:
    def __init__(self):
        self._by_id = {}

    @staticmethod
    def rho_id(rho):
        return Hs("mkem-rho", rho)[:8]

    def add(self, rho):
        rid = self.rho_id(rho)
        if rid not in self._by_id:
            self._by_id[rid] = (rho, M.gen_matrix(rho))
        return rid

    def get(self, rid):
        try:
            return self._by_id[rid]
        except KeyError:
            raise MKEMError("unknown rho_id %s" % rid.hex())


RHOS = RhoRegistry()


def rho_from_root(rs, gen):
    return KDF(rs, "mkem/rho", gen)


# ---------------------------------------------------------------------------
# keys
# ---------------------------------------------------------------------------
class KemKey:
    """Decapsulation handle: holds the EXPANDED key (F7)."""
    __slots__ = ("rid", "s_hat", "t_hat", "z", "sk_x", "pk", "hpk", "kid")


def kid_of(rid, pk):
    return Hs("kid", [KEM_ID, rid, pk])[:16]


def kem_from_seed(seed, rid):
    _, A = RHOS.get(rid)
    parts = KDF(seed, "mkem/kg", L=96)
    sigma, z, x = parts[:32], parts[32:64], parts[64:]
    s_hat = [ntt(sample_cbd(sigma, i, ETA1)) for i in range(K)]
    e_hat = [ntt(sample_cbd(sigma, K + i, ETA1)) for i in range(K)]
    t_hat = []
    for i in range(K):
        acc = poly_dot(A[i], s_hat)
        t_hat.append(poly_add(acc, e_hat[i]))
    sk_x = clamp(x)
    pk_x = x25519(sk_x, BASE_U)
    pk = PREFIX + byte_encode([c for p in t_hat for c in p], 12) + pk_x
    k = KemKey()
    k.rid, k.s_hat, k.t_hat, k.z, k.sk_x = rid, s_hat, t_hat, z, sk_x
    k.pk, k.hpk, k.kid = pk, H(pk), kid_of(rid, pk)
    return k


def parse_pk(pk):
    """F6: exact length, kem_id prefix, modulus check."""
    if len(pk) != PK_LEN or pk[:2] != PREFIX:
        raise MKEMError("not a 0xFF01 public key")
    body = pk[2:]
    t_hat = [byte_decode(body[384 * i:384 * (i + 1)], 12) for i in range(K)]
    if any(c >= Q for p in t_hat for c in p):
        raise MKEMError("t_hat coefficient >= q")
    return t_hat, body[384 * K:]


# ---------------------------------------------------------------------------
# lattice helpers shared by encap and the decap re-encryption
# ---------------------------------------------------------------------------
def _coins(m, ctx):
    sigma_r = G_l("coins", m, ctx)[:32]
    r_hat = [ntt(sample_cbd(sigma_r, i, ETA1)) for i in range(K)]
    e1 = [sample_cbd(sigma_r, K + i, ETA2) for i in range(K)]
    return sigma_r, r_hat, e1


def _c1(A, r_hat, e1):
    u = []
    for j in range(K):
        col = [A[i][j] for i in range(K)]
        u.append(poly_add(intt(poly_dot(col, r_hat)), e1[j]))
    return byte_encode([c for p in (compress_poly(x, DU) for x in u)
                        for c in p], DU)


def _c2(t_hat, hpk, sigma_r, r_hat, m_poly):
    e2 = cbd(prf_e2(sigma_r, hpk), ETA2)
    v = poly_add(poly_add(intt(poly_dot(t_hat, r_hat)), e2), m_poly)
    return byte_encode(compress_poly(v, DV), DV)


def comb(K_pq, ss_x, hc1, c2, epk, hpk, ctx, rho):
    """F11: both secrets are IKM; F1: no recipient index."""
    return KDF(K_pq + ss_x, "mkem/comb", hc1, c2, epk, hpk, ctx,
               salt=Hs("mkem-rho", rho))


# ---------------------------------------------------------------------------
# encapsulation: returns a group header + per-recipient shared secrets
# ---------------------------------------------------------------------------
def encap(pks, ctx, rid, _m=None, _esk=None):
    """_m / _esk are KAT hooks of this reference only; the NMCA ABI has none."""
    if not 1 <= len(pks) <= N_MAX:
        raise MKEMError("N must be in [1, %d]" % N_MAX)
    if len(set(pks)) != len(pks):
        raise MKEMError("duplicate recipient key")
    rho, A = RHOS.get(rid)
    parsed = [parse_pk(pk) for pk in pks]                 # all-or-nothing

    m = _m if _m is not None else os.urandom(32)
    sigma_r, r_hat, e1 = _coins(m, ctx)
    c1 = _c1(A, r_hat, e1)
    esk = _esk if _esk is not None else os.urandom(32)    # F4: independent
    epk = x25519(clamp(esk), BASE_U)
    m_poly = decompress_poly(byte_decode(m, 1), 1)
    K_pq = J_l("K", m, H(c1), ctx)
    hc1 = H(c1)

    entries, secrets = [], {}
    for pk, (t_hat, pk_x) in zip(pks, parsed):
        hpk = H(pk)
        c2 = _c2(t_hat, hpk, sigma_r, r_hat, m_poly)
        ss_x = x25519(clamp(esk), pk_x)
        if ss_x == b"\x00" * 32:
            raise MKEMError("X25519 all-zero shared secret")
        kid = kid_of(rid, pk)
        entries.append({"kid": kid, "c2": c2})
        secrets[kid] = comb(K_pq, ss_x, hc1, c2, epk, hpk, ctx, rho)
    header = {"kem": KEM_ID, "rho_id": rid, "ctx": ctx, "c1": c1,
              "epk": epk, "to": entries}
    return header, secrets


def header_bytes(h):
    return cbor([h["kem"], h["rho_id"], h["ctx"], h["c1"], h["epk"],
                 [[e["kid"], e["c2"]] for e in h["to"]]])


# ---------------------------------------------------------------------------
# decapsulation: once per group, located by kid, never by position
# ---------------------------------------------------------------------------
def decap(key, header):
    if header["kem"] != KEM_ID or header["rho_id"] != key.rid:
        raise MKEMError("header not for this key")
    rho, A = RHOS.get(key.rid)
    c1, epk, ctx = header["c1"], header["epk"], header["ctx"]
    if len(c1) != C1_LEN or len(epk) != 32:
        raise MKEMError("bad header")
    mine = [e["c2"] for e in header["to"] if e["kid"] == key.kid]
    if not mine:
        raise MKEMError("no entry for kid")
    out = []
    for c2 in mine:                      # F13: try every same-kid entry
        if len(c2) != C2_LEN:
            continue
        u = [decompress_poly(byte_decode(c1[320 * i:320 * (i + 1)], DU), DU)
             for i in range(K)]
        v = decompress_poly(byte_decode(c2, DV), DV)
        w = poly_sub(v, intt(poly_dot(key.s_hat, [ntt(x) for x in u])))
        m1 = byte_encode(compress_poly(w, 1), 1)
        sigma_r, r_hat, e1 = _coins(m1, ctx)
        c1p = _c1(A, r_hat, e1)
        c2p = _c2(key.t_hat, key.hpk, sigma_r, r_hat,
                  decompress_poly(byte_decode(m1, 1), 1))
        ok = hmac.compare_digest(c1p, c1) & hmac.compare_digest(c2p, c2)
        K_pq = J_l("K", m1, H(c1), ctx) if ok else \
            J_l("reject", key.z, c1, c2, ctx)
        ss_x = x25519(key.sk_x, epk)
        out.append((comb(K_pq, ss_x, H(c1), c2, epk, key.hpk, ctx, rho), ok))
    return out


# ---------------------------------------------------------------------------
# per-object wrapping (single-use key, fixed nonce: F12)
# ---------------------------------------------------------------------------
def wrap(ss, grp_id, obj_ctx, obj_id, aad, dek):
    k = KDF(ss, "mkem/wrap", grp_id, obj_ctx, obj_id)
    return gcm_encrypt(k, b"\x00" * 12, dek, aad)


def unwrap(ss, grp_id, obj_ctx, obj_id, aad, blob):
    k = KDF(ss, "mkem/wrap", grp_id, obj_ctx, obj_id)
    return gcm_decrypt(k, b"\x00" * 12, blob, aad)


def wrap_object(header, secrets, obj_ctx, obj_id, aad, dek):
    """Per-object recipient list: [{kid, ct}], matched by kid, never by position."""
    gid = grp_id_of(header)
    return {"grp": gid,
            "w": [{"kid": e["kid"],
                   "ct": wrap(secrets[e["kid"]], gid, obj_ctx, obj_id, aad, dek)}
                  for e in header["to"]]}


def object_bytes(entry):
    return cbor([entry["grp"], [[w["kid"], w["ct"]] for w in entry["w"]]])


def grp_id_of(header):
    return Hs("mkem-grp", header_bytes(header))[:16]
