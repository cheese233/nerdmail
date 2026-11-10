"""
Independent pure-Python implementation of ML-KEM-768 (FIPS 203) + K-PKE.

Written from the FIPS 203 algorithm definitions (Algorithms 1-16) and the
standard Kyber/ML-KEM description.  No third-party KEM code is used; the only
dependencies are hashlib (SHA3-256, SHA3-512, SHAKE128, SHAKE256) and the
standard library.

Design notes
------------
* q = 3329, n = 256, k = 3, eta1 = eta2 = 2, du = 10, dv = 4.
* zetas[i] = 17^BitRev7(i) mod 3329, i = 0..127.
* NTT / INTT / BaseCaseMultiply follow FIPS 203 Algorithms 9, 10, 12.
* A_hat[i][j] = SampleNTT(XOF(rho, j, i)) = SampleNTT(rho || j || i)
  (FIPS 203 Algorithm 13 uses the (j, i) byte order; this is the final
  FIPS 203 convention, which is byte-swapped relative to Kyber round 3).
* ByteEncode_d / ByteDecode_d, Compress_d / Decompress_d, CBD_eta follow
  Algorithms 5, 6, 4, 7.
* PRF(s, b) = SHAKE256(s || b, 64*eta); XOF(rho, i, j) = SHAKE128(rho||i||j);
  G = SHA3-512; H = SHA3-256; J = SHAKE256(., 32).

The module also exposes an instrumented counter dictionary `C` so the cost
claims in docs/CRYPTO-CORE.md 3.7.4 can be measured rather than assumed.
"""

import hashlib
from collections import Counter

Q = 3329
N = 256
K = 3
ETA1 = 2
ETA2 = 2
DU = 10
DV = 4

# ----------------------------------------------------------------------------
# instrumentation
# ----------------------------------------------------------------------------
C = Counter()
C_DESCRIPTION = {
    "ntt":          "forward NTT of one polynomial",
    "intt":         "inverse NTT of one polynomial",
    "poly_mul":     "one NTT-domain polynomial multiplication (128 basemuls)",
    "basemul":      "one BaseCaseMultiply (2-coefficient butterfly product)",
    "xof_expand":   "one SampleNTT / XOF expansion producing a full polynomial",
    "prf":          "one PRF expansion (SHAKE256 -> CBD input bytes)",
    "cbd":          "one CBD_eta sampling of one polynomial",
    "scalarmult":   "one X25519 scalar multiplication (incl. keygen)",
}


def reset_counters():
    C.clear()


def counters():
    return dict(C)


# ----------------------------------------------------------------------------
# bit reversal / zetas
# ----------------------------------------------------------------------------
def bitrev7(i):
    r = 0
    for b in range(7):
        if (i >> b) & 1:
            r |= 1 << (6 - b)
    return r


ZETAS = [pow(17, bitrev7(i), Q) for i in range(128)]

# External sanity anchors:
#  * zetas[0] = 17^0 = 1, zetas[1] = 17^bitrev7(1) = 17^64, ...
#  * 3329 = 13*256 + 1, so 17 is a primitive 256-th root of unity:
#    17^128 == -1 (mod q).  This pins the *order* of 17; the ordering of the
#    table is pinned independently by the T0b ring-homomorphism test.
assert ZETAS[:5] == [1, 1729, 2580, 3289, 2642], ZETAS[:5]
assert pow(17, 128, Q) == Q - 1
assert ZETAS[1] * ZETAS[1] % Q == Q - 1          # 17^64 is a primitive 4th root
assert ZETAS[127] == 2154                        # = -17^-1 mod q


# ----------------------------------------------------------------------------
# NTT (FIPS 203 Algorithm 9) / INTT (Algorithm 10)
# ----------------------------------------------------------------------------
def ntt(f):
    C["ntt"] += 1
    f = list(f)
    z = ZETAS
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = z[i]
            i += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % Q
                fj = f[j]
                f[j + length] = (fj - t) % Q
                f[j] = (fj + t) % Q
        length >>= 1
    return f


def intt(f):
    C["intt"] += 1
    f = list(f)
    z = ZETAS
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = z[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = zeta * (f[j + length] - t) % Q
        length <<= 1
    return [x * 3303 % Q for x in f]          # 3303 == 128^-1 mod 3329


# ----------------------------------------------------------------------------
# BaseCaseMultiply (Algorithm 12) and the polynomial-level multiply
# ----------------------------------------------------------------------------
def basemul(a0, a1, b0, b1, gamma):
    C["basemul"] += 1
    return ((a0 * b0 + a1 * b1 * gamma) % Q,
            (a0 * b1 + a1 * b0) % Q)


def poly_basemul(a, b):
    """Multiply two NTT-domain polynomials (128 BaseCaseMultiply calls)."""
    C["poly_mul"] += 1
    C["basemul"] += 128
    r = [0] * N
    z = ZETAS
    for i in range(64):
        gamma = z[64 + i]
        j = 4 * i
        a0, a1, a2, a3 = a[j], a[j + 1], a[j + 2], a[j + 3]
        b0, b1, b2, b3 = b[j], b[j + 1], b[j + 2], b[j + 3]
        r[j] = (a0 * b0 + a1 * b1 * gamma) % Q
        r[j + 1] = (a0 * b1 + a1 * b0) % Q
        ng = Q - gamma
        r[j + 2] = (a2 * b2 + a3 * b3 * ng) % Q
        r[j + 3] = (a2 * b3 + a3 * b2) % Q
    return r


def poly_add(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def poly_sub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


def poly_dot(avec, bvec):
    """sum_i a[i] * b[i] in the NTT domain -> (accumulated poly, #intt done)."""
    acc = [0] * N
    for a, b in zip(avec, bvec):
        p = poly_basemul(a, b)
        acc = [(x + y) % Q for x, y in zip(acc, p)]
    return acc


# ----------------------------------------------------------------------------
# encoding / compression (Algorithms 4, 5, 6, 7)
# ----------------------------------------------------------------------------
def byte_encode(f, d):
    acc = 0
    bits = 0
    out = bytearray()
    mask = (1 << d) - 1
    for c in f:
        acc |= (c & mask) << bits
        bits += d
        while bits >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            bits -= 8
    if bits:
        out.append(acc & 0xFF)
    return bytes(out)


def byte_decode(b, d):
    acc = 0
    bits = 0
    idx = 0
    mask = (1 << d) - 1
    out = [0] * N
    for i in range(N):
        while bits < d:
            acc |= b[idx] << bits
            idx += 1
            bits += 8
        out[i] = acc & mask
        acc >>= d
        bits -= d
    return out


def compress(x, d):
    return (((x << d) + Q // 2) // Q) & ((1 << d) - 1)


def decompress(y, d):
    return (Q * y + (1 << (d - 1))) >> d


def compress_poly(f, d):
    return [compress(x, d) for x in f]


def decompress_poly(f, d):
    return [decompress(y, d) for y in f]


# ----------------------------------------------------------------------------
# hashing primitives
# ----------------------------------------------------------------------------
def H(b):
    return hashlib.sha3_256(b).digest()


def G(b):
    return hashlib.sha3_512(b).digest()


def J(b):
    return hashlib.shake_256(b).digest(32)


def prf(s, b, outlen):
    C["prf"] += 1
    return hashlib.shake_256(s + b).digest(outlen)


def xof_bytes(seed, i, j):
    return seed + bytes([i, j])


# ----------------------------------------------------------------------------
# CBD_eta (Algorithm 8) -- bit-level definition, unambiguous
# ----------------------------------------------------------------------------
def cbd(b, eta):
    C["cbd"] += 1
    need = 64 * eta
    assert len(b) >= need, (len(b), need)
    f = [0] * N
    for i in range(N):
        a = 0
        bb = 0
        base = 2 * i * eta
        for j in range(eta):
            k = base + j
            a += (b[k >> 3] >> (k & 7)) & 1
        for j in range(eta):
            k = base + eta + j
            bb += (b[k >> 3] >> (k & 7)) & 1
        f[i] = (a - bb) % Q
    return f


def sample_cbd(seed, nonce, eta):
    return cbd(prf(seed, bytes([nonce]), 64 * eta), eta)


# ----------------------------------------------------------------------------
# SampleNTT (Algorithm 7) -- rejection sampling, SHAKE128
# ----------------------------------------------------------------------------
def sample_ntt(seed34):
    """SampleNTT: rejection-sample 256 coefficients from SHAKE128.

    hashlib's SHAKE objects expose only digest(n) (no incremental read), so we
    grow the requested prefix on demand and keep a local buffer.
    """
    C["xof_expand"] += 1
    have = 0
    buf = b""
    pos = 0
    out = []
    while len(out) < N:
        if pos + 3 > len(buf):
            have += 168
            buf = hashlib.shake_128(seed34).digest(have)
            # keep pos: the prefix is unchanged because SHAKE128 output is a
            # deterministic prefix-stable stream.
        b0 = buf[pos]
        b1 = buf[pos + 1]
        b2 = buf[pos + 2]
        pos += 3
        d1 = b0 + 256 * (b1 & 15)
        d2 = (b1 >> 4) + 16 * b2
        if d1 < Q:
            out.append(d1)
        if len(out) < N and d2 < Q:
            out.append(d2)
    return out[:N]


def gen_matrix(rho):
    """A_hat[i][j] = SampleNTT(rho || j || i)  (FIPS 203 index order)."""
    return [[sample_ntt(xof_bytes(rho, j, i)) for j in range(K)]
            for i in range(K)]


# ----------------------------------------------------------------------------
# K-PKE (FIPS 203 Algorithms 13, 14, 15)
# ----------------------------------------------------------------------------
def k_pke_keygen(d):
    g = G(d + bytes([K]))
    rho, sigma = g[:32], g[32:]
    return k_pke_keygen_from(rho, sigma)


def k_pke_keygen_from(rho, sigma):
    """KeyGen with explicit rho/sigma (used for the V2 cross-drive)."""
    a_hat = gen_matrix(rho)
    s = [sample_cbd(sigma, i, ETA1) for i in range(K)]
    e = [sample_cbd(sigma, K + i, ETA1) for i in range(K)]
    s_hat = [ntt(x) for x in s]
    e_hat = [ntt(x) for x in e]
    t_hat = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            p = poly_basemul(a_hat[i][j], s_hat[j])
            acc = [(x + y) % Q for x, y in zip(acc, p)]
        t_hat.append([(x + y) % Q for x, y in zip(acc, e_hat[i])])
    ek = byte_encode([c for poly in t_hat for c in poly], 12) + rho
    dk = byte_encode([c for poly in s_hat for c in poly], 12)
    return ek, dk, t_hat, s_hat, a_hat


def k_pke_encrypt(ek, m, r):
    rho = ek[-32:]
    t_hat = [byte_decode(ek[384 * i:384 * (i + 1)], 12) for i in range(K)]
    return k_pke_encrypt_from(t_hat, rho, r, m)


def k_pke_encrypt_from(t_hat, rho, r, m,
                       e1_override=None, e2_override=None,
                       a_hat_override=None):
    """
    Encrypt with explicit (rho, r, m) and optional explicit e1/e2.

    e1/e2 overrides exist so that the mKEM variant in mkem_spec.py can be
    driven with the *same* coins as a plain ML-KEM-768 encapsulation, which is
    what the "N = 1 byte-exact" claim in 3.7.6 asks for.
    """
    a_hat = a_hat_override if a_hat_override is not None else gen_matrix(rho)
    rvec = [sample_cbd(r, i, ETA1) for i in range(K)]
    if e1_override is None:
        e1 = [sample_cbd(r, K + i, ETA2) for i in range(K)]
    else:
        e1 = e1_override
    if e2_override is None:
        e2 = sample_cbd(r, 2 * K, ETA2)
    else:
        e2 = e2_override

    r_hat = [ntt(x) for x in rvec]

    # u = INTT(A_hat^T o r_hat) + e1
    u = []
    for j in range(K):
        col = [a_hat[i][j] for i in range(K)]
        acc = poly_dot(col, r_hat)
        u.append(poly_add(intt(acc), e1[j]))

    # v = INTT(t_hat^T o r_hat) + e2 + Decompress_1(m)
    acc = poly_dot(t_hat, r_hat)
    m_poly = decompress_poly(byte_decode(m, 1), 1)
    v = poly_add(poly_add(intt(acc), e2), m_poly)

    c1 = byte_encode([c for poly in (compress_poly(x, DU) for x in u)
                      for c in poly], DU)
    c2 = byte_encode(compress_poly(v, DV), DV)
    return c1, c2, r_hat, u, v


def k_pke_decrypt(dk, c1, c2):
    s_hat = [byte_decode(dk[384 * i:384 * (i + 1)], 12) for i in range(K)]
    u = [decompress_poly(byte_decode(c1[320 * i:320 * (i + 1)], DU), DU)
         for i in range(K)]
    v = decompress_poly(byte_decode(c2, DV), DV)
    u_hat = [ntt(x) for x in u]
    acc = poly_dot(s_hat, u_hat)
    w = poly_sub(v, intt(acc))
    return byte_encode(compress_poly(w, 1), 1), w


# ----------------------------------------------------------------------------
# ML-KEM-768 (FIPS 203 Algorithms 16, 17, 18)
# ----------------------------------------------------------------------------
EK_LEN = 384 * K + 32          # 1184
DK_LEN = 384 * K + EK_LEN + 64 # 2400
CT_LEN = 320 * K + 128         # 1088


def mlkem_keygen(d, z):
    ek, dk_pke, t_hat, s_hat, a_hat = k_pke_keygen(d)
    dk = dk_pke + ek + H(ek) + z
    return ek, dk


def mlkem_encaps(ek, m):
    kr = G(m + H(ek))
    key, r = kr[:32], kr[32:]
    c1, c2, _, _, _ = k_pke_encrypt(ek, m, r)
    return key, c1 + c2


def mlkem_decaps(dk, ct):
    dk_pke = dk[:384 * K]
    ek = dk[384 * K:384 * K + EK_LEN]
    h = dk[384 * K + EK_LEN:384 * K + EK_LEN + 32]
    z = dk[384 * K + EK_LEN + 32:]
    c1, c2 = ct[:320 * K], ct[320 * K:]
    m_prime, _ = k_pke_decrypt(dk_pke, c1, c2)
    kr = G(m_prime + h)
    key, r = kr[:32], kr[32:]
    c1p, c2p, _, _, _ = k_pke_encrypt(ek, m_prime, r)
    if c1p == c1 and c2p == c2:
        return key
    return J(z + ct)


# ----------------------------------------------------------------------------
# helpers used by the test matrix
# ----------------------------------------------------------------------------
def poly_centered(f):
    return [x if x <= Q // 2 else x - Q for x in f]


def negacyclic_convolution(a, b):
    """Schoolbook product in Z_q[x]/(x^256 + 1).  Only for T0b."""
    out = [0] * N
    for i, ai in enumerate(a):
        if ai == 0:
            continue
        for j, bj in enumerate(b):
            if bj == 0:
                continue
            idx = i + j
            if idx < N:
                out[idx] = (out[idx] + ai * bj) % Q
            else:
                out[idx - N] = (out[idx - N] - ai * bj) % Q
    return out
