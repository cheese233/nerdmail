"""
Exact decryption-failure-rate (DFR) calculator for K-PKE-style schemes,
used to choose the per-recipient compression of mMLKEM768-X25519 (CRYPTO-CORE
section 3.7, review finding F8 / F10).

Method (the standard Kyber failure analysis, Bos et al. / Kyber spec script):
the decoding error of one message coefficient is

    err = e^T r  -  s^T (e1 + c_u)  +  e2  +  c_v

with s, e, r ~ CBD_eta1, e1, e2 ~ CBD_eta2, c_u / c_v the rounding errors of
Compress_du / Compress_dv on a uniform residue.  Each inner product is a sum of
k*n independent coefficient products (the usual independence heuristic).
All laws are kept as exact float64 probability vectors; convolution is direct
summation of non-negative terms (np.convolve), so tail values far below 2^-160
keep full relative precision (no FFT cancellation).

Failure of one coefficient is evaluated with the exact FIPS 203 decode rule
for both message bits.  Per-recipient DFR uses the union bound over the kappa
transmitted coefficients; the N-recipient bound is delta_N <= N * delta
(KKPP20 Definition 3.9 is a union over recipients).

Self-check: for (k=3, eta=2, du=10, dv=4, kappa=256) this must reproduce the
published ML-KEM-768 value 2^-164.8 (FIPS 203 Table 1 / Kyber spec).
"""

import math
import sys

import numpy as np

Q = 3329
N = 256


class Law:
    """Integer-valued distribution: probs[i] = P(X = i + lo)."""

    def __init__(self, lo, probs):
        self.lo = lo
        self.p = np.asarray(probs, dtype=np.float64)

    @staticmethod
    def from_dict(d):
        lo, hi = min(d), max(d)
        p = np.zeros(hi - lo + 1)
        for k, v in d.items():
            p[k - lo] += v
        return Law(lo, p)

    def items(self):
        for i, v in enumerate(self.p):
            if v:
                yield i + self.lo, v

    def conv(self, other):
        return Law(self.lo + other.lo, np.convolve(self.p, other.p))

    def trim(self, eps=2.0 ** -400):
        nz = np.nonzero(self.p > eps)[0]
        if len(nz) == 0:
            return self
        a, b = nz[0], nz[-1]
        return Law(self.lo + a, self.p[a:b + 1])


def cbd_law(eta):
    d = {}
    for k in range(-eta, eta + 1):
        d[k] = math.comb(2 * eta, eta + k) / 4 ** eta
    return Law.from_dict(d)


def compress(x, d):
    return (((x << d) + Q // 2) // Q) & ((1 << d) - 1)


def decompress(y, d):
    return (Q * y + (1 << (d - 1))) >> d


def centered(x):
    x %= Q
    return x - Q if x > Q // 2 else x


def rounding_law(d):
    """Law of Decompress_d(Compress_d(x)) - x for x uniform in Z_q."""
    out = {}
    for x in range(Q):
        e = centered(decompress(compress(x, d), d) - x)
        out[e] = out.get(e, 0.0) + 1.0 / Q
    return Law.from_dict(out)


def product_law(a, b):
    out = {}
    for x, px in a.items():
        for y, py in b.items():
            out[x * y] = out.get(x * y, 0.0) + px * py
    return Law.from_dict(out)


def neg(law):
    return Law(-(law.lo + len(law.p) - 1), law.p[::-1].copy())


def iter_conv(law, n):
    result = Law(0, [1.0])
    base = law
    while n:
        if n & 1:
            result = result.conv(base).trim()
        n >>= 1
        if n:
            base = base.conv(base).trim()
    return result


def coefficient_error_law(k, eta1, eta2, du, dv):
    s = cbd_law(eta1)            # secret s, key error e, encryption r
    e1 = cbd_law(eta2)
    e2 = cbd_law(eta2)
    cu = rounding_law(du)
    cv = rounding_law(dv)
    er = product_law(s, s)                         # e_j * r_j
    s_e1cu = product_law(s, e1.conv(cu))           # s_j * (e1_j + c_u_j)
    total = iter_conv(er, k * N).conv(neg(iter_conv(s_e1cu, k * N)))
    return total.conv(e2).conv(cv).trim()


def coefficient_failure(err):
    """Exact per-coefficient failure probability, worst case over message bit."""
    worst = 0.0
    for bit in (0, 1):
        mval = decompress(bit, 1)
        fail = 0.0
        for x, px in err.items():
            if compress((mval + x) % Q, 1) != bit:
                fail += px
        worst = max(worst, fail)
    return worst


def log2(x):
    return math.log2(x) if x > 0 else float("-inf")


def analyse(k, eta1, eta2, du, dv, kappa):
    err = coefficient_error_law(k, eta1, eta2, du, dv)
    p = coefficient_failure(err)
    delta = kappa * p
    c1 = k * N * du // 8
    c2 = kappa * dv // 8
    return {"du": du, "dv": dv, "kappa": kappa, "p_coef": p,
            "delta": delta, "c1": c1, "c2": c2}


CANDIDATES = [
    # (du, dv, kappa)
    (10, 4, 256),   # ML-KEM-768 itself / reviewed 0xFF01 draft
    (10, 4, 192),
    (11, 4, 192),
    (10, 3, 192),
    (11, 3, 192),   # 2024 mKyber recipe (dv 4->3, du 10->11, coefficient dropping)
    (11, 3, 256),
]


def main():
    rows = []
    for du, dv, kappa in CANDIDATES:
        r = analyse(3, 2, 2, du, dv, kappa)
        rows.append(r)
        print("du=%2d dv=%d kappa=%3d | c1=%4d B c2=%3d B | p_coef=2^%.1f "
              "delta=2^%.1f | delta_64=2^%.1f"
              % (du, dv, kappa, r["c1"], r["c2"], log2(r["p_coef"]),
                 log2(r["delta"]), log2(64 * r["delta"])))
        sys.stdout.flush()
    base = rows[0]
    ok = abs(log2(base["delta"]) - (-164.8)) < 0.6
    print("self-check vs published ML-KEM-768 DFR 2^-164.8: %s (got 2^%.2f)"
          % ("PASS" if ok else "FAIL", log2(base["delta"])))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
