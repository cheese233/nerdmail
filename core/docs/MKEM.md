# mMLKEM768-X25519 — byte-level instantiation

`lib/nmcore/mkem.ml` implements NerdMail Crypto Core v3 §3.7. It is the only
enabled KEM (`kem_id = 0xFF01`, §3.1) and is built on the FIPS 203 ML-KEM-768
core in `lib/nmcore/mlkem.ml`. The construction is the generic multi-recipient
KEM of KKPP20 (*Scalable Ciphertext Compression Techniques for Post-Quantum
KEMs and their Applications*, ASIACRYPT 2020, ePrint 2020/1107) instantiated
with the Kyber-768 parameter row (k = 3, η1 = η2 = 2, du = 10, dv = 4), not the
level-I `mKyber` parameters of ACH+24. It is **not** standardised: there is no
FIPS validation, no IETF code point and no official test vector (L8). `0x647A`
(`HPKE MLKEM768-X25519`) stays reserved as the fallback (§3.1).

This document is the frozen byte-level contract: the mKEM reference, `nmkem.wasm`
and `nmcore.wasm` must produce identical bytes.

---

## 1. Parameters and sizes

| quantity | value |
|---|---|
| `kem_id` | `0xFF01` (65281) |
| public key | 1186 B = `0xFF01` ‖ `ByteEncode12(t̂)` (1152) ‖ `pk_x` (32) |
| secret key | 32-byte seed (persistence form); expanded handle in memory |
| `rho`, `RHO` | 32 B public parameter |
| `rho_id` | 8 B = `Hs("mkem-rho", RHO)[0..8)` |
| `kid` | 16 B = `Hs("kid", [0xFF01, rho_id, pk])[0..16)` |
| group header `c1` | 960 B = `ByteEncode10(Compress10(.))` |
| group header `epk` | 32 B X25519 public key |
| per-recipient `c2_i` | 128 B = `ByteEncode4(Compress4(.))` |
| shared secret `ss_i` | 32 B |
| `grp_id` | 16 B = `Hs("mkem-grp", CBOR(header))[0..16)` |
| `N_MAX` | 64 |

## 2. Functions

All hash/KDF instantiations are §3.2 / §3.7 and live in `Nmcore.Domain`:

```
G_m(l, x...)  = SHA3-512(CBOR(["nm/v3/mkem/" ^ l, x...]))           64 B
J_m(l, x...)  = SHAKE256(CBOR(["nm/v3/mkem/" ^ l, x...]), 32)       32 B
PRF(s, b)     = SHAKE256(s ‖ b, 64*eta)                             128 B
PRF_e2(s, h)  = SHAKE256(s ‖ 0xE2 ‖ h, 64*eta2)                     128 B
H(x)          = SHA3-256(x)                                         32 B
KDF(ikm, ...) = HKDF-SHA256, info = CBOR(["nm/v3/" ^ label, ...])   32 B
Hs(type,obj)  = SHA-256(CBOR(["nm/v3/h/" ^ type, obj]))             32 B
```

`l` is always a text string inside the CBOR array. `PRF` and `PRF_e2` are the
only two places that concatenate raw bytes before hashing; that is FIPS 203's
own definition (Algorithm 5 / §3.7's `PRF_e2`), and the seed is fixed-size, so
there is no variable-length ambiguity.

### 2.1 Public parameter

```
(RHO, rho_id) = (KDF(RS, "mkem/rho", gen), Hs("mkem-rho", RHO)[0..8))
```

`gen` is the Root generation (§3.7.1 [F5]): it changes only when the Root Seed
is regenerated. `mkem.ml` cannot look RHO up by itself — the ABI passes only
`rho_id` — so every entry point takes `~rho` explicitly and recomputes
`rho_id = Hs("mkem-rho", rho)[0..8)`, returning `Rho_mismatch` on a
disagreement. RHO is a public parameter indexed by `rho_id` in the §16.1
baseline; the caller resolves it.

### 2.2 Key derivation (`kem_from_seed`)

```
(σ, z, x) = KDF(seed, "mkem/kg", L = 96)      split 32/32/32
ŝ  = ( NTT(CBD_2(PRF(σ, 0))), NTT(CBD_2(PRF(σ, 1))), NTT(CBD_2(PRF(σ, 2))) )
ê  = ( NTT(CBD_2(PRF(σ, 3))), NTT(CBD_2(PRF(σ, 4))), NTT(CBD_2(PRF(σ, 5))) )
t̂  = Â ∘ ŝ + ê                               Â[i,j] = SampleNTT(RHO‖j‖i)
sk_x = clamp(x)                              RFC 7748 clamping
pk_x = X25519(sk_x, 9)
pk   = 0xFF01 ‖ ByteEncode12(t̂) ‖ pk_x       1186 bytes
kid  = Hs("kid", [0xFF01, rho_id, pk])[0..16)
```

The handle keeps `(RHO, rho_id, ŝ, t̂, z, sk_x, pk, H(pk), kid, seed)`. Only
`seed` (and `rho_id`) is persisted; §3.3 requires the seed to be treated exactly
like a decapsulation key.

`kem_generate ~rho ~rho_id ~random` is the same function with a fresh 32-byte
seed from the ABI's `random(n)`.

**ARCHA / ARCH keys are ordinary `kem_from_seed` keys.** The ARCH is a
Root-generation long-lived recipient (§5.1, §7.1); nothing about its mKEM key
differs from a device key except lifetime and the absence of a certificate
window. It uses the same 1186-byte public key format, the same `kid`
derivation and the same seed persistence.

### 2.3 Encapsulation (`encap`)

```
requires 1 ≤ N ≤ 64, pks pairwise distinct,
         each 1186 B, prefix 0xFF01, every t̂ coefficient < q
m      = random(32)
σ_r    = G_m("coins", m, ctx)[0..32)
r̂      = (NTT(CBD_2(PRF(σ_r,0))), NTT(CBD_2(PRF(σ_r,1))), NTT(CBD_2(PRF(σ_r,2))))
e1     = (CBD_2(PRF(σ_r,3)), CBD_2(PRF(σ_r,4)), CBD_2(PRF(σ_r,5)))
c1     = ByteEncode10(Compress10(INTT(Âᵀ ∘ r̂) + e1))                   960 B
esk    = random(32)                                 independent of m, σ_r
epk    = X25519(clamp(esk), 9)                                          32 B
K_pq   = J_m("K", m, H(c1), ctx)                                        32 B
for each pk_i:
  e2_i   = CBD_2(PRF_e2(σ_r, H(pk_i)))
  c2_i   = ByteEncode4(Compress4(INTT(t̂_iᵀ ∘ r̂) + e2_i + Decompress1(m)))
  ss_x_i = X25519(clamp(esk), pk_x_i)               all-zero ⇒ abort group
  ss_i   = Comb(K_pq, ss_x_i, c1, c2_i, epk, pk_i, ctx)
zeroize m, σ_r, r̂, esk
header = { kem: 0xFF01, rho_id, ctx, c1, epk, to: [{kid_i, c2_i}] }
```

`t̂_i` is `ByteDecode12(pk_i[2..1154))`. `e2_i` is keyed by the 32-byte
`H(pk_i)` = SHA3-256 of the **full 1186-byte** public key, not by an index
(§3.7.2 [F1]); this is what makes recipient reordering harmless.

The public-key group check is the extracted Coq predicate
`NmMkem.group_ok` (1 ≤ N ≤ 64, distinct, 1186 B, `0xFF01`, coefficients < q, in
that order); the error code is only a classification of a rejection, the accept
path always goes through the verified predicate.

### 2.4 Decapsulation (`decap`)

```
require header.kem = 0xFF01 ∧ header.rho_id = sk.rho_id      else explicit error
u   = Decompress10(ByteDecode10(c1))
w_j = Decompress4(ByteDecode4(c2_j)) − INTT(ŝᵀ ∘ NTT(u))
m'  = ByteEncode1(Compress1(w_j))                            per entry
σ_r' = G_m("coins", m', header.ctx)[0..32)
r̂'   = NTT(CBD_2(PRF(σ_r',0..2))),  e1' = CBD_2(PRF(σ_r',3..5))
c1'  = ByteEncode10(Compress10(INTT(Âᵀ ∘ r̂') + e1'))
c2'  = ByteEncode4(Compress4(INTT(t̂ᵀ ∘ r̂') + CBD_2(PRF_e2(σ_r', H(pk))) + Decompress1(m')))
ok   = CT-Eq(c1', c1) ∧ CT-Eq(c2', c2)
K_pq = ok ? J_m("K", m', H(c1), ctx) : J_m("reject", z, c1, c2, ctx)
yield Comb(K_pq, X25519(sk_x, epk), c1, c2, epk, sk.pk, ctx)
```

Every entry in `to` whose `kid` equals `sk.kid` is tried, in header order; a
forged entry with the same `kid` therefore yields an extra (rejection) secret
but cannot shadow the real one. A ciphertext mismatch is **implicit rejection**
(§3.7.2): a pseudorandom 32-byte value, never an error. Only a wrong `kem` id
or `rho_id` is an explicit error.

**Constant-time intent.** Both `K_pq` candidates are computed unconditionally
and selected with a byte mask derived from the byte-wise XOR accumulator of the
two ciphertext comparisons (`Mlkem.Internal.eq_mask`, `select_bytes`). There is
no branch or early exit on secret data. The loop over header entries and the
length checks are public. `X25519(sk_x, epk)` is the total ladder variant: a
low-order `epk` in decapsulation gives an all-zero `ss_x` and still yields the
specified `ss`, exactly as §3.7.2 reads (the all-zero rejection is an
encapsulation-side rule). Constant-time verification with dudect is P10
(§3.6); WASM/JIT execution does not give a timing guarantee.

### 2.5 Combiner and wrapping KDF

```
Comb(K_pq, ss_x, c1, c2, epk, pk, ctx) =
  KDF(ikm   = K_pq ‖ ss_x,
      label = "mkem/comb",
      info  = CBOR(["nm/v3/mkem/comb", H(c1), c2, epk, H(pk), ctx]),
      salt  = Hs("mkem-rho", RHO))                               32 B

wrap_i(obj) = KDF(ss_i, "mkem/wrap",
                  CBOR(["nm/v3/mkem/wrap", grp_id, ctx_obj, obj_id]))  32 B
```

Both secrets are HKDF input key material and every public value is in the info
array (§3.7.3 [F11], the X-Wing / concrete-hybrid-KEM structure). The raw
`K_pq ‖ ss_x` concatenation is the one the spec prescribes. The wrapping key is
one-shot per object, so the fixed `0^12` NMC3 nonce is safe; `grp_id` binds the
wrap to a concrete header, so a substituted header breaks every wrap.

## 3. Header CBOR — frozen

`kem` is an integer, everything else is a byte string except `ctx` (the caller's
CBOR value) and `to` (an array). The map is encoded with RFC 8949 §4.2.1
deterministic encoding by `Nmcbor.encode`; **`grp_id` is a hash of exactly these
bytes**, so the layout below is frozen. Changing it requires a new `kem_id`.

```
{
  "kem":    0xFF01,                                   ; uint 65281
  "rho_id": h'7e4e01bd7414ac5f',                      ; bstr 8
  "ctx":    <caller CBOR value>,                      ; e.g. ["nm/v3/mkem", id16, 0, slot]
  "c1":     h'...' (960 bytes),                       ; bstr 960
  "epk":    h'...' (32 bytes),                        ; bstr 32
  "to":     [                                         ; array of maps
    { "kid": h'...' (16 bytes), "c2": h'...' (128 bytes) },
    ...
  ]
}
```

Canonical key order is `c1`, `to`, `ctx`, `epk`, `kem`, `rho_id` (encoded-key
byte order). `header_of_cbor` is strict:

* the top-level value must be a map of exactly these six text keys (no extras,
  no duplicates — the decoder also rejects duplicate keys and non-canonical
  order);
* `rho_id` = 8 B, `c1` = 960 B, `epk` = 32 B, every `kid` = 16 B, every `c2` =
  128 B; each entry is a map with exactly `kid` and `c2`;
* at most 64 entries (an empty `to` decodes and `decap` returns `[]`; the
  encoder never produces one).

`ctx` is the caller's CBOR value. For inbound mail §7.1 fixes it to
`CBOR(["nm/v3/mkem", mail_id, group_idx, s_created])`; it is hashed into the
shared coins, so two groups of the same mail never share `r`.

## 4. Deviations from FIPS 203

Exactly the three §3.7 lists, plus one domain-separation addition:

1. **Shared matrix.** All public keys in a group share `Â` (one RHO), so one
   expansion and one shared `u` serve every recipient. KKPP20 Remark 6.1 argues
   this does not affect their analysis; NerdMail additionally scopes RHO per
   deployment and Root generation as hardening (not a security proof).
2. **Shared randomness.** All recipients share `r` and therefore `c1`; only
   `v` (hence `c2_i`) is randomised per recipient.
3. **FO coins not bound to one public key.** `σ_r` does not depend on a single
   recipient; the per-recipient noise uses `PRF_e2(σ_r, H(pk_i))` (KKPP20
   `r_i = G2(pk_i, M)`) instead.
4. **(NerdMail addition.)** `ctx` is an input to the shared coins
   `G_m("coins", m, ctx)`. It is domain separation only and is outside the
   paper's proof; §3.7 top says so.

Not deviated: K-PKE, compression, encoding, CBD, NTT and the FIPS 203
Encaps/Decaps transforms are used unchanged; the mKEM sets `r = σ_r` directly
rather than deriving it from `G(m ‖ H(ek))`. A consequence used by the test
suite (§3.7.6 V2a) is that, for the same `(rho, r, e1, e2)`, the mKEM `c1` and
`c2_i` are byte-for-byte the K-PKE ciphertext components.

## 5. Security layering (abbreviated, §3.7.5)

IND-CCA covers **non-recipients only**. `K_pq` is, by definition, the same for
every recipient, so anyone holding any challenge recipient's private key can
compute it; no IND-CCA mKEM theorem can change that (KKPP20 Remark 3.5 excludes
insider corruption; ACH+24 loses when a challenge-set recipient is corrupted).
The design therefore has two layers:

1. **Against non-recipients:** `K_pq`'s pseudorandomness follows from KKPP20's
   theorem; `ss_i` additionally mixes an independent X25519 secret, so either
   component suffices.
2. **Between recipients of a group:** separation is provided *entirely* by the
   combiner and reduces to CDH of `ss_x_i = X25519(esk, pk_x_i)` with an
   independent `esk`; it is not post-quantum. The group rules guarantee that
   all members of a group receive the same plaintext, so this leaks no extra
   content.

`N_MAX = 64` bounds the union DFR (`δ_N ≤ N·δ`, δ = 2^-165.0 per recipient,
≈ 2^-159.0 at N = 64) and the MLWER sample growth [F9]. `esk` must be drawn
independently of `m` [F4]: any recipient who learns `m` can recompute `σ_r`,
`r̂` and every other `c2_j`; only the independent `esk` separates them.
Adaptive corruption [F14] and amKyber for the long-lived ARCH key remain open
questions (Q13). Side-channel: the CT-Eq and the rejection selection are
constant-time by construction; `nmkem.wasm`/`nmcore.wasm` still need dudect.

## 6. Provenance of the vectors

| vector | file | source / licence |
|---|---|---|
| ML-KEM-768 keygen/encap/decaps KAT (5 of 100) | `test/vectors/mlkem/pqc-kat_MLKEM_768-count0-4.rsp` | post-quantum-cryptography/KAT, CC0 / public domain |
| ML-KEM-768 complete intermediate trace | `test/vectors/mlkem/cctv-ML-KEM-768-intermediate.txt` | C2SP CCTV, CC0 1.0 |
| ML-KEM-768 unlucky SampleNTT | `test/vectors/mlkem/cctv-ML-KEM-768-unlucky.txt` | C2SP CCTV, CC0 1.0 |
| ML-KEM-768 strcmp ciphertext | `test/vectors/mlkem/cctv-ML-KEM-768-strcmp.txt` | C2SP CCTV, CC0 1.0 |
| ML-KEM-768 modulus-check subset (15 of 780) | `test/vectors/mlkem/cctv-ML-KEM-768-modulus-subset.txt` | C2SP CCTV, CC0 1.0 |
| FIPS 203 NTT zeta tables | `lib/nmcore/mlkem.ml` (Appendix A) | FIPS 203, public domain |

`test/vectors/README.md` §11 records the URLs, the upstream SHA-256 values and
the subset rules.

**The CCTV trace is initial-public-draft material.** Its K-PKE.KeyGen expands
`G(d)`, while the final FIPS 203 (Appendix C.2) added the module-rank byte and
specifies `G(d ‖ k)`. The trace is therefore used for the components it pins
given `(rho, sigma)` — SampleNTT and the `A[i,j] = SampleNTT(rho‖j‖i)` order,
CBD, NTT, K-PKE from explicit seeds, `u`, `v`, `c1`, `c2`, and the
Encaps/Decaps path with the supplied `ek`/`dk` — and the **final** key
generation is pinned by the pq-cryptography vectors. The same convention gap
appears in the published pq-crystals accumulated digest: running the 10 000-vector
procedure with the ipd keygen reproduces `f7db260e…548d3` byte for byte, and with
the final keygen it produces a different (self-generated) digest. That isolates
the entire difference between this implementation and the pq-crystals reference
to the single `G(d ‖ k)` byte. Re-run with `MLKEM_ACCUM_N=10000` and
`MLKEM_ACCUM_IPD=1`.

**No official mKEM vectors exist.** §3.7.6's reference `kat_rev.json` is part of
the specification's private reference material and is derived from the same
lattice core, so it is not an independent oracle. Instead we freeze our own
full vector (below) and cross-check the lattice path against FIPS 203 KATs and
the K-PKE component.

## 7. The frozen self-KAT

`test/vectors/mkem_self_kat.txt` (14.5 KB) is generated by this implementation
and is the byte-for-byte contract for `nmkem.wasm`. It fixes:

```
root_seed, gen, rho, rho_id, ctx (deterministic CBOR hex)
seed_i, pk_i, kid_i            for 3 recipients
m, esk                          the injected randoms
c1, c1_sha3, epk
k_pq
c2_i, ss_i                     for each recipient
grp_id
header                          the full deterministic-CBOR header
```

Reproduction procedure:

1. `(rho, rho_id) = derive_rho ~root_seed ~gen`.
2. `(sk_i, pk_i) = kem_from_seed ~rho ~seed:seed_i ~rho_id` for i = 0, 1, 2.
3. `(header, ss) = Internal.encap_derand ~rho ~rho_id ~pks:[pk0;pk1;pk2]
   ~ctx ~m ~esk`.
4. `decap ~sk:sk_i ~header` must return `ss_i`; `wrap_key` derived from both
   sides must agree.
5. Re-render the file and compare with the committed bytes; any change fails
   `test/unit/test_mkem.ml`.

To regenerate after an intentional specification change, run the test with
`MKEM_SELF_KAT_OUT=<path>`; the file header says it is self-generated. The test
also re-runs the whole path and checks the header bytes are stable.

## 8. Measured cost

`nerdmail/core-dev:latest`, native x86-64, `Sys.time`, one warm-up pass
(`MKEM_TIMINGS=1`):

| operation | time |
|---|---|
| `kem_from_seed` (1 X25519 + one lattice keygen) | 6.62 ms |
| `encap` N = 1 (2 X25519 + lattice) | 16.2 ms |
| `encap` N = 64 | 604 ms |
| `decap` (one matching entry) | 7.16 ms |

X25519 at ~5.7 ms/scalarmult (P4) dominates: N = 64 encapsulation is 65
scalar multiplications plus one shared lattice pass. The §19 Workers CPU budget
is still an open item; a 64-recipient group is ~0.6 s of CPU per inbound mail,
which is why §7.1 notes typical deployments have one group.

## 9. Open items / deferrals

* dudect for the constant-time claims (§3.6, P10).
* amKyber-style upgrade for the long-lived ARCH key (Q13).
* HKP+21 Appendix G evaluation of the MLWER sample growth at N = 64 with dv = 4.
* `nmkem.wasm` / browser-engine differential testing (P10).
* The ABI handle table must cache `Â` by `rho_id`; `mkem.ml` re-expands it per
  call, and `decap` expands it once per header (not once per entry).
* `ctx` is a caller-provided CBOR value; `nmproto` owns the §7.1 construction
  and the "same `obj_id` at most once per group" assertion.