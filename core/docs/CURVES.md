# Curves — X25519, Ed25519 and the GF(2^255-19) field

This note records how `lib/nmcore/field25519.ml`, `x25519.ml`,
`scalar25519.ml` and `ed25519.ml` implement the classical half of the
NerdMail protocol, and what has to be trusted when they run as
`nmcore.wasm`.

Specification links (see [`../../docs/CRYPTO-CORE.md`](../../docs/CRYPTO-CORE.md)):

- §3.1 — X25519 is the classical half of `mMLKEM768-X25519`; every public-key
  primitive is elliptic-curve primary, and the Worker contains no RSA.
  Ed25519 is the **only internal signature algorithm** (certificates, log,
  objects, ingest, requests); DKIM is the separate WebCrypto-side path (§12).
- §3.2 — `SIG(sk, type, obj) = Ed25519.Sign(sk, CBOR(["nm/v3/sig/" ‖ type,
  obj]))`; the signature input is the CBOR domain-separation array, assembled
  by `Nmcore.Domain.sig_input` (P3), not by string concatenation here.
- §3.3 — `ed_verify` is RFC 8032 **without cofactor**, with the extra rules
  `S < L`, canonical and non-small-order `A` and `R`, and no exception
  channel.  This is the shape of `Ed25519.verify`.
- §6 — certificate hashes/bodies and `SIG(signer(parent), "cert", cert)` are
  Ed25519 signatures over the §3.2 domain-separated CBOR input.
- §9 — ingest certificates and checkpoint signatures use the same Ed25519
  operation; the evidence record's trailer is signed by the ingest key.
- §12 — DKIM is a different path: the client owns the DKIM key and signs MIME
  headers, and the Worker never performs DKIM (no RSA in the Worker).
- §3.7.1 — `sk_x = clamp(x)`, `pk_x = X25519(sk_x, 9)`; the public key is the
  last 32 bytes of the 1186-byte `0xFF01`-prefixed KEM public key.
- §3.7.2 — encapsulation computes `ss_x_i = X25519(clamp(esk), pk_x_i)` for
  every recipient and **aborts the whole encapsulation if any output is
  all-zero**; `epk = X25519(clamp(esk), 9)` is the shared ephemeral public key.
- §3.6 — WASM and JIT engines give no constant-time guarantee; the Worker and
  `nmkem.wasm` are to be measured with dudect.

## Representation

Route (b) of the phase brief: **16 limbs of 16 bits**, each limb an
`Int64.t`, with

```
value(a) = sum(i = 0..15) a.(i) * 2^(16*i)
```

The invariant after every public operation is `0 <= a.(i) < 2^16` and
`0 <= value(a) < 2^256` — a *lazy* representation, not necessarily reduced
below p. Reduction uses `2^256 = 38 (mod p)`: the carry above bit 256 is
folded back with **38**, not the 19 that belongs to a 255-bit split. Two fold
rounds suffice for every operation (`normalize_limbs`): after the first fold
the carry is at most 1, and the second leaves 0. Schoolbook multiplication
accumulates 16 products per column (< 2^36), digitises the 32-limb product,
then forms `low_i + 38 * high_i` (< 2^22), which the same normaliser reduces.
Squaring collects cross terms once and doubles them, halving the multiply
count.

`to_bytes` is canonical and total for every representation reachable through
the API: it subtracts p twice with a borrow mask, so the result is in
`[0, p)` and is serialised as 32 little-endian bytes with the top bit clear.
`of_bytes` reads 32 little-endian bytes and masks bit 255, as RFC 7748 §5
requires; non-canonical inputs (p through 2^255−1) are not rejected — the
arithmetic reduces them. `invert` is `x^(p-2)` evaluated with the standard
255-bit addition chain (254 squarings, six multiplications), not a
bit-dependent exponentiation.

### Why it survives wasm32

Under `wasm_of_ocaml`, OCaml integers are 31-bit. Nothing in the field layer
assumes 63-bit arithmetic:

- limbs are 16 bits, so a lane product is < 2^32 and a column sum < 2^36 —
  both held in `Int64`, which is exact on wasm32;
- the only conversions back to `int` are `Int64.to_int` of a 16-bit limb and
  `Int64.of_int` of a byte or of the public `mul_small` multiplier (< 2^30);
- there is no `Bigarray`, no `Bytes`-as-integer aliasing, no C stub, no
  `Unix`, no `Int64.to_int` of a wide intermediate.

The same source therefore compiles natively and for WASI. `lib/nmcore/dune`
lists both modules; the library declares no dependency beyond `nmcbor`.

## The ladder and its constant-time argument

`scalarmult` is the RFC 7748 §5 procedure verbatim:

```
x_2 = 1 ; z_2 = 0 ; x_3 = u ; z_3 = 1 ; swap = 0
for t = 254 downto 0:
    k_t   = bit t of the clamped scalar
    swap ^= k_t
    (x_2, x_3) = cswap(swap, x_2, x_3)
    (z_2, z_3) = cswap(swap, z_2, z_3)
    swap = k_t
    ... one Montgomery step (A, AA, B, BB, E, C, D, DA, CB) ...
cswap(swap, x_2, x_3) ; cswap(swap, z_2, z_3)   (* after the loop *)
return x_2 * z_2^(p-2)
```

Why the *value* of the scalar does not influence control flow or addressing:

1. **Fixed trip count.** A clamped scalar always has bit 254 set, bit 255
   clear and the low three bits clear, so the loop is exactly 255 iterations
   for every key. `clamp` is applied inside `scalarmult`/`public` too, not
   left to the caller.
2. **Masked swap.** The bit reaches the arithmetic only as the argument of
   `Field25519.cswap`, which computes `mask = 0 - bool` and then per limb
   `d = mask & (x xor y); x ^= d; y ^= d`. There is no branch and no
   memory index derived from the bit; the same XOR/AND sequence runs for
   `swap = 0` and `swap = 1`.
3. **Uniform field operations.** `add`, `sub`, `mul`, `sq`, `mul_small` and
   `to_bytes` have fixed loops. `sub` adds `p` (through a borrow-masked
   conditional subtraction) instead of branching on sign; `cond_sub_p`
   selects the difference or the original with a borrow mask; `is_zero`
   ORs all 16 canonical limbs and compares only at the end.
4. **No secret-dependent tables.** There is no precomputed table, no window
   or exponent digit selected by a secret bit: the ladder uses the
   constant-a24 formulas only. `pow`, which does branch on exponent bits, is
   documented as taking a **public** exponent and is never used with a secret
   exponent; `invert` uses the fixed chain instead.
5. **All-zero rejection is constant-time.** `shared` ORs the 32 output bytes
   and compares the accumulator once, following RFC 7748 §6.1; it returns
   `Error \`Low_order` without leaking where a non-zero byte was.

The comparison `swap = 1` produces a boolean; only the mask derivation
(`Bool.to_int` followed by `0 - n`) consumes it, and the swap loop itself is
branch-free.

## Trusted arithmetic base

The field arithmetic is **not** proved in Coq. The trusted base is:

- the OCaml `Int64` operations (`add`, `sub`, `mul`, `logand`, `logor`,
  `logxor`, `shift_right`), whose native and wasm semantics are fixed;
- the reduction identity `2^256 = 38 (mod 2^255 - 19)` and the p-2 addition
  chain, reviewed by hand;
- the RFC 7748 vectors in `test/unit/test_x25519.ml`, copied from
  <https://www.rfc-editor.org/rfc/rfc7748.txt> (fetched 2026-11-15):
  §5.2 vector 1 and 2, the iterated ladder after 1 and 1,000 iterations,
  and §6.1 Alice/Bob public keys plus the shared secret. The 1,000,000
  iteration answer
  `7c3911e0ab2586fd864497297e575e6f3bc601c0883c30df5f4dd2d24f665424`
  is recorded in the test comment but not run in the gate.

Additional tests cover clamping (low three bits, bit 255, bit 254,
idempotence), DH commutativity on 64 fixed-seed pairs, `shared` versus
`scalarmult` on canonical inputs, top-bit masking, non-canonical `p+2`
reducing to `u = 2`, all-zero and `u = 1` rejection, and wrong-length
scalars/peers. The field layer is exercised against `sq = mul`, `-1`
encoding, `p = 0`, `x * x^-1 = 1`, `mul_small`, `pow` and `cswap` in both
directions.

This is the same trust story as the AES/GCM layer: the *rules* that can be
stated algebraically are in Coq (`nmverified`), while the byte-level field
arithmetic is trusted code validated by public vectors.

## Known gap: no dudect measurement yet

Spec §3.6 requires statistical constant-time testing of the Worker and
`nmkem.wasm`; that harness does not exist yet. The argument above is a
source-level argument (fixed loops, masked selects, no secret indices), not a
measurement. Two further caveats:

- WebAssembly and its JIT engines provide **no** constant-time guarantee, and
  native `Int64` operations are not guaranteed constant-time on every
  microarchitecture either; the design removes the usual branch/table
  channels but cannot remove microarchitectural ones.
- Garbage collection and allocation (each field operation allocates several
  short-lived 16-limb arrays) introduce timing noise that a dudect run will
  have to characterise.
- Secret scalar/shared-secret bytes are OCaml `string`s, and the limb arrays
  are ordinary OCaml values, so there is **no zeroization** here. The ABI
  layer's handle and zeroization discipline (spec §17, phase P10) has to
  treat the output of `shared`/`scalarmult` as secret material; this module
  cannot scrub it.

P10/§3.6 should add the dudect harness; until then this module should be
described as *constant-time by construction* on the algorithmic side, not
*measured constant-time*.

## Performance

Measured in the development container (`nerdmail/core-dev:latest`, OCaml
5.4, native x86-64) with a 1000-iteration loop after a 100-iteration warm-up:

```
scalarmult: 5709 ms total for 1000 iterations, 5.709 ms each
```

That is well inside the 25 ms budget. For the §3.7 mKEM a group of 64
recipients costs at most one `public` plus 64 `shared` calls, about
`65 * 5.7 ms ≈ 0.37 s` — acceptable for one group per email and shared across
all objects of that group. If the budget is ever tightened, the next lever is
the field multiply (fewer limbs or a 10-limb ref10 layout), not the ladder
structure.

## API notes

- `X25519.clamp` requires exactly 32 bytes and raises `Invalid_argument`
  otherwise (it is a low-level helper; callers normally use `public`/`shared`).
- `X25519.scalarmult` and `X25519.public` are **total**: a scalar or
  u-coordinate that is not 32 bytes is truncated or zero-padded on the right
  before clamping. This keeps the raw ladder exception-free; it is not an
  authentication rule.
- `X25519.shared` is the checked entry point: it requires exactly 32-byte
  scalar and peer, returns `Error \`Bad_scalar` / `Error \`Bad_peer` for the
  wrong lengths, and `Error \`Low_order` on an all-zero output. It never
  raises.
- `X25519.base_u` is `09 00 ... 00` (32 bytes).
- `Field25519.zero` and `Field25519.one` are shared immutable values: the
  library never writes to them, and callers must not either.
## Ed25519 — group and point encoding

`lib/nmcore/ed25519.ml` implements RFC 8032 Ed25519 on top of the same
`Field25519` arithmetic. Points use extended twisted-Edwards coordinates
`(X : Y : Z : T)` with affine `x = X/Z`, `y = Y/Z`, `x*y = T/Z`, on

```
-x^2 + y^2 = 1 + d x^2 y^2,      d = -121665/121666 (mod p)
```

The neutral element is `(0, 1, 1, 0)`. Addition is the complete
"add-2008-hwcd-3" formula and doubling is "dbl-2008-hwcd", both as printed in
RFC 8032 §5.1.4 (`C = T1*2d*T2`, `D = Z1*2*Z2`). Since both formulas are
complete on this curve there is no exceptional case, and no branch on whether
two inputs are equal. `point_equal` compares `X1*Z2 = X2*Z1` and
`Y1*Z2 = Y2*Z1` projectively; `is_identity` is `X = 0 && Y = Z`;
`is_small_order P` is `8P == identity`, i.e. `point_double` three times.

The wire encoding (RFC 8032 §5.1.2) is 32 little-endian bytes: canonical `y`
in bits 0..254, and bit 255 set to the least significant bit of canonical
`x`. Decoding (§5.1.3) is deliberately strict:

1. clear bit 255, read the remaining 255-bit `y`, and **reject `y >= p`**
   (non-canonical). `Field25519.of_bytes` masks bit 255 for X25519 semantics,
   so Ed25519 uses the added `Field25519.of_bytes_unmasked` and compares
   `Field25519.to_bytes y` with the input — equality is exactly `y < p`.
2. `u = y^2 - 1`, `v = d*y^2 + 1`, then
   `x = u*v^3*(u*v^7)^((p-5)/8)`. If `v*x^2 = u`, that is the root; if
   `v*x^2 = -u`, multiply by `sqrt(-1)`; otherwise reject (no square root).
3. reject `x = 0` with the sign bit set, otherwise negate `x` when its parity
   differs from the requested sign.

`d` is recomputed as `-121665 * inverse(121666)` and `sqrt(-1)` as
`2^((p-1)/4)` at module initialisation, with both exponents passed to
`Field25519.pow` as documented-public little-endian strings. Only the base
point coordinates are pasted, as the little-endian forms of the RFC 8032
§5.1 `X` and `Y`; the unit tests decode the encoding and check `[L]B` is the
identity and `8B` is not.

## Scalar arithmetic modulo L — and why there is no division

`lib/nmcore/scalar25519.ml` works modulo
`L = 2^252 + 27742317777372353535851937790883648493`, in 16 limbs of 16 bits
held in `Int64` (the same wasm32-safe representation as the field). It
supports only what Ed25519 needs: `of_bytes_le`/`to_bytes_le`, unsigned
`compare`, `is_zero`, `bit`, raw add/sub with carries, `add_mod`/`sub_mod`,
schoolbook `mul_wide` (32 limbs, every column below `2^36`), and
`reduce`/`mulmod`/`muladd`/`reduce512`.

The reduction is the textbook **MSB-first binary reduction**, not Montgomery
or Barrett reduction:

```
acc = 0
for i = 16*len - 1 downto 0:
    acc = 2*acc + bit_i(wide)      # 2*acc + bit <= 2L - 1
    if acc >= L then acc = acc - L # restores acc < L
```

The invariant is proved inline in the module: before each step `acc < L`;
after the doubling `2*acc + bit <= 2(L-1)+1 = 2L-1 < 2L`; the conditional
subtraction maps that into `[0, L)`; and since `2L < 2^253`, the doubling
cannot carry out of the 256-bit representation. The point of the design is
that this needs **no division**: `mul_wide` produces a 512-bit value, and the
reduction consumes its bits one at a time. That removes the fragile long
division / Montgomery-constant step entirely, at the cost of 512 cheap
iterations per digest reduction.

The `if acc >= L` is written branch-free: `cond_sub_order` computes the
difference and selects with a borrow mask, like `Field25519.cond_sub_p`.
`muladd a b c` adds `c` into the wide product before reduction, so
`a*b + c < 2^508 + 2^256` stays inside 32 limbs. The scalar nil is rejected
explicitly for a wide value passed to `to_bytes_le` (serialising half of it
would silently drop bits).

## Strict verification — the rules and their source

`Ed25519.verify` is the RFC 8032 §5.1.7 equation with the three extra
constraints spec §3.3 names, and nothing else:

| Check | Source |
|---|---|
| `pub` is 32 bytes, `signature` is 64 bytes | RFC 8032 §5.1.7 step 1; §3.3 error path |
| `R` and `A` decode, `y < p`, `x^2` a square, `x = 0` with sign bit rejected | RFC 8032 §5.1.3 |
| `R` and `A` are not small order (`8P == identity`) | spec §3.3 ("reject small-order ... A and R") |
| `S` is parsed as a 256-bit little-endian integer with `S < L` (not `S mod L`) | spec §3.3; RFC 8032 §5.1.7 step 1 |
| `h = SHA-512(R ‖ A ‖ M) mod L` and `[S]B == R + [h]A`, **no cofactor multiplication** | RFC 8032 §5.1.7 step 3 as qualified by spec §3.3 (no cofactor) |

Every failure returns `Error `Invalid`; the function never raises, including
for wrong lengths, non-canonical points and malformed hex-shaped inputs.
`verify_bool` is the same result projected to `bool`.

Notably *not* enforced: prime-subgroup membership of `A` beyond
"not small order". The specification asks for small-order rejection, not a
full torsion-free check, and the plain no-cofactor equation already rejects
the classic mixed-order forgeries that matter. This is documented in
`test/vectors/README.md` §9 together with the Wycheproof cases that are
deliberately not used.

## Constant-time argument for signing

`scalarmult k P` runs exactly 256 iterations (the scalar representation is
256 bits wide, which covers both the clamped signing scalar and reduced
scalars):

```
R = identity
for i = 255 downto 0:
    R = 2R
    T = R + P
    R = select(bit_i(k), T, R)   # Field25519.cswap on all four coordinates
```

Both `2R` and `R+P` are always computed, so the amount of work does not
depend on the scalar. The bit is used only as the boolean argument of
`Field25519.cswap`, which turns it into an all-ones/all-zero mask once and
then uses XOR/AND per limb; there is no branch and no table indexed by a
scalar bit. Signing performs `[a]B` (public key), `[r]B` and `a*h + r`;
`mul_wide`, `add_mod` and the mask-based reduction have fixed loops, and
`SHA-512`/HKDF are data-independent in length. Verification has no secret
input at all (public key, message, signature are public), so its branches on
decoding success and on `point_equal` are not a side channel.

The same caveats as X25519 apply: there is **no dudect measurement** yet
(spec §3.6 / P10 must add one), WASM and its JIT give no constant-time
guarantee, allocation/GC adds timing noise, and secrets live in ordinary
OCaml strings/limb arrays with no zeroization. The argument above is
source-level: fixed trip count, masked selects, no secret indexing.

## Trusted base for Ed25519

- RFC 8032 §5.1 curve constants and formulas; `d` and `sqrt(-1)` are
  recomputed from their defining expressions, the base point is the RFC's
  `X`,`Y` as little-endian bytes, and the test suite pins the base encoding
  `58 66 66 ... 66`, decodes it back, checks `[L]B = identity`, `[0]B =
  identity`, `[2]B = 2B`, `[3]B = 2B + B` and `[L+5]B = [5]B`.
- RFC 8032 §7.1 TEST 1, TEST 2, TEST 3, TEST 1024 (1023-byte message) and
  SHA(abc), parsed straight from the fetched RFC text into
  `test/unit/ed25519_vectors.ml` (no hand transcription). Public key and
  signature for each vector are checked in both directions.
- Wycheproof `ed25519_test.json` invalid subset: the 64 cases with
  `"result": "invalid"`, vendored verbatim under
  `test/vectors/wycheproof/ed25519_invalid.txt` with source URL, licence
  (Apache-2.0) and the subset rule in its header. All 64 are rejected.
- The scalar layer is checked against an independent in-test reference that
  uses plain OCaml `int` limbs and the same documented binary-reduction
  invariant, plus known values (`reduce(0)`, `reduce(L)`, `reduce(L+1)`,
  `2^256`, `2^512-1` by repeated doubling, `(L-1)^2 = 1`) and `muladd`
  against repeated addition for small operands.
- An X25519 regression: `of_bytes` still masks bit 255; Ed25519 added
  `of_bytes_unmasked` and `equal` only, and the RFC 7748 suite is unchanged
  and still green.

## Performance

Measured in the development container (`nerdmail/core-dev:latest`, OCaml
5.4, native x86-64) with a 10-iteration warm-up and 1000 iterations per
operation, on a 256-byte message:

```
sign:   22.143 ms/op  (1000 iterations)
verify: 22.985 ms/op  (1000 iterations)
```

That is below the phase brief's 100 ms verify budget with room for the
protocol's CBOR work. Sign is two scalar multiplications (`[a]B` and `[r]B`);
verify is two (`[S]B` and `[h]A`). If the budget is ever tightened the next
lever is the same as for X25519 (fewer field limbs / a ref10 layout), or a
constant-time fixed window with a linear-scan table; neither is needed now.
