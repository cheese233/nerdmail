# Curves — X25519 and the GF(2^255-19) field

This note records how `lib/nmcore/field25519.ml` and `lib/nmcore/x25519.ml`
implement the classical half of the NerdMail KEM, and what has to be trusted
when they run as `nmcore.wasm`.

Specification links (see [`../../docs/CRYPTO-CORE.md`](../../docs/CRYPTO-CORE.md)):

- §3.1 — X25519 is the classical half of `mMLKEM768-X25519`; every public-key
  primitive is elliptic-curve primary, and the Worker contains no RSA.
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