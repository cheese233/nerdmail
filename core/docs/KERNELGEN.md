# KERNELGEN — generating part of the C SIMD kernel from Coq

> Status: **P20, in progress.**
> Four components of `wasi/nmsimd/kernel.c` are now generated from Coq
> programs whose interpretation is proved equal to an independent
> specification, and all four are the **shipped default** — there is no
> hand-written fallback and no `-DNM_GEN_GHASH` switch left:
>
> * **the AES S-box** (P20) — the 115-gate Boyar–Peralta network is the Coq
>   program `NmGen.sbox_prog`, proved equal to the AES S-box permutation (an
>   independent algebraic definition: GF(2^8) inverse + affine map) by
>   `NmSbox.sbox_prog_correct`, and printed into `kernel_gen.h` as
>   `nm_gen_sbox()`. The hand-written gate network has been **deleted** from
>   `kernel.c`, and the full vector set passes on the generated S-box.
> * **the v128 byte reversal** (P20) — `reverse16` is one `i8x16.shuffle`
>   (`NmGen.reverse16_prog`, permutation `[15;…;0]`), proved equal to the
>   index-arithmetic spec `NmRev.v_byte_reverse` (byte `i` of the result is byte
>   `15-i` of the input) by `NmRev.reverse16_prog_correct`, printed as
>   `nm_gen_reverse16()`. The hand-written shuffle is **deleted** from
>   `kernel.c`; GHASH's `load_block`/`store_block` now call the generated one.
> * **the 8x8 bit transpose** (P20 round 5) — the three-stage SWAR butterfly is
>   the Coq program `NmGen.transpose8_prog` (three `tp8_stage`s over per-lane
>   `Oshl64`/`Oshr64` and one `Oimm` mask each), proved equal to the two-lane
>   permutation `NmTp8.v_tp8x2` (`NmSimd.v_transpose8` on each 64-bit lane) by
>   `NmTp8.transpose8_prog_correct`, printed as `nm_gen_transpose8()`. The
>   hand-written SWAR body is **deleted** from `kernel.c`; `counter_group` and
>   `slices_to_blocks` call the generated function.
> * **the GHASH field multiply** (P19) — generated and proved
>   (`NmGen.ghash_prog_correct`), printed as `nm_ghash_mul_gen()`. As of P20
>   round 3 it is the **shipped default**: the `#ifdef NM_GEN_GHASH` and the
>   hand-written 128-iteration loop are **deleted**, so `gmul` is a one-line
>   call to the generated function. It is a little slower than the deleted
>   loop; §8 gives the measured numbers honestly.
>
> The rest of the kernel — `byte_transpose`/`slices_to_blocks`, `aes_batch`, the
> counter schedule and CTR block loop, and the GHASH `gmul4`/state machine — is
> **still hand-written**; §9 lists the exact residual and the IR extensions each
> needs.

## 1. Why generate the kernel at all

The shipped kernel is C (`wasi/nmsimd/kernel.c`). No off-the-shelf tool can
verify it: VST / clightgen only accept CompCert C (x86 / aarch64 / powerpc /
riscv), CompCert has no wasm backend, and WasmCert-Coq models the `v128`
opcodes as opaque. The only route that connects a proof to the *shipped bytes*
is:

1. define the algorithm over a **Coq model of `v128`**;
2. prove the operation sequence implements a specification;
3. **emit the C from that proven sequence**.

The one step left to trust is "clang faithfully lowers these `wasm_simd128.h`
intrinsics to `v128.*`" — compiler + ISA trust, *not* a VST-style proof of C.

## 2. The `v128` model

`lib/nmverified/theories/NmGen.v` models a `v128` as **128 bits = 16 bytes**,
little-endian, as a `list bool` `[b_0 … b_127]` where `b_i` is bit `i` of the
memory word (so bit `i` is bit `i mod 8` of byte `i / 8`). This is exactly the
bit order WebAssembly stores a `v128` in linear memory. Every operation the
kernel uses is a plain function on that list — **no axioms**.

| op (IR) | Coq semantics | `wasm_simd128.h` lowering | wasm instruction |
|---|---|---|---|
| `Oxor` | `v_xor` (pointwise xor) | `wasm_v128_xor` | `v128.xor` |
| `Oand` | `v_and` | `wasm_v128_and` | `v128.and` |
| `Oor` | `v_or` | `wasm_v128_or` | `v128.or` |
| `Oandnot` | `v_andnot a b = a && ~b` | `wasm_v128_andnot` | `v128.andnot` |
| `Onot` | `v_not` | `wasm_v128_not` | `v128.not` |
| `Oshl k` | `v_shl_v k` (whole 128-bit logical shl) | `nm_gen_shl1` for `k=1` | `i64x2.shl` + `i64x2.replace_lane` |
| `Oshr k` | `v_shr_v k` (whole 128-bit logical shr) | `nm_gen_shr1` for `k=1` | `i64x2.shr_u` + `i64x2.replace_lane` |
| `Oshl64 k` | `v_shl64 k` (per-lane 64-bit logical shl) | `wasm_i64x2_shl` | `i64x2.shl` |
| `Oshr64 k` | `v_shr64 k` (per-lane 64-bit logical shr) | `wasm_u64x2_shr` | `i64x2.shr_u` |
| `Osplat64` | `v_splat64` | `wasm_i64x2_splat(extract_lane 0)` | `i64x2.splat` |
| `Osplat32` | `v_splat32` | `wasm_i32x4_splat(extract_lane 0)` | `i32x4.splat` |
| `Oadd64` | `v_add64` (per-lane wrap) | `wasm_i64x2_add` | `i64x2.add` |
| `Ocmpeq64` | `v_cmpeq64` | `wasm_i64x2_eq` | `i64x2.eq` |
| `Oshuffle perm` | `v_shuffle perm a b` (16 indices over 32 lanes) | `wasm_i8x16_shuffle` | `i8x16.shuffle` |
| `Oextract n` | `v_extract64 n` (lane `n`, splatted) | `wasm_i64x2_splat(extract_lane n)` | `i64x2.extract_lane` |
| `Oinsert n` | `v_insert64 n x v` | `wasm_i64x2_replace_lane` | `i64x2.replace_lane` |
| `Oload off` | 16 bytes from the arena at `off` | `wasm_v128_load` | `v128.load` |
| `Osignmask` | `v_signmask` (broadcast bit 127) | `nm_gen_signmask` | `i64x2.extract_lane`+`i64x2.splat` |
| `Olowmask` | `v_lowmask` (broadcast bit 0) | `nm_gen_lowmask` | `i64x2.extract_lane`+`i64x2.splat` |
| `Omulx` | `v_mulx` (multiply by x, reflected) | `nm_gen_mulx` | xor/shr1/and/lowmask |
| `Oimm v` | the constant vector `v` | `wasm_i64x2_make` | composite of `i64x2.const`s |

The `shl1` / `shr1` / `signmask` / `lowmask` / `mulx` rows are **composite**
operations: wasm has no single 128-bit shift or "broadcast one bit"
instruction, so the generator prints them as a short fixed sequence of the same
intrinsics. This is recorded explicitly in §6 as part of the trusted boundary.

## 3. The shallow IR and its interpreter

```
reg   := nat
op    := Oxor | Oand | Oor | Oandnot | Onot
       | Oshl k | Oshr k | Oshl64 k | Oshr64 k
       | Osplat64 | Osplat32 | Oadd64 | Ocmpeq64
       | Oshuffle perm | Oextract n | Oinsert n | Oload off
       | Osignmask | Olowmask | Omulx | Oimm v
instr := dst <- op srcs            (IA dst op srcs)
prog  := [] | i :: p | Repeat n body
```

The interpreter fixes a 16-register file and a byte-addressable arena
(`state = { regs : v128 list; arena : nat -> nat }`). `run : prog -> state ->
state` executes `ia`/`store` and `Repeat` by iterating the body.
`prog_of_list : instr list -> prog` turns a straight-line instruction list
(the shape the generator prints) into a program; the transpose8 program is three
`tp8_instrs` blocks concatenated with `++`.

There is still **no `If`/`While`** in the IR: the four generated components are
straight-line (plus the existing `Repeat` for the GHASH multiply), so they do
not need control flow. The remaining kernels (`aes_batch`'s round loop, the CTR
block loop, the GHASH state machine) do; those constructs and their generic
soundness lemmas are future work (§9), and until they exist those bodies stay
hand-written.

## 4. `trace` and `trace_sound` — proved once, for every kernel

A computation is a straight-line program in the register/arena state monad:

```
comp := Cret | Cprim dst op srcs k | Cstore off src k
trace : comp -> prog
eval  : comp -> state -> state
```

`trace` records each primitive into the IR; `eval` interprets it directly.
Value-dependent branching is deliberately absent, so `trace` is a function of
the computation alone (independent of the arena). The generic soundness
theorem — proved **once**, by induction on the computation — is

```
Theorem trace_sound : forall (e : comp) (m : state),
  run (trace e) m = eval e m.
```

Also proved: `trace_result_sound` (the value form) and `prepeat_sound`
(`run (Repeat n body) st = iter_body n body st`, via `run_iter_comm`), so a
future round loop need not be unrolled.

## 5. The GHASH multiply, end to end

The kernel's table-free 128-step multiply is written as a computation, traced,
and cut into a `Repeat 128` loop. Registers: 0 = `Z`, 1 = `V`, 2 = `X`.
The loop body is `(r3 = signmask(r2); r4 = r1 & r3; r0 ^= r4; r1 = mulx(r1);
r2 = shl1(r2))`.

The specification is independent of the IR and of `v128`; it is polynomial
arithmetic (`to_poly` reads the bits as coefficients with the GCM convention
that the most significant bit is the constant term):

```
to_poly   : v128 -> v128                       (* coefficient vector *)
mulxP     : v128 -> v128                       (* ×x mod x^128+x^7+x^2+x+1 *)
powx  s   : v128 -> v128                       (* Y · x^s *)
premul s X Y acc                               (* schoolbook accumulation *)
ghash_spec a b := to_poly (premul 128 (to_poly a) (to_poly b) v_zero)
```

The machine-checked statement (no axioms, `Print Assumptions` reports *Closed
under the global context*) is

```
Theorem ghash_prog_correct : forall a b, wf128 a -> wf128 b ->
  run_prog ghash_prog (init a b) = ghash_spec a b.
```

`init a b` is the register file `[0, b, a, …]`; `run_prog p st := get_reg 0
(run p st)`. The proof is an induction over the loop (`iter_correct`) whose
step lemma (`body_step`) is a finite simulation of one body, with the
representation lemmas `to_poly_v_xor`, `to_poly_shr1`, `to_poly_mulx`,
`nth127_Xiter`, etc.

## 5b. The AES S-box, generated and proved (P20)

The SubBytes permutation is a fixed boolean circuit. It is written in `NmGen.v`
as a compact table of `(dst, op, srcs)` triples:

```
sbox_gates : list (reg * op * list reg)      (* 115 gates + 4 not-temps *)
build_comp : list (reg * op * list reg) -> comp
sbox_prog  : prog := trace (build_comp sbox_gates)
```

Registers 0..7 are the eight input bit-planes (bit `p` of the byte) and also
receive the eight output planes (`s_i` is written to register `7-i`, the kernel's
slice convention). Representing the program as data keeps the extracted OCaml
small and lets the printer emit it without knowing the algorithm.

`lib/nmverified/theories/NmSbox.v` proves the network is *the* AES S-box. Its
specification is independent and algebraic — `gf_mul`/`gf_inv` (`a^254`) over
GF(2^8) mod `x^8+x^4+x^3+x+1`, then the affine map
`b ↦ b ⊕ rotl(b,1) ⊕ rotl(b,2) ⊕ rotl(b,3) ⊕ rotl(b,4) ⊕ 0x63`:

```
Theorem sbox_prog_correct : forall x, x < 256 ->
  run_out8 sbox_prog (sbox_init x) = sbox_expected x.
```

The proof is a finite computation (`vm_compute` over the 256 bytes); there is
no axiom and no admitted goal, and `Print Assumptions` reports *Closed under the
global context*. `NmSbox.v` is a **proof-only** theory — it is built by the Coq
gate but not extracted (NmExtract.v does not list it), so the algebraic spec's
`Nat.lxor` never reaches the stdlib-only extracted modules.

`tools/gen_kernel` prints `nm_gen_sbox(v128_t a[8])` from `NmGen.sbox_prog` into
`kernel_gen.h`; `kernel.c` calls it. The ~120-line hand-written Boyar–Peralta
network and its `xor`/`and`/`not` macros are deleted, and the full vector set
(the 256-byte S-box sweep and the whole AEAD/Wycheproof/tamper/payload/NMC3 set)
passes on the generated-only S-box.

## 5c. The v128 byte reversal, generated and proved (P20)

`reverse16` is the "big-endian value order" the GHASH `load_block`/`store_block`
use: byte `i` of the result is byte `15-i` of the input. It is one
`i8x16.shuffle` over a single register (both shuffle operands are the same
register, so the permutation only indexes the low 16 lanes):

```
rev_perm       : list nat := [15; 14; …; 0]
reverse16_prog : prog := pcons (IA 0 (Oshuffle rev_perm) [0; 0]) pnil
```

`lib/nmverified/theories/NmRev.v` proves it equals the independent
*index-arithmetic* spec (not the shuffle permutation itself):

```
v_byte_reverse v := concat (map (fun i => byte_at (15 - i) v) (seq 0 16))
Theorem reverse16_prog_correct : forall v, wf128 v ->
  run_prog reverse16_prog (init1 v) = v_byte_reverse v.
```

The proof unfolds the one instruction with `run_prog_nonempty`, rewrites the
shuffle into `map (byte_at · (v ++ v)) rev_perm`, uses `byte_at_app_l` (byte
`p<16` of `v ++ v` is byte `p` of `v`) and `rev_perm_map` (the reversed list of
indices is `15 - i` over `seq 0 16`). No axioms, no admitted goals;
`Print Assumptions` reports *Closed under the global context*. `NmRev.v` is
proof-only (built, not extracted), like `NmSbox.v`.

`tools/gen_kernel` prints `nm_gen_reverse16(v128_t v)`; the hand-written
shuffle is deleted from `kernel.c` and both GHASH call sites use the generated
one. The full vector set passes, and throughput is unchanged (it is the same
single instruction, so the GHASH strict 38.15 MiB/s / seal 28.7–30.8 MiB/s
figures are unaltered).

## 5d. The 8x8 bit transpose, generated and proved (P20 rounds 4–5)

The kernel's `transpose8` is the standard three-stage SWAR bit transpose
(shifts 7/14/28 with masks `0x00AA…`, `0x0000CCCC…`, `0x00000000F0F0F0F0`).
`NmSimd.v` §13 defines the *permutation* `v_transpose8` (bit `8i+j` of the
result is bit `8j+i` of the input) and proves it an involution, but explicitly
states that the SWAR sequence's equality with that permutation is *not* proved.

**Round 4 — one 64-bit lane.** `lib/nmverified/theories/NmTp8.v` (proof-only,
built not extracted) models one lane and proves the sequence equals the
permutation:

```
Definition stage k M y := v_xor (v_xor y (tk k M y)) (shl64 k (tk k M y)).
Definition tk    k M y := v_and (v_xor y (shr64 k y)) M.
Definition swar64 x := stage 28 M3v (stage 14 M2v (stage 7 M1v x)).
Theorem swar64_eq : forall x, length x = 64 -> swar64 x = v_transpose8 x.
```

Each stage is proved a bit-permutation: for every output bit it reduces to a
small boolean formula over the few input bits it touches (the masks are
disjoint at the shift, so each output bit is exactly one input bit), closed by
`btauto`. The composed permutation `sperm 7 · sperm 14 · sperm 28` is checked
equal to `tp8` by `vm_compute`.

**Round 5 — the v128 program and its bridge.** The IR gained two per-lane
64-bit shifts (`Oshl64 k`/`Oshr64 k`, lowered to `i64x2.shl`/`i64x2.shr_u`;
`NmGen.v` already had their semantics `v_shl64`/`v_shr64`). The program is
three stages of seven instructions (`NmGen.tp8_stage`, `tp8_M1/M2/M3` as
`Oimm` masks, register 0 = the running value):

```
tp8_instrs k M := [IA 2 (Oimm M) [];
                   IA 1 (Oshr64 k) [0]; IA 1 Oxor [0;1]; IA 1 Oand [1;2];
                   IA 3 (Oshl64 k) [1]; IA 4 Oxor [0;1]; IA 0 Oxor [4;3]].
transpose8_prog := prog_of_list (tp8_instrs 7 M1 ++ tp8_instrs 14 M2 ++ tp8_instrs 28 M3)
```

`NmTp8.v` proves the program-level bridge by distributing each primitive over
the two lanes (`zip_bb_app`, `v_xor_app`, `v_and_app`, `v_shl64_app`,
`v_shr64_app`), then invoking `swar64_eq` per lane:

```
Definition v_tp8x2 v := v_transpose8 (firstn 64 v) ++ v_transpose8 (skipn 64 v).
Theorem transpose8_prog_correct : forall v, length v = 128 ->
  run_prog transpose8_prog (init1 v) = v_tp8x2 v.
```

`Print Assumptions` reports *Closed under the global context* for
`swar64_eq`, `transpose8_prog_correct`, `run_transpose8_split`,
`stage128_split` and `stage_run`; no axioms, no admitted goals. `tools/gen_kernel`
prints `nm_gen_transpose8(v128_t v)`; the hand-written SWAR body is deleted from
`kernel.c` and the callers (`counter_group`, `slices_to_blocks`) call the
generated function. The full vector set passes; throughput is unchanged because
the emitted instruction sequence is the same and clang inlines the
`static inline` generated body (§8).

## 6. What is proved vs trusted — honestly

**Proved (Coq, no axioms):**

* `trace_sound`: interpreting a traced program equals evaluating its
  computation.
* `ghash_prog_correct`: the GHASH multiply program computes the independent
  polynomial spec `ghash_spec`.
* `sbox_prog_correct` (P20, `NmSbox.v`): the emitted S-box program computes the
  independent algebraic AES S-box (GF(2^8) inverse + affine map) for all 256
  bytes.
* `reverse16_prog_correct` (P20, `NmRev.v`): the emitted byte-reversal program
  computes the independent index spec `v_byte_reverse`.
* `transpose8_prog_correct` (P20, `NmTp8.v`): the emitted transpose program
  computes `v_tp8x2`, the 8x8 bit-matrix permutation on each 64-bit lane
  (`swar64_eq` plus the distribution lemmas over `++`).
* All representation lemmas above.

**Trusted:**

1. **clang's lowering** of `wasm_simd128.h` intrinsics to `v128.*` wasm
   instructions — the compiler/ISA trust level.
2. **The generator's lowering of the composite ops** (`shl1`, `shr1`,
   `signmask`, `lowmask`, `mulx`) to short fixed intrinsic sequences. These
   bodies live in the generated preamble and are *not* machine-checked; they
   are validated by the byte-identical differential vectors below.
3. `wasm-merge` / `wasm_of_ocaml` placing the module unchanged in the artifact
   (already a P14/P18 trust boundary).

This is **not** a VST-style proof of the C text. It is: the *operation
sequence* (the loop, the scheduling, the algebra) is generated from a proven
program; only per-instruction lowering to the ISA is trusted.

## 7. Regeneration discipline

* `tools/gen_kernel/gen_kernel.ml` is a small OCaml printer over the extracted
  `NmGen.ghash_prog`. It does not know the algorithm; it only matches on IR.
* `scripts/gen-kernel.sh` regenerates `wasi/nmsimd/kernel_gen.h`.
* `kernel.c` includes `kernel_gen.h`.
* `scripts/build-nmsimd-kernel.sh` **regenerates into a temp file and diffs it
  against the committed `kernel_gen.h`**, failing on any drift — the same
  discipline as the Coq extraction freshness check. So the generated C is both
  reviewable (committed) and reproducible (gate-checked).

## 8. Measurements (before / after)

Before P20 round 3 the hand-written GHASH multiply was the default and the
Coq-generated one existed only behind `-DNM_GEN_GHASH`. Now the generated one
is the only build. Same wasmtime harness, same host.

`P18 ghash` micro-harness (`test/unit/test_nmsimd_v128.ml` §7c; isolates the
multiply, strict chain):

| GHASH strict | 1 MiB | 8 MiB |
|---|---|---|
| hand-written (P19 shipped default) | 37.6 MiB/s | 38.2 MiB/s |
| Coq-generated (P20 shipped default) | 29.8 MiB/s | 23.5 MiB/s |

End-to-end through the shipped artifact (wasi-smoke bench, 1 MiB):

| metric | P19 (hand-written `gmul`) | P20 (generated `gmul`) |
|---|---|---|
| GHASH strict (bytes) | 37.9 MiB/s | 36.8 MiB/s |
| seal (bytes) | 30.4 MiB/s | 26.8 MiB/s |
| profile seal (ABI) | 30.4 MiB/s | 26.5 MiB/s |
| CTR (bytes) | 125.9 MiB/s | 114.5 MiB/s \* |

`*` CTR never runs the GHASH multiply, so it is algorithmically unaffected; the
small difference is run-to-run variance on the shared dev host.

P20 round 5 (after `transpose8` was generated) re-ran the same bench on the
same host: **GHASH strict 35.70 (bytes) / 37.44 (arena), seal 27.80 (bytes) /
30.22 (arena), profile seal 29.11, CTR 124.19 (bytes) / 119.29 (arena) MiB/s**,
and the isolated artifact check reports CTR 114.87, GHASH 36.91 MiB/s. These are
within run-to-run variance of the P20 row above: the generated `transpose8`
emits exactly the same `i64x2`/`v128` sequence as the deleted body and clang
inlines the `static inline` generated function, so **generating it costs no
throughput**. The multiply gap is unchanged and still the only regression.

The generated multiply is ~21% slower on the pure-multiply harness (~24% in the
P19 measurement), and the end-to-end seal drops ~12%. Per the phase constraint
this is **acceptable and is stated rather than hidden**, and the hand-written
fast path is **not** kept to mask it — the user asked for the hand-written
bodies deleted. The gap is the generated loop's shape: it walks X as a `v128`
(a whole-vector 128-bit left shift is `i64x2.shl` + extract + replace every
iteration) and recomputes the `lowmask`/`shr1` splats, whereas the deleted loop
kept the multiplier in two scalar `u64` registers. Recovering the speed needs a
scalar-shaped emission of the same proved program, which is future work (§9).

## 9. Remaining gap (honest)

Generated, proved, and shipped as the default: the **AES S-box**, the **v128
byte reversal**, the **8x8 bit transpose**, and the **GHASH field multiply**.
Everything else in `wasi/nmsimd/kernel.c` is still hand-written C:

* `byte_transpose` (the 24-shuffle byte transpose) and `slices_to_blocks` (the
  four-level block reassembly). `slices_to_blocks` now calls the **generated**
  `transpose8`, but the shuffle network itself is not yet a proved IR program.
  Proving it needs a byte-provenance spec (`v_shuffle` is already in the model)
  and a `vm_compute` check of the 24-permutation composition, then emission of
  the 24 `Oshuffle` instructions; the IR needs nothing new.
* `aes_batch` — the 14-round bitsliced batch (ShiftRows as one shuffle per
  slice, the MixColumns xor/xtime network, the round-key XOR). This needs a
  `Repeat 13` body plus a separate last-round body, or a data-independent
  `If`; either way it needs a per-round body proof (the "one generic lemma,
  per-kernel obligations are computation" pattern already gives
  `prepeat_sound`).
* `counter_group`, `nonce_bases` and the CTR block loop in `nm_ctr_xor`.
  `counter_group` already uses the generated `transpose8`, but its shuffle
  gather and the per-slice `mk`/or loop are hand-written. The counter schedule
  is already proved in `NmSimd.v` (`inc32_*`, `ctr_schedule_*`); the block loop
  needs a bounded `While`/`Repeat` over the block count.
* The GHASH `gmul4` (four-way interleaved multiply), the aggregated state
  machine (`agg_feed`/`agg_flush`/`agg_leftovers`, length dispatch, partial
  blocks) and `ghash_agg4`. `gmul4` is the hardest proof (four interleaved
  chains); the state machine needs data-dependent loops over the two input
  lengths, i.e. the bounded `While` construct. `ghash_agg4` is opt-in
  (`nm_ghash` mode 1); the default mode uses the now-generated `gmul`.

The IR extensions these need — `If` (data-independent and data-dependent),
bounded `While`, and a `Repeat`-body correctness witness — are the remaining
proof-infrastructure work. Until each replacement is proved *and* passes the
vector set, the hand-written body stays.

The generated S-box has the same instruction count as the hand-written one,
`reverse16` is one instruction, and the generated `transpose8` emits the same
`i64x2`/`v128` sequence (inlined by clang), so their throughput is unchanged;
only the generated multiply is measurably slower (§8).

