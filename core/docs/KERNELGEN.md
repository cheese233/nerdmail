# KERNELGEN — generating the C SIMD kernel from Coq

> Status: **P20 complete.**
> Every SIMD/crypto component of `wasi/nmsimd/kernel.c` is now generated from
> Coq programs whose interpretation is proved equal to an independent
> specification (zero axioms, `Print Assumptions` reports *Closed under the
> global context* for every theorem), and all hand-written SIMD/crypto bodies
> have been **deleted** from `kernel.c`:
>
> * **the AES S-box** (`NmGen.sbox_prog`, `NmSbox.sbox_prog_correct`) — the
>   115-gate Boyar–Peralta network, proved equal to the algebraic GF(2^8)
>   inverse + affine map over all 256 bytes, printed as `nm_gen_sbox()`.
> * **the v128 byte reversal** (`NmGen.reverse16_prog`,
>   `NmRev.reverse16_prog_correct`) — one `i8x16.shuffle`, proved equal to
>   `NmRev.v_byte_reverse`, printed as `nm_gen_reverse16()`.
> * **the 8x8 bit transpose** (`NmGen.transpose8_prog`,
>   `NmTp8.transpose8_prog_correct`) — three-stage SWAR butterfly over per-lane
>   `Oshl64`/`Oshr64` and `Oimm` masks, proved equal to `NmTp8.v_tp8x2`
>   (`NmSimd.v_transpose8` on each 64-bit lane), printed as `nm_gen_transpose8()`.
> * **the byte transpose and block reassembly** (`NmGen.byte_transpose_prog` +
>   `NmGen.reassemble_blocks_prog`, `NmS2b.slices_to_blocks_correct`) — the
>   24-shuffle byte transpose, 8x `transpose8`, and 32-shuffle block reassembly
>   network, proved end-to-end against the byte/bit slice specification, printed
>   as `nm_gen_byte_transpose()`, `nm_gen_reassemble_blocks()`, and
>   `nm_gen_slices_to_blocks()`.
> * **the 14-round AES-256 batch** (`NmGen.aes_batch_prog`,
>   `NmAes.aes_batch_prog_correct`) — `add_rk_prog`, `sbox_prog`,
>   `shiftrows_prog`, `mixcolumns_prog`, and a `pfor 1 13` round loop, proved
>   equal to an independent FIPS 197 AES-256 specification over all 8 parallel
>   blocks, printed as `nm_gen_aes_batch()`.
> * **the 8-block GCM counter schedule** (`NmGen.counter_group_prog`,
>   `NmCtr.counter_group_prog_correct`) — pure-`v128` 32-bit counter offsets,
>   byte-reversal/interleave shuffles, and relocated `tp8_at` bit transposes
>   (no scalar lane extraction), proved equal to the 8-block GCM counter
>   schedule, printed as `nm_gen_counter_group()`.
> * **the GHASH field multiply** (`NmGen.ghash_prog`,
>   `NmGen.ghash_prog_correct`) — 128-iteration table-free multiply, proved
>   equal to the independent polynomial spec `ghash_spec`, printed as
>   `nm_ghash_mul_gen()`.
> * **the 4-way interleaved GHASH multiply** (`NmGen.gmul4_prog`,
>   `NmGmul4.gmul4_prog_correct`) — four disjoint 5-register multiply banks
>   sharing one `Repeat 128` loop, proved equal to four independent `ghash_spec`
>   products, printed as `nm_gen_gmul4()`.
>
> What remains in `kernel.c` is only linear-memory I/O plumbing and outer
> buffer-length loops (`nm_arena_init`, `nonce_bases`, `store_blocks` partial
> tail, `nm_ctr_xor` outer group loop, `load_block`/`store_block` partial tails,
> `ghash_strict`/`ghash_agg4` outer length loops, and the `nm_subword4` test
> oracle); see §9.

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
| `Oadd32` | `v_add32` (per-lane 32-bit wrap) | `wasm_i32x4_add` | `i32x4.add` |
| `Ocmpeq64` | `v_cmpeq64` | `wasm_i64x2_eq` | `i64x2.eq` |
| `Oshuffle perm` | `v_shuffle perm a b` (16 indices over 32 lanes) | `wasm_i8x16_shuffle` | `i8x16.shuffle` |
| `Oextract n` | `v_extract64 n` (lane `n`, splatted) | `wasm_i64x2_splat(extract_lane n)` | `i64x2.extract_lane` |
| `Oinsert n` | `v_insert64 n x v` | `wasm_i64x2_replace_lane` | `i64x2.replace_lane` |
| `Oload off` | 16 bytes from the arena at `off` | `wasm_v128_load` | `v128.load` |
| `Oload_rel stride disp` | 16 bytes at `disp + stride * idx` | `wasm_v128_load` | `v128.load` |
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
       | Osplat64 | Osplat32 | Oadd64 | Oadd32 | Ocmpeq64
       | Oshuffle perm | Oextract n | Oinsert n | Oload off
       | Oload_rel stride disp
       | Osignmask | Olowmask | Omulx | Oimm v
instr := dst <- op srcs            (IA dst op srcs)
prog  := [] | i :: p | Repeat n body | pseq p1 p2 | pfor start count body
```

The interpreter operates over a register file and a byte-addressable arena
(`state = { regs : v128 list; arena : nat -> nat }`), indexed by the enclosing
loop counter `idx : nat`: `run_idx idx p st` executes instructions, `Repeat`,
sequential composition `pseq`, and counted indexed loops `pfor start count body`
(with `run p st := run_idx 0 p st`). Generic structural lemmas (`run_idx_pseq`,
`run_idx_prog_of_list_app`, `run_idx_pfor_zero`, `run_idx_pfor_succ`) let
multi-stage kernels compose without unrolling. There is deliberately no
secret-dependent branch (`If`/`While`) in the IR, keeping every generated
kernel constant-time by construction.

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

## 5e. Byte transpose and block reassembly, generated and proved (P20)

`NmGen.byte_transpose_prog` (24 `Oshuffle` instructions) transposes 8x16 byte
vectors so that each 64-bit half holds the 8 bit-plane bytes of one AES block
position; `NmGen.reassemble_blocks_prog` (32 `Oshuffle` instructions) reassembles
the 8 per-block 16-byte vectors after the 8x `transpose8` step.

`lib/nmverified/theories/NmS2b.v` (proof-only) proves all three stages end to
end (`byte_transpose_prog_correct`, `reassemble_blocks_prog_correct`, and
`slices_to_blocks_correct`), showing that for every output block `j < 8`, byte
`p < 16`, and bit `b < 8`, bit `8*p + b` of output block `j` equals bit
`8*p + j` of input bit-plane `b`. `Print Assumptions` reports *Closed under the
global context*. `tools/gen_kernel` emits `nm_gen_byte_transpose()`,
`nm_gen_reassemble_blocks()`, and `nm_gen_slices_to_blocks()`; the hand-written
24-shuffle `byte_transpose` and 4-level shuffle tree are deleted from `kernel.c`.

## 5f. The 14-round AES-256 batch, generated and proved (P20)

`NmGen.aes_batch_prog` composes `add_rk_prog 0 0`, a counted loop
`pfor 1 13 (pseq sbox_prog (pseq shiftrows_prog (pseq mixcolumns_prog (add_rk_prog 128 0))))`,
and the final round `pseq sbox_prog (pseq shiftrows_prog (add_rk_prog 0 1792))`,
loading round-key slices with `Oload_rel`.

`lib/nmverified/theories/NmAes.v` (proof-only) defines an independent FIPS 197
AES-256 specification (`aes_subbytes`, `aes_shiftrows`, `aes_mixcolumns`,
`aes_addroundkey`, `aes256_encrypt`) and proves `shiftrows_stage_correct`,
`mixcolumns_stage_correct`, `add_rk_stage_correct`, and the full 14-round
theorem `aes_batch_prog_correct`: for every parallel block `j < 8`,
`bs_block (run aes_batch_prog st) j = aes256_encrypt rks (bs_block st j)`.
`Print Assumptions` reports *Closed under the global context*.
`tools/gen_kernel` emits `nm_gen_aes_batch(unsigned rk_off, v128_t st[8])`;
the hand-written ShiftRows, MixColumns, and round loop are deleted from `kernel.c`.

## 5g. The 8-block GCM counter schedule, generated and proved (P20)

`NmGen.counter_group_prog` replaces the hand-written scalar-extracting counter
gather with a pure-`v128` program using `Oadd32` (`i32x4.add`), byte-reversing
and interleaving `Oshuffle`s, relocated `tp8_at` bit transposes, and `Oor`.

`lib/nmverified/theories/NmCtr.v` (proof-only) proves `counter_group_prog_correct`:
starting from the 12-byte nonce bit-planes in registers 0..7 and `splat32(c0)`
in register 8, the resulting bitsliced state holds the 12 nonce bytes followed
by the 4 big-endian bytes of `(c0 + j) mod 2^32` for every parallel block
`j < 8`. `Print Assumptions` reports *Closed under the global context*.
`tools/gen_kernel` emits `nm_gen_counter_group(const v128_t bases[8], unsigned c0, v128_t st[8])`;
the hand-written counter gather is deleted from `kernel.c`.

## 5h. The 4-way interleaved GHASH multiply, generated and proved (P20)

`NmGen.gmul4_prog` runs four disjoint 5-register GHASH multiply banks
(registers `0..4`, `5..9`, `10..14`, `15..19`) inside a single `Repeat 128`
loop. `lib/nmverified/theories/NmGmul4.v` (proof-only) proves
`gmul4_prog_correct`: each of the four outputs equals `NmGen.ghash_spec` on its
corresponding input pair. `Print Assumptions` reports *Closed under the global
context*. `tools/gen_kernel` emits `nm_gen_gmul4(const v128_t x[4], const v128_t y[4], v128_t out[4])`;
the hand-written 4-way multiply loop is deleted from `kernel.c`.

## 6. What is proved vs trusted — honestly

**Proved (Coq, no axioms):**

* `trace_sound`, `prepeat_sound`, `run_idx_pseq`, `run_idx_pfor_zero`, `run_idx_pfor_succ`: generic IR soundness.
* `ghash_prog_correct` (`NmGen.v`): the GHASH multiply program computes the independent polynomial spec `ghash_spec`.
* `sbox_prog_correct` (`NmSbox.v`): the emitted S-box program computes the independent algebraic AES S-box for all 256 bytes.
* `reverse16_prog_correct` (`NmRev.v`): the emitted byte-reversal program computes `v_byte_reverse`.
* `transpose8_prog_correct` (`NmTp8.v`): the emitted transpose program computes `v_tp8x2` (`NmSimd.v_transpose8` on each 64-bit lane).
* `byte_transpose_prog_correct`, `reassemble_blocks_prog_correct`, `slices_to_blocks_correct` (`NmS2b.v`): the 24+32-shuffle transpose and block reassembly network.
* `shiftrows_stage_correct`, `mixcolumns_stage_correct`, `aes_batch_prog_correct` (`NmAes.v`): the full 14-round bitsliced AES-256 batch against FIPS 197.
* `counter_group_prog_correct` (`NmCtr.v`): the pure-`v128` 8-block GCM counter schedule.
* `gmul4_prog_correct` (`NmGmul4.v`): the 4-way interleaved GHASH multiply against four independent `ghash_spec` products.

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

P20 final (all eight components generated, all hand-written SIMD/crypto bodies
deleted; `kernel_gen.h` 46,699 B / 1,160 lines, `kernel.wasm` 10,846 B / 583
`v128` instructions, `nmsimd.wasm` 14,249 B) re-ran the full gate twice
(`nerdmail-work` and pristine `nerdmail-work-p20`):

| metric (1 MiB, `wasi-smoke` / `P18 ghash`) | P18 (all hand-written) | P20 final (all generated) |
|---|---|---|
| CTR (bytes / arena) | 125.2 MiB/s | **127.6–128.5 / 126.7–127.7 MiB/s** |
| GHASH strict (bytes / arena) | 37.9 MiB/s | **37.8–38.4 / 37.6–37.8 MiB/s** |
| `P18 ghash` strict (1 MiB / 8 MiB) | 37.6 / 38.2 MiB/s | **30.2–30.6 / 30.3 MiB/s** |
| `P18 ghash` agg4 (1 MiB / 8 MiB) | 58.6 MiB/s | **31.7–32.1 / 31.8–32.1 MiB/s** (1.05–1.06x) |
| seal (bytes / arena) | 30.31 MiB/s | **28.7–29.0 / 31.0–31.2 MiB/s** |
| profile seal (1 MiB, ABI path) | 30.32 MiB/s | **30.8–31.1 MiB/s** (32.2–32.5 ms/call) |
| 8 MiB seal (bytes / arena) | 30.76 MiB/s | **28.7–28.8 / 31.0–31.1 MiB/s** |

Generating `byte_transpose`, `slices_to_blocks`, `aes_batch`, and
`counter_group` incurred **zero throughput regression** — CTR actually improved
slightly (~125 → ~128 MiB/s) and end-to-end arena/profile seal matches P18
(~31.0 MiB/s). Generating `gmul4` from the proved `v128` multiply loop drops
the opt-in `agg4` micro-benchmark from ~58.6 MiB/s (hand-written scalar-lane
loop) to ~31.7–32.1 MiB/s (~1.05x over generated strict), for the same reason
as `gmul`: the proved IR shifts `X` as a `v128` rather than in scalar `u64`
registers. Per the phase constraint this is stated honestly and no hand-written
fast path is kept.

## 9. Remaining C boundary (honest)

Every SIMD/crypto algorithm in `wasi/nmsimd/kernel.c` is now generated from a
Coq-proved program (`nm_gen_sbox`, `nm_gen_reverse16`, `nm_gen_transpose8`,
`nm_gen_byte_transpose`, `nm_gen_reassemble_blocks`, `nm_gen_slices_to_blocks`,
`nm_gen_aes_batch`, `nm_gen_counter_group`, `nm_ghash_mul_gen`, `nm_gen_gmul4`).
What remains hand-written in `kernel.c` is only linear-memory I/O plumbing and
outer buffer-length loops:

* `nm_arena_init`: `memory.size` / `memory.grow` allocation primitive.
* `nonce_bases`, `store_blocks`, `nm_ctr_xor`: byte-wise nonce expansion,
  partial-tail XOR (< 16 bytes), and the outer loop over 8-block groups.
* `load_block`, `store_block`, `agg_feed`, `agg_flush`, `agg_leftovers`,
  `ghash_strict`, `ghash_agg4`, `nm_ghash`: partial-tail zero-padding (< 16
  bytes) and the outer loops over AAD/ciphertext byte lengths.
* `nm_subword4`: 4-byte test oracle calling `nm_gen_sbox` for the ABI-shape
  selftest.

