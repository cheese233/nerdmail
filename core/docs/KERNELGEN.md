# KERNELGEN — generating part of the C SIMD kernel from Coq

> Status: P19. One component of `wasi/nmsimd/kernel.c` — the **GHASH field
> multiply** — is now generated from a Coq program whose interpretation is
> proved equal to an independent polynomial specification. The hand-written
> multiply remains the shipped default because the generated code is ~24%
> slower (measured below); the generator, the proof and the generated C are
> committed, and the gate runs the full vector set through **both**.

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
       | Oshl k | Oshr k | Osplat64 | Osplat32 | Oadd64 | Ocmpeq64
       | Oshuffle perm | Oextract n | Oinsert n | Oload off
       | Osignmask | Olowmask | Omulx | Oimm v
instr := dst <- op srcs            (IA dst op srcs)
prog  := [] | i :: p | Repeat n body
```

The interpreter fixes a 16-register file and a byte-addressable arena
(`state = { regs : v128 list; arena : nat -> nat }`). `run : prog -> state ->
state` executes `ia`/`store` and `Repeat` by iterating the body.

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

## 6. What is proved vs trusted — honestly

**Proved (Coq, no axioms):**

* `trace_sound`: interpreting a traced program equals evaluating its
  computation.
* `ghash_prog_correct`: the GHASH multiply program computes the independent
  polynomial spec `ghash_spec`.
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

Generated vs hand-written GHASH multiply, same wasmtime harness, same build
(`scripts/check-nmsimd-v128.sh`, 1 MiB and 8 MiB):

| variant | GHASH strict (1 MiB) | GHASH strict (8 MiB) | seal (1 MiB, staging) |
|---|---|---|---|
| hand-written (shipped default) | 37.6 MiB/s | 38.2 MiB/s | 37.2 ms |
| Coq-generated (`-DNM_GEN_GHASH`) | 28.6 MiB/s | 27.5 MiB/s | 48.8 ms |

The generated multiply is ~24% slower. Per the phase constraint, the
**hand-written version stays the shipped default** and the generated path is
kept behind `-DNM_GEN_GHASH`; the gate runs the full vector set through both.
The slowdown is expected: the generator prints the straightforward loop; it
does not yet reproduce `gmul4`'s four-way interleaving.

## 9. Remaining gap (honest)

* Only the GHASH multiply is generated. AES-256-CTR, the counter schedule, the
  bitslicing transposes and the block loop are still hand-written C.
* The composite-op lowering (§6 item 2) is tested, not proved.
* The generated multiply is slower, so it is not the default.
* The 8-block bitslicing transpose (24 shuffles + tree) was not generated this
  phase; it is the natural next component because it exercises `Oshuffle`.
