# The C SIMD kernel (P18)

> **Status: implemented and shipped.** `wasi/nmsimd/kernel.c` is the whole
> algorithm; `wasi/nmsimd/nmsimd.wat` is ABI glue (290 lines, no AES, no GHASH,
> no transposition); the two are merged into one wasm module by
> `scripts/build-nmsimd-kernel.sh` and linked into both artifacts. The gate is
> `scripts/in-container.sh check`, which builds the kernel (twice, for
> determinism), greps the WAT, links it into an artifact and runs the whole
> AEAD vector set through it. This document is the design record: why C, how the
> two modules fit together, the memory rule, the traps, and what it cost.

## 1. Why C

P15 wrote the AES-256-CTR and GHASH inner loops **by hand in WAT**: 1,406 lines
of hand-written WebAssembly, then 2,023 after P16 added the arena. It was
correct — the vector suite ran inside the artifact — but it was a cipher in an
assembly-like language: every one of the 115 S-box gates, every ShiftRows
shuffle, every per-block store had to be justified in a comment and checked by
eye. Review of that file was the phase's real cost, and it grew with every
optimisation.

The constraint that forced WAT was real but narrower than it looked:
`wasm_of_ocaml` compiles **bytecode**, which has no `v128`, so the vector
arithmetic could not be written in OCaml. It never had to be written in *WAT*:
`clang --target=wasm32 -msimd128` produces a wasm module with real `v128` code,
and `wasm_of_ocaml` accepts such a module as an ordinary **runtime module** —
the same slot `nmsimd.wat` already occupied. Probe 16
(`scripts/probes/16-c-kernel.sh`) established this end to end: a 732-byte
C kernel with 33 `v128` instructions injected into a real artifact, running a
1 MiB `v128.xor` loop at ~12.9 GiB/s, one call.

So P18 moved the algorithm to C and kept WAT for the one thing only WAT can do
in this artifact: touch WasmGC values. The project is **no longer pure OCaml**;
§9 states what that costs the trust argument.

## 2. The two-module architecture

```
  wasi/nmsimd/kernel.c          wasi/nmsimd/nmsimd.wat
  ┌────────────────────┐        ┌──────────────────────────────┐
  │ AES-256-CTR        │        │ (import "env" "memory")      │
  │  · 8-block batch   │        │ caml_nmbuf_*   GC <-> arena  │
  │  · counters        │        │ caml_nmsimd_*  i31 <-> i32   │
  │  · transposes      │  merge │ caml_nmsimd_v128_* 1 insn    │
  │ GHASH              │ ─────► │ caml_nmsimd_abi_*  shapes    │
  │  · strict + agg4   │        └──────────────────────────────┘
  │ S-box oracle       │                     │
  └────────────────────┘                     ▼
        kernel.wasm                    nmsimd.wasm  ──►  wasm_of_ocaml ──► code.wasm
```

The build is three commands (`scripts/build-nmsimd-kernel.sh`):

```
clang --target=wasm32 -O3 -msimd128 -nostdlib \
      -Wl,--no-entry -Wl,--import-memory -Wl,--allow-undefined \
      -o kernel.wasm wasi/nmsimd/kernel.c
wasm-merge kernel.wasm kernel wasi/nmsimd/nmsimd.wat shim -o nmsimd.wasm
wasm_of_ocaml --enable wasi wasi/nmsimd/_build/nmsimd.wasm prog.bc -o prog.js
```

`wasm-merge` is what makes the two halves one module: the shim's
`(import "kernel" "nm_ctr_xor")` is resolved against the kernel's export of the
same name, and both modules' `(import "env" "memory")` are resolved against the
host memory. binaryen needs the full proposal set
(`--enable-gc --enable-multivalue --enable-exception-handling
--enable-reference-types --enable-tail-call --enable-bulk-memory
--enable-nontrapping-float-to-int --enable-strings --enable-multimemory
--enable-simd`) for v128 *and* for the shim's WasmGC types, so the build wraps
`wasm-merge`/`wasm-opt`/`wasm-as` on `PATH` with those flags — `wasm_of_ocaml`
does not pass them (`docs/SIMD.md` §1.3a).

What the kernel exports is deliberately tiny — plain `i32` parameters, no
`(ref eq)`, because the runtime-module boundary belongs to the shim:

| export | meaning |
|---|---|
| `nm_arena_init(pages) -> base` | grow linear memory, return the new segment's base (or `-1`) |
| `nm_ctr_xor(rk, iv, src, dst, scratch, first, len)` | AES-256-CTR keystream XOR over the arena |
| `nm_ghash(h, aad, aad_len, ct, ct_len, out, mode)` | GHASH; `mode` 0 = strict, 1 = four-block aggregated |
| `nm_subword4(w) -> w'` | the S-box oracle the ABI selftest sweeps over all 256 values |

Everything else in the kernel is `static`.

## 3. The ABI, and the i31 trap

Every export of a `wasm_of_ocaml` runtime module takes and returns `(ref eq)`
— that is the documented contract, and exporting raw `i32` fails at the merge
with `type (ref (exact $func.N)) is not a subtype of (ref $func.N)`
(`docs/SIMD.md` §1.3). Conversion happens once, in the shim:

| OCaml | wasm | conversion |
|---|---|---|
| `int` | `(ref i31)` | `i31.get_s (ref.cast (ref i31) v)` / `ref.i31` |
| `int32` | boxed int32 | `Int32_val` / `caml_copy_int32` |
| `int64` | boxed int64 | `Int64_val` / `caml_copy_int64` |
| `bytes`/`string` | `(array (mut i8))` | `ref.cast (ref $bytes)`, read/written in place |

**`Int32_val` on an OCaml `int` traps.** `int` is an i31 in this backend, so
using the boxed-int32 accessor throws a cast failure. This one mistake caused
every earlier "cast failure" in P13–P16 and is why the shim has a `$i31` helper
and uses `Int32_val` in exactly two places, where the value really is a boxed
`int32`: the CTR counter (`first`) and the S-box oracle's argument/result.

## 4. The memory-ownership rule

The kernel imports the memory (`--import-memory`) and **owns** it: `nm_arena_init`
grows it and returns the base of the pages it just obtained. In wasm, address 0
is the start of linear memory, so an arena offset *is* a pointer, and the C code
reads and writes the arena directly.

The shim must also touch that memory — `caml_nmbuf_blit_in` reads a GC
`(array i8)` and writes the bytes into the arena, and only the module that can
see the GC heap can read that array. So the shim **imports** the same
`env.memory` and **declares no memory of its own**:

```wat
(import "env" "memory" (memory $mem 1))   ;; imported, NOT (memory ...)
```

The rule is one-way: a `(memory ...)` in the shim gives the merged module a
second, *separate* memory and the build breaks (probe 16). Importing gives one
memory instance and two import entries that alias it — which is what the merged
module shows (`2` memory imports, `0` memory declarations, asserted by
`build-nmsimd-kernel.sh`). Probe 17
(`scripts/probes/17-c-kernel-shared-memory.sh`) proves the aliasing at run time:
the kernel's `memory.grow` is visible to the shim's `memory.size`, a pattern the
kernel stores is read back through a WAT `i32.load8_u`, and a GC `bytes` blitted
by the shim into the arena is read back byte for byte by C. Probe 17 also
records the *other* candidate — exporting the kernel's memory and importing
`(import "kernel" "memory")` in the shim, which does collapse to one memory
entry but makes the artifact link fail with `Export name conflict: memory`.

**Consequence for the optimiser (a real trap).** C code must not turn an arena
offset into a pointer by adding it to a *null* base:

```c
#define MEM ((unsigned char *)0)
... MEM[off] ...            /* GEP from a null-pointer constant: UB */
```

clang 18 is entitled to fold that, and it does: the first P18 build returned an
all-zero partial GHASH block because the byte-wise tail loop had been optimised
away. The kernel converts the offset with `inttoptr` instead —
`(unsigned char *)(u64)off` — which is the same address with no null base for
the optimiser to reason about. Every arena access in `kernel.c` goes through
`mem(off)` / `cmem(off)`; do not reintroduce `MEM[...]`.

## 5. What stays in WAT, and why

`wasi/nmsimd/nmsimd.wat` is 290 lines and contains no cryptography. What is left
is there for one of three reasons:

1. **GC interop.** `caml_nmbuf_get8` / `set8` / `fill` / `blit_in` / `blit_out`
   move bytes between a GC `(array (mut i8))` and the arena. Only this module can
   read that array (`ref.cast (ref $bytes)` + `array.get_u`), so these loops
   cannot move to C, and they are the only loops in the file. They are the price
   of the architecture: C cannot read a GC array, so **every** bulk call stages
   through the arena now, and `Aes_gcm`'s old 4096-byte crossover threshold
   became 0 (§7).
2. **Boundary conversion.** `caml_nmbuf_grow`, `caml_nmsimd_ctr_xor_buf`,
   `caml_nmsimd_ghash_buf`: i31/`Int32_val` conversion, then one call into the
   kernel. The `$bytes` bodies P15/P16 carried are deleted.
3. **One-instruction primitives.** `caml_nmsimd_v128_*` (27 exports) are
   `Nmsimd.Int64x2`/`Int32x4`/`Int8x16` operations that are one wasm SIMD
   instruction each. A call into C would be slower than the instruction it wraps,
   and the shared selftest compares them against the extracted model.

`caml_nmsimd_abi_*` (6 exports) are the ABI-shape smoke test: identity over
`(ref eq)`, an i31 add, a `$bytes` length/byte read, an `Int64_val` →
`v128` → `int64` round trip, and the S-box oracle — which calls the kernel's
`nm_subword4` rather than carrying a second copy of the circuit.

The "no algorithm in the WAT" rule is **enforced**, not documented:
`build-nmsimd-kernel.sh` strips comments and string literals from the shim and
fails if `aes|ghash|sbox|round|transpose|shuffle|gmul|ctr` survives, rejects any
`i8x16.shuffle` outright (every constant-index permutation is in C), and fails
above 300 lines.

## 6. The kernel itself

* **Layout** — unchanged from P15: 8 blocks per batch, 8 `v128` slice registers
  in the canonical Käsper–Schwabe layout, SubBytes = the 115-gate
  Boyar–Peralta network (one copy), ShiftRows = one `i8x16.shuffle` per slice,
  MixColumns = the xor/xtime network over bit planes, 14 looped rounds.
  The gate list is a transcription of the same network `lib/nmcore/aes_bs.ml`
  carries; the S-box sweep through `nm_subword4` is what pins it.
* **Round keys** — the kernel does **not** schedule keys. OCaml builds the
  1920-byte bitsliced blob (`Aes_bs.v128_round_keys`, Coq-mirrored) and the
  kernel loads one `v128` per slice.
* **Counters** — the J0 constant part becomes eight per-slice masks once per
  call; each group's four counter bytes are gathered with two `i8x16.shuffle`
  and one `transpose8` per half, exactly as before.
* **Ciphertext** — a 24-shuffle byte transpose, one `transpose8` per column
  word, then a four-level two-source shuffle tree into eight per-block
  registers, so a full block is one `v128.load` + xor + `v128.store`. A partial
  tail block goes through the caller's 16-byte arena scratch.
* **GHASH** — the table-free 128-iteration reflected multiply, written twice:
  `nm_ghash_strict` (one block at a time, the P15/P16 reference) and
  `nm_ghash_agg4` (four chains interleaved, `Z' = Z·H⁴ ^ X₁·H⁴ ^ X₂·H³ ^
  X₃·H² ^ X₄·H`), dispatched on a `mode` argument so OCaml keeps
  `default_ghash = Strict` and the aggregated variant is opt-in
  (`Nmsimd.ghash_agg4`) until it is wanted. Both are the *table-free* multiply,
  so aggregation changes the schedule, never the indexing: it stays constant
  time.
* **Constant time** — fixed boolean circuit, public loop bounds (round, block
  count, 128 GHASH iterations), no array indexed by a key/plaintext/state
  dependent value, no branch on a secret. The only secret-dependent values are
  operands of `v128` boolean/arithmetic instructions.
* **No libc** — `-nostdlib`, no allocation, no data segments, no globals. The
  module is one imported memory and four exported functions.

## 7. Staging: the price of C in a WasmGC world

C cannot read a GC `(array i8)`, so every bulk call now copies through the
arena. The only alternative to the whole-message path (`seal_arena` /
`open_arena`, which stage the message once in and once out) is the "legacy"
path, where `Nmsimd.ctr_xor` and `Nmsimd.ghash` each stage on their own — the
1920-byte round-key blob twice, the message twice. The whole-message path wins
at every size, so `Aes_gcm.arena_threshold` went from **4096 to 0**
(`docs/NMBUF.md` §7 measured the old crossover; that comparison no longer
exists). Measured inside the artifact by `test/unit/test_nmsimd_v128.ml`
(printed by the gate), seal `Never`/`Force` ratio:

| message | legacy path | whole-message arena | ratio |
|---|---|---|---|
| 9 B | 105,377 ns | 102,125 ns | 1.03x |
| 1 KiB | 138,939 ns | 133,494 ns | 1.04x |
| 4 KiB | 241,437 ns | 230,603 ns | 1.05x |
| 64 KiB | 2,283,889 ns | 2,150,656 ns | 1.06x |
| 1 MiB | 35,124,083 ns | 32,871,308 ns | 1.07x |

(Timings, one gate run; they move ±2 % between runs, the ratios do not.)

The absolute numbers say something else worth reading: a 9-byte seal costs
~100 µs, i.e. the fixed cost (AES-256 key schedule + bitslicing in OCaml + six
arena allocations + the kernel's own prologue) dominates anything below ~64 KiB.
That was already true in P16 and is not a kernel property.

## 8. Verification and determinism

* **Whole AEAD set through the new path** — `scripts/check-nmsimd-v128.sh` links
  the real module into `test/unit/test_nmsimd_v128.ml` and runs it under
  wasmtime: the S-box sweep (all 256 values through `nm_subword4`), FIPS 197 C.3,
  SP 800-38A F.5.5, GCM spec 13–16, all 66 Wycheproof AES-256 cases, the derived
  tamper matrix, payload sizes 0…1 MiB+1, and an NMC3 seal→wrap→open round trip.
  The shared 13-group selftest (`test/unit/test_nmsimd.ml`) also runs on this
  backend and compares every fine-grained operation against `Nmsimd_ref` (the
  extracted Coq model) *and* the direct OCaml implementation.
* **Three-way differential for the bulk kernels** — the C CTR stream is compared
  byte for byte against the direct OCaml bitslice (`ctr_ref`) and against
  `Nmcore.Aes_bs`, and the C GHASH is compared against the independent table
  implementation; the aggregated GHASH is additionally compared against the
  strict chain on random, all-zero, all-one and 4-block-boundary inputs.
* **Determinism** — `build-nmsimd-kernel.sh` compiles and merges twice and
  fails if the two SHA-256 values differ (clang, wasm-merge and the source are
  all the inputs; there is no timestamp in the module). `check-nmsimd-v128.sh`
  rebuilds both artifacts twice under `CHECK_NMSIMD_DETERMINISM=1`.
* **No dead exports** — the build script asserts the exact export list (42) and
  the kernel's exact export list (4).
* **Seal-only audit** — unchanged and still PASS: the kernel adds no import
  other than the memory it already owned, and no export to the artifact
  (runtime-module exports are internal after the merge). The artifact's imports
  are still exactly the ten `wasi_snapshot_preview1` functions
  (`docs/WASI.md` §3) and its exports are still `_start` + `memory`.
* **nmbuf leak check** — every suite still asserts zero live blocks at the end;
  the staging buffers are `with_buffers` scoped.

## 9. What this costs the trust argument

Stated plainly: **the shipped crypto core is no longer pure OCaml.**

* The **machine-checked** part is unchanged: `NmSimd.v` (the vector algebra and
  the 8×8 transpose identity), `NmPad`, `NmNonce`, `NmMkem`, `NmLog`, `NmCert`,
  `NmPerms`, `NmTime` are extracted and byte-checked against the OCaml that uses
  them, and the AES-256 key schedule plus the round-key bitslicing remain in
  OCaml (`Aes_bs.v128_round_keys`), so the *key* path is still the proved-and-
  reviewed one.
* The **bulk kernels are C**: the 115-gate S-box network, the round function,
  the transposes and the GHASH multiply are now ordinary C that no proof
  covers. The proof obligation moved from "the WAT transcription matches
  `NmSimd.v`" to "the C transcription matches, and is byte-identical to the
  OCaml/Coq-checked implementations on the vector set". That is a *testing*
  argument where there used to be a (thin) proof-and-review argument: the
  S-box sweep pins the network to `Aes.sbox` for all 256 inputs, and the AEAD
  vectors pin the rest end to end.
* What is *gained*: a kernel that a cryptographer can read as C, one source of
  truth for the gate list (the same Boyar–Peralta order as `aes_bs.ml`), no
  hand-written assembly to re-audit, and a build that fails if anyone puts
  algorithm back into the WAT.
* What is *given up*: the "every line of the artifact's crypto is OCaml" claim
  that held from P0 to P17, and the ability to review the hot path without
  also reviewing a C compiler's output. The generated code is not verified;
  only the behaviour is, against the vector set and the OCaml reference.

**P19 update — one component is now generated *and* proved.** The **GHASH
multiply** is no longer only hand-written C. `lib/nmverified/theories/NmGen.v`
defines a `v128` model, a shallow register IR (with `Repeat`), a generic
`trace_sound`, and proves `ghash_prog_correct : run_prog ghash_prog (init a b) =
ghash_spec a b` against an independent polynomial specification; the C is
printed from the proven program by `tools/gen_kernel` into the committed
`wasi/nmsimd/kernel_gen.h`, which `kernel.c` includes. The gate runs the full
GHASH vector set through the generated multiply. The remaining trust step is
clang's lowering of the intrinsics (plus the fixed lowering of a few composite
ops), not a VST-style proof of C. Since P20 round 3 the generated multiply is
the shipped default — the `-DNM_GEN_GHASH` switch and the hand-written loop are
deleted; it measures ~21% slower on the pure-multiply harness and ~12% slower
end-to-end (reported honestly in `docs/KERNELGEN.md` §8, not hidden behind a
hand-written fast path). See `docs/KERNELGEN.md` for the model, the IR, the
theorem names and the honest remaining gap.


**P20 update — the S-box is generated *and* proved, and the hand-written network
is deleted.** The 115-gate Boyar–Peralta circuit is now the Coq program
`NmGen.sbox_prog`; `NmSbox.sbox_prog_correct` proves (`Print Assumptions`:
closed) that interpreting it equals an independent algebraic AES S-box (GF(2^8)
inverse + affine map) for all 256 bytes. `tools/gen_kernel` emits
`nm_gen_sbox()` into `kernel_gen.h` and `kernel.c` calls it; the hand-written
network is gone. So the S-box — the part this doc called "ordinary C that no
proof covers" — is now covered: the operation sequence is proved from a
specification, and only clang's intrinsic lowering is trusted.

**P20 round 2 — the v128 byte reversal is also generated *and* proved.** The
GHASH big-endian `reverse16` is one `i8x16.shuffle`; it is now
`NmGen.reverse16_prog`, proved equal to an independent index spec
(`NmRev.reverse16_prog_correct`: byte `i` of the result is byte `15-i` of the
input; `Print Assumptions` closed), emitted as `nm_gen_reverse16()`; the
hand-written shuffle is deleted and `load_block`/`store_block` call the generated
one. Throughput is unchanged (same single instruction). The transposes,
`aes_batch`, the counter/CTR loop and the GHASH `gmul4`/state machine remain
hand-written C; see `docs/KERNELGEN.md` §9 for the exact residual.

**P20 round 3 — the generated GHASH multiply is now the only build.** The
`#ifdef NM_GEN_GHASH` and the hand-written 128-iteration loop are deleted from
`kernel.c`; `gmul` is a one-line call to `nm_ghash_mul_gen()`
(`NmGen.ghash_prog_correct` is the theorem). So the shipped kernel has **no
hand-written GHASH multiply and no compile-time switch**. The generated loop is
a little slower than the deleted one (≈21% on the isolated multiply, ≈12% on
end-to-end seal; `docs/KERNELGEN.md` §8). The remaining hand-written bodies are
the transposes, `aes_batch`, the counter/CTR loop, and the GHASH `gmul4`/
aggregation state machine (`gmul4` is used only by the opt-in `mode 1`
aggregated path; the default `mode 0` uses the generated `gmul`).

**P20 round 5 — the 8x8 bit transpose is generated *and* proved too.** The
three-stage SWAR butterfly is now `NmGen.transpose8_prog` (three `tp8_stage`s
over per-lane `Oshl64`/`Oshr64` and an `Oimm` mask each). `NmTp8.v` proves
`swar64_eq` (one 64-bit lane equals `NmSimd.v_transpose8`) and the program-level
bridge `transpose8_prog_correct : run_prog transpose8_prog (init1 v) = v_tp8x2 v`
(`Print Assumptions`: closed); `tools/gen_kernel` emits `nm_gen_transpose8()`,
the hand-written SWAR body is deleted, and `counter_group`/`slices_to_blocks`
call the generated function. Throughput is unchanged (same `i64x2`/`v128`
sequence, inlined). The residual hand-written bodies are now
`byte_transpose`/`slices_to_blocks`' shuffle network, `aes_batch`, the counter
gather/CTR loop, and the GHASH `gmul4`/state machine; see `docs/KERNELGEN.md`
§9 for the exact list and what IR each needs.


## 10. Building and gating

```
scripts/build-nmsimd-kernel.sh            # clang + merge + all assertions + link/run
scripts/build-nmsimd-kernel.sh --no-link  # the same without the wasm_of_ocaml step
scripts/check-nmsimd-v128.sh              # the vector harness (calls the build)
scripts/in-container.sh check             # the whole gate; --no-wasm skips the wasm part
```

The dev image needs `clang` and `lld` (Ubuntu 24.04: **clang 18.1.3**, LLD
18.1.3). `core/docker/Dockerfile` installs them as their own layer, after the
OCaml toolchain, so bumping the C compiler never invalidates the opam install.