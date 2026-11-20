# SIMD (v128) on the Worker artifact — findings and the decision

This note records what WebAssembly `v128` can and cannot do in this project's
toolchain, with the exact reproductions, and what a real SIMD path would
require. It is referenced from [`NMSIMD.md`](NMSIMD.md) §1/§4, [`AEAD.md`](
AEAD.md) §5 and §6 and [`BUDGET.md`](BUDGET.md).

## 1. The facts

### 1.1 Cloudflare Workers supports WebAssembly SIMD

`developers.cloudflare.com/workers/runtime-apis/webassembly/` lists the
proposals supported by the Workers runtime, and SIMD (`simd128`) is on that
list. Workers CPU-time limits are on
`developers.cloudflare.com/workers/platform/limits/`: **Free 10 ms** per
invocation, **Paid** with a **default 30 s** per HTTP request and a 5-minute
maximum. The budget analysis in [`BUDGET.md`](BUDGET.md) uses those two
numbers.

### 1.2 `wasm_of_ocaml` 6.5.0 cannot emit `v128`

The build compiles OCaml **bytecode** with `wasm_of_ocaml 6.5.0 --enable wasi`
(see `scripts/build-wasi.sh`). Its instruction set has no `v128` type and no
SIMD instruction: the only "simd"-named primitives it knows are the scalar
`caml_simd_float32_*` helpers, which operate on one `float` at a time. There is
no way to make the OCaml compiler produce a `v128` value or operation.

Verified on the artifacts themselves:

```sh
wasm-objdump -d dist/nmcore.wasm | grep -c v128      # 0
wasm-objdump -x dist/nmcore.wasm | grep -i simd      # (no output)
```

Every operation in `dist/nmcore.wasm` — including everything in
`lib/nmcore/aes_bs.ml` — is scalar `i64`/`i32` code. That is the premise of the
bitslicing approach: 64-way bit parallelism inside an `Int64` is available to
the compiler; 128-way `v128` parallelism is not.

### 1.3 How a hand-written `v128` module actually links: the `(ref eq)` ABI

`wasm_of_ocaml … [RUNTIME_FILE] prog.bc -o prog.js` accepts JavaScript and
**WebAssembly** files as runtime files: the `.wat`/`.wasm` argument is merged
into the artifact as module `env`. The P13 rounds concluded from six failed
variants that the merge rejects user modules; **that conclusion was wrong**,
and P14 corrects it here.

The documented contract is
<https://ocsigen.org/js_of_ocaml/latest/js_of_ocaml/wasm_runtime.html>:

> Define a primitive by exporting a Wasm function with parameters and return
> value of type `(ref eq)`.

So a user runtime module must export, for every primitive,

```wat
(func (export "caml_foo") (param $x (ref eq)) (param $y (ref eq)) (result (ref eq)) ...)
```

Our module exported raw `i32`/`i64` parameters and results. The merge then
computed the exact heap type of *our* export (`(ref (exact $func.N))`) for the
generated `env` import, which does not match the non-exact function reference
the artifact calls through — hence

```
Type mismatch when importing function caml_v1 from module env:
type (ref (exact $func.0)) is not a subtype of (ref $func.0)
```

for every variant, SIMD or not. That message is the toolchain reporting *our*
signature, not an upstream bug. With `(ref eq)` throughout the module links and
runs: `scripts/probes/12-refeq-abi.sh` links a four-primitive module and prints
`ident 7 = 7`. (Probe 12's own `i31` add then crashed at runtime — it returned
a boxed Int32 where OCaml expects an i31 immediate. That was a bug in the
throwaway probe; the working shapes are the five exports
`scripts/build-nmsimd-wat.sh` asserts.)

The other two facts from P13 still hold, and this is how they are handled:

**(a) The SIMD flag still has to be forced.** `wasm_of_ocaml`'s `binaryen.ml`
passes `--enable-gc --enable-multivalue --enable-tail-call --enable-memory64 …`
to `wasm-merge`, but not `--enable-simd`, so a `.wat` with `i32x4.add` fails
with `unrecognized instruction`. `scripts/build-wasi.sh` puts
`wasm-merge`/`wasm-opt`/`wasm-as` wrappers on `PATH` that append
`--enable-simd` for that one invocation; with them the merge succeeds. The
`--enable-simd` flag is thus still needed, but it is a build detail, not a
blocker. `scripts/build-nmsimd-wat.sh` runs the same wrapper pattern.

**(b) No staging bridge was needed through P15; P16 adds an optional arena.**
OCaml `string` and `Bytes.t` are `(array (mut i8))` in the WasmGC heap, and the
module reads and writes them **in place**:

```wat
(type $bytes (array (mut i8)))
(array.get_u $bytes arr i)                  ;; read a byte, no copy
(array.set $bytes arr i (i32.const 0x2a))   ;; write a byte, no copy
```

A `v128` is rebuilt from 16 `array.get_u`s (and written back with 16
`array.set`s) once per 16-byte block, which is ~1–2 % of a full AES batch. P16
adds the optional `nmbuf` arena for messages above 4 KiB: the module imports
the artifact's existing linear memory and the kernels take `off/len` (§4). The
`$bytes` path remains, is still the small-message path, and is the oracle the
arena is compared against.

**(c) A JS `//Provides:` host is still not a route.** JavaScript cannot see our
`v128` values at all, and a byte-by-byte JS SIMD emulation would lose to the
scalar OCaml it replaced.

**(d) Data representation across the boundary.** The module converts, in both
directions: OCaml `int`/`char`/`bool` are `(ref i31)` (`i31.get_s` /
`ref.i31`); `int32`/`int64` are boxed structs (`Int32_val`, `Int64_val` /
`caml_copy_int32`, `caml_copy_int64`); `string`/`bytes` are the `$bytes` array
above. Two consequences are documented in [`NMSIMD.md`](NMSIMD.md) §4: a
32-bit lane cannot round trip through an OCaml `int` (it is 31 bits under
wasm_of_ocaml), so the `Int32x4` entry points that must stay exact use `int32`.

**(e) Reproduce it:**

```sh
bash scripts/probes/12-refeq-abi.sh     # (ref eq) links; prints ident 7 = 7
bash scripts/build-nmsimd-wat.sh        # our module: assembles, links, runs 5 ABI shapes
bash scripts/check-nmsimd-v128.sh       # the shared selftest + the kernel harness, under wasmtime
```

### 1.4 `Int64` costs the same as `int`, and `int` is 31 bits under wasm32

`scripts/probes/03-op-costs.sh` measures (native / wasmtime, ns per op):

| operation | native | wasm |
|---|---|---|
| `Int64.logxor` in a register | 0.78 | 0.81 |
| `Int64` shift+or | 0.56 | 0.81 |
| `int xor` on a ref | 1.59 | 2.89 |
| `Int64` array read | 0.86 | 5.81 |
| `Bytes.get`+`set` | 2.62 | 7.93 |

`Int64` arithmetic is not slower than `int` (the wasm backend maps it to `i64`
WasmGC fields/locals), and the plain `int` is only 31 bits wide on wasm32
(`0x5a5a5a5a` truncates), so **all** 128-bit lane work in `aes_bs.ml` and the
GHASH tables uses `Int64`. The same probe is why the hot loops keep their
values in local `let`/`ref`s (0.8 ns/op) instead of `Int64` arrays (5.8 ns/op)
and why byte-at-a-time loops are the expensive primitive (7.9 ns/op).

## 2. What the real `v128` path took, and what it delivered

The P13 list of prerequisites was almost right, but item 1 was a
misdiagnosis and item 3 does not exist:

1. **The `(ref eq)` export typing** (§1.3). This was the whole blocker: no
   upstream fix was needed, and none was made — the module was rewritten to the
   documented signature. 35 exports now, all `(ref eq)`-typed.
2. **The SIMD flag.** `wasm-merge`/`wasm-opt`/`wasm-as` wrappers appending
   `--enable-simd`, put on `PATH` for the `wasm_of_ocaml` invocation in
   `scripts/build-wasi.sh` (§1.3a).
3. **No staging bridge needed for C.** `wasm_of_ocaml` takes the C module as a
   *runtime module*, so the kernel's `v128` code lives in the same artifact and
   the same linear memory; the only staging left is the GC-array-to-arena copy
   (§4), which is also why `Aes_gcm`'s arena threshold is now 0.
4. **The kernels — C, since P18.** `wasi/nmsimd/kernel.c` (compiled with
   `clang --target=wasm32 -O3 -msimd128`) is the whole algorithm: the 8-block
   canonical Käsper-Schwabe batch (SubBytes = the 115-gate network once,
   ShiftRows = one `i8x16.shuffle` per slice, MixColumns = the xor/xtime
   network, AddRoundKey = 8 xors, 14 looped rounds), the counter schedule, the
   transposes, and both GHASH variants (strict, and the four-block aggregated
   opt-in). `wasi/nmsimd/nmsimd.wat` is **ABI glue only** — 290 lines, 42
   exports, no AES, no GHASH, no transposition, enforced by a grep gate in
   `scripts/build-nmsimd-kernel.sh`. The AES-256 key schedule and the
   bitslicing of its 15 round keys stay in OCaml (`Aes_bs.v128_round_keys`, a
   1920-byte blob) because they are Coq-mirrored.
   The history that led here: P14 shipped a *generated* WAT module (282 KB,
   `gen_nmsimd.py`), P15 deleted the generator and hand-wrote the same layout
   in 1,406 lines, P16 added the arena (2,023 lines). P18 deleted the
   hand-written cipher altogether — see [`KERNEL.md`](KERNEL.md) for why, and
   for what it costs the trust argument. The drift control is behavioural and
   now partly structural: the S-box sweep plus the full FIPS/SP 800-38A/GCM/
   Wycheproof/payload-size/NMC3 vector set runs inside the wasm artifact, *and*
   the WAT cannot contain algorithm without failing the build.
5. **Measured, not estimated.** `nmcore.wasm`, 1 MiB, same host, before/after
   (`bench` inside the artifact):

| operation | P13 | P14 | P15 | P16 | P18 (C) |
|---|---|---|---|---|---|
| AES-blocks (direct OCaml path, unchanged) | 8.6–9.0 MiB/s | 8.3–9.1 | 8.6–9.0 | 8.4–8.8 | 8.5–8.8 |
| CTR | 10.4–10.8 | 69.2–69.4 | 87–91 | 87.4–88.1 | see [`KERNEL.md`](KERNEL.md) §7 / [`AEAD.md`](AEAD.md) §6.7 |
| GHASH (strict, the only client path) | 3.0–3.5 | 31.2–32.8 | 32.0–32.6 | 29.5–32.6 | idem |
| `seal` (strict) | 1.5–1.7 | 21.4–21.8 | 22.3–23.0 | 23.7–24.7 | idem |
| `open` | 2.0–2.2 | 21.5–22.2 | 22.4–23.5 | 23.2–24.3 | idem |

The AES-blocks column does not move because it is the direct OCaml bitslice on
every artifact (§2 item 4); P15's canonical layout shows up in CTR (+29 %),
seal (+5.6 %) and open (+5 %), with GHASH flat and nothing regressing more than
5 %.  P16's arena buffer adds +5.0 % to seal and +9.2 % to the Worker ABI entry
point, with CTR/GHASH flat ([`AEAD.md`](AEAD.md) §6.6). P18 keeps the same
layout and the same arithmetic in C; LLVM's scheduling is not guaranteed to
beat the hand-tuned loop, so the C numbers are reported as measured, including
the columns where they are worse ([`KERNEL.md`](KERNEL.md) §7). The estimate in
P13 was "2–4x on AES, 1.5–2.5x on GHASH"; the measured GHASH gain from P13 to
P15 was ~10x, because the whole loop left the boxed-`Int64` world for
registers.

## 3. The P13 answer, updated by P14

P13 shipped the *operations* as a library with the v128 module written and
assembler-checked; P14 made that module link, run and ship:

* `lib/nmsimd` gives the OxCaml-shaped API with three backends: the extracted
  Coq reference (`NmSimd.v` → `Nmsimd_ref`, the default for native builds and
  the proof), a pure-OCaml native-word backend (`NMSIMD_BACKEND=fast`,
  byte-checked against the model) and the `v128` backend
  (`NMSIMD_BACKEND=v128`), which is what `scripts/build-wasi.sh` builds for both
  artifacts;
* the reference backend is *proved*, not merely tested: the boolean laws, the
  whole-vector shift laws and zero-fill, the bit/lane round trips, the full
  lane-level equations and the AES bitslice packing bijection are all in
  `NmSimd.v` ([`NMSIMD.md`](NMSIMD.md) §5). P14 adds the 8x8 transpose identity
  the unpacker uses and the CTR counter rule (§13 of the theory), with no
  deferred statement;
* the kernels are written once against the API and now also in the artifact:
  `Aes_gcm.ctr_xor`/`seal`/`open_` call `Nmsimd.ctr_xor` and `Nmsimd.ghash`
  when `Nmsimd.bulk_available`, and fall back to the direct OCaml paths for
  native builds and for a future non-SIMD target. Both paths are exercised by
  the vectors: the native test suite runs the direct one, the artifact selftest
  and `scripts/wasi-smoke.sh` run the bulk one
  (`nmcore` `kat` → `aead-gcm-14`, `nmkem` `kat` → `aead-ct`, same bytes);
* the abstraction cost is still measured and printed by `bench_aead`: with the
  proved backend one GHASH multiply through `Nmsimd.Int64x2` costs ~23–27 ms
  against ~1.6 µs for the direct block, the native `fast` backend ~0.17–0.24 ms
  (~65–150x, [`NMSIMD.md`](NMSIMD.md) §6). That is why the *fine-grained* API
  is not the hot path even on v128 — the bulk entry points are.

The shipped seal path is therefore no longer the bitsliced scalar one: with
`NMSIMD_BACKEND=v128` in both artifacts the Worker's `profile seal` is
**~23.0 MiB/s** and the client constant-time `seal`/`open` are
**~22.8/23.0 MiB/s** on this host (P15, same-host A/B), while the native build
is unchanged at ~20 MiB/s ([`BUDGET.md`](BUDGET.md) §2/§4). The full vector set
— FIPS 197 C.3, SP 800-38A F.5.5, GCM spec 13-16, the Wycheproof AES-256
subset, the derived tamper matrix, payload sizes through 1 MiB+1 and an NMC3
round trip — runs inside the wasm artifact from `in-container.sh check`.
## 4. Probe 13: a bigstring-style buffer in linear memory — implemented, measured

A custom buffer whose bytes live in the shared linear memory (`v128.load`/
`v128.store` reachable directly, an `off/len` handle in the OCaml heap instead
of a GC array) was probed in P16-prep, because it is the natural way to remove
the last per-byte work from the kernels
(`scripts/probes/13-linear-arena.sh`, `13b-linear-arena-stages.sh`). **P16
implemented it** as `lib/nmbuf` and the arena kernels, so this section now
records what the probe established, what the implementation measured, and
which part of the original estimate was wrong.

* **The arena works.** `(import "env" "memory" (memory $mem 1))` resolves
  against the runtime's memory in the merged artifact, the module instantiates,
  and `memory.grow` + `v128.store`/`v128.load` on the grown pages is the
  expected shape for an arena. (Two caveats found on the way: a second
  `(memory)` would need multi-memory, which Workers support is unverified, so
  the arena uses the one memory the artifact already exports; and an export
  with *zero* parameters trips the same `(ref exact $func.N)` mismatch as raw
  `i32` exports, so every export needs at least one `(ref eq)` parameter. The
  runtime does not export `caml_string_get`-style accessors, so a GC array can
  only be read through the `$bytes` cast — which is why `blit_in`/`blit_out`
  are byte loops inside WAT. Probe 13 as first committed also passed OCaml
  `int`s through `Int32_val` and trapped; it is corrected to i31 in this phase,
  and the same i31 discipline is what `lib/nmbuf` uses.)
* **A second grow is not necessarily adjacent.** Probe 13 now measures it:
  the OCaml runtime grew linear memory between two of our grows, so
  `arena_init 16` followed by `grow_more 16` returns bases 262,144 and
  1,441,792. The allocator therefore tracks *segments* (one per grow) instead
  of assuming one contiguous region; the `Bytes` store always grows
  contiguously and the segment merger makes that transparent.
* **Staging cost.** One 1 MiB `blit_in` + `blit_out` measured **4.25-4.37 ms
  (458-470 MiB/s)** inside `dist/nmcore.wasm` — not the 5.7 ms the raw probe
  reported, but the same order. For a seal that is ~2.2 µs/KiB, against a
  kernel saving that scales with the message.
* **What the probe got right and wrong.** Right: the kernels are not load-bound
  in *op count*, so the change is single-digit percent, and GHASH's dependency
  chain is the bottleneck. Wrong: it concluded the arena would not pay. The
  measured result is **+5.0 % on the seal column and +9.2 % on the Worker ABI
  entry point** at 1 MiB (+6 % at 8 MiB), because the vector store removed more
  of the CTR loop than the op count suggested and the staging is amortised over
  CTR + GHASH.
* **P18 made the staging unconditional.** The arena is now the *only*
  representation the kernels can read, because they are C and C cannot read a
  GC `(array i8)`. `Aes_gcm.arena_threshold` is therefore 0: the whole-message
  path stages once, while the alternative stages the round-key blob twice and
  the message twice, and it wins at every measured size (1.04x at 9 B to 1.07x
  at 1 MiB, [`KERNEL.md`](KERNEL.md) §7). The `$bytes` design survives only as
  the fine-grained `caml_nmsimd_v128_*` primitives, which read nothing.

Conclusion, updated twice: the arena is the right representation for messages
of every size now that the kernels are C. The four-block-aggregated v128 GHASH
that P16 deferred is **implemented** (`nm_ghash_agg4`), but it is opt-in and
`default_ghash` stays `Strict`, so the shipped column does not depend on it.
Nothing structural is left without carry-less multiply or AES-NI, neither of
which wasm 2.0 offers.
## 5. Can the logic live in OCaml and only glue stay in WAT?

Short answer: **no for the kernels, and the reason is the ABI, not taste.** The
numbers are both already in this repo, so this is a derived result rather than a
new opinion:

| quantity | value | where it comes from |
|---|---|---|
| one OCaml → wasm call carrying a v128 operation | **15–33 ns/op** | P13's per-operation `Nmsimd` API, measured **in the shipped artifact** (`NMSIMD.md` §6: a 256-byte AES batch via the per-op API costs 0.38–0.83 ms ≈ 25 000 calls) |
| the same operation inside a kernel | **≈ 0.6 ns/op** | the shipped CTR column, 88 MiB/s over ~17.5 v128 ops per byte |
| penalty | **23–51x** | ratio |

Projected over the real op counts (AES-256/CTR ≈ 17.5 v128 ops per byte, GHASH
≈ 40 per byte), an all-OCaml algorithm would run at **AES ≈ 1.7–3.7 MiB/s,
GHASH ≈ 0.8–1.6 MiB/s, seal ≈ 0.5–1.1 MiB/s** — a 20–50x regression against the
24 MiB/s that ships, i.e. a 25 MiB mail would take ~25 s of Worker CPU instead
of 1.14 s. The bridge exists because `wasm_of_ocaml` compiles **bytecode**, which
has no `v128` and no way to ask for one; every crossing has to box arguments as
`(ref eq)` and unbox the result.

What this means concretely for the tree today — the split moved one step
further in P18: the kernels left WAT for C, so the WAT module is now *only*
glue:

| in `wasi/nmsimd/nmsimd.wat` (290 lines, 42 exports) | count |
|---|---|
| one-instruction glue (`caml_nmsimd_v128_*`, 27) | 27 |
| GC-array <-> arena glue (`caml_nmbuf_*`, 7) | 7 |
| ABI smoke exports (`caml_nmsimd_abi_*`, 6) | 6 |
| kernel call-throughs (`ctr_xor_buf`, `ghash_buf`) | 2 |
| **algorithm** | **0** |

Everything algorithmic that *can* be expressed elsewhere already is: the AES-256
key schedule (`Aes.round_key`) and the bitslicing of the 15 round keys into the
1920-byte blob are OCaml (and Coq-mirrored); `J0`, the length policy, the buffer
offsets, GHASH's mode selection, arena allocation and all protocol logic are
OCaml; the AES and GHASH inner loops are C ([`KERNEL.md`](KERNEL.md)). The only
loops left in WAT are the five GC-array copies, which no other language can
express in this artifact.

Three ways to get *more* than that, with what each costs:

1. **A VM** — OCaml emits a command stream, WAT interprets it (logic as data,
   interpreter as glue). Each VM instruction needs ~10–15 WAT operations to
   fetch and dispatch a register-indexed `v128` op (registers cannot be indexed
   dynamically in WAT, so they live in a GC array of `v128`), against 1 for the
   hand-written kernel: an estimated **3–8x** slowdown. Not measured (the
   minimal VM module trips the same exact-heap-type merge fragility documented
   in §1.3), and P18 made it moot.
2. **Fork `wasm_of_ocaml` to emit `v128`** from OCaml intrinsics (an
   OxCaml-`Simd`-shaped surface mapped to real `v128`). This is the only route
   that puts the algorithm in OCaml *and* keeps full speed. It means vendoring
   and pinning a patched third-party compiler — a dependency and maintenance
   decision, not a code change, and one this repo has deliberately avoided.
3. **Move the kernels to C** — the route P18 took ([`KERNEL.md`](KERNEL.md)).
   A C `-msimd128` module is an ordinary `wasm_of_ocaml` runtime module, so no
   toolchain is forked and no VM is written: the algorithm is C (which a
   cryptographer can read) and the WAT keeps only the GC-interop glue that no
   other language can express. The cost is the trust argument (§9 of
   [`KERNEL.md`](KERNEL.md)): the kernels are no longer OCaml or Coq-derived,
   only byte-checked against the OCaml/Coq reference.
## 6. Does whole-program `wasm-opt` rescue "SIMD as OCaml values"?

The proposal: make every v128 operation a **single-instruction `.wat` primitive**,
mark it pure, and let whole-program `wasm-opt` (`--inlining` + `--heap2local`)
inline the calls and escape-analyse the boxing away, so OCaml orchestration ends
up as raw `v128` code. Two of those four claims hold, two do not — measured with
`scripts/probes/15*` on binaryen 133:

| shape (all boxed as `(struct (field v128))`) | inlined? | `struct.new` after `-O3 --closed-world --inlining-optimizing --heap2local --gufa` |
|---|---|---|
| `(ref eq)` params, mutable field | yes, 4 calls -> 0 | **5 -> 5** (inlining duplicated them into the loop; none removed) |
| `(ref $reg)` params, immutable field | yes, 3 -> 0 | **4 -> 4** |
| `(ref $reg)` params, mutable field | yes, 3 -> 0 | **4 -> 4** |
| two `i64` fields, no v128 at all | yes, 3 -> 0 | **2 -> 2** |

So:

* **Single-instruction primitives + `-O3` inlining works.** The per-operation
  *call* really does disappear: call sites collapse to zero and the v128
  instruction lands in the caller. This is worth knowing — it means the call
  overhead is not what makes fine-grained OCaml orchestration slow.
* **`--heap2local` does not fire on any of these shapes**, including a struct of
  two plain `i64` fields in a loop with no casts and no exported helper that
  returns the type. It is not a v128-field limitation; the pass is simply too
  conservative for loop-carried, repeatedly allocated values of a type that is
  visible to the linker. The allocation therefore survives, and it — not the
  call — is what costs: one `struct.new` per operation.
* **A `//Pure` (or primitive-`\`Pure`) marker cannot help here.** wasm has no
  purity attribute for functions, so `wasm-opt` cannot use it; the tag only
  exists in the OCaml-side primitive registry (`generate.ml`'s
  `specialized_primitives`), which is exactly the table user primitives cannot
  reach.
* `--closed-world` is legitimate for the shipped artifact (nothing outside the
  module can name its types) and is worth adding for the other GC passes, but it
  does not make `--heap2local` fire on this pattern.

Consequence: if v128 values are to be orchestrated from OCaml, the allocation
must be removed **before** the optimizer sees it, not by the optimizer. The two
ways are (a) in-place mutable handles — `(struct (field (mut v128)))` with
`struct.set`, so one call is `cast + get + op + set` and allocates nothing — or
(b) a compiler-side unboxed `V128` representation (§5, option 2). Option (a)
needs no toolchain change.

**P18 did neither**, and the reason is worth recording: the question this
section asks is "can the algorithm stay in OCaml", and the answer measured in
P13–P17 stayed "not at full speed without a forked compiler". C sidesteps the
question instead of answering it — the vector loops are not allocated OCaml
values at all, they are a static wasm module the C compiler emitted. The
`struct.new`-per-operation cost documented above is now only paid by the
fine-grained `Nmsimd.Int64x2` API, which nothing in the shipped path uses.