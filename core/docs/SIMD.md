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

### 1.3 A hand-written `v128` module cannot be linked in — and why, exactly

`wasm_of_ocaml … [RUNTIME_FILE] prog.bc -o prog.js` accepts JavaScript and
**WebAssembly** files as runtime files: the `.wat`/`.wasm` argument is copied
through and merged as the module `env` with `wasm-merge`. Two independent
blockers were established, each with a script in `scripts/probes/`:

**(a) The merge refuses SIMD unless the flag is forced.** `wasm_of_ocaml`'s
`binaryen.ml` passes `--enable-gc --enable-multivalue --enable-tail-call
--enable-memory64 …` to `wasm-merge`, but not `--enable-simd`. A `.wat`
containing `i32x4.add` fails with `unrecognized instruction`
(`scripts/probes/02-simd-link.sh`, `scripts/probes/09-v128-link-and-bigarray.sh`).
A wrapper `wasm-merge --enable-simd "$@"` on `PATH` gets past this — and then
hits (b).

**(b) With SIMD enabled, the merge fails on the GC heap type of *any* imported
function.** Reproduced for six link variants in `scripts/probes/10-v128-link-
variants.sh` and `scripts/probes/11-v128-link-wasm-file.sh`:

| variant | module | result |
|---|---|---|
| 1 | one-line `(func (export "caml_v1") (result i32) (i32.const 42))` | `Type mismatch when importing function caml_v1 from module env: type (ref (exact $func.0)) is not a subtype of (ref $func.0)` |
| 2 | explicit `(type $t …)` + i32 params | same failure |
| 3 | i32 params, `v128` body (`i32x4.add`) | same failure |
| 4 | v128 body over `libc` linear memory | same failure |
| 5 | pre-assembled `.wasm` with explicit types | same failure |
| 6 | `.wasm` importing `libc` memory (the shape `blake2.wat` uses) | same failure |

So the blocker is **not** SIMD: a non-SIMD export fails identically. The merge
step generates an *exact* GC heap type (`(ref (exact $func.0))`) for the `env`
import while the artifact expects a non-exact reference. That is a bug in the
third-party toolchain; per the provenance rule this project does not vendor or
patch it (and P13's time box on further linking experiments is closed).

**(c) A JS `//Provides:` host cannot execute SIMD for us.** The remaining
route one might imagine — a JavaScript runtime file with an `//Provides:`
declaration implementing the primitives — cannot work either:

* a JS host cannot read or write our `v128` values: the OCaml side holds 128
  bits inside its own WasmGC heap, and JS can only see what crosses the JS/wasm
  boundary as numbers;
* even for a kernel taking linear-memory pointers, the JS would have to
  implement the SIMD operation byte by byte in JavaScript (no `v128` there),
  which is slower than the scalar OCaml it would replace;
* on Workers the data lives in the GC heap anyway, so there would be nothing
  for a pointer-based kernel to point at (see (e)).

**(d) `enum`/`Bigarray` staging is a second, independent blocker.** A merged
kernel still could not reach the operands: `wasm_of_ocaml` represents OCaml
`string`/`Bytes` as **WasmGC arrays**, not as bytes in linear memory — the
runtime's `bigarray.wat` uses `array.new $i8_array` and contains no memory
operations (`scripts/probes/09`, part b). Any `v128` kernel working on linear
memory would need an explicit staging copy per batch (GC array → linear memory
→ kernel → back), which is one extra pass over every byte in both directions.

**(e) Reproduce all of it:**

```sh
bash scripts/probes/09-v128-link-and-bigarray.sh   # wrappers + Bigarray layout
bash scripts/probes/10-v128-link-variants.sh       # the six variants
bash scripts/probes/11-v128-link-wasm-file.sh      # .wat vs pre-assembled .wasm
bash scripts/build-nmsimd-wat.sh                   # our real module: assembles, cannot link
```

`scripts/build-nmsimd-wat.sh` prints the blocker for the actual library
module (`wasi/nmsimd/nmsimd.wat`, 30 exports):
`Type mismatch when importing function camml_nmsimd_v128_logxor_lo … type (ref
(exact $func.0)) is not a subtype of (ref $func.0)`.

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

## 2. What a real `v128` path would take

1. **Upstream fix for the `env` heap type.** Either the merge script must
   generate a non-exact function reference, or the artifact must be built with
   `--enable-reference-types` in a way that matches it. Until that is fixed,
   no user runtime module — SIMD or not — can be linked (fact 1.3b). A patched
   toolchain would have to be authorized explicitly; this project does not
   vendor it.
2. **Only then the SIMD flag.** A `wasm-merge`/`wasm-opt` wrapper that appends
   `--enable-simd` (fact 1.3a), as `scripts/build-nmsimd-wat.sh` does for its
   link attempt.
3. **A staging bridge.** `string`/`Bytes.t` are WasmGC arrays, so a kernel
   needs an explicit copy into a linear-memory scratch (and back), per batch.
   The bridge decides the batch size (256 B per 16-block batch) and adds one
   extra pass over every byte (fact 1.3d).
4. **A hand-written kernel.** `wasi/nmsimd/nmsimd.wat` is that kernel's ABI
   surface today (30 exports, `caml_nmsimd_v128_*`, v128 instructions inside;
   [`NMSIMD.md`](NMSIMD.md) §4). For AES-256 the natural shape is the same
   bitsliced layout as `aes_bs.ml` — SubBytes as v128 boolean gates, ShiftRows
   as byte shuffles, MixColumns as XOR/shift networks. For GHASH there is no
   carry-less multiply in WebAssembly SIMD; the options are the 4-bit table
   method in v128 lanes (no gather, so the lookups stay scalar) or a bit-serial
   128-bit shift (which is exactly what `NmSimd.v` §5 proves, and what
   `Aes_gcm.gmul_nmsimd` expresses).
5. **Expected gain (estimate, not measured).** A `v128` kernel executes 128
   bit-planes of state per instruction instead of 64 and removes the per-`Int64`
   boxing overhead that dominates the wasm profile: an estimated 2–4x on AES and
   1.5–2.5x on the GHASH multiply, i.e. an estimated seal rate of 20–35 MiB/s
   in the artifact, less 10–20 % for the staging bridge. This paragraph is an
   estimate; no v128 code ships.

## 3. The P13 answer

Instead of waiting for the toolchain, P13 ships the *operations* as a library
with the v128 module written and assembler-checked:

* `lib/nmsimd` gives the OxCaml-shaped API with three backends: the extracted
  Coq reference (`NmSimd.v` → `Nmsimd_ref`, the default and the proof), a
  pure-OCaml native-word backend (`NMSIMD_BACKEND=fast`, byte-checked against
  the model) and the `v128` bindings (`NMSIMD_BACKEND=v128`), so kernels can be
  written once against `Nmsimd` and become fast the day the module links;
* the reference backend is *proved*, not merely tested: the boolean laws, the
  whole-vector shift laws and zero-fill, the bit/lane round trips, the full
  lane-level equations (replace/extract, splat, wrapping `add32`/`sub32`,
  `cmp_eq32`, shuffle composition) and the AES bitslice packing bijection are
  all in `NmSimd.v` ([`NMSIMD.md`](NMSIMD.md) §5) — no deferred statement;
* the kernels are written once against the API: `Aes_gcm.gmul_nmsimd` is the
  GHASH lane pair and `Aes_bs.encrypt_batch_simd` / `encrypt_blocks_simd` is
  the whole 16-block AES batch (SubBytes once per row pair, ShiftRows as
  `Int8x16.shuffle`, MixColumns with a lane-swap shuffle). Both are tested
  byte-for-byte against the direct kernels (`test_nmsimd` groups `ghash` and
  `aes`);
* the cost of using them today is measured, not guessed, and printed by the
  benchmark (native, `bench_aead`): with the proved backend one GHASH multiply
  through `Nmsimd.Int64x2` costs ~23–27 ms against ~1.6 µs for the direct block
  and a 256-byte AES batch ~68–78 ms against ~6 µs; the native `fast` backend
  cuts that to ~0.17–0.24 ms / ~0.4–0.8 ms (~65–150x vs direct,
  [`NMSIMD.md`](NMSIMD.md) §6). Still far over the 10 % budget, so the shipped
  AES/GHASH kernels keep their direct `Int64` fast path and the abstraction is
  used where it is exact and tested rather than hot.

The bitsliced scalar implementation therefore remains the P12/P13 shipping
path: **11.5 MiB/s** on the Worker seal-only path, 5.4 MiB/s on the client's
constant-time path, 21.3 MiB/s natively — the numbers in
[`BUDGET.md`](BUDGET.md).