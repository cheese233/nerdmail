# SIMD (v128) on the Worker artifact — findings and the decision

This note records why the P12 AEAD speed-up is a **bitsliced scalar** kernel and
not a WebAssembly `v128` kernel, what was actually probed (with reproduction
commands), and what a real SIMD path would require. It is referenced from
[`AEAD.md`](AEAD.md) §5 and §6 and from [`BUDGET.md`](BUDGET.md).

## 1. The four facts

### 1.1 Cloudflare Workers supports WebAssembly SIMD

`developers.cloudflare.com/workers/runtime-apis/webassembly/` lists the
WebAssembly proposals supported by the Workers runtime, and SIMD (`simd128`) is
on that list. Workers CPU-time limits are on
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

Verified on the artifact itself:

```sh
wasm-objdump -d dist/nmcore.wasm | grep -c v128      # 0
wasm-objdump -x dist/nmcore.wasm | grep -i simd      # (no output)
```

So every operation in `dist/nmcore.wasm` — including everything in
`lib/nmcore/aes_bs.ml` (P12) — is scalar `i64`/`i32` code. That is the premise
of the bitslicing approach: 64-way bit parallelism inside an `Int64` is
available to the compiler; 128-way `v128` parallelism is not.

### 1.3 A hand-written `v128` module cannot be merged into the artifact

`wasm_of_ocaml ... nm.wat prog.bc -o prog.js` accepts a `RUNTIME_FILE` and
links it through `wasm-merge`. Two separate blockers were probed:

**The merge rejects `v128`.** `wasm_of_ocaml`'s `binaryen.ml`
(`common_options`) passes `--enable-gc --enable-multivalue --enable-tail-call
--enable-memory64 …` to `wasm-merge`, but *not* `--enable-simd`. A `.wat`
containing `i32x4.add` fails the merge with `unrecognized instruction`
(`scripts/probes/02-simd-link.sh` reproduces this: the module exports
`caml_nmprobe_add`/`caml_nmprobe_hi`, the bytecode compiles with
`-no-check-prims`, and the merge step is what fails).

**A merged kernel could not reach the OCaml data anyway.** `wasm_of_ocaml`
represents OCaml `string`/`bytes` as **WasmGC arrays of code points**, not as
bytes in linear memory (`bigstring.wat` in the runtime does not use linear
memory either). A SIMD kernel taking `i32` pointers into linear memory would
therefore have nothing to point at: the 16/256-byte batches would need an
explicit staging bridge (copy out of the GC array into linear memory, run the
kernel, copy back). That bridge is itself ~2 bytes/byte of scalar work unless
the copy is done with `array.copy`/`memory.copy` intrinsics.

Reproduce both:

```sh
bash scripts/probes/01-int-widths.sh     # int vs Int64 vs Bytes cost, native + wasm
bash scripts/probes/02-simd-link.sh      # v128 runtime file: merge refusal + export probe
bash scripts/probes/03-op-costs.sh       # per-op cost table used by the bitslice model
bash scripts/probes/04-hot-loop-shapes.sh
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

## 2. What a real `v128` path would take

1. **Toolchain flag.** Either patch `wasm_of_ocaml`'s `binaryen.ml` to add
   `--enable-simd` to the `wasm-merge` invocation, or put a wrapper
   `wasm-merge` earlier on `PATH` that appends the flag. Until either is done
   the runtime module cannot contain `v128` (fact 1.3).
2. **A staging bridge.** `string`/`Bytes.t` are WasmGC code-point arrays, so a
   kernel needs an explicit copy into a linear-memory scratch (and back), per
   batch. The bridge is the design constraint, not an implementation detail:
   it decides the batch size (256 B per 16-block batch) and adds one extra
   pass over every byte.
3. **A hand-written WAT kernel.** For AES-256, the natural shape is
   `i64x2`/`i8x16` bitslicing across 16 blocks (the same layout as
   `aes_bs.ml`, four `v128` per plane word pair) — SubBytes as `v128` boolean
   gates, ShiftRows as lane shuffles, MixColumns as XOR/shift networks.
   For GHASH, WebAssembly SIMD has **no** carry-less multiply; the options are
   the same 4-bit table method in `v128` lanes (gather is not available, so
   the table lookups would be scalar unless a different decomposition is
   used), or a 4-bit/8-bit-bit-serial Karatsuba mul with `i64x2`.
4. **Expected gain (estimate, clearly not measured).** The current bitsliced
   scalar kernel is ~17 MiB/s for AES-256 (wasm, `bench`). A `v128` kernel
   executes 128 bit-planes of state per instruction instead of 64, and removes
   the per-`Int64` boxing/primitive overhead that dominates the wasm profile:
   **an estimated 2–4x on AES and 1.5–2.5x on the table GHASH**, i.e. an
   estimated **seal rate of 20–35 MiB/s** in the artifact. The staging bridge
   (one extra 256-byte pass per batch in both directions) is expected to cost
   10–20 % of that gain. This paragraph is an estimate; it is not a
   measurement and no v128 code ships in this round.

## 3. Recommendation

Keep the bitsliced scalar implementation for P12:

* it needs no toolchain change, no linear-memory bridge and no hand-written
  WAT, so it stays pure OCaml and reviewable;
* it already puts the wasm seal at **11.5 MiB/s** on the Worker seal-only path
  (17x the 0.68 baseline), 5.4 MiB/s on the client's constant-time path, and 21.3
  MiB/s natively, which fits the Workers Paid budget with margin
  ([`BUDGET.md`](BUDGET.md));
* the residual benefit (estimated 2–4x) does not change any budget verdict:
  the Free tier already cannot run the mKEM seal path at all, and Paid is
  bounded by the 128 MB memory limit and the 30 s default long before the
  AEAD rate.

A real v128 path is a separate project (toolchain + bridge + kernel + its own
diff testing). It should be revisited only if the target becomes "seal
multi-MiB mail on the Free tier", which no amount of SIMD makes possible
(the mKEM alone is 16 ms native / more in wasm, against a 10 ms total).