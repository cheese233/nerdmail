# `nmsimd` — 128-bit SIMD primitives, proved in Coq, with a v128 ABI

This note documents the P13 library `lib/nmsimd`: an OxCaml-`Simd`-shaped
128-bit primitive API whose default backend **is** the extracted Coq model
`lib/nmverified/theories/NmSimd.v`, plus a second backend that imports
`caml_nmsimd_v128_*` symbols from a hand-written WebAssembly module. It is
referenced from [`SIMD.md`](SIMD.md) §1.3/§2, [`AEAD.md`](AEAD.md) §4–§6,
[`SPEC-MAP.md`](SPEC-MAP.md) and [`PROGRESS.md`](../PROGRESS.md).

## 1. Why the API has this shape

Jane Street's OxCaml exposes SIMD as a set of modules over a 128-bit register
(`Simd.Int8x16`, `Simd.Int16x8`, `Simd.Int32x4`, `Simd.Int64x2`), with
`land`/`lor`/`lxor`/`lnot`, `add`/`sub`, `shift_left`/`shift_right_logical`,
`shuffle`, `extract_lane`/`replace_lane` and `cmp_eq`, and OxCaml compiles those
to real SIMD instructions. **This project's toolchain cannot do that**:

* `wasm_of_ocaml 6.5.0` compiles OCaml bytecode and its instruction set has no
  `v128` type or instruction (`docs/SIMD.md` §1.2, `wasm-objdump -d | grep -c
  v128` = 0 on our artifacts);
* a hand-written `v128` runtime module cannot be merged into the artifact
  (`docs/SIMD.md` §1.3, six link variants in `scripts/probes/09`–`11`);
* even a merged kernel could not reach OCaml data without a staging copy,
  because `string`/`Bytes`/`Bigarray` are WasmGC arrays, not linear memory
  (`array.new $i8_array` in `bigarray.wat`, no memory ops).

So the same API surface is kept, and the *backend* differs:

| backend | what it is | status | cost |
|---|---|---|---|
| `Nmsimd.Scalar` (default) | every operation is the extracted Coq model `Nmsimd_ref` | working, proved, gate-checked | slow (a bit list), see §6 |
| `Nmsimd.V128` (`NMSIMD_BACKEND=v128`) | `external` bindings to `wasi/nmsimd/nmsimd.wat` | assembles; **cannot link** (upstream) | in principle ~1 register op per operation |

`Nmsimd.backend_name` reports which one was compiled in and
`Nmsimd.available` is `true` in both configurations, so a caller can branch
without knowing the build flags.

## 2. The API

`lib/nmsimd/nmsimd.mli` is the contract; the summary is:

* **values.** `t` is 128 bits. `of_bits : bool list -> t` / `to_bits : t ->
  bool list` are the neutral boundary (bit 0 = least significant).
  `of_bytes : string -> t` / `to_bytes : t -> string` are 16 bytes
  **little-endian**: byte 0 is the least significant byte of lane 0, i.e. what
  a `v128.load` produces, so the encoding agrees with WebAssembly.
* **`Int64x2`.** two 64-bit lanes; `splat : int64 -> t`, `logand`/`logor`/
  `logxor`/`logandnot`/`lognot`/`bitselect`, `add`/`sub` (wrapping, per lane),
  `shift_left`/`shift_right_logical` (per lane, `i64x2.shl`/`i64x2.shr_u`),
  `bit_shift_left`/`bit_shift_right_logical` (**whole 128-bit** shifts,
  `NmSimd.v` §5 — this is the GHASH multiply-by-x step), `cmp_eq` (all-ones per
  lane iff equal), `extract_lane`/`replace_lane`, and
  `of_uint64_pair`/`to_uint64_pair`.
* **`Int32x4`.** four 32-bit lanes (unsigned `int32` values); `add`/`sub` and
  `cmp_eq` are the proved model (`NmSimd.v` §8), the per-lane shifts are OCaml
  on the word view, and `of_words`/`to_words` expose the 4 x 32-bit view.
* **`Int8x16`.** sixteen byte lanes (`char`); `add` and `shuffle` are the
  proved model (`NmSimd.v` §9), `sub` is `a + lognot b + 1`, `cmp_eq` is built
  from `extract_lane`/`replace_lane`.

Naming note: `land`/`lor`/`lxor` are OCaml keywords, so the modules use
`logand`/`logor`/`logxor` (and `xor` as an alias), matching `Int64.logand` and
friends; `logandnot`/`lognot` follow the same convention. Everything else
keeps the OxCaml name where OxCaml has an opinion.

## 3. The scalar backend is the extracted reference

`lib/nmverified/theories/NmSimd.v` models a 128-bit vector in two views:

* `Vec128 := list bool` of length 128 (least significant bit first) — the view
  every boolean identity, shift law and permutation lemma is proved on;
* the lane views `to_ws k` / `of_ws k` for `k = 8, 32`, which cut the same 128
  bits into `128/k` lanes of `k` bits (`word := nat`), related by `to_ws_of_ws`
  and `of_ws_to_ws` (the latter via `chunks_concat_blocks`).

`make -C lib/nmverified` extracts that file as `NmSimd.ml`, which the Makefile
copies out as **`lib/nmverified_ocaml/Nmsimd_ref.{ml,mli}`** (checked in,
deterministic, `ocamlc -c` clean against the standard library alone; the same
renaming and post-processing is enforced by `scripts/check-coq.sh`).
`lib/nmsimd/nmsimd_scalar.ml` contains no arithmetic: every operation is a call
into `Nmsimd_ref`.

**The 64-bit lane boundary.** Coq's `nat` extracts to OCaml's 63-bit `int`, so
the extracted reference is sound for lanes of at most 32 bits. `Int64x2`'s
64-bit *arithmetic* (`add`, `sub`, `shift_*`, `cmp_eq`, `extract_lane`,
`replace_lane`, `of_uint64_pair`, `to_uint64_pair`) is therefore OCaml `Int64`
in the scalar backend, and is marked as such in the `.mli`. Every 64-bit
*boolean* operation, `bitselect` and the whole-vector `bit_shift_*` are the
proved model. This is the one place where "the backend is the proof" does not
hold, and it is recorded here rather than hidden.

## 4. The v128 ABI

`wasi/nmsimd/nmsimd.wat` is the hand-written module. Because a `v128` value
cannot be an OCaml value (`docs/SIMD.md` §2.2), each operation crosses the
boundary as **two i64 halves**:

```
caml_nmsimd_v128_<op>_lo   lo(op1), hi(op1), ... -> lo(result)
caml_nmsimd_v128_<op>_hi   lo(op1), hi(op1), ... -> hi(result)
```

Exported: `logand`, `logor`, `logxor`, `logandnot`, `lognot` (lo+hi each),
`bitselect` (6 halves in), `splat32`, `splat8`, `extract32`,
`replace32_{lo,hi}`, `add32`, `sub32`, `cmpeq32` (lo+hi), `add8` (lo+hi),
`shuffle8` (lo, hi + 16 i32 indices, using `i8x16.swizzle` because
`i8x16.shuffle` needs a literal index vector), and `shl`/`shr` (lo+hi,
whole-vector logical shifts as `NmSimd.v` §5 states them). 45 symbols in total.
The OCaml wrapper `lib/nmsimd/nmsimd_v128.ml` reassembles the pair, which *is*
the staging bridge `docs/SIMD.md` §2.2 describes.

`scripts/build-nmsimd-wat.sh` assembles the module with `wasm-as --enable-simd`,
checks the export count and the v128 instruction count, and then attempts the
one thing the backend needs — `wasm_of_ocaml [RUNTIME_FILE] prog.bc` — with the
`wasm-merge`/`wasm-opt` `--enable-simd` wrappers on `PATH` (without them you
only get the *first* blocker, "unrecognized instruction"). It exits 0 and
prints:

```
BLOCKED (upstream): wasm_of_ocaml cannot merge a user v128 runtime module
Type mismatch when importing function caml_nmsimd_v128_logxor_lo from module
env ($fimport$21): type (ref (exact $func.0)) is not a subtype of (ref $func.0).
```

That is the *same* failure a one-line i32 module hits
(`scripts/probes/10`), so it is a toolchain bug, not a SIMD problem: the merge
script generates an exact GC heap type for the `env` import where the artifact
expects a non-exact one.

## 5. Coq inventory, extraction map, trusted base

Proved in `NmSimd.v` (no `Admitted`, no `Axiom`, checked by
`scripts/check-coq.sh`):

| § | statements |
|---|---|
| 2/4 | `zip_bb_length`, `zip_bb_comm`, `zip_bb_assoc`, `nth_zip_bb`, `nth_ext`, `zip3_bb_length`, `v_and_comm`, `v_or_comm`, `v_xor_comm`, `v_and_assoc`, `v_or_assoc`, `v_xor_assoc`, `v_xor_self`, `v_not_invol`, `v_not_and`, `v_not_or`, `v_andnot_spec`, `v_bitselect_sel` |
| 5 | `nth_shl_lo`, `nth_shl_hi`, `nth_shr_lo`, `nth_shr_hi`, `v_shl_zero_fill`, `v_shr_zero_fill`, `v_shl_shl`, `v_shr_shr`, `length_v_shl`, `length_v_shr` |
| 6 | `b2n_bit_of`, `bit_of_double`, `bit_of_double_succ`, `div2_double`, `div2_double_succ`, `bits_length`, `pow2_succ`, `pow2_pos`, `pow2_mono`, `pow2_div2`, `add_mod_div`, `of_bits_bits`, `bits_of_bits`, `of_bits_lt` |
| 7 | `chunks_exact`, `chunks_fuel_concat`, `chunks_fuel_lengths`, `chunks_fuel_length`, `chunks_concat`, `chunks_length`, `chunks_all_length`, `chunks_fuel_concat_blocks`, `chunks_concat_blocks`, `concat_map_length`, `nth_chunks_aux`, `nth_chunks`, `to_ws_of_ws`, `to_ws_bounds` |
| 8/9 | `ones_lt`, `zip_n_length`, `nth_zip_n`, `zip_n_bounds`, `set_nth_length`, `nth_set_nth_same`, `nth_set_nth_diff`, `set_nth_bounds`, `set_nth_all_length`, `nth_repeat_lt`, `in_repeat_eq`, `chunks32_{concat,length,all}`, `chunks8_{concat,length,all}` |

Extraction map: `NmSimd.v` → `NmSimd.ml(i)` → `Nmsimd_ref.ml(i)`; the list
functions it runs on are mapped to the OCaml standard library in
`theories/NmExtract.v` (`List.nth` → `List.nth_opt`, `concat` → `List.concat`,
`repeat` → `List.init`, `firstn`/`skipn` → `List.filteri`/a loop, `andb`/`orb`/
`xorb` → `(&&)`/`(||)`/`(<> )`, `Nat.eqb` → `(=)`). These mappings and the
`nat → int` translation are the trusted base for this library, documented with
the rest in [`VERIFICATION.md`](VERIFICATION.md).

**Deferred (truthful weakening, recorded here):**

1. the *lane-level* equational lemmas — `v_extract_i32 (v_replace_i32 v i x) i =
   x`, the splat/extract pair, `v_add32`/`v_add8` lane semantics and
   `v_cmp_eq32` "all ones iff equal". The definitions are in the theory and are
   extracted; the proofs were cut by this round's time box (they need the
   `to_ws` cancellation to fire under a concrete `nth`). The selftest checks
   all of them differentially instead (§6).
2. `v_shuffle8` composition (two byte permutations compose to a byte
   permutation): definition present, lemma deferred for the same reason,
   checked differentially by the selftest.
3. the AES bitslice packing bijection (16 blocks x 16 bytes ↔ 4 rows x 8
   bit-planes over the 2048 bits of a batch). It needs four mixed-radix index
   maps and their inverses; the byte-for-byte AES vectors and the shared
   pack/unpack code cover that layout end to end instead.

## 6. Measured cost, and what is actually used

`test/unit/test_nmsimd.ml` compares the compiled library against an independent
direct implementation **and** against `Nmsimd_ref` for every operation, over the
edge vectors (all-zero, all-ones, alternating, lane boundaries), eight random
vectors per run, shuffles (including two composed permutations), shifts by
0/1/7/63/64/127, and the 16-block bitslice pack/unpack round trip. 10 test
groups, ~0.3 s native.

The abstraction is **not free**, and the numbers say so (native, this round):

| measurement | value |
|---|---|
| one `Nmsimd.Int64x2.logxor` (scalar backend) | ≈ 2 µs (128 cons cells + a call) |
| `Aes_gcm.gmul_nmsimd` (one GHASH multiply expressed over `Int64x2`) | **24.7 ms / call** |
| one block of the direct `Strict` GHASH (same machine, `ghash_bytes`) | **1.55 µs / block** |

That is ~16 000x for the SIMD *expression* with the only backend this toolchain
can build. It is exactly the situation the round's acceptance criterion
anticipates, so:

* `lib/nmcore/aes_gcm.ml` gains `gmul_nmsimd` — the GHASH lane pair written
  once in the SIMD API, using the whole-vector `bit_shift_right_logical` for
  the multiply-by-x step and a byte `shuffle` to move the reduction mask into
  the high lane. It is **tested for byte equality against the direct
  multiplier** (`test_nmsimd.ml` group `ghash`) and is **not** on any default
  path;
* `lib/nmcore/aes_bs.ml` keeps its direct `Int64` bitsliced kernel. Rewriting
  SubBytes/ShiftRows/MixColumns over `Nmsimd.Int64x2` (lane 0 = row `2r`, lane
  1 = row `2r+1`, which would halve the S-box network applications) was
  evaluated and **not** shipped as the default because the only available
  backend would make the seal rate unusable; the v128 backend that would pay
  for it is the one blocked in §4. The measured `bench` numbers for the shipped
  paths are unchanged by this round (see `PROGRESS.md`, P13).

So the honest statement is: the *API* is used, the *proved backend* is what the
tests call, and the fast path stays direct until the v128 module can link.

**The shipped AEAD path was re-measured after the change** (the gate runs the
same `bench_aead` in the artifacts; no hot path was edited, so this is the
variance check the round's acceptance rule needs):

| measurement | P12 | P13 |
|---|---|---|
| native, 1 MiB: AES-blocks / CTR / GHASH / seal / open (MiB/s) | 44.00 / 42.21 / 39.64 / 20.52 / 20.22 | 42.90 / 42.10 / 40.32 / 20.34 / 20.42 |
| native, 1 MiB: GHASH table vs strict | 143.98 / 39.41 | 150.43 / 39.78 |
| `nmcore.wasm`, 1 MiB: AES-blocks / CTR / GHASH / seal / open | 11.15 / 11.68 / 4.18 / 2.06 / 3.02 | 12.89 / 13.57 / 4.74 / 2.87 / 3.34 |
| `nmcore.wasm`, `profile seal` (1 MiB, ABI path) | 6.97 MiB/s | 10.25 MiB/s |

Every number is within run-to-run variance of P12 or slightly better; the
artifact grew by 642 bytes (`nmcore.wasm` 185,191 -> 185,833 B) because
`Aes_gcm.gmul_nmsimd` is linked in, and its SHA-256 changed
(`87c90aad…`). Nothing regressed by 10 %, so no fallback was needed for the
shipped paths — the fallback was needed for the *new* expression, and is
described above.

## 7. What would make the v128 backend real

1. Upstream fix (or an explicitly authorized patched toolchain) for the
   `env`-wrapper exact heap type in `wasm_of_ocaml`'s merge, so a user runtime
   module can be linked at all (`docs/SIMD.md` §2.1).
2. A staging bridge from WasmGC arrays to linear memory for `string`/`Bytes`
   (`docs/SIMD.md` §2.2) — required even after (1), because the operand data is
   not in memory.
3. Then the AES/GHASH kernels in `Int64x2` become profitable: the §6 table
   would flip from 24.7 ms to ~128 register operations for a GHASH multiply.

Until then nothing in the shipped artifact references an unresolved primitive:
the `v128` backend is only compiled when `NMSIMD_BACKEND=v128` is set (a dune
`enabled_if` pair selects `nmsimd_v128.ml` instead of `nmsimd_scalar.ml`), so
the default native build and the current `dist/*.wasm` never mention
`caml_nmsimd_v128_*`.