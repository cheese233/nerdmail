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
whole-vector logical shifts as `NmSimd.v` §5 states them). 30 exported symbols,
listed by `scripts/build-nmsimd-wat.sh`.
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

§10 of the theory, proved in round 2, closes the lane-level gap that round 1
left open (the definitions were there, the equations were not):

| § | statements |
|---|---|
| 10 | `chunks_of_ws`, `length_to_ws`, `chunks_concat_lanes`, `nth_to_ws`, `nth_bits`, `bit_of_of_bits`, `of_bits_bits_inj`, `wf128_mod32`, `wf128_mod8`, `wf128_div32`, `wf128_div8`, `length_to_ws32`, `length_to_ws8`, `v_extract_replace_i32`, `v_extract_replace_i8`, `v_extract_splat32`, `v_extract_splat8`, `v_extract_add32`, `v_extract_sub32`, `v_extract_cmp_eq32_true`, `v_extract_cmp_eq32_all_ones`, `length_v_shuffle8`, `chunks8_shuffle`, `of_bits_nth_chunks8_lt`, `if_ones_lt`, `ones32_ne_zero`, `if_ones_eq`, `v_shuffle8_compose`, `mod16_add`, `div16_add`, `mod4_add`, `div4_add`, `bs_byte_bit`, `bs_pack_unpack`, `bs_unpack_pack`, `bs_pack_inj`, `bs_pack_surj` |

That is the whole of the kernel-facing contract: a lane write is read back by
the matching lane read, splat/extract cancel, `v_add32`/`v_sub32` act on one
lane at a time and wrap at 2^32, `v_cmp_eq32` is all-ones iff the lanes are
equal, two `v_shuffle8` permutations compose to one permutation, and the AES
bitslice packing (16 blocks x 16 bytes ↔ 4 rows x 8 bit-planes over the 2048
bits of a batch) is a bijection (`bs_pack_unpack`/`bs_unpack_pack` round trips,
`bs_pack_inj`/`bs_pack_surj` the set-level statement). The proofs stay on the
`chunks` view: `chunks_concat_lanes` and `of_bits_bits` remove the lane
concatenation without a `to_ws` cancellation, which is what round 1 could not
make fire under a concrete `nth`. Nothing in the theory is deferred now;
`v_add8` is the one primitive whose lane equation is not stated, because no
kernel uses it (the selftest still checks it differentially).

The bijection is stated over total `nat -> nat -> ...` functions with bounded
indices, which is the form the kernel needs: `bs_pack_inj` says two batches
that agree on all 16 x 16 valid bytes have the same packed words, and
`bs_pack_surj` says every packed word is the image of the unpacked view.

## 6. Measured cost, and what is actually used

`test/unit/test_nmsimd.ml` compares the compiled library against an independent
direct implementation **and** against `Nmsimd_ref` for every operation, over the
edge vectors (all-zero, all-ones, alternating, lane boundaries), eight random
vectors per run, shuffles (including two composed permutations), shifts by
0/1/7/63/64/127, and the 16-block bitslice pack/unpack round trip. 10 test
groups, ~0.3 s native.

The abstraction is **not free**, and the numbers say so (native, this round):

| measurement (native, round 2) | value |
|---|---|
| one `Nmsimd.Int64x2.logxor` (scalar backend) | ≈ 2 µs (128 cons cells + a call) |
| `Aes_gcm.gmul_nmsimd` (one GHASH multiply expressed over `Int64x2`) | **23.8 ms / call** |
| one block of the direct `Strict` GHASH (same machine, `ghash_bytes`) | **1.59 µs / block** |
| `Aes_bs.encrypt_blocks_simd` (256-byte / 16-block batch through `Nmsimd.Int64x2`) | **68.4 ms / batch** (direct: 5.6 µs, ≈ 44 MiB/s) |
| ratio, AES batch / GHASH multiply | **12 254x** / **15 018x** |

The numbers are now produced by the benchmark itself
(`lib/nmcore/bench_aead.ml`, printed by `bench_aead` and by the WASI `bench`
command), so the abstraction cost is a gate output rather than a note. The AES
batch is expressed over `Int64x2` — the 115-gate SubBytes network runs twice
instead of four times, ShiftRows is two `Int8x16.shuffle` calls per round,
MixColumns is the bit-plane `xtime` network with a lane swap — and
`test/unit/test_nmsimd.ml` group `aes` checks it is byte-identical to the
direct kernel for 1, 3, 16, 17, 32 and 33 blocks under four keys.

It is exactly the situation the round's acceptance criterion anticipates, so:

* `lib/nmcore/aes_gcm.ml` gains `gmul_nmsimd` — the GHASH lane pair written
  once in the SIMD API, using the whole-vector `bit_shift_right_logical` for
  the multiply-by-x step and a byte `shuffle` to move the reduction mask into
  the high lane. It is **tested for byte equality against the direct
  multiplier** (`test_nmsimd.ml` group `ghash`) and is **not** on any default
  path;
* `lib/nmcore/aes_bs.ml` gains `encrypt_batch_simd` / `encrypt_blocks_simd`:
  the *same* 4-row x 8-plane layout, but the state is 16 `Nmsimd.Int64x2`
  values (lane 0 = row `2r`, lane 1 = row `2r+1`), SubBytes is the 115-gate
  network applied to two rows at a time, ShiftRows is `Int8x16.shuffle`,
  MixColumns is the bit-plane `xtime` network with the lane swap done by a
  second shuffle, and AddRoundKey is a vector `logxor`. It is proved
  byte-identical to `encrypt_batch` by the selftest and is **not** the default
  path: with the only backend this toolchain can link it is 13 055x slower
  (table above), and the v128 backend that would pay for it is the one blocked
  in §4. The shipped `encrypt_blocks` is untouched; the measured `bench`
  numbers for the shipped paths are unchanged beyond run-to-run variance
  (`PROGRESS.md`, P13 round 2).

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

| measurement | P13 round 2 (this round) |
|---|---|
| native, 1 MiB: AES-blocks / CTR / GHASH / seal / open (MiB/s) | 39.5 / 38.5 / 38.7 / 18.5 / 18.7 |
| native, 1 MiB: GHASH table vs strict | 129.8 / 36.9 |
| `nmcore.wasm`, 1 MiB: AES-blocks / CTR / GHASH / seal / open | 9.3 / 10.4 / 3.0 / 1.8 / 2.2 |
| `nmcore.wasm`, `profile seal` (1 MiB, ABI path) | 8.1 MiB/s |

The absolute wasm numbers are ~20 % below the P13 round-1 record on this
machine, but the *same-host A/B* controls for it: the round-1 artifact
(`HEAD`, 185,833 B) and this one measure `profile seal` **8.27 vs 8.11 MiB/s**
in one session, i.e. within 2 %. The shipped code path is untouched (the only
addition is new functions), so no shipped kernel regressed; the fallback was
needed for the *new* expressions, and is described above.

The shipped artifacts did **not** grow: `nmcore.wasm` is **185,828 B**
(SHA-256 **`e99e9cf5…`**) versus 185,833 B in round 1, and `nmkem.wasm` is
**198,686 B** (SHA-256 **`3b8bcba5…`**) versus 198,645 B. The new kernel is
only referenced from the native benchmark's `~nmsimd:true` path, and the WASI
code does not include it (its `Invalid_argument` strings are absent from the
wasm data section), so the byte cost of `nmsimd` on the shipped artifacts is
zero. Building twice gives identical SHA-256 values.

## 7. What would make the v128 backend real

1. Upstream fix (or an explicitly authorized patched toolchain) for the
   `env`-wrapper exact heap type in `wasm_of_ocaml`'s merge, so a user runtime
   module can be linked at all (`docs/SIMD.md` §2.1).
2. A staging bridge from WasmGC arrays to linear memory for `string`/`Bytes`
   (`docs/SIMD.md` §2.2) — required even after (1), because the operand data is
   not in memory.
3. Then the AES/GHASH kernels in `Int64x2` become profitable: the §6 table
   would flip from 24.0 ms to ~128 register operations for a GHASH multiply, and
the AES batch from 0.004 MiB/s to the direct kernel or better (half the S-box
network applications).

Until then nothing in the shipped artifact references an unresolved primitive:
the `v128` backend is only compiled when `NMSIMD_BACKEND=v128` is set (a dune
`enabled_if` pair selects `nmsimd_v128.ml` instead of `nmsimd_scalar.ml`), so
the default native build and the current `dist/*.wasm` never mention
`caml_nmsimd_v128_*`.