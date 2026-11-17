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
| `Nmsimd.Fast` (`NMSIMD_BACKEND=fast`) | pure-OCaml `(int64 * int64)` words, same semantics, byte-checked against the model | working, native speed, not the proof | ~65–150x vs direct, see §6 |
| `Nmsimd.V128` (`NMSIMD_BACKEND=v128`) | `external` bindings to `wasi/nmsimd/nmsimd.wat` | assembles; **cannot link** (upstream) | in principle ~1 register op per operation |

`Nmsimd.backend_name` reports which one was compiled in (`"scalar"`, `"fast"`
or `"v128"`) and `Nmsimd.available` is `true` in every configuration, so a
caller can branch without knowing the build flags.  The default build and the
shipped artifacts are `scalar`, i.e. the proved reference.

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

**The fast backend is the same API over native words.** `Nmsimd.Fast`
(`lib/nmsimd/nmsimd_fast.ml`, `NMSIMD_BACKEND=fast`) carries the value as a
`{ lo : int64; hi : int64 }` record instead of a 128-element `bool list`.  It
is *not* proved — the default stays `Scalar` — but it is bound to the model by
the selftest: `test/unit/test_nmsimd.ml` runs **every** operation against both
an independent direct implementation and `Nmsimd_ref`, over edge and random
vectors, so the fast backend is checked byte-for-byte against the proof.  The
64-bit lane boundary (`of_u64_pair`/`to_u64_pair`) is now a backend hook: the
scalar backend converts through its bit list, the fast (and v128) backend is
O(1).  Adding this backend is what surfaced and fixed a real defect in the
previously-unexercised v128 source (the `k >= 64` left-shift branch had the
two words swapped); the whole-vector shift tests in the selftest now run that
path for the first time.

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
listed by `scripts/build-nmsimd-wat.sh`. Because the halves are i64, a linked
backend would still need the staging bridge `docs/SIMD.md` §2.2 describes before
`string`/`Bytes` bytes could reach the module.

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
| 10 | `chunks_of_ws`, `length_to_ws`, `chunks_concat_lanes`, `nth_to_ws`, `nth_bits`, `bit_of_of_bits`, `of_bits_bits_inj`, `wf128_mod32`, `wf128_mod8`, `wf128_div32`, `wf128_div8`, `length_to_ws32`, `length_to_ws8`, `v_extract_replace_i32`, `v_extract_replace_i8`, `v_extract_splat32`, `v_extract_splat8`, `v_extract_add32`, `v_extract_sub32`, `v_extract_add8`, `v_extract_cmp_eq32_true`, `v_extract_cmp_eq32_all_ones`, `length_v_shuffle8`, `chunks8_shuffle`, `of_bits_nth_chunks8_lt`, `if_ones_lt`, `ones32_ne_zero`, `if_ones_eq`, `v_shuffle8_compose`, `mod16_add`, `div16_add`, `mod4_add`, `div4_add`, `bs_byte_bit`, `bs_pack_unpack`, `bs_unpack_pack`, `bs_pack_inj`, `bs_pack_surj` |

That is the whole of the kernel-facing contract: a lane write is read back by
the matching lane read, splat/extract cancel, `v_add32`/`v_sub32` act on one
lane at a time and wrap at 2^32, `v_add8` wraps at 2^8, `v_cmp_eq32` is
all-ones iff the lanes are equal, two `v_shuffle8` permutations compose to one
permutation, and the AES bitslice packing (16 blocks x 16 bytes ↔ 4 rows x 8
bit-planes over the 2048 bits of a batch) is a bijection
(`bs_pack_unpack`/`bs_unpack_pack` round trips, `bs_pack_inj`/`bs_pack_surj`
the set-level statement). The proofs stay on the `chunks` view:
`chunks_concat_lanes` and `of_bits_bits` remove the lane concatenation without
a `to_ws` cancellation, which is what round 1 could not make fire under a
concrete `nth`. Nothing in the theory is deferred now: round 3 added
`v_extract_add8`, the last primitive whose lane equation was unstated, so all
of `lib/nmsimd`'s lane semantics are proved (and the selftest still checks them
differentially).

The bijection is stated over total `nat -> nat -> ...` functions with bounded
indices, which is the form the kernel needs: `bs_pack_inj` says two batches
that agree on all 16 x 16 valid bytes have the same packed words, and
`bs_pack_surj` says every packed word is the image of the unpacked view.

## 6. Measured cost, and what is actually used

`test/unit/test_nmsimd.ml` compares the compiled library against an independent
direct implementation **and** against `Nmsimd_ref` for every operation, over the
edge vectors (all-zero, all-ones, alternating, lane boundaries), eight random
vectors per run, shuffles (including two composed permutations), shifts by
0/1/7/63/64/127, and the 16-block bitslice pack/unpack round trip. 12 test
groups; the whole suite runs in ~0.1 s under the `fast` backend and ~6 s under
the scalar list representation.

The abstraction is **not free**, and the numbers say so. Round 2 could measure
it only against the extracted reference; round 3 adds the native `Fast`
backend, which separates the cost into (i) the proved-model overhead and (ii)
the immutable-vector / per-operation-call overhead of the API itself. All three
rows below are one run of `bench_aead` on the same machine (256 B = a 16-block
AES batch; one GHASH multiply):

| measurement (native) | scalar (proved) | fast (native OCaml) | direct kernel |
|---|---|---|---|
| `Aes_bs.encrypt_blocks_simd`, 256 B batch | 67–78 ms (0.003 MiB/s) | **0.38–0.83 ms (0.3–0.65 MiB/s)** | **5–7 µs (~40 MiB/s)** |
| `Aes_gcm.gmul_nmsimd`, one multiply | 23–27 ms | **0.17–0.24 ms** | **1.5–1.7 µs** |
| `Aes_gcm.ghash_table_simd`, 240 B (build + 16 blocks), nibble tables | 24.9 ms (**430x**) | **175 µs (5x)** | **38.3–57.9 µs** |
| same, byte tables | 64.3 ms (**1111x**) | **403 µs (11x)** | (direct byte tables are not built for 240 B) |
| ratio vs the direct kernel | **~12 000–15 000x** | **~65–150x** (5–11x for the table path) | 1x |

So the `Fast` backend buys two orders of magnitude over the proved reference
(~12 000x → ~100x), but the API is still ~100x (measured 65–150x, run to run)
slower than the hand-written, in-place, mutated-array bitslice. That gap is
structural, not a bug: the direct kernel keeps its 32 live words in an array
and mutates them, while every `Nmsimd` operation produces a fresh immutable
value (a `{lo;hi}` record plus boxed `Int64`s), and the AES batch makes ~25 000
such operations, so the fast-backend number is dominated by allocation and GC
(hence the wide spread). A v128 backend would collapse each operation to one
hardware instruction and is the only thing that closes the gap; it is the one
blocked in §4. `gmul_nmsimd` inherits the same per-op tax: it is a 128-step
reflected multiply whose whole-vector `bit_shift_right_logical` is one op per
step.

The table path is the one place where the SIMD shape buys something even
without v128: the direct `Table` code is **setup-dominated** (per call it
builds 512 nibble entries — 128 `mulx` steps and 512 masked selects — or 4096
byte entries), and the vector form writes that mask-select network once instead
of once per 64-bit word and replaces each XOR pair of the accumulation with one
`Int64x2.logxor`. Hence the much smaller ratio in the table row (5x nibble /
11x byte on the fast backend) than for the table-free multiply: it is not that
the per-operation tax vanished, it is that the direct code has more scalar work
to lose against. It is still over the 10 % rule, so the shipped `Table` path is
unchanged, and under a v128 backend this is the expression that would be *fast*
(one hardware XOR per lookup instead of two `i64` XORs).

The numbers are produced by the benchmark itself — run
`dune exec test/bench/bench_aead.exe` in a `scalar` build and again with
`NMSIMD_BACKEND=fast dune exec test/bench/bench_aead.exe` — so the abstraction
cost is a harness output rather than a note. `scripts/check-nmsimd-fast.sh`
rebuilds the library with `NMSIMD_BACKEND=fast` and runs the selftest under it
(it is deliberately *not* part of `in-container.sh check`, which builds the
shipped `scalar` backend; a different backend is a different dune build tree).
The AES batch is expressed over
`Int64x2` (the 115-gate SubBytes network runs twice instead of four times,
ShiftRows is two `Int8x16.shuffle` calls per round, MixColumns is the bit-plane
`xtime` network with a lane swap, AddRoundKey is a vector `logxor`), and
`test/unit/test_nmsimd.ml` group `aes` checks it byte-identical to the direct
kernel for 1, 3, 16, 17, 32 and 33 blocks under four keys — under **both** the
scalar and the fast backend.

That is exactly the situation the round's acceptance criterion anticipates
("if the abstraction costs more than 10 %, keep the fast path direct … and say
so"), so the shipped kernels stay direct and the API implementations are the
reference expressions:

* `lib/nmcore/aes_gcm.ml` gains `gmul_nmsimd` — the GHASH lane pair written
  once in the SIMD API, using the whole-vector `bit_shift_right_logical` for
  the multiply-by-x step and a byte `shuffle` to move the reduction mask into
  the high lane. It is **tested for byte equality against the direct
  multiplier** (`test_nmsimd.ml` group `ghash`) and is **not** on any default
  path.
* `lib/nmcore/aes_gcm.ml` also gains `Table_simd` and its entry point
  `ghash_table_simd`: the `Table` GHASH with every 128-bit table entry carried
  as one `Nmsimd.Int64x2` value. The mask-select build writes its 4 AND / 3 XOR
  network once instead of once per word, the byte tables fold two nibble
  positions with one XOR each, and each accumulation step is one
  `Int64x2.logxor`. `[?byte_tables]` selects the 256-entry tables explicitly, so
  both table shapes are checked; group `table` in the selftest compares it to
  `ghash_bytes ~ghash:Table` byte for byte over empty, sub-block, aligned and
  partial-tail messages. It is a reference expression, not a shipped path
  (5–11x at best, table above).
* `lib/nmcore/aes_bs.ml` gains `encrypt_batch_simd` / `encrypt_blocks_simd`:
  the *same* 4-row x 8-plane layout, but the state is 16 `Nmsimd.Int64x2`
  values (lane 0 = row `2r`, lane 1 = row `2r+1`). It is proved byte-identical
  to `encrypt_batch` by the selftest and is **not** the default path: even the
  fast backend is ~100x slower (table above) and the v128 backend that would
  pay for it is the one blocked in §4. The shipped `encrypt_blocks` is
  untouched, so the `bench` numbers for the shipped paths are unchanged
  beyond run-to-run variance (`PROGRESS.md`, P13 round 2/3).

So the honest statement is: the *API* is used (there is a byte-identical
expression for the AES batch, the GHASH lane pair and both GHASH table shapes),
the *proved backend* is the default and the oracle, the *fast backend* shows the
API runs at native word speed, and the shipped fast path stays direct until a
v128 backend can link or an in-place/mutable kernel is judged worth the loss of
the immutable-value reading of the code. The SHA-256 compression is **not**
expressed over the API: it has no multi-block path today, and a 4-way
`Int32x4` version could not be shipped either (it would be a fourth
byte-checked-but-slower reference expression), so the round puts the effort
into the two kernels the objective names first and says so here rather than
claiming a third.

**The shipped AEAD path was re-measured, with a same-host A/B** (the gate runs
the same `bench_aead` in the artifacts; rounds 3 and 4 change no shipped kernel —
the only shipped-code edits are the benchmark's MiB/s column and, in round 4, the
new `Table_simd` code on no default path — so this is a variance control, not a
new hot path):

| measurement | P12 | P13 round 2 | P13 round 3 | P13 round 4 |
|---|---|---|---|---|
| native, 1 MiB: AES-blocks / CTR / GHASH / seal / open (MiB/s) | 44.0 / 42.2 / 39.6 / 20.5 / 20.2 | 39.5 / 38.5 / 38.7 / 18.5 / 18.7 | 34.0 / 32.3 / 35.5 / 16.2 / 17.0 | 38.2 / 36.6 / 38.1 / 19.3 / 18.9 |
| native, 1 MiB: GHASH table vs strict | 144.0 / 39.4 | 129.8 / 36.9 | 101.6 / 34.3 | 124.0 / 37.8 |
| `nmcore.wasm`, 1 MiB: AES-blocks / CTR / GHASH / seal / open | 11.2 / 11.7 / 4.2 / 2.1 / 3.0 | 9.3 / 10.4 / 3.0 / 1.8 / 2.2 | 6.4 / 8.2 / 2.2 / 1.2 / 1.6 | 7.3 / 9.3 / 2.6 / 1.4 / 1.9 |
| `nmcore.wasm`, `profile seal` (1 MiB, ABI path) | 6.97 MiB/s | 8.1 MiB/s | 5.2 MiB/s | 5.2–8.3 MiB/s (§6 A/B) |
| `nmcore.wasm` bytes / SHA-256 | — | 185,828 / `e99e9cf5…` | 185,844 / `e02de607…` | 185,899 / `aa4a663a…` |

The absolute numbers move with host load — the same round-4 artifact measured
anywhere from ~5.2 to ~8.3 MiB/s `profile seal` in this session — so the
controlled comparison is a **same-host A/B of two artifacts built side by
side**. Round 4 rebuilt the round-3 artifact from commit `6d25fd9` byte-for-byte
(`e02de607…`, 185,844 B) and measured it interleaved with the round-4 artifact
(`aa4a663a…`, 185,899 B), ten pairs in two passes with the order swapped.
`profile seal` medians were **8.29 vs 8.20 MiB/s** in the first pass and
**8.25 vs 8.24** in the second; the full ranges were 8.20–8.51 (round 3) and
7.97–8.31 (round 4), plus one cold-start outlier of 7.17 MiB/s at the first
process of the second pass. A ≤ 1.2 % median difference on a path whose code did
not change is the noise floor, so no shipped kernel regressed. Round 3 had run
the same control against the round-2 artifact (5.34 / 5.30 vs 5.27 / 5.24
MiB/s).

The shipped artifacts grew by **55 bytes** in round 4: `nmcore.wasm` is
**185,899 B** (SHA-256 **`aa4a663a…`**) and `nmkem.wasm` is **198,756 B**
(**`82184104…`**), from 185,844 / 198,702 B in round 3. The growth is the new
`Table_simd` code and the benchmark's table-path print; no shipped kernel
changed (the direct `Table`/`Strict` GHASH and the AES paths are byte-identical
in the diff). Building twice gives identical SHA-256 values.

## 7. What would make the v128 backend real

1. Upstream fix (or an explicitly authorized patched toolchain) for the
   `env`-wrapper exact heap type in `wasm_of_ocaml`'s merge, so a user runtime
   module can be linked at all (`docs/SIMD.md` §2.1).
2. A staging bridge from WasmGC arrays to linear memory for `string`/`Bytes`
   (`docs/SIMD.md` §2.2) — required even after (1), because the operand data is
   not in memory.
3. Then the AES/GHASH kernels in `Int64x2` become profitable: the §6 table
   would flip from ~25 ms (fast backend: ~0.2 ms) to ~128 register operations
   for a GHASH multiply, and the AES batch from 0.003 MiB/s (fast: 0.3–0.65 MiB/s)
   to the direct kernel or better (half the S-box
network applications).

Until then nothing in the shipped artifact references an unresolved primitive:
the `v128` backend is only compiled when `NMSIMD_BACKEND=v128` is set (a dune
`enabled_if` pair selects `nmsimd_v128.ml` instead of `nmsimd_scalar.ml`), so
the default native build and the current `dist/*.wasm` never mention
`caml_nmsimd_v128_*`.