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
  v128` = 0 on the P13 artifacts).

So the same API surface is kept, and the *backend* differs:

| backend | what it is | status | cost |
|---|---|---|---|
| `Nmsimd.Scalar` (default for native builds) | every operation is the extracted Coq model `Nmsimd_ref` | working, proved, gate-checked | slow (a bit list), see §6 |
| `Nmsimd.Fast` (`NMSIMD_BACKEND=fast`) | pure-OCaml `(int64 * int64)` words, same semantics, byte-checked against the model | working, native speed, not the proof | ~65–150x vs direct, see §6 |
| `Nmsimd.V128` (`NMSIMD_BACKEND=v128`) | `external` bindings to `wasi/nmsimd/nmsimd.wat`, **built into both shipped artifacts** since P14 | working: 35 exports, link+run asserted by `scripts/build-nmsimd-wat.sh` | one hardware instruction per operation; the bulk entry points are the hot path (§6) |

`Nmsimd.backend_name` reports which one was compiled in (`"scalar"`, `"fast"`
or `"v128"`) and `Nmsimd.available` is `true` in every configuration, so a
caller can branch without knowing the build flags.  `Nmsimd.bulk_available`
reports whether the *bulk* entry points exist (only `v128`), which is how
`lib/nmcore/aes_gcm.ml` selects its path at run time.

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

## 4. The v128 runtime module (P15 WAT, **P18: C kernel + ABI glue**)

**P18 moved the algorithm out of WAT.** The runtime module handed to
`wasm_of_ocaml` is now `nmsimd.wasm`, merged from two sources by
`scripts/build-nmsimd-kernel.sh`:

* `wasi/nmsimd/kernel.c` — the whole algorithm (8-block canonical batch, counter
  schedule, transposes, GHASH strict and four-block aggregated, the S-box
  oracle), compiled by `clang --target=wasm32 -O3 -msimd128 -nostdlib
  -Wl,--no-entry -Wl,--import-memory -Wl,--allow-undefined`;
* `wasi/nmsimd/nmsimd.wat` — **ABI glue only**: 290 lines, 42 exports, no AES,
  no GHASH, no transposition (a grep gate in the build script enforces it). What
  is left is the GC-array↔arena copies (only WAT can read a `(array i8)`), the
  i31/`Int32_val` conversions, one-function-per-instruction SIMD primitives, and
  the five ABI-shape smoke exports.

[`KERNEL.md`](KERNEL.md) is the design record — the memory-ownership rule, the
i31 trap, the null-base-pointer miscompile that cost the first build, the
staging decision, and what the move costs the trust argument.

The history, still relevant to what the layout is: P14 *generated* the WAT module
from `wasi/nmsimd/gen_nmsimd.py` (the script parsed the Boyar-Peralta gate list
out of `lib/nmcore/aes_bs.ml` and unrolled a 16-block x 4-row x 8-plane layout,
282,791 bytes / 4,026 lines). P15 deleted the generator and rewrote the module by
hand in the canonical layout (1,406 lines, 9.6 KB), P16 added the arena (2,023
lines). P18 kept the layout and the arithmetic and moved both to C.

### 4.1 Why `(ref eq)`, and why P13's attempts failed

The wasm_of_ocaml contract
(<https://ocsigen.org/js_of_ocaml/latest/js_of_ocaml/wasm_runtime.html>) is that
a user primitive module exports functions whose parameters *and* result are
`(ref eq)`:

```wat
(func (export "caml_foo") (param $x (ref eq)) (result (ref eq)) ...)
```

P13 exported raw `i32`/`i64` parameters and results. The merge then built the
`env` import with the exact heap type of our export, which does not match the
non-exact function reference the artifact calls through, and every variant died
with

```
Type mismatch when importing function caml_... from module env:
type (ref (exact $func.N)) is not a subtype of (ref $func.N)
```

That was *our* signature, not a toolchain bug. With `(ref eq)` the module links
and runs — `scripts/probes/12-refeq-abi.sh` was the first proof (`ident 7 = 7`),
and `scripts/build-nmsimd-wat.sh` is the permanent one: it links the module into
a bytecode program, runs it under wasmtime and asserts five lines, one per ABI
shape (identity, i31 add, `$bytes` length/byte read, `int64` -> `v128` -> `int64`
round trip, `int32` -> S-box -> `int32`). The `--enable-simd` wrapper requirement
is real and stays: binaryen rejects `v128` unless the proposal is enabled, so
`scripts/build-wasi.sh` puts `wasm-merge`/`wasm-opt`/`wasm-as` wrappers on
`PATH` for the wasm_of_ocaml call.

### 4.2 Data representation, and the two data paths

| OCaml | wasm | conversion |
|---|---|---|
| `int`, `char`, `bool`, constant constructors | `(ref i31)` | `i31.get_s` / `ref.i31` |
| `int32` | boxed struct | `Int32_val` / `caml_copy_int32` |
| `int64` | boxed struct | `Int64_val` / `caml_copy_int64` |
| `string`, `Bytes.t` | `(type $bytes (array (mut i8)))` | `array.get_u` / `array.set`, in place |
| 128 bits | two `int64` halves, one per result half | — |

**There is one data path now.** P15's `$bytes` kernels read a GC array with 16
`array.get_u` per block; P18 deleted them, because the kernels are C and C
cannot read a GC array. Every bulk call stages through the linear-memory arena:
`lib/nmbuf` hands the kernel a `{off; len}` handle, the C code reads and writes
those pages with `v128.load`/`v128.store`, and the only per-byte work left is
the two `caml_nmbuf_blit_*` copies at the boundary. The two arena entry points
(`caml_nmsimd_ctr_xor_buf`, `caml_nmsimd_ghash_buf`) are thin conversions around
one kernel call each. Details in §4.5, [`NMBUF.md`](NMBUF.md) and
[`KERNEL.md`](KERNEL.md) §5/§7; the artifact still keeps a **single** memory (no
multi-memory — Workers support for it is unverified), the kernel *owns* it (it
imports `env.memory` and grows it), the shim imports the same memory and
declares none, and the seal-only audit's export table is unchanged (`_start`,
`memory`).

One boundary is worth stating: a 32-bit lane cannot cross an OCaml `int` under
wasm_of_ocaml (it is a 31-bit i31), so `Int32x4.splat`/`extract_lane`/
`replace_lane` use `int32` end to end, and `Int32x4.of_words`/`to_words` - the
only API that carries lanes in `int`s - is lossless only natively. Nothing on a
shipped path uses them.

### 4.3 The export list (42 symbols, all in the WAT shim)

Fine-grained, one export per result half (a `v128` cannot be one OCaml value):
8 boolean-half exports, 2 `lognot`, 2 `bitselect`, 6 `add32`/`sub32`/
`cmpeq32`, 2 `add8`, 2 `shuffle8` (a *dynamic* permutation, so `i8x16.swizzle`
with a runtime index vector), 6 per-lane 32-bit shift/extract, and:

| symbols | what they do |
|---|---|
| `caml_nmsimd_v128_log{and,or,xor,andnot}_{lo,hi}` | `v128.and/or/xor/andnot`, one half out |
| `caml_nmsimd_v128_lognot_{lo,hi}` | `v128.not` |
| `caml_nmsimd_v128_bitselect_{lo,hi}` | `v128.bitselect a b mask` (the mask is the *third* operand) |
| `caml_nmsimd_v128_{add,sub}32_{lo,hi}`, `_cmpeq32_` | `i32x4.add` / `sub` / `eq` |
| `caml_nmsimd_v128_add8_{lo,hi}` | `i8x16.add` |
| `caml_nmsimd_v128_shl32_{lo,hi}`, `_shr32_` | `i32x4.shl` / `shr_u` |
| `caml_nmsimd_v128_extract32_i32` | `i32x4.extract_lane` as an `int32` |
| `caml_nmsimd_v128_shuffle8_{lo,hi}` | `i8x16.swizzle` with 16 `int` indices |

plus six `caml_nmsimd_abi_*` exports that exist only so the link+run smoke test
keeps exercising every ABI shape, seven `caml_nmbuf_*` glue exports (§4.5), and
the two kernel call-throughs (`caml_nmsimd_ctr_xor_buf`, `caml_nmsimd_ghash_buf`)
— 27 + 6 + 7 + 2 = **42**. P18 deleted every export whose body was algorithm
(`caml_nmsimd_ctr_xor`, `caml_nmsimd_ghash`) and moved the S-box oracle's circuit
into the kernel: `caml_nmsimd_abi_subword4` now calls `nm_subword4`.

### 4.4 The canonical layout, and where the OCaml/WAT boundary is

P15 switched the state layout to the canonical Käsper-Schwabe one, and *that* is
what removed the need for a generator. A batch is **8 blocks** held in **8 v128
slice registers**: slice `b` holds bit `b` of all 128 bytes, and inside a slice
bit `8*k + blk` is bit `b` of byte `k` of block `blk`. In other words v128 byte
`k` is the 8 blocks' bits for state byte position `k = 4*c + r` (row `r`, column
`c`), one bit per block:

```text
slice b:   byte 0    byte 1   ...  byte 15
           ^^^^^^    ^^^^^^        ^^^^^^^
           bit b of state bytes 0..15, each byte = 8 block bits
```

With this layout every construct is written **once**, whatever the number of
blocks:

* **SubBytes** — the 115-gate Boyar-Peralta network over the 8 slices
  (`$sbox`). It is a function, not four unrolled rows: the old layout had to
  write the circuit once per row pair.
* **ShiftRows** — byte `4*c+r` of the output is byte `4*((c+r) mod 4)+r` of the
  input, so it is one `i8x16.shuffle` with a constant index vector per slice.
* **MixColumns** — the three per-column rotations are `i8x16.shuffle`s, the
  shared term is `t = a0^a1^a2^a3`, and `xtime` is the bit-plane identity
  `w0=u7, w1=u0^u7, w2=u1, w3=u2^u7, w4=u3^u7, w5=u4, w6=u5, w7=u6` (no
  per-byte carry: slices are bit planes).
* **AddRoundKey** — 8 xors against the round-key blob.
* **the 14 rounds** — one `loop`.

The old generated module could not do that: its 16-block x 4-row x 8-plane
layout had no dynamically indexable form in WAT, so the rows were written four
times and all rounds unrolled.

**The ownership split.** wasm_of_ocaml compiles OCaml bytecode, which has no
`v128`; each OCaml->wasm primitive call crosses a `(ref eq)` boundary, and the
P13 measurement of per-operation SIMD expressed in OCaml was 0.38-0.83 ms per
256-byte AES batch against 5-7 µs for the in-place kernel (§6). So the vector
inner loops must live in WAT, and everything else must not:

| owned by OCaml (`Nmcore`/`Nmsimd`) | owned by C (`kernel.c`) | owned by WAT (glue) |
|---|---|---|
| the AES-256 key schedule (`Nmcore.Aes.round_key`) | the 14-round block loop, from the 1920-byte blob | the i31 / `Int32_val` conversion |
| bitslicing all 15 round keys into the canonical 8-slice layout, over `Int64`, as one 1920-byte blob (`Aes_bs.v128_round_keys`) | loading that blob (one `v128.load` per slice) | the GC `(array i8)` ↔ arena copies |
| the J0 counter block, `first`, the byte length, buffer offsets, length policy, error paths | building 8 consecutive counters per group | one-function-per-instruction SIMD primitives |
| the choice of kernel and of GHASH mode (`Nmsimd.bulk_available`, `ghash_agg4`) | in-place `src` XOR `dst` with tail truncation, the GHASH multiply | the five ABI-shape smoke exports |

The round-key packing is the one new piece of OCaml bit-plumbing. It is
`Int64`-based (one lane per slice, then little-endian bytes) and it is
**pinned**, not assumed: the wasm test runs the S-box sweep, FIPS 197 C.3,
SP 800-38A F.5.5 CTR, GCM spec 13-16, the Wycheproof subset and payload sizes
0..1 MiB+1 through this exact blob, against `Aes_bs`/`Aes` and the published
vectors. The `(ref eq)`-shuffling of strings/bytes is unchanged (§4.2).

The bulk entry points are therefore (§4.5 for the signatures):

```
Nmsimd.ctr_xor : round_keys -> iv(J0) -> src -> dst -> first -> len -> unit
Nmsimd.ghash   : h -> aad -> ct -> out -> unit
Nmsimd.ghash_agg4 : the same, four-block aggregated (opt-in)
```

`ctr_xor` is **one kernel call per seal/open** for a contiguous buffer: the last
group writes only its valid bytes, and `len` truncates the final block, so the
tail is not a second call. `Aes_gcm.gctr` stages the message once and makes
exactly that call; `Aes_gcm.seal`/`open_`/`ghash_strict` keep their
`if Nmsimd.bulk_available` dispatch, and a native build (or a target without
SIMD) runs the direct OCaml kernels unchanged.

The `Table` GHASH stays on the direct OCaml code (`docs/AEAD.md` §4.3), so this
module never indexes an array with a secret-derived value.

### 4.5 The arena entry points (P16; the only path since P18)

The kernels address `lib/nmbuf` handles (absolute linear-memory offsets), because
a C module can only read linear memory:

```
caml_nmsimd_ctr_xor_buf : rk_off -> iv_off -> src_off -> dst_off
                          -> scratch_off -> first(int32) -> len(int) -> unit
caml_nmsimd_ghash_buf   : h_off -> aad_off -> aad_len -> ct_off -> ct_len
                          -> out_off -> mode(int) -> unit     [mode: 0 strict, 1 agg4]
```

**What became a vector access.**

* *round keys*: the 1920-byte blob is 15 rounds x 8 slices x 16 bytes, so each
  slice is one contiguous `v128` — `v128.load` per slice instead of 1920
  `array.get_u`s;
* *CTR output*: after the unchanged 8-block AES batch, the 24-shuffle byte
  transpose (§4.4's `$store_slices` network, now factored out as
  `$byte_transpose`) plus `$transpose8` produces eight column words; a new
  four-level two-source shuffle tree (`$slices_to_blocks`) interleaves them at
  2, 4, 8 and 16 bytes until register *b* holds block *b*'s 16 ciphertext
  bytes. Then each full block is one `v128.load` of the source, one xor, one
  `v128.store`. A partial tail block is materialised in a 16-byte arena
  scratch (allocated and released by `Nmsimd.ctr_xor_buf`), so the kernel
  never reads or writes past the caller's buffer;
* *GHASH input*: a full block is one `v128.load` plus one constant
  byte-reversal shuffle (`$reverse16`, because the accumulator's convention is
  `load16_be`); only a partial tail block is built byte by byte and
  zero-padded. The 128-iteration multiply is the same code;
* *GHASH output*: one `v128.store` of `$reverse16`.

The glue between the two worlds (`caml_nmbuf_grow`, `_get8`, `_set8`, `_fill`,
`_blit_in`, `_blit_out`, plus the `_memory_bytes` diagnostic) is seven tiny WAT
functions, one loop each, no generator and no unrolling. Ranges are checked in
OCaml before the call and re-checked against `memory.size` in WAT, which
refuses with -1 rather than trapping. The
arena itself, its allocator and the trust boundary are [`NMBUF.md`](NMBUF.md).

**Measured.** With the arena the *kernel* work gets cheaper (the arena CTR
kernel is ~119 MiB/s at 1 MiB once its staging is subtracted, against ~90 for
the `$bytes` kernel; GHASH ~40 vs ~33), but the arena entry points pay a
message-sized `blit_in` + `blit_out` at 458-470 MiB/s. On a full seal the
staging is amortised over CTR + GHASH, so seal is **+6-9 %** (1 MiB and 8 MiB,
same host and artifact, docs/NMBUF.md §7-§8); the standalone raw-CTR entry
point is slower with the arena because it pays the staging around a kernel
that is not the bottleneck. `Aes_gcm` therefore uses the arena above a
measured 4 KiB threshold and keeps the `$bytes` path below it and as the
equivalence oracle.

### 4.6 Size and auditability

| | P14 (generated) | P15 (hand-written) | P16 (+ arena) |
|---|---|---|---|
| `nmsimd.wat` | 4,026 lines / 282,791 B (generated by an 881-line Python script) | 1,406 lines (115 of them the S-box gate list) | 2,023 lines |
| `nmsimd.wasm` | 190,756 B | 9,625 B | 13,211 B |
| build | `python3 gen_nmsimd.py --check` + assemble | assemble only | assemble only |

The ~900-line target was not met exactly, and the reason is structural rather
than accidental: WAT cannot index **locals**, so with the state in the 8 slice
registers the eight `local.set` statements of ShiftRows/MixColumns/AddRoundKey
must each be written out. The alternative — an array of slices and a `loop` over
it — was measured and rejected: it adds `array.get`/`array.set` traffic in the
hot path (the same reason the OCaml bitslice keeps its state in locals). What
the layout *does* remove, and what made the file auditable, is the per-row
duplication and the round unrolling: the S-box is one function, ShiftRows is one
shuffle template per slice, MixColumns is one network, and the 14 rounds are a
loop. There is no repeated near-identical block in the file.

The drift control is no longer "the two are generated from one gate list". It
is behavioural: the wasm artifact runs the full native vector set
(`scripts/check-nmsimd-v128.sh`): the 256-value S-box sweep, FIPS 197 C.3,
SP 800-38A F.5.5, GCM spec 13-16, the whole Wycheproof AES-256 subset (39 valid
+ 27 invalid), the >= 112 derived tamper cases, payload sizes
0/1/15/16/17/32/64/257/1 MiB/1 MiB+1, the bulk CTR against the direct bitslice,
the strict GHASH against the table path, and an NMC3 seal -> group/wrap -> open
round trip (which no wasm test covered before and which immediately caught a
32-bit-host `u32_be` bound bug, now fixed). `scripts/in-container.sh check` runs
all of it by default.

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

§13 (added in P14) states the two structural facts the v128 kernels assume and
§10 did not cover:

| § | statements |
|---|---|
| 13 | `tp8`, `v_transpose8`, `mod8_add_mul`, `div8_add_mul`, `div8_bound`, `mod8_bound`, `tp8_mod`, `tp8_div`, `tp8_lt`, `tp8_invol`, `v_transpose8_length`, `v_transpose8_nth`, `v_transpose8_invol`, `v_transpose8_byte_bit`, `ctr_max`, `inc32`, `inc32_succ`, `inc32_reject`, `ctr_schedule_below`, `ctr_schedule_succ` |

`v_transpose8_byte_bit` is the identity the wasm unpacker uses: bit `8i+j` of
the transposed 64-bit word is bit `8j+i` of the input, and
`v_transpose8_invol` says the 8x8 bit-matrix transpose is its own inverse, so
"16 bytes -> 4 rows x 8 planes -> 16 bytes" is a permutation and not a lossy
map. §10's `bs_pack_unpack`/`bs_unpack_pack` are the 16-block version of the
same packing. What is **not** proved is that the three-mask SWAR sequence in
`Aes_bs.transpose8` (and in the wasm) computes this permutation: that is a
64-bit word-level identity whose proof is a 2^64-case simulation, and stating it
would not strengthen the trusted base, which is already the `nat -> int`
extraction. The artifact checks that sequence instead: all 256 S-box values
(`test/unit/test_nmsimd_v128.ml`), the FIPS 197 C.3 block, SP 800-38A F.5.5
CTR-AES256, GCM spec 13-16, the Wycheproof AES-256 subset and every payload
size through 1 MiB+1 (`scripts/check-nmsimd-v128.sh`), in both transpose
directions (counter bytes -> slices and slices -> ciphertext bytes).

The counter lemmas are the CTR kernel's schedule rule: `inc32` counts the low 32
bits and **rejects** `ctr_max = 0xffffffff` instead of wrapping (SP 800-38D
§8.3), `ctr_schedule_succ` says a schedule that stays below `ctr_max` increments
one step at a time, and `inc32_reject` says the rejected value is exactly the
one the length policy already forbids (`max_blocks = 2^32 - 2`). Nothing is
deferred.

## 6. Measured cost, and what is actually used

`test/unit/test_nmsimd.ml` compares the compiled library against an independent
direct implementation **and** against `Nmsimd_ref` for every operation, over the
edge vectors (all-zero, all-ones, alternating, lane boundaries), eight random
vectors per run, shuffles (including two composed permutations), shifts by
0/1/7/63/64/127, and the 16-block bitslice pack/unpack round trip. 13 groups;
the whole suite runs in ~0.1 s under the `fast` backend, ~3 s under the scalar
list representation and ~1 s under the wasm v128 backend. Under `v128` the same
source is built as bytecode and linked with `wasi/nmsimd/nmsimd.wat`
(`scripts/check-nmsimd-v128.sh`, which also runs `test_nmsimd_v128.ml`: the
S-box sweep, the SP 800-38A vector, the GCM-spec seal, and the bulk entry points
against the direct bitslice and the table GHASH).

**The fine-grained abstraction is expensive, and that is why it is not the hot
path.** The numbers below are one run of `bench_aead` on the same machine:

| measurement (native) | scalar (proved) | fast (native OCaml) | direct kernel |
|---|---|---|---|
| `Aes_bs.encrypt_blocks_simd`, 256 B batch | 67–78 ms | 0.38–0.83 ms | 5–7 µs |
| `Aes_gcm.gmul_nmsimd`, one multiply | 23–27 ms | 0.17–0.24 ms | 1.5–1.7 µs |
| `Aes_gcm.ghash_table_simd`, 240 B | 24.9 ms | 175 µs | 38–58 µs |

The gap is structural: the direct kernel keeps 32 live words in an array and
mutates them, while every `Nmsimd` operation on the *fine-grained* API produces
a fresh immutable value. That is why P14 does not put `encrypt_batch_simd` on
the hot path: it puts the whole loop inside the wasm module (§4.4).

**The measured image-level numbers.** The artifacts are built with
`NMSIMD_BACKEND=v128`; the same-host A/B is the P13 artifact
(`185,899 B`, `aa4a663a...`) against the P14 artifact
(`208,657 B`, `6aefb19e...`) against the P15 artifact (`188,650 B`,
`9ca893ab...`), `bench` inside `dist/nmcore.wasm`. The P14 and P15 columns are
two builds on the same host, best-of-3 runs:

| measurement | P13 | P14 | P15 |
|---|---|---|---|
| `nmcore.wasm` 1 MiB: AES-blocks (direct path) | 8.6–9.0 MiB/s | 8.3–9.1 | 8.6–9.0 |
| `nmcore.wasm` 1 MiB: CTR | 10.4–10.8 | 69.2–69.4 | **87–91** |
| `nmcore.wasm` 1 MiB: GHASH (strict) | 3.0–3.5 | 31.2–32.8 | 32.0–32.6 |
| `nmcore.wasm` 1 MiB: `seal` (strict) | 1.5–1.7 | 21.4–21.8 | **22.3–23.0** |
| `nmcore.wasm` 1 MiB: `open` | 2.0–2.2 | 21.5–22.2 | **22.4–23.5** |
| `nmcore.wasm` 8 MiB: CTR / GHASH / seal | — | 69.0 / 31.6 / 21.3 | **92.1 / 32.0 / 23.1** |
| `profile seal (1 MiB, ABI path)` | 6.78 (median) | 21.1 (same host) | **23.2** |

The AES-blocks column does **not** move because it does not run through the
wasm module at all: `bench_aead` measures `Aes_bs.encrypt_blocks`, the direct
OCaml bitslice, on every artifact (P14's table says "direct path" too). The
canonical-layout improvement shows up where the kernel is actually used: CTR
is +29 % at 1 MiB and +33 % at 8 MiB, seal +5.6 %/+8 %, `profile seal` +10 %,
GHASH is flat (within noise), and no column regresses by more than 5 %. The
1 MiB→8 MiB spread is host/tier-up noise; the acceptance comparison used two
builds on the same host, repeated.

The `profile seal` line is the Worker's own `aead_seal`, which selects the
**table** GHASH (§4.3 of `docs/AEAD.md`); the v128 GHASH is deliberately the
strict, table-free one, so that path is bounded by the table's ~16–26 MiB/s and
reaches 13–14 MiB/s, not 22. The constant-time `seal`/`open` columns — the ones
`Strict` clients use — are 22 MiB/s, up from 1.5–2.2. Section §7 records the
consequence.

The arithmetic is worth writing down, because it bounds any future round: with
`seal = 1 / (1/CTR + 1/GHASH)`, the P13 artifact was `1/(1/10.8 + 1/18.4) =
6.8` (the table GHASH), and P14 is `1/(1/71 + 1/32.8) = 22.4` (strict). A
`profile seal` above ~18 MiB/s is impossible while the Worker keeps the table
path — which is exactly what the next section is about.

`scripts/build-nmsimd-wat.sh` links the module into a real artifact on every run
and asserts five ABI-shape outputs under wasmtime; `scripts/check-nmsimd-v128.sh`
runs the whole selftest on the v128 backend; `scripts/wasi-smoke.sh` asserts that
both artifacts carry SIMD code, that `nmcore`'s table-GHASH seal and `nmkem`'s
strict-GHASH seal produce the same GCM bytes, and that the artifact CTR/GHASH
stay above a floor. Building twice gives identical SHA-256 values
(`6aefb19e...` / `1b0f680e...`).

## 7. What made the v128 backend real, and what is left

The P13 list of blockers was one misdiagnosis, one build flag and one
non-problem:

1. **`(ref eq)` export typing** — the actual blocker. No upstream fix, no
   patched toolchain: the ABI was ours to get right (§4.1).
2. **`--enable-simd` wrappers** — real, and kept (§4.1).
3. **The staging bridge** — unnecessary: the module reads `(array (mut i8))` in
   place (§4.2).
4. **The kernels** — written, then (P15) rewritten by hand in the canonical
   8-slice layout with the key schedule moved back into OCaml (§4.4-§4.5).

Left over, in order of value:

* ~~**The generated module.**~~ **Done (P15):** `gen_nmsimd.py` is gone, the
  module is hand-written, the S-box network is one function, the rounds are a
  loop, and the layout is the canonical 8-slice one (§4).
* ~~**The Worker `profile seal` ceiling.**~~ **Done (P14 follow-up):**
  `lib/nmabi/seal.ml` now seals with `Strict`, so the Worker runs the same
  constant-time v128 GHASH as every other profile. Measured effect: `profile
  seal` 13.6 → **21.9 MiB/s** at 1 MiB, and the shipped tree no longer selects
  the table GHASH anywhere (`docs/AEAD.md` §4.3).
* **GHASH aggregation in wasm.** The wasm GHASH is one multiply chain; the
  OCaml strict path aggregates four blocks. A 4-chain v128 version is the
  obvious next step on a column that is already 32 MiB/s (the seal is bound by
  it: CTR is 70).
* **AES-MMO / multi-block AES** would remove the remaining 10 MiB/s AES column
  gap; it is a separate design (not needed for the current budget).
* **dudect** on the wasm build (spec §3.6): the v128 kernels are branch-free and
  table-free, but unmeasured.
  produce identical bytes. Switching that one selector would take the Worker
  from ~13–14 to `1/(1/71 + 1/32.8) = 22.4` MiB/s and remove the last
  secret-indexed table from the shipped Worker (the P12 criterion). It is a one
  line change plus a documentation update, and it is deliberately **not** made
  in this round: the round's brief says `Table` stays opt-in/seal-only and the
  default must not move silently.
* **`Int64x2`/`Int32x4` 64-bit lane helpers** stay in OCaml (one `Int64` pair);
  no kernel needs them in wasm.
* **GHASH aggregation.** The wasm GHASH is a single multiply chain; the OCaml
  strict path aggregates four blocks to hide latency. A 4-chain version in wasm
  is the obvious next 1.5–2x on the GHASH column, not needed for the 2x target
  on the strict path.
* **`SHA-256`** has no multi-block path and is not expressed over the API.
