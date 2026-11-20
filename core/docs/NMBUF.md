# `nmbuf` — a bigstringaf-style buffer whose bytes live in linear memory

This note documents Phase P16: the `lib/nmbuf` library, the arena it manages in
the shared linear memory of the wasm artifacts, the glue in
[`wasi/nmsimd/nmsimd.wat`](../wasi/nmsimd/nmsimd.wat), the arena variants of the
AES-CTR and GHASH kernels, and what the whole thing measured.  (P18 moved the
kernels themselves to C and made the arena the *only* representation they can
read, so §7's crossover no longer exists — the threshold is 0; see the note at
the end of §7 and [`KERNEL.md`](KERNEL.md) §7.)

Reference: [`SIMD.md`](SIMD.md) §4 (the probe this implements), [`NMSIMD.md`](
NMSIMD.md) §4.5 (the kernel ABI), [`AEAD.md`](AEAD.md) §5.5/§6 (the AEAD path
and the numbers), [`WASI.md`](WASI.md) §3.2 (the module surface),
[`BUDGET.md`](BUDGET.md) §2 (the rates).

---

## 1. The type, in one paragraph

A buffer is a **handle on a byte range**, not a byte container: the OCaml value
is five integers (`base`, `off`, `len`, `gen`, `view`) and the bytes live in an
arena outside the OCaml heap.  Native/default builds back the arena with a
`Bytes.t`, so the direct kernels and the whole native suite stay wasm-free; the
`NMBUF_BACKEND=v128` build backs it with pages the wasm module obtained with
`memory.grow`, so the v128 kernels can take an `off/len` pair and reach the bytes
with `v128.load`/`v128.store` instead of walking a GC `(array i8)` byte by byte.
The two builds run the **same allocator** ([`lib/nmbuf/nmbuf.ml`](
../lib/nmbuf/nmbuf.ml)); only `Nmbuf_store` differs.  That is why
`test/unit/test_nmbuf.ml` (native, `Bytes` store) is a real test of the shipped
arena's first-fit, coalescing, header/generation and stats semantics.

```ocaml
val create : int -> t
val release : t -> (unit, error) result
val with_buffer : int -> (t -> 'a) -> 'a
val with_buffers : int list -> (t list -> 'a) -> 'a
val length : t -> int
val get_uint8 : t -> int -> int
val set_uint8 : t -> int -> int -> unit
val fill : t -> off:int -> len:int -> byte:int -> unit
val blit_in  : t -> dst_off:int -> src:Bytes.t -> src_off:int -> len:int -> unit
val blit_out : t -> src_off:int -> dst:Bytes.t -> dst_off:int -> len:int -> unit
val of_bytes : Bytes.t -> t
val to_bytes : t -> Bytes.t
val sub : t -> off:int -> len:int -> t          (* a view: no copy, no alloc *)
val stats : unit -> stats
val check_leaks : unit -> unit
val arena_enabled : bool
```

`release` is the only way to reclaim memory, and `with_buffer`/`with_buffers`
bracket an allocation with `Fun.protect`, so an exception still releases.
`sub` is a borrowed view: it has its own bounds but no ownership, so
`release` on it is `Error Not_owned` and it must not outlive the handle it
was taken from.

## 2. The arena layout and the allocator

A **segment** is a run of 64 KiB units obtained from the store.  In the v128
build a segment is exactly the pages one `memory.grow` returned; in the native
build it is the delta of one `Bytes` growth.  Every allocation is a block
*inside* one segment and never spans segments:

```
block  off+0   magic   0x4E4D4231 ("NMB1")
       off+4   size    block size in bytes, 16-byte multiple
       off+8   gen     generation of the latest allocation
       off+12  state   1 = in use, 0 = free
user   off+16 .. off+16+len-1
```

The user pointer is `block + 16`, so every buffer is 16-byte aligned (a
`v128.load` from it is naturally aligned; unaligned views still work because
WebAssembly permits unaligned accesses and the module uses `align=1`).  The
header is written through the store's byte primitives — 16 `set8` calls on
allocation, 4 on the free transition — which is a few microseconds per seal,
not a hot path.

The allocator keeps one list of blocks sorted by offset and one list of
segments:

* **first fit**: the first free block whose size covers
  `align16(16 + size)` is used; if it is at least 48 bytes larger than needed
  it is split, and the remainder becomes a free block;
* **coalescing**: a freed block merges with **both** neighbours when they are
  free, adjacent and in the same segment.  Freeing A then B and freeing B then
  A produce the same arena.  A contiguous growth retags the old segment's
  blocks so the merge works across the old boundary;
* **growth** is `ceil(need / 64 KiB)` pages, capped at 1 GiB so an absolute
  offset always fits a 31-bit OCaml `int` on wasm32.  Linear memory is not
  guaranteed to grow contiguously — probe 13 measured a second grow that was
  **not** adjacent to the first because the runtime had grown memory in
  between — so the allocator tracks segments and never assumes one region.
  (The `Bytes` store always grows contiguously, and the segment merger is what
  makes that transparent.)

**Generation + magic is the stale-handle defence.**  `release` looks the
handle's block up in the OCaml table, then reads the header back from the
arena and requires magic, size, generation and state to agree with the handle.
A double release is `Error Released`; a stale handle whose offset was reused by
a new allocation is `Released` too, because the generation changed; a handle
that names no block is `Unknown_handle`.  Nothing is written on any error.

`stats ()` reports `live_bytes`, `live_blocks`, lifetime `allocs`/`frees`,
tracked `segments`, `grown_pages` (64 KiB) and the `high_water` mark.
`check_leaks ()` fails if anything is still live.  Every suite and the NMC3
integration flow call it.

## 3. The OCaml/WAT split

The runtime does **not** export `caml_string_get`-style accessors (probe 13b
shows the merge rejecting `env::caml_string_get`), so an OCaml `bytes` can only
be read through the `(array (mut i8))` cast.  A GC array cannot be read by
`v128.load`, so the copy between the two worlds has to loop inside wasm.  That
is why the glue is in WAT and not in OCaml.

The module imports the runtime's single memory and owns every page it grows:

```wat
(import "env" "memory" (memory $mem 1))
```

**No multi-memory.**  The `multimemory` proposal is not something Workers
support was verified for, so the module grows the same memory the artifact
already exports (`memory` stays the only memory in the artifact; the seal-only
audit's export table is unchanged).  The pages we grew are ours: the WasmGC
heap does not live in this memory, and the runtime's linear-memory allocations
never move backwards over them.

The whole glue surface is six tiny functions (plus one diagnostic that returns
`memory.size`), one loop each, no generator and no unrolling:

| export | shape | what it does |
|---|---|---|
| `caml_nmbuf_grow` | `pages -> base` | `base = memory.size*64KiB; memory.grow pages`; set the arena globals; return the new segment base, or -1 |
| `caml_nmbuf_get8` | `off -> byte` | one `i32.load8_u`, -1 if past `memory.size` |
| `caml_nmbuf_set8` | `off byte -> unit` | one `i32.store8`, -1 if out of range |
| `caml_nmbuf_fill` | `off len byte -> unit` | byte loop of `i32.store8` |
| `caml_nmbuf_blit_in` | `bytes src_off dst_off len -> unit` | byte loop `array.get_u` → `i32.store8` |
| `caml_nmbuf_blit_out` | `src_off bytes dst_off len -> unit` | byte loop `i32.load8_u` → `array.set` |

Every export takes at least one `(ref eq)` parameter (a zero-parameter export
trips the `(ref exact $func.N)` merge check, which is what probe 13b's `t1`
reproduces).  OCaml `int`s cross as i31, not as boxed int32 — using
`Int32_val` on an i31 traps with "cast failure", the bug probe 13 originally
had and the reason it was corrected in this phase.  Ranges are checked in
OCaml *before* the call; the WAT side re-checks against `memory.size` and
returns -1 rather than trapping, which the OCaml store turns into a
`Failure` (it cannot happen for a checked call).

`Nmbuf.arena_enabled` is `false` on the `Bytes` store and `true` on the linear
one; `Nmsimd.buf_available` and `Aes_gcm.arena_available` are the
corresponding runtime probes.  `NMBUF_BACKEND` and `NMSIMD_BACKEND` must agree:
`scripts/build-wasi.sh` and `scripts/check-nmsimd-v128.sh` set both to
`v128`.

## 4. The arena kernels

The `$bytes`-based bulk exports (`caml_nmsimd_ctr_xor`, `caml_nmsimd_ghash`)
are unchanged: the small-message path and the wasm test harness still use
them, which is what makes the byte-for-byte comparison possible.  The arena
variants take absolute linear-memory offsets:

```
caml_nmsimd_ctr_xor_buf   rk_off iv_off src_off dst_off scratch_off first len
caml_nmsimd_ghash_buf     h_off aad_off aad_len ct_off ct_len out_off
```

**Round keys.**  The 1920-byte blob is 15 rounds x 8 slices x 16 bytes, so
each slice is one contiguous `v128`: one `v128.load` per slice instead of the
1920 `array.get_u`s the `$bytes` version performs.  The IV is 12 constant
bytes, still read scalar (once per call).

**CTR output.**  The 8-block batch is unchanged (canonical 8-slice layout,
one 115-gate SubBytes, one shuffle per ShiftRows slice, the xor/xtime
MixColumns, a 14-round loop).  What changed is the way ciphertext leaves the
slice domain:

1. the 24-shuffle byte-transpose network (factored out of the old
   `$store_slices` as `$byte_transpose`) turns the 8 slice registers into 8
   column-word registers;
2. `transpose8` on each of them is the 8x8 bit transpose — the same code as
   before;
3. a four-level two-source shuffle tree (`$slices_to_blocks`) interleaves at
   2, 4, 8 and 16 bytes until register *b* holds the 16 ciphertext bytes of
   block *b*.

Then each full block is one `v128.load` of the source, one `v128.xor` and one
`v128.store` to the destination.  A partial last block (fewer than 16 bytes)
is materialised in a 16-byte scratch (allocated by `Nmsimd.ctr_xor_buf` and
released in a `Fun.protect`) and XORed byte by byte, so the kernel never reads
or writes past the caller's buffer.  The scratch is also why the API takes a
scratch handle internally rather than requiring slack in `dst`.

**GHASH.**  The multiply is the same 128-iteration mask chain.  The change is
the block read: a full 16-byte block is one `v128.load` plus one constant
byte-reversal shuffle (the accumulator's convention is `load16_be`, so
`$reverse16` turns memory order into it), and the output is one
`v128.store` of `$reverse16`.  Only a partial tail block is built byte by byte,
zero-padded past the length.

Both arena kernels are byte-identical to the `$bytes` kernels and to the
direct OCaml code; `test/unit/test_nmsimd_v128.ml` checks that for
0/1/15/16/17/31/32/33/127/128/129/1 KiB/64 KiB/1 MiB+1 in CTR, and for
0+0 … 1000+1000 in GHASH, and runs every AEAD vector through both.

## 5. Memory hygiene and the trust boundary

The arena is **invisible to the GC by design**.  That is the whole point: a
continuous byte range with a stable address is what lets a kernel take
`off/len` and what a future streaming API will fill chunk by chunk.  The cost
is that nothing reclaims it automatically, so:

* `release` is the only reclamation path; `with_buffer`/`with_buffers` release
  in a `Fun.protect` finally, including when the body raises;
* the test suites and the NMC3 integration flow end with
  `Nmbuf.check_leaks ()`, and the wasm harness prints the stats
  (`2268 alloc(s) / 2268 free(s), high-water 1 050 575, live 0` on the full
  vector run);
* `Nmsimd.ctr_xor_buf` allocates its tail scratch through `Nmbuf` as well, so
  it is covered by the same accounting.

**What a misuse can do.**  A use-after-release or an out-of-bounds offset is a
*program error*, not a host memory-safety hole:

* offsets and lengths are checked in OCaml before any wasm call
  (`Invalid_argument`), so a kernel cannot be handed a range outside its
  handle;
* `release` validates the header (magic + generation + state) and the OCaml
  block table, and returns a documented error instead of corrupting the free
  list;
* the WAT store re-checks every address against `memory.size` and refuses
  with -1;
* and the memory itself is a sandboxed wasm linear memory: even a stray store
  cannot escape the instance.  There is no `unsafe` OCaml code that would let
  a wrong offset touch the host.

The one hazard the type cannot rule out is a *live view whose owner is
released*: the view keeps a valid-looking `off/len` and the block may have
been coalesced and reused.  This is documented on `Nmbuf.sub` and is the same
class of error as use-after-free in any arena; the generation check catches it
if the view is ever released (`Not_owned`) or if the owner is released twice.
Sub-views are used by `seal`/`open_` only inside the bracket that owns the
buffer.

## 6. Measured staging cost

Measured inside `dist/nmcore.wasm` on this host (`bench` command, `Sys.time`,
best of repetitions): one 1 MiB `blit_in` + one 1 MiB `blit_out`, i.e. the
message-sized part of a seal, costs **4.25-4.37 ms**, which is **458-470
MiB/s** for the two directions together.  That is the number the crossover is
made of.

The fixed part of an arena seal is six allocations (round keys 1920 B, J0 16 B,
H 16 B, AAD, message `n+16`, tail scratch 16 B) and ~1.95 KiB + AAD of prelude
blits: a few microseconds.

## 7. The crossover, and the default

`Aes_gcm` chooses the arena only when `arena_available` **and**
`len >= arena_threshold` (default `Auto`); `Force` and `Never` exist for
measurement and testing.  The threshold is `4096` bytes, from this measured
table (seal, 1..256 KiB, same host and artifact; ratio > 1 means the arena is
faster):

| message | `$bytes` MiB/s | arena MiB/s | arena / bytes |
|---|---|---|---|
| 1 KiB | 6.77 | 6.67 | 0.985 |
| 4 KiB | 14.38 | 14.91 | **1.036** |
| 16 KiB | 20.52 | 21.13 | 1.049 |
| 64 KiB | 23.23 | 24.06 | 1.036 |
| 256 KiB | 24.28 | 25.12 | 1.046 |
| 1 MiB | 23.40 | 25.35 | 1.083 |
| 8 MiB | 23.07 | 24.77 | 1.074 |

(Medians of the three measured series; the individual ratios vary by ±0.04
around these, which is why the threshold is not below 4 KiB.)

> **P18 note.**  This table compares the arena against the P16 `$bytes` in-place
> kernels.  P18 deleted those kernels (the AES/CTR and GHASH loops are C now, and
> C cannot read a GC array), so the only alternative to the whole-message arena
> path is the "legacy" path in which `Nmsimd.ctr_xor` and `Nmsimd.ghash` stage
> separately — the 1920-byte round-key blob twice and the message twice.  The
> whole-message path therefore wins at *every* size (1.03x at 9 B to 1.07x at
> 1 MiB, measured by `test/unit/test_nmsimd_v128.ml`) and
> `Aes_gcm.arena_threshold` is **0**.  The allocator, the prelude blits and the
> staging costs documented above are unchanged; the fixed overhead (six
> allocations) is now paid on every seal, which is why a 9-byte seal costs
> ~100 µs.  The break-even
is between 1 KiB (0.985: the fixed overhead is ~6 % of the seal time) and
4 KiB (1.036: the first size where the arena wins).  4 KiB is therefore the
threshold — small objects stay on the `$bytes` path, and everything above it
takes the arena.

## 8. The honest verdict

The P16-prep analysis predicted the arena would buy "single-digit percent,
not a step change" on seal, and that staging could eat it.  The measured
result is on the positive side of that estimate but no step change:

* **seal, representation A/B inside one artifact**: `$bytes` 23.40 vs arena
  25.35 MiB/s at 1 MiB (**+8.3 %**) and 23.07 vs 24.77 at 8 MiB (+7.4 %);
* **seal, same-host artifact A/B P15 → P16** (the number that ships): the
  `bench` seal column 23.05 → 24.19 MiB/s (**+5.0 %**; four interleaved
  1 MiB runs) and the Worker's `profile seal` 22.55 → 24.62 (**+9.2 %**);
  8 MiB seal 23.18 → 24.57 (+6.0 %).  The gap between the two A/B pairs is
  measurement context (the `bench` seal row also runs the AES-block, CTR and
  GHASH rows first), and both are reported;
* **CTR on its own** is *slower* through `Aes_gcm.ctr_xor ~arena:Force`
  (79-83 vs 91-94 MiB/s at 1 MiB) because that entry point pays a full
  message-sized in/out around a kernel that is no longer the bottleneck; the
  arena CTR kernel itself is faster, but the standalone measurement is
  dominated by staging (the same reason `ctr_xor`/`ghash_bytes` default to the
  `$bytes` kernels so their columns stay comparable across phases);
* **GHASH on its own** is ~7 % faster with the arena (34.9 vs 32.2 MiB/s
  including its staging), and GHASH remains ~73 % of the seal time — the
  kernel change here is a few percent, as predicted.

The arena therefore ships as the **default above 4 KiB** because it is
measurably faster there, and stays an explicit `~arena:Force`/`Never` choice
for everything else.  The real value of the type is not this single-digit
gain: it is that the message now has a stable linear-memory address, which is
the basis for streaming (fill the buffer chunk by chunk, hash and encrypt in
place, hand the bytes out without a second copy) and for any future kernel
that needs `v128` on input data.  The `$bytes` path is kept working, which is
what makes the comparison exact.

## 9. Test map

| test | where | what it covers |
|---|---|---|
| `test_nmbuf.ml` | native (`dune runtest`) | alloc/free/reuse, alignment, two-way coalescing, `with_buffer` on exception, double release, stale handle, blit offsets, fill, bounds, views, stats, leak detection, 10 000-op mixed churn ending at zero live bytes |
| `test_nmsimd_v128.ml` (arena groups) | wasm artifact (`scripts/check-nmsimd-v128.sh`) | buffer round trip + view/error semantics on the linear store; CTR arena vs `$bytes` vs direct OCaml over 15 sizes; GHASH arena vs `$bytes` vs direct table over 8 shapes; every AEAD vector (S-box sweep, FIPS 197 C.3, SP 800-38A F.5.5, GCM 13-16, all 66 Wycheproof cases, the derived tamper set) run through the arena seal/open; payload sizes 0..1 MiB+1; NMC3 seal -> wrap -> open with the arena AEAD; `Nmbuf.check_leaks ()` at the end |
| `test_aead.ml` | native | the arena is unavailable natively and `~arena:Force` falls back to exactly the same bytes |
| `test/integration/test_flow.ml` | native | the end-to-end flow ends with `Nmbuf.check_leaks ()` |
| `scripts/in-container.sh check` | container | Coq + build + all alcotest suites + the wasm suites above + seal-only audit, twice (reused and pristine volumes) |