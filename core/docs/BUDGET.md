# Workers CPU budget — AES-256-GCM + mKEM per inbound mail

This note turns the measured numbers into a budget verdict for the Cloudflare
Workers CPU limits. It is the close-out of spec §19's "Workers CPU 预算" item.

Inputs, and where they come from:

| input | value | source |
|---|---|---|
| AEAD seal rate, wasm artifact, default (Strict, C kernel, whole-message arena) | 30.3–30.8 MiB/s (see §2) | `wasmtime -W=all-proposals=y dist/nmcore.wasm bench`, this round |
| AEAD seal rate, **Worker seal-only profile** (ABI path) | **30.3 MiB/s** (32.99 ms/call) | `bench`'s `profile seal` line, this round |
| AEAD seal rate, client full profile (Strict) | **30.4 MiB/s** | `dist/nmkem.wasm bench`, this round |
| AEAD seal rate, native (reference, Strict) | 21.1–21.3 MiB/s (P16; not re-measured) | `dune exec test/bench/bench_aead.exe`, P16 round |
| AES-GCM per-call setup (wasm, Strict) | ≈ 0.1 ms (9-byte seal, 0.02 MiB/s row) | main table of `dist/nmcore.wasm bench` |
| one recipient DEK wrap (48 B, own key) | ≈ 0.4–0.5 ms wasm | 16-byte row of the same table |
| `kem_from_seed` | 6.62 ms | [`MKEM.md`](MKEM.md) §8 (native) |
| mKEM `encap` N = 1 | 16.2 ms | `MKEM.md` §8 (native) |
| mKEM `encap` each extra recipient | ≈ 9.4 ms | `MKEM.md` §8 (native) |
| mKEM `encap` N = 64 | 604 ms | `MKEM.md` §8 (native) |
| Workers Free CPU | **10 ms / invocation** | `developers.cloudflare.com/workers/platform/limits/` |
| Workers Paid CPU | **default 30 s / HTTP request**, 5 min max | same page |
| Workers memory | 128 MB / isolate | same page |

The AEAD numbers are the **artifact** rates because that is what Workers runs;
P18 moved the kernels to C (docs/KERNEL.md) and the seal column rose ~25 %, so
every millisecond figure below is recomputed from the new W.
The mKEM numbers are the **native** numbers recorded in `MKEM.md`; the mKEM is
the same pure-OCaml code in `nmkem.wasm`/`nmcore.wasm`, so §3 also gives a
pessimistic column that scales them by the AEAD's measured wasm/native factor
(≈ 3.7x; the AEAD's own wasm/native ratio is 3.1x on the table paths and
3.9x on the strict ones, so 3.7x sits between them). A direct wasm mKEM
measurement is a follow-up (§6).

## 1. Cost model

Per sealed object (one `meta` or `body` NMC3 object):

```
seal = AEAD_seal(payload + header)          -- this round's measured curve
     + N_recipients x AEAD_seal(48 B DEK)   -- one wrap per recipient key
     + mKEM_encap(N)                        -- once per email group
```

* `header` is the canonical CBOR header (hundreds of bytes); it is folded into
  the payload seal and is below the measurement's resolution at these sizes.
* The 48-byte DEK wrap pays the per-call setup (~0.5 ms), not 48 bytes of bulk
  AES: that is why the recipient count multiplies a millisecond-scale cost.
* `mKEM_encap(N) = 16.2 ms + 9.4 ms x (N - 1)` for N ≥ 1, i.e. 16.2 ms at N=1
  and 604 ms at N=64 (the MKEM.md measured endpoints agree to 0.7 %).
* The decrypt/receive direction is not in this table: `open_` is the same cost
  as `seal` at equal size (this round's `bench` shows open ≈ seal ± 5 %), and
  mKEM `decap` is 7.2 ms.

## 2. Measured seal curve (wasm, this round)

Since P14 both profiles run the **same** v128 kernels (bitsliced AES-256 in
CTR mode and the table-free `Strict` GHASH), P15's hand-written canonical
layout raised their rate, and P16's arena buffer (above 4 KiB) takes another
~5 %; so W and C are within measurement noise of each other.  `bench` reports
the profile's own ABI entry point:

* **W** = the seal-only Worker profile (`Seal.aead_seal` in `nmcore.wasm`):
  **30.3 MiB/s** at 1 MiB (median of the `profile seal` line), i.e.
  **32.99 ms per 1 MiB** call.
* **C** = the client full profile (`Full.aead_seal` in `nmkem.wasm`):
  **30.4 MiB/s** (32.91 ms), same order.

The library-level columns at 1 MiB are CTR **125.2 MiB/s**, GHASH (strict)
**37.9 MiB/s**, seal **30.3**, open **30.7** (P18, `dist/nmcore.wasm bench`;
8 MiB: 125.9 / 37.5 / 30.8 / 30.4).  The opt-in four-block aggregated GHASH is
**58.6 MiB/s** in the same artifact (1.48x the strict chain) but
`default_ghash` stays `Strict`, so no row below depends on it
([`AEAD.md`](AEAD.md) §6.7).

For comparison, the opt-in `Table` GHASH is now *slower* than `Strict` in the
artifact (17–25 MiB/s GHASH, 17–20 seal), so nothing ships it; see
`AEAD.md` §4.3.

**P20 note — the S-box is now generated from Coq.** It is the same 115-gate
Boyar–Peralta network, emitted from `NmGen.sbox_prog` (`nm_gen_sbox()`); the
four nested `not` gates become four extra `v128.not` ops, so the instruction
count is essentially unchanged and no rate moves beyond noise. This round's
`check-nmsimd-v128.sh` (1 MiB) measured GHASH strict **38.56 MiB/s**, agg4
**58.49** (1.52x), and staging seal **33.17 ms/MiB** — the same order as the
P18/P19 figures above. The GHASH multiply was still hand-written at this point;
see the P20 round 3 note below.

**P20 round 2 — the v128 byte reversal is now generated from Coq, no rate
change.** `reverse16` (GHASH big-endian order) is one `i8x16.shuffle` emitted
from `NmGen.reverse16_prog` (`nm_gen_reverse16()`, proved by
`NmRev.reverse16_prog_correct`); the hand-written shuffle is deleted. It is the
same single instruction, so throughput is unchanged: this round's
`check-nmsimd-v128.sh` / seal-only bench measured GHASH strict **38.15 MiB/s**
(38.34 in the artifact), CTR **125.77**, seal **28.73 MiB/s** bytes-path /
**30.76** arena (8 MiB 28.76 / 31.22), `profile seal` **31.09 MiB/s
(32.16 ms/call)** — the same order as the P18/P19 figures.

**P20 round 3 — the generated GHASH multiply is now the shipped default, and it
is slower.** The hand-written 128-iteration loop and the `-DNM_GEN_GHASH` switch
are deleted, so the kernel has a single generated build (the S-box, `reverse16`
and now the multiply all come from Coq). The generated multiply is a little
slower: this round's wasi-smoke 1 MiB bench measured GHASH strict **36.8 MiB/s**
(from 37.9), seal **26.8 MiB/s** bytes / **26.5** ABI (from 30.4), `profile
seal` **26.5 MiB/s (37.7 ms/call)**; CTR is algorithmically unchanged (its path
has no GHASH multiply) at **114.5 MiB/s** in the same run (run-to-run variance
from the 125.9 baseline). The isolated `P18 ghash` micro-harness shows the
attributable drop more clearly — strict 37.6 → 29.8 MiB/s at 1 MiB (~21%). This
is stated, not hidden, and no hand-written fast path is kept to mask it
(`KERNELGEN.md` §8). The table below is the P18/P19 release budget and will be
re-measured in the final P20 round.

**P20 round 4 — transpose8's SWAR identity proved; no kernel code changed, so the
rates are identical to round 3.** `lib/nmverified/theories/NmTp8.v` proves
`swar64_eq` (the three-stage SWAR = the `v_transpose8` permutation, `Print
Assumptions` closed). `kernel.c` is unchanged this round (the v128 bridge +
emission is the next step), so the round-3 numbers above apply verbatim.

**P20 round 5 — transpose8 is generated and the hand-written body is deleted; no
rate change.** `NmGen.transpose8_prog` (per-lane `Oshl64`/`Oshr64` + the three
`Oimm` masks) is proved equal to `v_tp8x2` by `NmTp8.transpose8_prog_correct`
(`Print Assumptions` closed) and emitted as `nm_gen_transpose8()`; `kernel.c`
calls it. The emitted `i64x2`/`v128` sequence is the same and clang inlines the
`static inline` body, so the round-3 numbers still apply. This round's
`in-container.sh check` wasi-smoke 1 MiB bench measured GHASH strict **35.70
MiB/s** bytes / **37.44** arena (isolated artifact check 36.91), seal **27.80**
bytes / **30.22** arena, `profile seal` **29.11 MiB/s (34.36 ms/call)**, CTR
**124.19** bytes / **119.29** arena (artifact check 114.87) — within run-to-run
variance of the round-3 figures, with the multiply gap unchanged. The table below
is the P18/P19 release budget; the P20 generated-only numbers are in
`KERNELGEN.md` §8.

| payload | W seal | C seal | W seal ms | C seal ms |
|---|---|---|---|---|
| 10 KiB | 30.3 MiB/s | 30.4 MiB/s | 0.32 ms | 0.32 ms |
| 100 KiB | 30.3 MiB/s | 30.4 MiB/s | 3.30 ms | 3.22 ms |
| 1 MiB | 30.3 MiB/s (measured) | 30.4 MiB/s (measured) | 33.0 ms | 32.9 ms |
| 5 MiB | 30.3 MiB/s | 30.4 MiB/s | 165.0 ms | 164.5 ms |
| 25 MiB | 30.3 MiB/s | 30.4 MiB/s | 825.1 ms | 822.4 ms |

The sub-millisecond rows carry a ~0.4 ms fixed cost (key schedule + one
bitsliced batch + GHASH constant precomputation), which is why they are quoted
in milliseconds.

## 3. Budget table

`seal` is W (§2); `N=1` / `N=64` add the mKEM encap and the per-recipient DEK
wraps (48 B each, paid at the ~0.4 ms per-call setup rather than by length).
The last column is the pessimistic wasm-scaled mKEM (x3.7).

| payload | seal (W) | total N=1 | total N=64 | total N=1 (mKEM x3.7) | total N=64 (mKEM x3.7) |
|---|---|---|---|---|---|
| 10 KiB | 0.32 ms | **17.0 ms** | 637.0 ms | 62.1 ms | 2 355.9 ms |
| 100 KiB | 3.30 ms | **19.9 ms** | 639.9 ms | 65.0 ms | 2 358.8 ms |
| 1 MiB | 33.0 ms | **49.7 ms** | 669.6 ms | 94.8 ms | 2 388.6 ms |
| 5 MiB | 165.0 ms | **181.7 ms** | 801.7 ms | 226.8 ms | 2 520.6 ms |
| 25 MiB | 825.1 ms | **841.8 ms** | 1 461.7 ms | 886.9 ms | 3 180.7 ms |

Arithmetic example, 25 MiB / N=1: `825.1 + 16.2 + 0.51 = 841.8 ms`
(**0.84 s, 2.8 %** of the 30 s Paid default).
## 4. Verdict

**Paid tier (default 30 s per request), yes:**

* the worst row (25 MiB, N=64, pessimistic mKEM) is **3.18 s = 10.6 %** of the
  budget; the same row with native mKEM numbers is **1.46 s = 4.9 %**;
* the seal is not the binding cost any more: a 25 MiB object is 0.83 s of CPU
  rather than the 36.8 s it cost before P12, and the mKEM encap is now the
  largest *fixed* term for small mail (16.2 ms) and the largest term overall at
  N=64;
* a realistic inbound mail (a few hundred KiB, N ≤ 8) lands at ~20–60 ms.

**Free tier (10 ms per invocation), no:**

* `mKEM_encap(N=1) = 16.2 ms` alone exceeds the whole budget, before any AES
  work; the smallest possible mail is 17.1 ms, 1.7x over;
* with the pessimistic mKEM scaling it is ~62 ms, 6x over;
* so the Free tier cannot seal anything on the §7.1 path. Do not advertise it.

**Recommended inbound size cap: 25 MiB per object.**

* worst case on Paid: 1.65 s (native mKEM) / 3.37 s (pessimistic), leaving
  >88 % of the 30 s default for the other objects of the same mail (meta, ev,
  idx are small), retries and the rest of the request;
* memory stays within 128 MB/isolate: plaintext + ciphertext + a 16-block
  scratch + 1 KB of GHASH state, plus — while the arena path is active — one
  message-sized arena buffer (`n+16`) and the pages the allocator grows for it.
  That is the one extra copy P16 introduces; it is freed (`Nmbuf.release`, in a
  `Fun.protect`) before the call returns, and the arena's high-water mark is
  reported by `bench`. A 25 MiB cap therefore assumes the Worker streams or
  copies at most twice, as before;
* 5 MiB is the comfortable default (0.84 s at N=64 pessimistic) if the
  deployment wants a smaller blast radius;
* a larger cap is bounded by memory and queue semantics long before CPU.

**Client side (`nmkem.wasm`):** C = 24.6 MiB/s, so a 25 MiB sent-copy or draft
re-seal costs **1.02 s** on the client instead of 4.6 s — still a
browser-main-thread concern rather than a Workers one, but now the same order
as the Worker.

## 5. What changed to make this fit

Before P12 the table-free AES-256-GCM measured **0.68 MiB/s**; a 25 MiB mail
needed **36.8 s** of CPU, which did not fit the 30 s default even with no
mKEM. P12 replaced the byte-at-a-time AES with a 16-block bitsliced kernel and
the bit-serial GHASH, and P12's follow-up settled the GHASH question: the
table variant indexes a table with the secret GHASH state, so it can be no
default at all. P13 built the `nmsimd` library ([NMSIMD.md](NMSIMD.md)) and
expressed the AES batch, the GHASH multiply and both GHASH table shapes over
its API, but the portable backends cost 65–150x the hand-written kernel, so
nothing shipped used it.

**P14 made the `Nmsimd.V128` backend real.** The blocker recorded in P13 was
our own export typing, not wasm_of_ocaml: user Wasm primitives must be
`(ref eq)`-typed ([`SIMD.md`](SIMD.md) §1.3, and the doc this repo now cites).
With that fixed, `wasi/nmsimd/nmsimd.wat` links, both artifacts carry ~860 SIMD
instructions, and the AEAD hot path calls its two bulk entry points
(`Nmsimd.ctr_xor`, `Nmsimd.ghash`) when `Nmsimd.bulk_available`. The kernels
read and write the OCaml `$bytes` array in place, so there is no linear-memory
staging copy.

Measured in the artifact on one host, 1 MiB (P13 -> P14): CTR **10.8 -> 70.6**
MiB/s, strict GHASH **3.1 -> 32.9**, `seal` **1.6 -> 22.0**, `open`
**2.1 -> 21.7**, and after the follow-up that moved the Worker's seal-only
profile to the (now faster) strict GHASH, `profile seal` **6.8 -> 21.9**
MiB/s. Against the P12 baseline of 0.68 MiB/s, the shipped Worker path is now
**32x**. The native build keeps the direct kernels and its numbers do not move
(44 / 45 / 39 / 20 / 20 MiB/s).

**P15 rewrote the module by hand in the canonical 8-slice layout** and moved
the AES-256 key schedule back to OCaml ([`NMSIMD.md`](NMSIMD.md) §4). It is
the same 8-block kernel per byte, but the S-box network is one function and the
14 rounds are a loop, so the code is auditable (1,406 lines, 9.6 KB of wasm
instead of 282 KB) *and* faster: same-host A/B against the P14 artifact gives
CTR **69.2 -> 89.9** MiB/s at 1 MiB (89–93 at 8 MiB), `seal`
**21.4–21.8 -> 22.3–23.0**, `open` **21.5–22.2 -> 22.4–23.5**, and `profile
seal` **21.1 -> 23.2** MiB/s; GHASH is flat (32) and no column moves down more
than 5 % (`AEAD.md` §6.5).

**P16 added `lib/nmbuf` and the arena kernels, and `Aes_gcm` uses them above a
measured 4 KiB threshold** ([`NMBUF.md`](NMBUF.md)). Same-host A/B against the
P15 artifact (`188,650 B`, `9ca893ab…`), four interleaved 1 MiB pairs: `seal`
**22.9–23.2 -> 23.7–24.7** MiB/s (median 23.05 -> 24.19, **+5.0 %**), `open`
**22.5 -> 23.5** (+4.5 %), `profile seal` **22.6 -> 24.6** MiB/s (median
22.55 -> 24.62, **+9.2 %**); CTR and GHASH are flat within run-to-run noise
(the kernels did not change). At 8 MiB seal is **23.0–23.2 -> 24.5–24.6**
(+6.8 %). Inside the P16 artifact the arena pays a 1 MiB `blit_in`+`blit_out`
of **4.3 ms (461 MiB/s)**; the staging is worth it only because it is amortised
over CTR + GHASH, which is why the standalone raw-CTR entry point is *slower*
with the arena (83 vs 93 MiB/s) and why seal uses the arena while raw
primitive measurements keep the `$bytes` kernels.

The budget table above is computed with W = 24.6 MiB/s; the 25 MiB worst case
is 3.37 s = 11.2 % of the Paid budget.

## 6. Open follow-ups

1. **Measure the mKEM in the artifact.** `MKEM.md` §8 is native; `nmkem.wasm
   bench` currently reports AEAD only. The pessimistic column is an
   extrapolation (x3.7), not a measurement.
2. **dudect** (§3.6) is still not run — the bitsliced kernel is structurally
   constant time (`AEAD.md` §5) but unmeasured.
3. **Memory ceiling**: the 128 MB/isolate limit and the `string`-based pipeline
   copies are a separate budget line; a 25 MiB cap assumes the Worker streams
   or copies at most twice.
4. **Per-request CPU accounting** on the actual Workers runtime (wasmtime is a
   proxy; Liftoff/TurboFan may differ by a constant factor).
5. ~~**The seal-only profile's GHASH choice.**~~ **Done (P14 follow-up):**
   `lib/nmabi/seal.ml` now seals with the constant-time `Strict` GHASH, the same
   path as every other profile. The v128 strict GHASH is faster than the table
   one in the artifact (32–33 vs 13–17 MiB/s GHASH, 22.2 vs 13.9–20.1 seal) and
   produces identical bytes, so the switch bought ~1.6x on the Worker profile
   (13.6 → 21.9 MiB/s) *and* removed the last secret-indexed table from the
   shipped tree. `Table` survives only as an explicit `~ghash` opt-in that
   nothing in this tree passes.
6. **GHASH aggregation in wasm.** The wasm GHASH is one multiply chain; the
   OCaml strict path aggregates four blocks. A 4-chain wasm version is the
   obvious next 1.5–2x on the GHASH column.
