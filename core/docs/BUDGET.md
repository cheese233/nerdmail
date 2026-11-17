# Workers CPU budget — AES-256-GCM + mKEM per inbound mail

This note turns the measured numbers into a budget verdict for the Cloudflare
Workers CPU limits. It is the close-out of spec §19's "Workers CPU 预算" item.

Inputs, and where they come from:

| input | value | source |
|---|---|---|
| AEAD seal rate, wasm artifact, default (Strict, v128) | 22.0–22.3 MiB/s (see §2) | `wasmtime -W=all-proposals=y dist/nmcore.wasm bench`, this round |
| AEAD seal rate, **Worker seal-only profile** (ABI path) | **21.8–22.3 MiB/s** | `bench`'s `profile seal` line, this round |
| AEAD seal rate, client full profile (Strict) | **21.6–22.1 MiB/s** | `dist/nmkem.wasm bench`, this round |
| AEAD seal rate, native (reference, Strict) | 21.1–21.3 MiB/s | `dune exec test/bench/bench_aead.exe`, this round |
| AES-GCM per-call setup (wasm, Strict) | ≈ 0.43 ms (9-byte seal) | main table of `dist/nmcore.wasm bench` |
| one recipient DEK wrap (48 B, own key) | ≈ 0.4–0.5 ms wasm | 16-byte row of the same table |
| `kem_from_seed` | 6.62 ms | [`MKEM.md`](MKEM.md) §8 (native) |
| mKEM `encap` N = 1 | 16.2 ms | `MKEM.md` §8 (native) |
| mKEM `encap` each extra recipient | ≈ 9.4 ms | `MKEM.md` §8 (native) |
| mKEM `encap` N = 64 | 604 ms | `MKEM.md` §8 (native) |
| Workers Free CPU | **10 ms / invocation** | `developers.cloudflare.com/workers/platform/limits/` |
| Workers Paid CPU | **default 30 s / HTTP request**, 5 min max | same page |
| Workers memory | 128 MB / isolate | same page |

The AEAD numbers are the **artifact** rates because that is what Workers runs.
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
CTR mode and the table-free `Strict` GHASH), so W and C are within measurement
noise of each other.  `bench` reports the profile's own ABI entry point:

* **W** = the seal-only Worker profile (`Seal.aead_seal` in `nmcore.wasm`):
  **21.8–22.3 MiB/s** at 1 MiB, i.e. **45–46 ms per 1 MiB** call.
* **C** = the client full profile (`Full.aead_seal` in `nmkem.wasm`):
  **21.6–22.1 MiB/s**, **45–46 ms per 1 MiB** call.

Both are steady from 1 MiB to 25 MiB (the 25 MiB row measures seal 22.15,
open 22.07 MiB/s in `nmcore.wasm`).  The library-level columns agree: at 1 MiB,
CTR 70–71 MiB/s, GHASH 32–33 MiB/s, seal 22.0–22.3, open 21.7–22.5.

For comparison, the opt-in `Table` GHASH is now *slower* than `Strict` in the
artifact (13.4–17.0 MiB/s GHASH, 13.9–20.1 seal), so nothing ships it; see
`AEAD.md` §4.3.

| payload | W seal | C seal | W seal ms | C seal ms |
|---|---|---|---|---|
| 10 KiB | 22.0 MiB/s | 22.0 MiB/s | 0.4 ms | 0.4 ms |
| 100 KiB | 22.0 MiB/s | 22.0 MiB/s | 4.4 ms | 4.4 ms |
| 1 MiB | 21.8–22.3 MiB/s (measured) | 21.6–22.1 MiB/s (measured) | 45.5 ms | 45.5 ms |
| 5 MiB | 22.0 MiB/s | 22.0 MiB/s | 227.3 ms | 227.3 ms |
| 25 MiB | 22.15 MiB/s (measured) | 22.0 MiB/s | 1 136.4 ms | 1 136.4 ms |

The sub-millisecond rows carry a ~0.4 ms fixed cost (key schedule + one
bitsliced batch + GHASH constant precomputation), which is why they are quoted
in milliseconds.

## 3. Budget table

`seal` is W (§2); `N=1` / `N=64` add the mKEM encap and the per-recipient DEK
wraps (48 B each, paid at the ~0.4 ms per-call setup rather than by length).
The last column is the pessimistic wasm-scaled mKEM (x3.7).

| payload | seal (W) | total N=1 | total N=64 | total N=1 (mKEM x3.7) | total N=64 (mKEM x3.7) |
|---|---|---|---|---|---|
| 10 KiB | 0.4 ms | **17.2 ms** | 637.1 ms | 60.3 ms | 2 356.0 ms |
| 100 KiB | 4.4 ms | **21.1 ms** | 641.1 ms | 64.2 ms | 2 360.0 ms |
| 1 MiB | 45.5 ms | **62.2 ms** | 682.1 ms | 105.3 ms | 2 401.0 ms |
| 5 MiB | 227.3 ms | **244.0 ms** | 863.9 ms | 279.1 ms | 2 582.8 ms |
| 25 MiB | 1 136.4 ms | **1 153.1 ms** | 1 773.0 ms | 1 188.0 ms | 3 491.9 ms |

Arithmetic example, 25 MiB / N=1: `1 136.4 + 16.2 + 0.51 = 1 153.1 ms`
(**1.15 s, 3.8 %** of the 30 s Paid default).
## 4. Verdict

**Paid tier (default 30 s per request), yes:**

* the worst row (25 MiB, N=64, pessimistic mKEM) is **3.49 s = 11.6 %** of the
  budget; the same row with native mKEM numbers is **1.77 s = 5.9 %**;
* the seal is not the binding cost any more: a 25 MiB object is 1.14 s of CPU
  rather than the 36.8 s it cost before P12, and the mKEM encap is now the
  largest *fixed* term for small mail (16.2 ms) and the largest term overall at
  N=64;
* a realistic inbound mail (a few hundred KiB, N ≤ 8) lands at ~20–60 ms.

**Free tier (10 ms per invocation), no:**

* `mKEM_encap(N=1) = 16.2 ms` alone exceeds the whole budget, before any AES
  work; the smallest possible mail is 17.2 ms, 1.7x over;
* with the pessimistic mKEM scaling it is ~60 ms, 6x over;
* so the Free tier cannot seal anything on the §7.1 path. Do not advertise it.

**Recommended inbound size cap: 25 MiB per object.**

* worst case on Paid: 1.77 s (native mKEM) / 3.49 s (pessimistic), leaving
  >88 % of the 30 s default for the other objects of the same mail (meta, ev,
  idx are small), retries and the rest of the request;
* memory stays within 128 MB/isolate: plaintext + ciphertext + a 16-block
  scratch (the v128 kernels read and write the OCaml `$bytes` buffer in place,
  so there is no staging copy) + 1 KB of GHASH state;
* 5 MiB is the comfortable default (0.86 s at N=64 pessimistic) if the
  deployment wants a smaller blast radius;
* a larger cap is bounded by memory and queue semantics long before CPU.

**Client side (`nmkem.wasm`):** C = 22.0 MiB/s, so a 25 MiB sent-copy or draft
re-seal costs **1.14 s** on the client instead of 4.6 s — still a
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
(44 / 45 / 39 / 20 / 20 MiB/s). The budget table above is computed with W = 22.0
MiB/s; the 25 MiB worst case is 11.6 % of the Paid budget.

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
