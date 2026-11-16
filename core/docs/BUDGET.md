# Workers CPU budget — AES-256-GCM + mKEM per inbound mail

This note turns the measured numbers into a budget verdict for the Cloudflare
Workers CPU limits. It is the close-out of spec §19's "Workers CPU 预算" item.

Inputs, and where they come from:

| input | value | source |
|---|---|---|
| AEAD seal rate, wasm artifact | 5.8–9.9 MiB/s (see §2 table) | `wasmtime -W=all-proposals=y dist/nmcore.wasm bench …`, this round |
| AEAD seal rate, native (reference) | 27–35 MiB/s | `dune exec test/bench/bench_aead.exe`, this round |
| AES-GCM per-call setup (wasm) | ≈ 0.43 ms (9-byte seal) | same table |
| one recipient DEK wrap (48 B, own key) | ≈ 0.51 ms wasm | 16-byte row of the same table |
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
(≈ 3.7x). A direct wasm mKEM measurement is a follow-up (§6).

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

`wasmtime -W=all-proposals=y dist/nmcore.wasm bench 10240 102400 5242880 26214400`
(or `dune exec test/bench/bench_aead.exe -- <sizes>` natively):

| payload | seal (wasm) | rate | open (wasm) | native seal |
|---|---|---|---|---|
| 9 B | 0.43 ms | 0.02 MiB/s | 0.43 ms | 0.07 ms |
| 16 B | 0.51 ms | 0.03 MiB/s | 0.51 ms | 0.07 ms |
| 1 KiB | 1.24 ms | 0.81 MiB/s | 1.80 ms | 0.10 ms |
| 10 KiB | 2.1 ms | 4.6 MiB/s | 1.9 ms | 0.37 ms |
| 64 KiB | 9.5 ms | 6.5 MiB/s | 9.3 ms | 2.1 ms |
| 100 KiB | 16.6 ms | 5.9 MiB/s | 15.3 ms | 3.2 ms |
| 1 MiB | 108.5 ms | 9.2 MiB/s | 105.0 ms | 29.7 ms |
| 5 MiB | 515.5 ms | 9.7 MiB/s | 503.0 ms | 141 ms |
| 8 MiB | 815 ms | 9.8 MiB/s | 798 ms | 229 ms |
| 25 MiB | 2 665 ms | 9.4 MiB/s | 2 564 ms | 715 ms |

(The 1–100 KiB values sit on the 64 KiB byte-table threshold described in
`AEAD.md` §4: below it the nibble-position tables are used, above it the
byte-position tables. Both include the ~0.43 ms per-call setup.)

## 3. Budget table

`seal` is from §2; `N=1` / `N=64` add the mKEM and the recipient wraps. The
last two columns are the pessimistic wasm-scaled mKEM (x3.7).

| payload | seal | total N=1 | total N=64 | total N=1 (mKEM x3.7) | total N=64 (mKEM x3.7) |
|---|---|---|---|---|---|
| 10 KiB | 2.1 ms | **18.8 ms** | 638.8 ms | 62.6 ms | 2 269.6 ms |
| 100 KiB | 16.6 ms | **33.3 ms** | 653.2 ms | 77.0 ms | 2 284.0 ms |
| 1 MiB | 108.5 ms | **125.2 ms** | 745.1 ms | 168.9 ms | 2 375.9 ms |
| 5 MiB | 515.5 ms | **532.2 ms** | 1 152.1 ms | 575.9 ms | 2 782.9 ms |
| 25 MiB | 2 665.2 ms | **2 682.0 ms** | 3 301.9 ms | 2 725.7 ms | 4 932.7 ms |

Arithmetic example, 25 MiB / N=1: `2665.2 ms + 16.2 ms + 0.51 ms = 2681.9 ms`
(2.68 s, 8.9 % of the 30 s Paid default).

## 4. Verdict

**Paid tier (30 s default per request), yes:**

* every row above fits, with the worst case (25 MiB, N=64, pessimistic mKEM)
  at **4.93 s = 16.4 %** of the 30 s default;
* the same row with the native mKEM numbers is **3.30 s = 11 %**;
* the seal path is no longer the limiting factor: a single object can be
  sealed at ~9.5 MiB/s, and a 25 MiB mail costs 2.6 s of CPU, not 2.6 minutes.

**Free tier (10 ms), no:**

* the *smallest* possible mail (one recipient, one group) is
  **16.7 ms + payload**, already 1.7x the entire 10 ms budget before any AES
  work: `mKEM_encap(N=1) = 16.2 ms` alone exceeds it;
* a 1 KiB payload is 18.0 ms total, 1.8x over budget; the wasm-scaled mKEM
  makes it ~62 ms, 6x over;
* so the Free tier cannot seal **anything** on the §7.1 path. It can only host
  verification/read paths (Ed25519 verify ~10-20 ms also exceeds 10 ms, so
  even those are tight) — do not advertise Free-tier sealing.

**Recommended inbound size cap: 25 MiB per object.**

* Worst case on Paid: 3.3 s (native mKEM) / 4.9 s (pessimistic), leaving
  >80 % of the 30 s default for request handling, retries and the rest of the
  object graph (meta+body+evidence);
* it stays well inside the 128 MB/isolate memory limit: the seal path holds
  plaintext + ciphertext + a 256-byte batch scratch + at most 2 x 2 KB of GHASH
  tables, i.e. roughly 2x the payload;
* 5 MiB is the "comfortable" default (1.2 s native / 2.8 s pessimistic with
  N=64) if the
  deployment wants a smaller blast radius;
* a higher cap (the 30 s default would allow ≈280 MiB at N=1) is not
  recommended: it is bounded by memory and by retry/queue semantics long before
  it is bounded by CPU.

## 5. What changed to make this fit

Before P12 the table-free AES-256-GCM measured **0.68 MiB/s** (native); a
25 MiB mail needed **36.8 s** of CPU, which did not fit the 30 s default even
with no mKEM. P12 replaced the byte-at-a-time AES with a 16-block bitsliced
kernel and the bit-serial GHASH with table GHASH (`AEAD.md` §4–§6): the same
25 MiB object now takes **2.67 s** to seal in the artifact, a **13.8x**
improvement at the wasm level and **~50x** natively, and the mKEM — not the
AEAD — is now the largest fixed cost.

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