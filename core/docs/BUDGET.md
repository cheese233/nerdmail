# Workers CPU budget — AES-256-GCM + mKEM per inbound mail

This note turns the measured numbers into a budget verdict for the Cloudflare
Workers CPU limits. It is the close-out of spec §19's "Workers CPU 预算" item.

Inputs, and where they come from:

| input | value | source |
|---|---|---|
| AEAD seal rate, wasm artifact, default (Strict) | 3.7–4.1 MiB/s (see §2) | `wasmtime -W=all-proposals=y dist/nmcore.wasm bench`, this round |
| AEAD seal rate, **Worker seal-only profile** (ABI path) | **11.4–11.6 MiB/s** | `bench`'s `profile seal` line, this round |
| AEAD seal rate, client full profile (Strict) | 5.4 MiB/s | `dist/nmkem.wasm bench`, this round |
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

## 2. Measured seal curve (wasm, P14 artifacts)

Two rates matter, because the two profiles deliberately use different GHASH
implementations ([`AEAD.md`](AEAD.md) §4.3):

* **W** = the seal-only Worker profile's own ABI entry point (`Seal.aead_seal`
  in `nmcore.wasm`, table GHASH): the `profile seal (1 MiB, ABI path)` line of
  `dist/nmcore.wasm bench`. P14 links the v128 module into the artifact and
  moves the CTR stream into it, so W is now bounded by the **table** GHASH that
  this profile still selects. Same-host A/B, 16 interleaved pairs over three series
  against the P13 artifact: median **6.78 -> 12.78 MiB/s** (**1.89x**, range
  1.86–1.91x); single runs range
  **11.4–18.3 MiB/s** with host load, so **13.0 MiB/s** (76.9 ms per 1 MiB) is
  the number used below.
* **C** = the client full profile (`Full.aead_seal` in `nmkem.wasm`, strict
  GHASH): the same line, **~22 MiB/s** (46.5 ms per 1 MiB), which is the
  artifact's `seal` column with the v128 strict GHASH
  (`1/(1/70.6 + 1/32.9) = 22.4`).

The library default (`Aes_gcm.seal`) is `Strict` and appears in the main table
of both artifacts at **21.9–22.5 MiB/s**; callers reach W/C only through a
profile. Per-size figures below use W for the Worker and C for a client-side
seal.

| payload | W seal | C seal | W seal ms | C seal ms |
|---|---|---|---|---|
| 10 KiB | 13.0 MiB/s | 22.0 MiB/s | 0.75 ms | 0.44 ms |
| 100 KiB | 13.0 MiB/s | 22.0 MiB/s | 7.5 ms | 4.4 ms |
| 1 MiB | 13.0 MiB/s (76.9 ms measured) | 22.0 MiB/s (46.5 ms) | 76.9 ms | 46.5 ms |
| 5 MiB | 13.0 MiB/s | 22.0 MiB/s | 393.8 ms | 232.7 ms |
| 25 MiB | 13.0 MiB/s | 22.0 MiB/s | 1 923.1 ms | 1 163.6 ms |

Rates are flat from 1 MiB upward; the sub-millisecond rows carry a ~0.4 ms
fixed cost (key schedule + one bitsliced batch + GHASH constant
precomputation), which is why the small rows are quoted in milliseconds.

**Why W is not 22.** W selects the table GHASH, whose artifact rate is
25.9 MiB/s on its own (`1 MiB: GHASH table 25.97 vs strict 33.03`), so
`W = 1/(1/70.6 + 1/25.9) = 18.9` at best and 13–14 under load. The v128 GHASH is
strict-only by design (it must not reintroduce P12's secret table index), so
the table path gains nothing from it. With the strict GHASH instead of the
table, W would be 22.4 MiB/s — see §6.

## 3. Budget table

`seal` is W (§2, 13.0 MiB/s); `N=1` / `N=64` add the mKEM encap and the
per-recipient DEK wraps (48 B each, paid at the ~0.4 ms per-call setup rather
than by length). The last column is the pessimistic wasm-scaled mKEM (x3.7).
The mKEM terms are unchanged from P13 (P14 touched the AEAD path only):
`mKEM(1) = 16.2 ms`, one wrap = 9.7 ms.

| payload | seal (W) | total N=1 | total N=64 | total N=1 (mKEM x3.7) | total N=64 (mKEM x3.7) |
|---|---|---|---|---|---|
| 10 KiB | 0.75 ms | **17.5 ms** | 637.2 ms | 61.3 ms | 2 358.4 ms |
| 100 KiB | 7.5 ms | **24.2 ms** | 644.0 ms | 68.0 ms | 2 365.1 ms |
| 1 MiB | 76.9 ms | **93.6 ms** | 713.4 ms | 137.4 ms | 2 434.5 ms |
| 5 MiB | 393.8 ms | **410.5 ms** | 1 030.3 ms | 454.3 ms | 2 751.4 ms |
| 25 MiB | 1 923.1 ms | **1 939.7 ms** | 2 559.5 ms | 1 983.5 ms | 4 281.1 ms |

Arithmetic example, 25 MiB / N=1: `1 923.1 + 16.2 + 0.51 = 1 939.8 ms`
(1.94 s, **6.5 %** of the 30 s Paid default; at the conservative 11.4 MiB/s end
of the measured W range the same row is 2.19 + 0.02 = 2.21 s, **7.4 %**).

## 4. Verdict

**Paid tier (default 30 s per request), yes:**

* the worst row (25 MiB, N=64, pessimistic mKEM) is **4.28 s = 14.3 %** of the
  budget; the same row with native mKEM numbers is **2.56 s = 8.5 %**;
* the seal is no longer the binding cost: a 25 MiB object is 1.92 s of CPU
  (2.19 s at the conservative end) rather than the 36.8 s it cost before P12,
  and the mKEM encap is now the largest *fixed* term;
* a realistic inbound mail (a few hundred KiB, N ≤ 8) lands at ~50–120 ms.

**Free tier (10 ms per invocation), no:**

* `mKEM_encap(N=1) = 16.2 ms` alone exceeds the whole budget, before any AES
  work; the smallest possible mail is 17.5 ms, 1.75x over;
* with the pessimistic mKEM scaling it is ~61 ms, 6x over;
* so the Free tier cannot seal anything on the §7.1 path. Do not advertise it.

**Recommended inbound size cap: 25 MiB per object.**

* worst case on Paid: 2.56 s (native mKEM) / 4.28 s (pessimistic), leaving
  >85 % of the 30 s default for the other objects of the same mail (meta, ev,
  idx are small), retries and the rest of the request;
* memory stays within 128 MB/isolate: plaintext + ciphertext + a 16-block
  scratch + at most 2 x 2 KB (strict) or 32 KB (table) of GHASH state;
* 5 MiB is the comfortable default (1.03 s at N=64 pessimistic) if the
  deployment wants a smaller blast radius;
* a larger cap is bounded by memory and queue semantics long before CPU.

**Client side (`nmkem.wasm`), for completeness:** C = 22.0 MiB/s means a 25 MiB
sent-copy or draft re-seal now costs **1.16 s** instead of 4.6 s on the *client*
(a browser-main-thread concern rather than a Workers one). The client path is
still not given the table GHASH (§4.3 of `AEAD.md`): the strict v128 kernel is
now the *fast* one, so nothing is traded.

## 5. What changed to make this fit

Before P12 the table-free AES-256-GCM measured **0.68 MiB/s**; a 25 MiB mail
needed **36.8 s** of CPU, which did not fit the 30 s default even with no
mKEM. P12 replaced the byte-at-a-time AES with a 16-block bitsliced kernel and
the bit-serial GHASH with a table implementation, then (on review) put the
table GHASH behind the seal-only profile because it leaks the GHASH state
through its table index. Net effect on the Worker path: 0.68 -> 11.5 MiB/s in
the artifact (**17x**), 25 MiB in 2.17 s; on the client's constant-time path,
0.68 -> 5.4 MiB/s (**8x**); natively 0.68 -> 21.3 (strict) / 36.2 (table).
P13 added the `nmsimd` library ([NMSIMD.md](NMSIMD.md)) and expressed the AES
batch, the GHASH multiply and both GHASH table shapes over its API.  That
expression is **not** on the shipped path: even with the new native
`Nmsimd.Fast` backend, one 256-byte AES batch costs 0.4–0.8 ms (~0.3–0.65
MiB/s) versus ~6 us (~40 MiB/s) for the direct kernel, one GHASH multiply
0.17–0.24 ms versus ~1.6 us (~65–150x across runs), and a 240-byte `Table`
GHASH (table build included) 175 us (nibble) / 403 us (byte) versus 38.3 us
direct (5x / 11x); the proved scalar backend is far slower again (~68–78 ms /
~23–27 ms / 24.9 ms and 64.3 ms, ~12 000–15 000x for the kernels).  All of these
numbers are printed by `bench_aead` (and by the WASI `bench` command) so the
abstraction cost is tracked by the harness rather than by a note; see NMSIMD.md
§6.  The shipped seal curve above is unchanged (a same-host A/B of the round-3
and round-4 artifacts measures `profile seal` medians within ~1 %).

**P14 then made the `Nmsimd.V128` backend real** — the `(ref eq)` export typing
fixed the link ([`SIMD.md`](SIMD.md) §1.3), the module is merged into both
artifacts, and the AEAD hot path calls its two bulk entry points
(`Nmsimd.ctr_xor`, `Nmsimd.ghash`) when `Nmsimd.bulk_available`. Measured in the
artifact on one host, 1 MiB (P13 artifact -> P14 artifact): CTR **10.8 -> 70.6**
MiB/s, strict GHASH **3.1 -> 32.9**, `seal` **1.6 -> 22.0**, `open`
**2.1 -> 21.7**, and the Worker's own `profile seal` **6.8 -> 13.0** (median of
16 same-host pairs over three series, 1.89x). The native build keeps the direct kernels and its
numbers do not move (44.3 / 44.8 / 39.4 / 20.3 / 19.9). The budget table above
is recomputed with the new W; the 25 MiB verdict is unchanged (14.3 % of the
30 s Paid budget in the worst case). Why W stops at ~13 rather than 22 is the
one remaining policy choice: the seal-only profile still selects the table
GHASH, whose artifact rate (25.9 MiB/s) caps it, while the strict v128 GHASH is
now faster (32.9) *and* constant-time. See §6 and `NMSIMD.md` §7.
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
5. **The seal-only profile's GHASH choice.** It selects `Table` (P12, when the
   table was the fast path). The v128 strict GHASH now measures 32.9 MiB/s
   versus the table's 25.9 in the same artifact, and produces identical bytes,
   so switching `lib/nmabi/seal.ml`'s `aead_seal` to `Strict` would take the
   Worker from ~13 to ~22 MiB/s (25 MiB in 1.16 s) *and* remove the last
   secret-indexed table from the shipped Worker. It is a one-line change plus a
   docs update, deliberately left out of P14 because that round's brief keeps
   `Table` opt-in/seal-only.
6. **GHASH aggregation in wasm.** The wasm GHASH is one multiply chain; the
   OCaml strict path aggregates four blocks. A 4-chain wasm version is the
   obvious next 1.5–2x on the GHASH column.
