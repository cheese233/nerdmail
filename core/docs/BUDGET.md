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

## 2. Measured seal curve (wasm, this round)

Two rates matter, because the two profiles deliberately use different GHASH
implementations ([`AEAD.md`](AEAD.md) §4.3):

* **W** = the seal-only Worker profile's own ABI entry point (`Seal.aead_seal`
  in `nmcore.wasm`, table GHASH): the `profile seal (1 MiB, ABI path)` line of
  `dist/nmcore.wasm bench` reports **10.8–11.6 MiB/s** across repeated runs on an
  idle host (11.5 when the first call is warm, ~10.9 typical; lower when the
  host is loaded), i.e. **88–92 ms per 1 MiB** call.
* **C** = the client full profile (`Full.aead_seal` in `nmkem.wasm`, strict
  GHASH): the same line in `dist/nmkem.wasm bench` reports **5.4 MiB/s**,
  **184 ms per 1 MiB** call.

The library default (`Aes_gcm.seal`) is `Strict` and appears in the main table
of both artifacts at 3.6–4.6 MiB/s; callers reach W/C only through a profile.
Per-size figures below use W for the Worker and C for a client-side seal.

| payload | W seal | C seal | W seal ms | C seal ms |
|---|---|---|---|---|
| 10 KiB | 11.5 MiB/s | 5.4 MiB/s | 0.8 ms | 1.8 ms |
| 100 KiB | 11.5 MiB/s | 5.4 MiB/s | 8.5 ms | 18.1 ms |
| 1 MiB | 11.4–11.6 MiB/s (measured) | 5.43 MiB/s (measured) | 87.0 ms | 185.2 ms |
| 5 MiB | 11.5 MiB/s | 5.4 MiB/s | 434.8 ms | 925.9 ms |
| 25 MiB | 11.5 MiB/s (table-path column: 11.4–11.6) | 5.4 MiB/s | 2 173.9 ms | 4 629.6 ms |

Rates are flat from 1 MiB upward; the sub-millisecond rows carry a ~0.4 ms
fixed cost (key schedule + one bitsliced batch + GHASH constant
precomputation), which is why the small rows are quoted in milliseconds.

## 3. Budget table

`seal` is W (§2); `N=1` / `N=64` add the mKEM encap and the per-recipient DEK
wraps (48 B each, paid at the ~0.4 ms per-call setup rather than by length).
The last column is the pessimistic wasm-scaled mKEM (x3.7).

| payload | seal (W) | total N=1 | total N=64 | total N=1 (mKEM x3.7) | total N=64 (mKEM x3.7) |
|---|---|---|---|---|---|
| 10 KiB | 0.8 ms | **17.6 ms** | 637.5 ms | 62.4 ms | 2 356.4 ms |
| 100 KiB | 8.5 ms | **25.2 ms** | 645.1 ms | 70.0 ms | 2 364.1 ms |
| 1 MiB | 87.0 ms | **103.7 ms** | 723.6 ms | 148.5 ms | 2 442.5 ms |
| 5 MiB | 434.8 ms | **451.5 ms** | 1 071.4 ms | 496.3 ms | 2 790.4 ms |
| 25 MiB | 2 173.9 ms | **2 190.6 ms** | 2 810.6 ms | 2 251.9 ms | 4 529.5 ms |

Arithmetic example, 25 MiB / N=1: `2 173.9 + 16.2 + 0.51 = 2 190.6 ms`
(2.19 s, **7.3 %** of the 30 s Paid default; at the conservative 10.8 MiB/s end of
the measured range the same row is 2.33 s, **7.8 %**).

## 4. Verdict

**Paid tier (default 30 s per request), yes:**

* the worst row (25 MiB, N=64, pessimistic mKEM) is **4.53 s = 15.1 %** of the
  budget; the same row with native mKEM numbers is **2.81 s = 9.4 %**;
* the seal is no longer the binding cost: a 25 MiB object is 2.17 s of CPU
  rather than the 36.8 s it cost before P12, and the mKEM encap is now the
  largest *fixed* term;
* a realistic inbound mail (a few hundred KiB, N ≤ 8) lands at 20–120 ms.

**Free tier (10 ms per invocation), no:**

* `mKEM_encap(N=1) = 16.2 ms` alone exceeds the whole budget, before any AES
  work; the smallest possible mail is 17.6 ms, 1.8x over;
* with the pessimistic mKEM scaling it is ~62 ms, 6x over;
* so the Free tier cannot seal anything on the §7.1 path. Do not advertise it.

**Recommended inbound size cap: 25 MiB per object.**

* worst case on Paid: 2.81 s (native mKEM) / 4.53 s (pessimistic), leaving
  >85 % of the 30 s default for the other objects of the same mail (meta, ev,
  idx are small), retries and the rest of the request;
* memory stays within 128 MB/isolate: plaintext + ciphertext + a 16-block
  scratch + at most 2 x 2 KB (strict) or 32 KB (table) of GHASH state;
* 5 MiB is the comfortable default (1.07 s at N=64 pessimistic) if the
  deployment wants a smaller blast radius;
* a larger cap is bounded by memory and queue semantics long before CPU.

**Client side (`nmkem.wasm`), for completeness:** C = 5.4 MiB/s means a 25 MiB
sent-copy or draft re-seal/verify costs 4.6 s on the *client*, which is a
browser-main-thread concern rather than a Workers one; the same numbers are
why the client path is not given the table GHASH (§4.3 of AEAD.md).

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
