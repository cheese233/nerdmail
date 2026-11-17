# NerdMail Crypto Core (`core`)

A from-scratch OCaml implementation of the **NerdMail Crypto Core v3** framework
specified in [`../docs/CRYPTO-CORE.md`](../docs/CRYPTO-CORE.md).  All fourteen
phases (P0–P14) are complete; this repository is the deliverable.

```
lib/nmverified/        Coq model (theories/) + extraction project
lib/nmverified_ocaml/  extracted OCaml, checked in (generated)
lib/nmsimd/            128-bit SIMD primitives (OxCaml-shaped: `Int64x2`, `Int32x4`, `Int8x16`); proved extracted-Coq backend (default), native-word `fast` backend, and a v128 ABI
lib/nmcore/            primitives: hash, KDF, AES-256-GCM, X25519, Ed25519,
                       ML-KEM-768, mMLKEM768-X25519
lib/nmcbor/            deterministic CBOR
lib/nmproto/           NMC3, certificates, grants, Merkle, evidence,
                       checkpoints, request auth, log
lib/nmabi/             NMCA v3 ABI: seal/full profiles, handle table
wasi/nmcore_worker/    seal-only WASI command  -> dist/nmcore.wasm
wasi/nmkem/            client full-profile KEM -> dist/nmkem.wasm
wasi/cloudflare/       Cloudflare Worker shim + wrangler config
test/unit/             alcotest suites (23)
test/integration/      the end-to-end story (§5.2/§7.1/§8/§9/§16.2)
test/vectors/          vendored public KATs with provenance
scripts/               build driver + Coq/seal-only/wasmtime gates
docs/                  architecture, spec map, verification, ABI, WASI, ...
```

## Status

| phase | result |
|---|---|
| P0 bootstrap | dev image, build driver, plan |
| P1–P2 verified core | Coq: time, permissions, certificates, Padmé, nonce schedule, mKEM groups, log invariants; extracted and tested |
| P3 CBOR, hash, KDF | RFC 8949 / FIPS 180-4 / FIPS 202 / RFC 4231 / RFC 5869 |
| P4–P6 curves and AEAD | RFC 7748 X25519; RFC 8032 Ed25519 (strict); table-free AES-256-GCM |
| P7 ML-KEM/mKEM | FIPS 203 ML-KEM-768 + §3.7 mMLKEM768-X25519 |
| P8–P10 protocol | NMC3, sub-certificates/windows/Merkle/grants, ingest evidence/checkpoints, request auth, signed log, R8 |
| P11 ABI + WASI | `nmabi` (seal/full), `nmcore.wasm`, `nmkem.wasm`, static seal-only audit, wasmtime smoke, Cloudflare shim, end-to-end test, docs |
| **P12 fast AEAD + budget** | 16-block bitsliced AES-256 (`aes_bs`), public-indexed GHASH tables + table-free `Strict` fallback, `bench` in both artifacts, Workers CPU budget (`docs/BUDGET.md`), SIMD findings (`docs/SIMD.md`) |
| P13 nmsimd | `nmsimd`: OxCaml-shaped 128-bit primitives over the extracted Coq model `NmSimd.v` (proved, default), a native-word `fast` backend (`NMSIMD_BACKEND=fast`, byte-checked against the model), and a `caml_nmsimd_v128_*` backend selected by `NMSIMD_BACKEND=v128`; `wasi/nmsimd/nmsimd.wat` + build/link report; the AES batch, the GHASH lane pair and both GHASH table shapes are also expressed over the API (byte-identical, measured 5–150x so the shipped paths stay direct); `docs/NMSIMD.md`, `docs/SIMD.md` rewrite |
| **P14 v128 in the artifact** | the (ref eq) export typing (the actual P13 blocker), wasi/nmsimd/nmsimd.wat regenerated from the OCaml gate list with AES-256 key schedule + 16-block bitsliced AES + strict GHASH + caml_nmsimd_ctr_xor/caml_nmsimd_ghash bulk entries in v128, strings read in place (no linear memory, no staging copy); both artifacts built with NMSIMD_BACKEND=v128 and Aes_gcm dispatching on Nmsimd.bulk_available; link+run smoke (uild-nmsimd-wat.sh), v128 selftest (check-nmsimd-v128.sh); measured 1 MiB P13->P14: CTR 10.8->**70.6**, strict GHASH 3.1->**32.9**, seal 1.6->**22.0**, open 2.1->**21.7** MiB/s; NmSimd.v §13; docs/NMSIMD.md/SIMD.md/AEAD.md/BUDGET.md/WASI.md |

The full gate (`in-container.sh check`), the WASI build
(`in-container.sh wasi`) and the wasmtime smoke (`scripts/wasi-smoke.sh`) are
green, including from a pristine work volume.

## Artifacts

Built by `scripts/build-wasi.sh` (not committed; `dist/` is gitignored):

| artifact | size | SHA-256 |
|---|---|---|
| `dist/nmcore.wasm` — seal-only Worker command | 185,899 B | `aa4a663a450bbe72df3ce41bbbdc3774b98ba0e13fa810aea36d4a998dcb5de3` |
| `dist/nmkem.wasm` — full-profile client KEM | 198,756 B | `8218410418ed898becbaee4271764c66bb1ca4ae133f5390247d6f974d0b0855` |

`dist/nmcore.wasm.sha256` and the export-table hash
(`dist/nmcore.exports.txt` + `.sha256`, §4's `release.json` value) are written by
`scripts/check-seal-only.sh`.  Imports are nine `wasi_snapshot_preview1`
functions; exports are exactly `_start` and `memory`.

## Gates

From the repository root (PowerShell):

```powershell
# image (one time)
wslc build -t nerdmail/core-dev:latest -f core/docker/Dockerfile core/docker

# the phase gate: Coq proofs + extraction + build + tests + seal-only audit
wslc run --rm -v C:\Users\meow\Desktop\nerdmail\core:/src -v nerdmail-work:/work `
  nerdmail/core-dev:latest bash /src/scripts/in-container.sh check

# WASI artifacts, static audit, wasmtime smoke + Worker-shim check
wslc run --rm -v C:\Users\meow\Desktop\nerdmail\core:/src -v nerdmail-work:/work `
  nerdmail/core-dev:latest bash /src/scripts/in-container.sh wasi
# then, inside the container/work volume:
#   scripts/check-seal-only.sh
#   scripts/wasi-smoke.sh
```

Individual targets: `sync`, `build`, `test`, `coq`, `wasi`, `shell`.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — module map, dataflow, trust boundaries
- [docs/SPEC-MAP.md](docs/SPEC-MAP.md) — every spec section §0–§20 → module/test, with deferrals
- [docs/VERIFICATION.md](docs/VERIFICATION.md) — Coq statements, proofs, extraction map
- [docs/ABI.md](docs/ABI.md) — NMCA v3 surface, profiles, handles, errors, zeroization
- [docs/WASI.md](docs/WASI.md) — wasm_of_ocaml → WASI, imports/exports, canary audit, Workers
- [docs/NMC3.md](docs/NMC3.md), [docs/CERTS.md](docs/CERTS.md), [docs/INGEST.md](docs/INGEST.md),
  [docs/MKEM.md](docs/MKEM.md), [docs/AEAD.md](docs/AEAD.md), [docs/CURVES.md](docs/CURVES.md)
- [docs/BUDGET.md](docs/BUDGET.md) — Workers CPU budget and the inbound size cap;
  [docs/SIMD.md](docs/SIMD.md) — the v128 findings and the bitslicing decision
- [PLAN.md](PLAN.md) — phase plan and commit protocol;
  [PROGRESS.md](PROGRESS.md) — durable round log and final state

## Known limitations (honest list)

* **AES-256-GCM throughput** (was 0.68 MiB/s): P14 puts real WebAssembly SIMD
  in both artifacts.  In `nmcore.wasm` at 1 MiB: CTR **70.6**, strict GHASH
  **32.9**, `seal` **22.0**, `open` **21.7** MiB/s (P13: 10.8 / 3.1 / 1.6 /
  2.1).  The Worker's own `profile seal` entry point moves 6.78 -> 12.78 MiB/s
  (**1.89x**): it still selects the opt-in table GHASH, which caps it and is
  now *slower* than the strict v128 kernel — moving it is the one-line
  follow-up recorded in docs/BUDGET.md §6.  Natively nothing moved
  (44 / 45 / 39 / 20 / 20 MiB/s).  See docs/AEAD.md §6.4 and
  docs/NMSIMD.md §6.  The §19 Workers CPU budget is closed by docs/BUDGET.md:
  the Paid tier fits (25 MiB object = 1.92 s seal, 1.94 s with a
  one-recipient mKEM), the Free tier cannot seal anything (mKEM N=1 alone is
  16 ms).
* **The two AEAD profiles differ on purpose.**  The strict, table-free GHASH is
  the default everywhere; only the seal-only Worker profile opts into the table
  GHASH, because that table is indexed with the secret GHASH state and §L3
  already concedes Worker memory visibility (docs/AEAD.md §4.3).  Since P14 the
  strict v128 GHASH is the *faster* one in the artifact (32.9 vs 25.9 MiB/s),
  so the opt-in no longer buys speed; removing it would make the Worker both
  faster and table-free, and it is left for a round allowed to change that
  policy.
* **ChaCha20-Poly1305 (§3.1 suite 0x0002) is deferred**: registered, fails
  closed, not compiled.  NMC3 rejects it.
* **Legacy primitives are deferred**: RSA and ECDSA return `ERR_UNSUPPORTED`;
  only the client-only WebCrypto paths of the spec would need them.
* **The WASI backend is a prototype**: wasm_of_ocaml 6.5.0 `--enable wasi`,
  WASI preview1, WasmGC output that needs `wasmtime -W=all-proposals=y`.
  wasm32's 31-bit `int` limits CBOR integers decoded by the ABI to `< 2^30`
  (fine for slot-based mKEM `ctx`, not for Unix seconds).
* **mKEM has no standard vectors.**  Its self-KAT is generated by this
  implementation (docs/MKEM.md), with the K-PKE layer cross-checked against
  FIPS 203/K-PKE vectors.
* **Not run in CI**: dudect/constant-time measurement, browser differential
  tests, `wrangler dev`/workerd, the release pipeline (Sigstore, Service
  Worker), DNSSEC/DKIM/DMARC, the BLS/SSZ light client, JMAP replacement and
  the Worker `email()` handler.  See docs/SPEC-MAP.md §19–§21.
* The Client `nmweb` (WebCrypto) implementation of the ABI is out of scope; both
  profiles in this repo report `impl = "nmcore-wasm"`.

## Provenance

The specification is the only input.  The Python reference code under
`../algos/` and the review notes under `../docs/reviews/` were not read, copied,
translated, or diffed; every primitive and vector is derived from the
specification and public standards (FIPS, RFC, NIST/ACVP, C2SP).  Vendored
vectors keep their upstream licences (`test/vectors/README.md`).

## License

MIT.