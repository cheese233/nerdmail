# NerdMail Crypto Core (`core`)

An implementation of the **NerdMail Crypto Core v3** framework specified in
[`../docs/CRYPTO-CORE.md`](../docs/CRYPTO-CORE.md): OCaml for everything it can
express, C for the SIMD kernels, WebAssembly as the deployment target.  All
phases (P0–P18) are complete; this repository is the deliverable.

```
lib/nmverified/        Coq model (theories/) + extraction project
lib/nmverified_ocaml/  extracted OCaml, checked in (generated)
lib/nmsimd/            128-bit SIMD primitives (OxCaml-shaped: `Int64x2`, `Int32x4`, `Int8x16`); proved extracted-Coq backend (default), native-word `fast` backend, and a v128 ABI over the C kernel
lib/nmbuf/             bigstringaf-style buffers: `Bytes`-backed natively, a
                       linear-memory arena in the v128 build
lib/nmcore/            primitives: hash, KDF, AES-256-GCM, X25519, Ed25519,
                       ML-KEM-768, mMLKEM768-X25519
lib/nmcbor/            deterministic CBOR
lib/nmproto/           NMC3, certificates, grants, Merkle, evidence,
                       checkpoints, request auth, log
lib/nmabi/             NMCA v3 ABI: seal/full profiles, handle table
wasi/nmsimd/           kernel.c (the SIMD algorithm) + kernel_gen.h (GHASH multiply, AES S-box, byte reversal and 8x8 transpose generated from Coq) + nmsimd.wat (ABI glue)
tools/gen_kernel/      OCaml printer: extracted NmGen programs (GHASH multiply, AES S-box, byte reversal, transpose8) -> kernel_gen.h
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
| **P16 `nmbuf` + arena kernels** | `lib/nmbuf`: a handle on a byte range, `Bytes`-backed natively and a linear-memory arena in the v128 build, one first-fit/coalescing allocator with magic+generation headers; `wasi/nmsimd/nmsimd.wat` gains the `caml_nmbuf_*` glue and arena variants of both bulk kernels that read/write with `v128.load`/`v128.store` (including the slice→block transposes); `Aes_gcm` uses the arena above a measured 4 KiB threshold, one message-sized `blit_in`/`blit_out` per seal/open; same-host A/B vs P15: seal **+5.0 %**, open +4.5 %, `profile seal` **+9.2 %** at 1 MiB (seal +6.0 % at 8 MiB), CTR/GHASH flat; the arena pays 4.3 ms/MiB of staging and wins only because it is amortised over CTR + GHASH |
| **P18 C SIMD kernel** | the algorithm moved from hand-written WAT to `wasi/nmsimd/kernel.c` (clang → wasm32 `-msimd128`), merged with a 290-line ABI shim into one runtime module; the WAT now contains **no AES, no GHASH, no transposition** (enforced by a grep gate); GHASH gained an opt-in four-block aggregated variant (1.5x, still table-free, not the default); same-host 1 MiB: CTR 88→**125**, GHASH 32→**38**, seal 24→**30.3**, open 23→**30.7**, `profile seal` 25→**30.3** MiB/s; `docs/KERNEL.md` states plainly that the project is no longer pure OCaml and what that costs the trust argument |
| **P19 generate the GHASH kernel from Coq** | `lib/nmverified/theories/NmGen.v`: a `v128` model (16 bytes as a little-endian bit list, every intrinsic a plain function), a shallow register IR with `Repeat`, a generic `trace_sound`, and `ghash_prog_correct` against an independent polynomial `ghash_spec` (`Print Assumptions`: closed); `tools/gen_kernel` prints the proven GHASH multiply into the committed `wasi/nmsimd/kernel_gen.h` (included by `kernel.c`), with the build regenerating and diffing it; both hand and generated GHASH pass the full vector set, generated ~24% slower so P19 kept hand as default (`-DNM_GEN_GHASH`; P20 round 3 later deleted both the switch and the hand-written loop); `docs/KERNELGEN.md` records the model/IR/theorems/op→intrinsic table/trust boundary |
| **P20 generate the whole kernel from Coq (in progress, round 5/5)** | the AES S-box, the v128 byte reversal `reverse16` and the 8x8 bit transpose `transpose8` are now generated and proved: `NmGen.sbox_prog` (the 115-gate Boyar–Peralta network as a compact table) with `NmSbox.sbox_prog_correct` equal to an independent algebraic AES S-box (GF(2^8) inverse + affine map, all 256 bytes), `NmGen.reverse16_prog` (one `i8x16.shuffle`) with `NmRev.reverse16_prog_correct` equal to the index spec `v_byte_reverse`, and `NmGen.transpose8_prog` (three `tp8_stage`s over per-lane `Oshl64`/`Oshr64` + `Oimm` masks) with `NmTp8.swar64_eq` and `NmTp8.transpose8_prog_correct : run_prog transpose8_prog (init1 v) = v_tp8x2 v` (`Print Assumptions` closed for all); `tools/gen_kernel` emits `nm_gen_sbox()`, `nm_gen_reverse16()` and `nm_gen_transpose8()` into `kernel_gen.h`, `kernel.c` calls them and the hand-written network/shuffle/SWAR bodies are deleted; the full v128 vector set passes on the generated S-box and throughput is unchanged on the reverse and transpose. As of round 3 the GHASH field multiply is also generated (`NmGen.ghash_prog`, `ghash_prog_correct`) and is the **shipped default**: the `-DNM_GEN_GHASH` switch and the hand-written 128-iteration loop are deleted, so `kernel.c` has a single generated-only build; it is ~21% slower on the isolated multiply harness (~12% on end-to-end seal), reported in `docs/KERNELGEN.md` §8. Still hand-written: `byte_transpose`/`slices_to_blocks`' shuffle network, `aes_batch`, the counter/CTR loop, and GHASH `gmul4`/aggregation state machine (see `docs/KERNELGEN.md` §9) |
| **P15 hand-written SIMD glue** | `wasi/nmsimd/nmsimd.wat` rewritten by hand in the canonical 8-slice layout (SubBytes = one 115-gate network, ShiftRows = one shuffle per slice, MixColumns = xor/xtime, 14 rounds = a loop); `gen_nmsimd.py` deleted (no Python in the build); AES-256 key schedule + 15-round-key bitslicing back in OCaml (`Aes_bs.v128_round_keys`), one bulk CTR call per seal/open including the tail; full AEAD/Wycheproof/NMC3 vector set run inside the wasm artifact and wired into `in-container.sh check`; same-host A/B: CTR +29 %, seal +5.6 %, `profile seal` +10 %, GHASH flat, no column > 5 % down |

The full gate (`in-container.sh check`), the WASI build
(`in-container.sh wasi`) and the wasmtime smoke (`scripts/wasi-smoke.sh`) are
green, including from a pristine work volume.

## Artifacts

Built by `scripts/build-wasi.sh` (not committed; `dist/` is gitignored):

| artifact | size | SHA-256 |
|---|---|---|
| `dist/nmcore.wasm` — seal-only Worker command | 228,852 B | `684174ec5c22cf9255f01b187bdb9bc68e2780ae3f251aca857d3d510d244b95` |
| `dist/nmkem.wasm` — full-profile client KEM | 241,954 B | `66ebb9a0f15315a987f744006fb120dcc4ab0f908415ea81c3c48dd57a5caf8b` |

`dist/nmcore.wasm.sha256` and the export-table hash
(`dist/nmcore.exports.txt` + `.sha256`, §4's `release.json` value) are written by
`scripts/check-seal-only.sh`.  Imports are ten `wasi_snapshot_preview1`
functions; exports are exactly `_start` and `memory`.  The SIMD kernel lives in
these artifacts (782 `v128` instructions in `nmkem.wasm`) and adds no import and
no export: it shares the artifact's single memory, which it owns
([`docs/KERNEL.md`](docs/KERNEL.md) §4).

## Gates

From the repository root (PowerShell):

```powershell
# image (one time); needs clang + lld for the C kernel (installed by the Dockerfile)
wslc build -t nerdmail/core-dev:latest -f core/docker/Dockerfile core/docker

# the phase gate: Coq proofs + extraction + build + tests + seal-only audit
# + the C kernel build (clang -> wasm, determinism, no-algorithm-in-WAT gate)
# + the wasm vector harness + the wasmtime smoke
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
- [docs/KERNEL.md](docs/KERNEL.md) — the C SIMD kernel: why C, the two-module
  architecture, the memory-ownership rule, the i31 trap, what stays in WAT, the
  measured C-vs-WAT comparison and what the move costs the trust argument
- [docs/BUDGET.md](docs/BUDGET.md) — Workers CPU budget and the inbound size cap;
  [docs/SIMD.md](docs/SIMD.md) — the v128 findings and the bitslicing decision;
  [docs/NMBUF.md](docs/NMBUF.md) — the linear-memory buffer, the arena allocator,
  the measured staging cost
- [PLAN.md](PLAN.md) — phase plan and commit protocol;
  [PROGRESS.md](PROGRESS.md) — durable round log and final state

## Known limitations (honest list)

* **AES-256-GCM throughput** (was 0.68 MiB/s): P14 put real WebAssembly SIMD
  in both artifacts, P15 rewrote that module by hand in the canonical 8-slice
  layout, P16 added the `nmbuf` arena, and P18 moved the kernels to C.  In
  `nmcore.wasm` at 1 MiB: CTR **125.2**, strict GHASH **37.9**, `seal` **30.3**,
  `open` **30.7** MiB/s; 8 MiB: 125.9 / 37.5 / 30.8 / 30.4.  The Worker's own
  ABI entry point (`profile seal`) is **30.3 MiB/s** (32.99 ms per 1 MiB), and
  the opt-in four-block aggregated GHASH is **58.6 MiB/s** but is *not* the
  default.  The AES-blocks column is the direct OCaml bitslice on every
  artifact, so it does not move (15.3 in wasm, 44–46 natively).  P18's deltas
  against P16: CTR +43 %, GHASH +19 %, seal +25 %, `profile seal` +23 %
  (docs/AEAD.md §6.7).  Staging is now unavoidable (the C kernel cannot read a
  GC array) and costs 4.19 ms/MiB; `Aes_gcm.arena_threshold` is 0 because the
  whole-message path wins at every measured size (docs/KERNEL.md §7).  The §19
  Workers CPU budget is closed by docs/BUDGET.md: the Paid tier fits (25 MiB
  object = 0.83 s seal, 0.84 s with a one-recipient mKEM), the Free tier cannot
  seal anything (mKEM N=1 alone is 16 ms).
* **The crypto core is no longer pure OCaml.**  Since P18 the AES-CTR and GHASH
  kernels are C (`wasi/nmsimd/kernel.c`), compiled to wasm; the Coq-verified and
  extracted modules still govern the key schedule, the protocol logic and the
  primitives, and the C kernels are byte-checked against the OCaml/Coq
  reference on the whole vector set — but there is no proof about the C.  See
  docs/KERNEL.md §9 for exactly what is and is not still verified.
* **No shipped path uses a table-indexed GHASH.**  The strict, table-free GHASH
  is the only one any profile selects, and since P14 it is also the *faster*
  one in the artifact (32–33 vs 13–17 MiB/s), so no security/performance
  trade-off is being made anywhere: the GHASH table survives only as an
  explicit `~ghash:Table` opt-in that nothing in this tree passes.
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