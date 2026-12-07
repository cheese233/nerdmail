# Progress

Durable memory across Ralph rounds. One line per phase, updated by the round that
finishes it. `done` requires the phase's gate green **and** a committed change whose
subject starts with `core: P<N> —` (find it with `git log --oneline --grep="core: P<N>"`).

| Phase | Status | Notes |
|-------|--------|-------|
| P0 — bootstrap | done | dev image, build driver, plan |
| P1 — verified core I (time, perms, cert) | done | Coq model + extraction + 94 tests; gate `check-coq.sh` wired into `in-container.sh check` |
| P2 — verified core II (pad, nonce, mKEM groups, log) | done | Coq `NmPad`/`NmNonce`/`NmMkem`/`NmLog` + extraction + 18 new tests; `nmverified` is now 7 modules |
| P3 — CBOR, hash & KDF | done | `nmcbor` (RFC 8949 §4.2.1 encoder + strict decoder) and `nmcore` (SHA-2/SHA-3/SHAKE, HMAC, HKDF, §3.2/§3.7 domain separation); 24 new tests, vectors documented |
| P4 — X25519 | done | `field25519` + `x25519`; RFC 7748 §5.2/§6.1 KATs; 5.709 ms/scalarmult |
| P5 — Ed25519 | done | RFC 8032 sign/verify + strict §3.3 rules; `scalar25519` binary reduction (no division); RFC §7.1 + Sha(abc) + 64-case Wycheproof invalid subset; 22.1 ms sign / 23.0 ms verify |
| P6 — AEAD | done | table-free `aes` (AES-256), `aes_gcm` (96-bit nonce), §3.1 `aead` dispatch; FIPS 197 / SP 800-38A / GCM-spec / Wycheproof; 0.68 MiB/s; ChaCha20-Poly1305 deferred |
| P7 — ML-KEM-768 + mKEM | done | FIPS 203 ML-KEM-768 core + §3.7 mMLKEM768-X25519; CCTV/pq-cryptography/FIPS 203 KATs; frozen self-KAT; 27 new tests |
| P8 — NMC3 | done | `nmproto` library: injected `Crypto` interface + `Default` (Nmcore-backed), byte-level Padmé over extracted `NmPad`, `Nmc3` functor with header/recipients/trailer, seal/open, commit/AAD; 21 new tests; frozen self-generated wire vector; `docs/NMC3.md`; gate green (`nerdmail-work` + pristine `nerdmail-work-p8`) |
| P9 — sub-certificates, windows, Merkle, grants | done | `nmproto`: `perm` (§6.1/R6), RFC 6962 `merkle`, `grant` (§13.1), `cert` (§6.1/§6.3/§6.4) and `cert_chain` (§6.2); 36 new tests; `docs/CERTS.md`; gate green (`nerdmail-work` + pristine `nerdmail-work-p9`) |
| P10 — ingest evidence, request auth, log, R8 | done | `nmproto`: `wire`, `evidence` (§9.2), `checkpoint` (§9.3), `request` (§14.2), `log` (§16.2), `lc_fresh` (§2 F(k)/R8); Coq `NmTime` gained the F(k)/R8 arithmetic; 37 new tests; `docs/INGEST.md`; gate green (`nerdmail-work` + pristine `nerdmail-work-p10`) |
| P11 — ABI + WASI | done | `nmabi` (seal/full profiles, handle table, RHO registry, audit canaries), `nmcore.wasm`/`nmkem.wasm` via wasm_of_ocaml WASI, static seal-only canary audit, wasmtime smoke incl. cross-process mKEM, Cloudflare shim, end-to-end flow test, ABI/WASI/SPEC-MAP docs; gate green from `nerdmail-work` and pristine `nerdmail-work-p11` |
| P12 — bitsliced AES-256 + fast GHASH | done | `aes_bs` (16-block bitsliced AES-256, Boyar–Peralta S-box, 115 gates, inline), `aes_gcm` rewritten around it, `bench_aead` + a `bench` command in both wasm artifacts that also reports the profile's own seal path, `docs/BUDGET.md`/`docs/SIMD.md`, AEAD §4–§6. GHASH: table-free `Strict` is the **default** everywhere (the table variant indexes with the secret GHASH state — corrected in a follow-up commit), and only the seal-only profile opts into the fast table path. Seal 0.68 → 11.5 MiB/s wasm on the Worker path (17x), 5.4 MiB/s on the client's constant-time path (8x), 21.3/36.2 MiB/s native (strict/table). Gate green (`nerdmail-work` + pristine `nerdmail-work-p12`) |
| P13 — `nmsimd`: proved SIMD primitives | done | `lib/nmverified/theories/NmSimd.v` (128-bit vector: `Vec128 := list bool`, boolean laws, De Morgan, xor self-inverse, whole-vector shift laws with zero-fill, bit and lane views with round trips, lane primitives) extracted as `Nmsimd_ref`; new library `lib/nmsimd` with the OxCaml-shaped API (`Int64x2`/`Int32x4`/`Int8x16`), a `Nmsimd.Scalar` backend that *is* the extracted model, and `Nmsimd.V128` over `caml_nmsimd_v128_*` selected only by `NMSIMD_BACKEND=v128`; `wasi/nmsimd/nmsimd.wat` (30 exports, 75 v128 instructions) plus `scripts/build-nmsimd-wat.sh`, which assembles it and reports the upstream link blocker verbatim; `test/unit/test_nmsimd.ml` compares the library against direct code and against the extraction (12 groups); `Aes_gcm.gmul_nmsimd` expresses the GHASH lane pair in the API (byte-equal to the direct multiplier, 24.7 ms vs 1.55 µs, so the direct bitsliced path stays the shipped one); `docs/NMSIMD.md` + `docs/SIMD.md` rewrite; round 2 closed the lane-level and bitslice formalisation (no deferred statement) and added `Aes_bs.encrypt_blocks_simd` over the API (byte-equal, 13 055x slower with the only linkable backend, so not the default); round 3 added a native `Nmsimd.Fast` backend (`NMSIMD_BACKEND=fast`, pure-OCaml `int64` pairs, byte-checked against the model; ~100x faster than the proved backend but still ~65–150x vs the direct kernels, so the shipped path stays direct) and proved `v_extract_add8`, closing the last unstated lane equation; round 4 expressed the `Table` GHASH's 128-bit entries over `Nmsimd.Int64x2` too (`Aes_gcm.Table_simd` / `ghash_table_simd`, byte-equal for both table shapes; 5x/11x on the fast backend because the per-call table build dominates, so the shipped table path stays direct), fixed the stale `aes_gcm.mli` claim that `Table` was the default, and re-measured the shipped artifacts A/B (185,899 B `aa4a663a…`; `profile seal` medians 8.20/8.24 vs 8.29/8.25 MiB/s for round 3, i.e. within the ~1 % noise band). Gate green (`nerdmail-work` + pristine `nerdmail-work-p13`) |
| P15 — hand-written SIMD glue, logic back in OCaml | done | `wasi/nmsimd/nmsimd.wat` rewritten **by hand** (1,406 lines, 9.6 KB wasm) in the canonical Käsper–Schwabe layout — 8 blocks per batch, 8 v128 slice registers; SubBytes is the 115-gate Boyar–Peralta network written **once**, ShiftRows one `i8x16.shuffle` per slice, MixColumns the xor/xtime network, AddRoundKey 8 xors, the 14 rounds a `loop`; `wasi/nmsimd/gen_nmsimd.py` deleted and `scripts/build-nmsimd-wat.sh` now only assembles/inspects/link+runs (no Python); the AES-256 key schedule and the bitslicing of its 15 round keys are back in OCaml (`Aes_bs.v128_round_keys`, 1920-byte blob over `Int64`) and `Nmsimd.ctr_xor` takes `round_keys/iv/src/dst/first/len`, one call per seal/open including the tail; wasm coverage now the whole AEAD set (S-box sweep, FIPS 197 C.3, SP 800-38A F.5.5, GCM 13–16, 66 Wycheproof cases, 155 derived tamper cases, payload sizes 0..1 MiB+1, strict GHASH vs table) plus an NMC3 seal→group/wrap→open round trip (which exposed and fixed a 31-bit-host `Bytes_util.u32_be` bound bug); `in-container.sh check` runs `check-nmsimd-v128.sh` + `wasi-smoke.sh` by default (`--no-wasm` escape hatch). Same-host A/B vs the P14 artifact: CTR 69.2→89.9 MiB/s (1 MiB), 69.1→92.1 (8 MiB), seal 21.4–21.8→22.3–23.0, open +5 %, `profile seal` 21.1→23.2, GHASH flat; the AES-blocks column is unchanged by construction (it benchmarks the direct OCaml bitslice, not the wasm kernel) and no column regresses > 5 %; artifacts deterministic (`188,650 B` `9ca893ab…` / `201,729 B` `d97ce8ac…`); gate green (`nerdmail-work` + pristine `nerdmail-work-p15`) |
| P16 — `nmbuf` + arena kernels | done | `lib/nmbuf` (package `nmbuf`): a bigstringaf-style handle `{base; off; len; gen; view}` on a byte range; one allocator over two stores — `Bytes.t` natively, the shared linear-memory arena in the `NMBUF_BACKEND=v128` build — first fit, two-way coalescing, 16-byte header (magic/size/generation/state) checked on release, segment tracking because `memory.grow` is not contiguous (probe 13 measures it), `stats`/`check_leaks`, `with_buffer(s)` in `Fun.protect`; `wasi/nmsimd/nmsimd.wat` imports the artifact's memory, gains six `caml_nmbuf_*` glue exports (tiny, one loop each) and arena variants `caml_nmsimd_ctr_xor_buf`/`_ghash_buf` that read/write with `v128.load`/`v128.store` (round keys one load per slice, GHASH block load + reverse shuffle, ciphertext slices → per-block registers through a 4-level shuffle tree, tail in a 16-byte scratch); the `$bytes` exports stay as the oracle/small path; `Aes_gcm` selects the arena when available and `len ≥ 4096` (measured crossover), one message-sized `blit_in` + `blit_out` per seal/open, `Table` untouched; `test/unit/test_nmbuf.ml` (11 groups incl. 10 000-op churn → zero live), the whole AEAD/Wycheproof/tamper/payload/NMC3 set through the arena kernels in the artifact, byte-identical arena vs `$bytes` vs direct; same-host A/B vs P15: seal 23.05→24.19 (+5.0 %), open 22.5→23.5, `profile seal` 22.55→24.62 (+9.2 %), CTR/GHASH flat; 8 MiB seal +6.0 %; staging 4.3 ms/MiB (461 MiB/s); artifacts `226,065 B` `411fe949…` / `239,166 B` `ee51c702…`; seal-only audit PASS (export-table hash `af05460d…`); `docs/NMBUF.md` |
| P14 — v128 backend: real SIMD in the artifact | done | `wasi/nmsimd/nmsimd.wat` rewritten to 35 `(ref eq)` exports (the `(ref eq)` typing *was* the P13 blocker; no upstream fix was needed), generated by `wasi/nmsimd/gen_nmsimd.py` from the same Boyar-Peralta gate list as `aes_bs.ml`; AES-256 key schedule + 16-block bitsliced AES + strict GHASH + the `caml_nmsimd_ctr_xor`/`caml_nmsimd_ghash` bulk entry points in v128, with strings read in place (no linear memory, no staging copy); `Nmsimd.V128` is real and exposes `bulk_available`/`ctr_xor`/`ghash`; both artifacts are built with NMSIMD_BACKEND=v128 and the AEAD path dispatches at run time; `build-nmsimd-wat.sh` now fails if the module does not link and run; `check-nmsimd-v128.sh` runs the shared 13-group selftest and a v128 kernel harness under wasmtime; measured 1 MiB P13->P14: CTR 10.8->70.6, strict GHASH 3.1->32.9, seal 1.6->22.0, open 2.1->21.7 MiB/s, Worker `profile seal` 6.79->12.98 (1.89x, capped by the seal-only profile still selecting the table GHASH); `NmSimd.v` §13 (8x8 transpose identity + CTR counter/rejection lemmas); artifacts deterministic (`6aefb19e...`/`1b0f680e...`, 208,657/221,663 B); gate green (`nerdmail-work` + pristine `nerdmail-work-p14`) |
| P18 — C SIMD kernel, WAT reduced to ABI glue | done | `wasi/nmsimd/kernel.c` (new) is the whole algorithm in C — the 8-block canonical Käsper–Schwabe batch (115-gate Boyar–Peralta SubBytes written once, one `i8x16.shuffle` per slice for ShiftRows, the xor/xtime MixColumns, 14 looped rounds), the counter schedule, the 24-shuffle byte transpose + four-level block reassembly, GHASH strict **and** a four-block aggregated `nm_ghash_agg4`, and the S-box oracle `nm_subword4` — compiled by `clang --target=wasm32 -O3 -msimd128 -nostdlib -Wl,--no-entry -Wl,--import-memory -Wl,--allow-undefined` (457 v128 instructions, 11,148 B, one imported memory, no GC types, no data segments); `wasi/nmsimd/nmsimd.wat` is **290 lines / 42 exports of ABI glue only** (7 `caml_nmbuf_*` GC↔arena loops, 2 kernel call-throughs, 27 one-instruction `caml_nmsimd_v128_*`, 6 `caml_nmsimd_abi_*`) — the `$bytes` CTR/GHASH bodies, the S-box circuit and every transpose are deleted, and `scripts/build-nmsimd-kernel.sh` fails the build if `aes|ghash|sbox|round|transpose|shuffle|gmul|ctr` survives in the shim's code (comments and strings stripped) or if any `i8x16.shuffle` appears; `Nmsimd.ctr_xor`/`ghash` stage through the arena for every size (C cannot read a GC array) and `Nmsimd.ghash_agg4` is the opt-in second GHASH; `Aes_gcm.arena_threshold` 4096 → **0** (measured: the whole-message path wins 1.03–1.08x at every size); the memory rule is enforced and proved by probe 17 (kernel owns `env.memory`, shim imports the same one and declares none → one memory instance, two aliasing import entries); Dockerfile gains `clang lld` (18.1.3) as its own layer; `docs/KERNEL.md` + SIMD/NMSIMD/AEAD/BUDGET/WASI/README rewritten — including the plain statement that the project is no longer pure OCaml; same-host 1 MiB vs P16: CTR 87.7→**125.2**, GHASH 31.9→**37.9** (agg4 **58.6**), seal 24.19→**30.31**, open 23.49→**30.74**, `profile seal` 24.62→**30.32** MiB/s, and 8 MiB seal 24.57→**30.76**; artifacts `228,852 B` / `241,954 B`; seal-only audit PASS |

| P19 — generate (part of) the C SIMD kernel from Coq, with a soundness proof | done | `lib/nmverified/theories/NmGen.v` — `v128` = 16 bytes as a little-endian bit list, every used intrinsic a plain function (no axioms); IR with `dst <- op srcs` and `Repeat`; generic `trace_sound`; `ghash_prog_correct` against independent polynomial `ghash_spec` (`Print Assumptions`: closed); `tools/gen_kernel` + `scripts/gen-kernel.sh` print `NmGen.ghash_prog` into committed `wasi/nmsimd/kernel_gen.h` (included by `kernel.c`), with `build-nmsimd-kernel.sh` regenerating and diffing it; both hand and generated GHASH pass the full vector set; generated ~24% slower so hand stays default (`-DNM_GEN_GHASH` selects generated); `docs/KERNELGEN.md` records model/IR/theorems/op→intrinsic table/trust boundary/remaining gap |
| P20 — generate the whole C SIMD kernel from Coq; delete hand-written bodies | done | All eight SIMD/crypto components of `wasi/nmsimd/kernel.c` are now generated from Coq programs proved equal to independent specifications (zero axioms, `Print Assumptions` closed): AES S-box (`NmSbox.v`), v128 byte reversal (`NmRev.v`), 8x8 bit transpose (`NmTp8.v`), 24+32-shuffle byte transpose & block reassembly (`NmS2b.v`), 14-round FIPS 197 AES-256 batch (`NmAes.v`), pure-`v128` 8-block GCM counter schedule (`NmCtr.v`), GHASH field multiply (`NmGen.v`), and 4-way interleaved GHASH multiply (`NmGmul4.v`). `NmGen.v` IR gained `Oadd32`, `Oload_rel`, `pseq`, and `pfor`; `tools/gen_kernel` emits `wasi/nmsimd/kernel_gen.h` (46,699 B, 1,160 lines); all hand-written SIMD/crypto bodies are deleted from `kernel.c` (only linear-memory I/O plumbing and outer buffer-length loops remain). `kernel.wasm` 10,846 B (583 `v128` instructions), `nmsimd.wasm` 14,249 B (`3ed9d4ea…`), `nmcore.wasm` 228,848 B (`49fe61ea…`), `nmkem.wasm` 241,950 B (`cca0c3a8…`), export-table hash `ceb98ca4…`. Measured 1 MiB: CTR 127.6–128.5, GHASH strict 37.8–38.4 (`P18 ghash` strict 30.2–30.6, `agg4` 31.7–32.1), arena seal 31.0–31.2, `profile seal` 30.8–31.1 MiB/s. Full gate green twice (`nerdmail-work` + pristine `nerdmail-work-p20`); `docs/KERNELGEN.md` updated. |
| P21 — ChaCha20-Poly1305 (RFC 8439, suite `0x0002`) | done | Pure-OCaml constant-time `lib/nmcore/chacha20_poly1305.ml` (26-bit limb `int64` Poly1305), wired into `Aead`, `Nmc3`, `Nmabi`; RFC 8439 §2.3.2/§2.4.2/§2.5.2/§2.8.2/A.5 KATs + tamper matrix + NMC3 `0x0002` roundtrip pass. |
| P22 — Manifest (§16.1), Vault/DKIM selectors (§5.1/§12.1), Verification grading (§10.2–§10.3) | done | Added `Nmproto.Manifest` (CBOR baseline, IK sign/verify, anti-rollback `(gen, seq)`, historical `RHO` lookup), `Nmproto.Vault` (Root Seed derivation, vault `kid`/DEK wrap/unwrap, §12.1 DKIM selectors), and `Nmproto.Verify_grade` (§10.2 time checks + §10.3 5-level grading), with `test_manifest_vault`. |
| P23 — Coq `NmLc` + BLS12-381 + SSZ + Ethereum Light Client (`lib/nmlc`) | done | Added Coq `NmLc.v` (Altair..Electra gindex tables, `>= 342/512` supermajority, weak subjectivity, 4-slot clock drift, `block_roots` uniqueness, zero axioms, extracted to `NmLc.ml`) and pure-OCaml `lib/nmlc` (14×28-bit Montgomery `Fp`, `Fp2/Fp6/Fp12`, `G1/G2` with subgroup checks, RFC 9380 `hash_to_g2`, Optimal Ate pairing, `FastAggregateVerify`, SSZ Merkleization, multi-fork Light Client, `block_roots` & `historical_summaries` proofs, R8 integration with `Nmproto.Lc_fresh`). `test_nmlc` green on Deneb and Electra. |
| P24 — `nmlc.wasm` WASI artifact + docs + full gate | done | Added `wasi/nmlc/nmlc.ml` → `dist/nmlc.wasm` (144,563 B), wired into `scripts/build-wasi.sh` and `scripts/wasi-smoke.sh` (version, selftest, Electra gindex + BLS12-381 `FastAggregateVerify` under `wasmtime`), added `docs/LIGHT-CLIENT.md`, updated `SPEC-MAP.md`/`README.md`/`PROGRESS.md`; full `in-container.sh check` green. |
| P25 — Coq-verified ChaCha20 `v128` SIMD kernel | done | Extended `NmGen.v` with `Oshl32`/`Oshr32` and `chacha20_block_prog` (4-row `v128` 20-round block with `i8x16.shuffle` for 16/8-bit and diagonal word rotations); proved `NmChaCha.chacha20_block_prog_correct` against an independent RFC 8439 scalar spec (`Print Assumptions`: closed, zero axioms); `tools/gen_kernel` emits `nm_gen_chacha20_block()` into `wasi/nmsimd/kernel_gen.h` (49,249 B); wired `nm_chacha20_xor` in `kernel.c`, `caml_nmsimd_chacha20_xor_buf` in `nmsimd.wat` (297 lines, grep gate clean), `Nmsimd.chacha20_xor`, and runtime dispatch in `Nmcore.Chacha20_poly1305.chacha20_xor`. Measured 1 MiB under `wasmtime`: scalar `3.24 MiB/s` → v128 **`164.77 MiB/s`** (**50.78x** speedup), byte-identical across RFC 8439 §2.4.2/§2.8.2 and edge sizes `0..4096`, zero `nmbuf` leaks. |

## Independent final verification (lead agent, 2026-11-16)

Run by the root agent after P11, on a **cold** volume (`nerdmail-work-final`), from
the committed tree (`git status` clean at `13f4d24`):

* `in-container.sh check` — exit 0: Coq 8.18 theories + deterministic/fresh
  extraction + stdlib-only compile, `dune build @all`, all 22 alcotest suites
  (292 cases), WASI build (`nmcore.wasm` 166,714 B, `nmkem.wasm` 180,209 B) and
  the seal-only audit PASS (12/12 canary checks, 9 WASI imports, exports
  `_start`+`memory`, export-table hash `19f61aa6…88c5df0`).
* `scripts/wasi-smoke.sh` — PASS under `wasmtime -W=all-proposals=y`: version,
  selftest, SHA-256 invoke, a cross-process mKEM roundtrip
  (`nmkem generate → nmcore encap → nmkem decap`, shared secret matches), and the
  Cloudflare shim under Node (seal profile has no `aead_open`; SHA-256(abc) exact).
* `dune exec test/integration/test_flow.exe` — PASS:
  `Root/device/ingest certs OK | 49-window chain | mKEM N=2 OK | meta+body
  sealed/opened | evidence+2 checkpoints+inclusion OK | 3-entry log OK |
  ARCH backup DEK matches`.

All twelve phase commits were authored by `DeepSeek V4.1 Flash
<bot+git@c23.me>` with the `Co-Authored-By: cheese233 <cheese-233@outlook.com>`
trailer, and no commit touched a path outside `core/`.

## Final state

All phases P0–P20 are **done**. Every SIMD/crypto component of `wasi/nmsimd/kernel.c`
is generated from a Coq-proved program (`NmGen`, `NmSbox`, `NmRev`, `NmTp8`,
`NmS2b`, `NmAes`, `NmCtr`, `NmGmul4`) and shipped as the default, with all
hand-written SIMD/crypto bodies deleted.

The deliverable is:

* **Libraries**: `nmverified`, `nmsimd`, `nmbuf`, `nmcbor`, `nmcore`,
  `nmproto`, `nmabi` (pure OCaml, no C stubs, no FFI, no `Unix` inside the
  libraries), plus — since P18/P20 — **one C file**, `wasi/nmsimd/kernel.c`
  (linear-memory I/O plumbing and outer buffer-length loops) including the
  Coq-generated `wasi/nmsimd/kernel_gen.h`, compiled to wasm32 by clang.
  `nmsimd` ships the proved scalar backend by default; the native `fast` and
  the `v128` backends are selected with `NMSIMD_BACKEND`, and `nmbuf`'s
  matching store with `NMBUF_BACKEND` (`v128` in the shipped artifacts, `Bytes`
  natively).
* **Verified core**: Coq proofs + checked-in extraction for time, permissions,
  certificates, Padmé, the NMC3 nonce schedule, mKEM grouping, log invariants,
  the 128-bit SIMD primitives, and all eight generated SIMD/crypto kernels;
  `scripts/check-coq.sh` enforces determinism/freshness and no `Admitted`.
* **Artifacts** (built, not committed): `dist/nmcore.wasm` (seal-only,
  228,848 B, sha256 `49fe61eac1989c3ba897c2d99993cb43eb806926ddb6180bf7a46bd51efa3195`) and `dist/nmkem.wasm` (full, 241,950 B,
  sha256 `cca0c3a84f38d7a4abd021de2777228246eb67d1f762f4339a99bbc335f9c8bb`).
  Imports: the ten `wasi_snapshot_preview1` functions listed in docs/WASI.md §3
  (`clock_time_get` is the P12 `bench` clock); the arena imports the
  artifact's own memory, which the merge resolves (no new import).
  Exports: exactly `_start` and `memory`.  `dist/nmcore.exports.sha256` holds the
  §4 export-table hash (`ceb98ca4…` in P20).
* **Gates**: `scripts/in-container.sh check` (Coq + extraction + build + the
  alcotest suites incl. `test_nmbuf`, the `nmsimd` selftest + the integration
  flow + seal-only audit + the wasm `check-nmsimd-v128.sh`/`wasi-smoke.sh`),
  `in-container.sh wasi`, `scripts/check-seal-only.sh`,
  `scripts/wasi-smoke.sh` (wasmtime + cross-process mKEM + Node Worker-shim),
  plus `scripts/check-nmsimd-fast.sh` for the native backend and
  `scripts/build-nmsimd-kernel.sh` for the C kernel (compile, shape assertions,
  merge, no-algorithm-in-WAT grep, determinism, link+run).  Green twice, including from a pristine
  `nerdmail-work-p16` volume (P16's run is in the round log).
* **Docs**: README (status/artifacts/gates/limitations), `docs/ABI.md`,
  `docs/WASI.md`, `docs/NMSIMD.md`, `docs/NMBUF.md`, `docs/SIMD.md`,
  `docs/SPEC-MAP.md`, `docs/ARCHITECTURE.md`, `docs/KERNEL.md`, plus the
  P3–P10 documents.

Known limitations are listed in README and docs/WASI.md / docs/SPEC-MAP.md
§19–§21: AES-GCM 44–46 MiB/s native / 30.3–30.8 MiB/s in `nmcore.wasm` (was
0.68), the SIMD kernels are C rather than OCaml (docs/KERNEL.md §9), ChaCha
deferred, RSA/ECDSA deferred, WASI backend
prototype (incl. the wasm32 31-bit integer ceiling for ABI-decoded CBOR), no
standard mKEM vectors, dudect/browser/release-pipeline work not run.

## Round log

Append a short paragraph per round: what was attempted, what landed, what was
deferred to a later phase. Newest first.

### P20 (generate the whole C SIMD kernel from Coq; delete the hand-written bodies)
- **Final round — `byte_transpose`/`slices_to_blocks`, `aes_batch`, `counter_group`, and `gmul4`.**
  Extended `NmGen.v` with `Oadd32`, `Oload_rel`, `pseq`, `pfor`, and indexed
  execution `run_idx` (plus generic composition/loop lemmas), and added the
  four remaining programs and proof-only theories — all axiom-free (`Print
  Assumptions`: *Closed under the global context*):
  `NmS2b.v` (`byte_transpose_prog_correct`, `reassemble_blocks_prog_correct`,
  `slices_to_blocks_correct`), `NmAes.v` (`shiftrows_stage_correct`,
  `mixcolumns_stage_correct`, `aes_batch_prog_correct` against an independent
  FIPS 197 AES-256 spec), `NmCtr.v` (`counter_group_prog_correct` for the
  pure-`v128` 8-block GCM counter schedule), and `NmGmul4.v`
  (`gmul4_prog_correct` for the 4-way interleaved GHASH multiply). Extended
  `tools/gen_kernel/gen_kernel.ml` to emit `nm_gen_byte_transpose()`,
  `nm_gen_reassemble_blocks()`, `nm_gen_slices_to_blocks()`, `nm_gen_aes_batch()`,
  `nm_gen_counter_group()`, and `nm_gen_gmul4()` into `wasi/nmsimd/kernel_gen.h`
  (46,699 B, 1,160 lines), and deleted all remaining hand-written SIMD/crypto
  bodies from `wasi/nmsimd/kernel.c`. Full `in-container.sh check` passed twice
  (`nerdmail-work` and pristine `nerdmail-work-p20`): Coq gate green,
  deterministic extraction, `kernel.wasm` 10,846 B (583 `v128` instructions),
  `nmsimd.wasm` 14,249 B (`3ed9d4ea…`), `nmcore.wasm` 228,848 B (`49fe61ea…`),
  `nmkem.wasm` 241,950 B (`cca0c3a8…`), export-table hash `ceb98ca4…`,
  `SELFTEST-OK`, `P18-CHECK-OK`, `wasi-smoke: PASS`, `cloudflare-shim: PASS`.
  Honest 1 MiB numbers: CTR 127.6–128.5, GHASH strict 37.8–38.4 (`P18 ghash`
  strict 30.2–30.6, `agg4` 31.7–32.1), arena seal 31.0–31.2, `profile seal`
  30.8–31.1 MiB/s (`agg4` drops from hand-written ~58.6 to ~31.7–32.1 MiB/s
  because `gmul4` now runs the proved `v128` multiply loop). P20 marked `done`.
- **Round 1 — the AES S-box.** Wrote the 115-gate Boyar–Peralta network as a
  compact `(dst, op, srcs)` table `NmGen.sbox_gates` (with `build_comp`/`trace`
  to a `prog`), and proved in `lib/nmverified/theories/NmSbox.v` that its
  interpretation is an independent algebraic AES S-box (GF(2^8) inverse `a^254`
  then the affine `b ↦ b ⊕ rotl(b,1..4) ⊕ 0x63`):
  `sbox_prog_correct : forall x, x < 256 -> run_out8 sbox_prog (sbox_init x) =
  sbox_expected x` (`vm_compute` over 256 bytes; `Print Assumptions` closed, no
  axioms). `tools/gen_kernel` prints `nm_gen_sbox()`; the ~120-line hand-written
  gate network and its `xor`/`and`/`not` macros are deleted from `kernel.c`.
- **Round 2 — the v128 byte reversal.** `reverse16` (GHASH's big-endian value
  order) is one `i8x16.shuffle`; wrote it as `NmGen.reverse16_prog` (perm
  `[15;…;0]`) and proved in `lib/nmverified/theories/NmRev.v` that it equals the
  independent index spec `v_byte_reverse` (byte `i` = byte `15-i`):
  `reverse16_prog_correct : forall v, wf128 v -> run_prog reverse16_prog
  (init1 v) = v_byte_reverse v` (`Print Assumptions` closed, no axioms).
  `tools/gen_kernel` prints `nm_gen_reverse16()`; the hand-written shuffle is
  deleted and both GHASH call sites (`load_block`/`store_block`) use it. `NmRev.v`
  is proof-only (built, not extracted). `check-coq.sh` green with deterministic
  extraction; full v128 vector set + seal-only audit + wasi-smoke pass; throughput
  unchanged (GHASH strict 38.15 MiB/s, seal 28.7–30.8 MiB/s).
- **Round 3 — the generated GHASH multiply becomes the shipped default.** The
  P19 generated multiply (`NmGen.ghash_prog`, proved by `ghash_prog_correct`)
  was opt-in behind `-DNM_GEN_GHASH`. This round deleted the `#ifdef`, the
  hand-written 128-iteration loop in `gmul`, and the switch from the build and
  gate scripts, so `gmul` is a one-line call to `nm_ghash_mul_gen()` and the
  kernel has a **single generated-only build**. Full `in-container.sh check`
  green (Coq gate, v128 vector set incl. S-box sweep/FIPS197/SP800-38A/GCM
  13–16/Wycheproof/tamper/0..1 MiB+1/NMC3 on the generated-only build,
  seal-only audit, wasi-smoke). The generated multiply is a little slower and
  that is reported honestly, not hidden: on the isolated `P18 ghash` harness
  strict went 37.6 → 29.8 MiB/s at 1 MiB (~21%); end-to-end GHASH strict
  37.9 → 36.8, seal 30.4 → 26.8 MiB/s, `profile seal` 30.4 → 26.5 MiB/s
  (`docs/KERNELGEN.md` §8, `docs/BUDGET.md`).
- **Round 4 — the 8x8 bit transpose SWAR identity, proved.** Added
  `lib/nmverified/theories/NmTp8.v` (proof-only: built by the Coq gate, not
  extracted). It models one 64-bit lane and proves the shipped kernel's
  three-stage SWAR `transpose8` equals the permutation `NmSimd.v_transpose8`:
  `Theorem swar64_eq : forall x, length x = 64 -> swar64 x = v_transpose8 x`
  (`Print Assumptions` reports *Closed under the global context*; no axioms, no
  admitted goals). Each stage is proved a bit-permutation with a computable
  permutation `sperm k M`: per output bit the stage reduces to a small boolean
  formula over the few input bits it touches, closed by `btauto`; the three
  permutation functions compose (checked by `vm_compute`) to `tp8`. This closes
  the "what is not proved here" gap that `NmSimd.v` §13 explicitly left open.
  It is **not yet** wired into generation: the v128 program-level bridge
  (`run_prog transpose8_prog (init1 v) = swar_v v`, i.e. distributing the
  per-lane proof over the two lanes) and the emitted C are the next step, so
  `kernel.c`'s hand-written `transpose8` stays for now. `check-coq.sh` green
  (NmTp8 builds; extraction unchanged and deterministic).
- **Round 5 — the 8x8 bit transpose is generated and the hand-written body is
  deleted.** Extended the IR with per-lane 64-bit shifts `Oshl64 k`/`Oshr64 k`
  (semantics `v_shl64`/`v_shr64`, already in the model; printed as
  `i64x2.shl`/`i64x2.shr_u`) and added `prog_of_list`, `tp8_instrs`/`tp8_stage`,
  the three `Oimm` masks and `NmGen.transpose8_prog` (three stages of seven
  instructions). `lib/nmverified/theories/NmTp8.v` now also proves the v128
  bridge: `zip_bb_app`/`v_xor_app`/`v_and_app`/`v_shl64_app`/`v_shr64_app`
  distribute each primitive over `++`, `stage_run` executes one stage on the
  register file, and `run_transpose8_split` + `transpose8_prog_correct :
  forall v, length v = 128 -> run_prog transpose8_prog (init1 v) = v_tp8x2 v`
  (where `v_tp8x2 v = v_transpose8 (firstn 64 v) ++ v_transpose8 (skipn 64 v)`).
  `Print Assumptions` on `transpose8_prog_correct`/`run_transpose8_split`/
  `stage128_split`/`stage_run`/`swar64_eq` all report *Closed under the global
  context*; no axioms. `tools/gen_kernel` emits `nm_gen_transpose8()`;
  `kernel.c`'s hand-written SWAR body is replaced by a one-line call and
  `counter_group`/`slices_to_blocks` use it. `lib/nmverified_ocaml/NmGen.ml` was
  regenerated (new constructors + `transpose8_prog`) so `check-coq.sh`'s
  determinism/freshness/stdlib-only checks stay green. Full `in-container.sh
  check` green (standard and pristine): Coq gate, full v128 vector set on the
  generated-only build, seal-only audit, wasi-smoke. Throughput unchanged (same
  emitted sequence, inlined): this round's bench GHASH strict 35.70 bytes /
  37.44 arena, seal 27.80 / 30.22, `profile seal` 29.11, CTR 124.19 / 119.29
  MiB/s; the multiply gap from round 3 is unchanged.
- **Deferred (still hand-written):** `byte_transpose`/`slices_to_blocks`' shuffle
  network (it already calls the generated `transpose8`), `aes_batch`,
  `counter_group` and the CTR block loop, and the GHASH `gmul4`/state machine.
  These need IR extensions (`If`, a bounded `While` over a length) and the
  harder per-kernel proofs; §9 of `docs/KERNELGEN.md` lists them.

### P19 (generate the GHASH kernel from Coq, with a machine-checked soundness proof)
- **Round 1.** Built `lib/nmverified/theories/NmGen.v`: a `v128` model as
  128 bits = 16 bytes (little-endian bit list, every kernel primitive a plain
  function, no axioms); a shallow register IR `instr := dst <- op srcs` with a
  `Repeat` node; a straight-line `comp` in the register/arena state monad with
  `trace : comp -> prog` and the generic `Theorem trace_sound : run (trace e) m
  = eval e m` (plus `trace_result_sound`, `prepeat_sound`). Wrote the GHASH
  multiply as a `Repeat 128` computation over registers `Z, V, X` and proved
  `Theorem ghash_prog_correct : forall a b, wf128 a -> wf128 b -> run_prog
  ghash_prog (init a b) = ghash_spec a b`, where `ghash_spec` is an independent
  polynomial definition (`to_poly`/`mulxP`/`powx`/`premul`). `Print Assumptions`
  reports *Closed under the global context*; `check-coq.sh` is green with the
  new theory and its extracted `NmGen.ml`. Added `tools/gen_kernel` (an OCaml
  printer over the extracted `NmGen.ghash_prog`), `scripts/gen-kernel.sh`, the
  committed generated `wasi/nmsimd/kernel_gen.h`, and `#include`s it from
  `kernel.c`; `build-nmsimd-kernel.sh` regenerates and diffs the header so it
  cannot drift. The gate now runs the full GHASH vector set through **both** the
  hand-written and the Coq-generated multiply (`-DNM_GEN_GHASH`). Measured
  generated ~28.6/27.5 MiB/s vs hand ~37.6/38.2 MiB/s (1/8 MiB): ~24% slower, so
  the hand-written loop stays the shipped default. Deferred: generating the
  8-block bitslicing transpose, and reproducing `gmul4`'s four-way interleaving
  in the generator. `docs/KERNELGEN.md` records the model, IR, theorem names,
  op→intrinsic→wasm table, regeneration discipline, and the honest gap.

### P18 (C SIMD kernel; WAT reduced to ABI glue)
- **Round 1.** The architecture was proven by then committed as probes 16 and 17.
  Probe 16 (`scripts/probes/16-c-kernel.sh`) showed that a clang `-msimd128`
  wasm module is an ordinary `wasm_of_ocaml` runtime module (`wasm-merge`
  injects it and maps its `(import "env" "memory")` onto the artifact's memory),
  that `(ref i31)` conversion must use `i31.get_s` (`Int32_val` traps on OCaml
  ints), and that a single call running a 1 MiB C loop reaches ~12.9 GiB/s.
  Probe 17 answers the question P16's shim did not have to: a shim that
  *imports* the same `env.memory` (rather than declaring one) lands in the same
  memory — proved at run time in both directions — giving one memory instance
  and two aliasing import entries; the alternative (exporting the kernel's
  memory and importing `(import "kernel" "memory")`) collapses to one entry but
  makes the artifact link fail with `Export name conflict: memory`, so it is
  recorded and not used.
- **Round 1.** `wasi/nmsimd/kernel.c` is the algorithm: the P15/P16 WAT
  translated gate for gate into C over `<wasm_simd128.h>` — same layout, same
  constants, same 8-block batch, same transposes — plus the GHASH strict chain
  and a new four-block aggregated variant, a `mode` argument to dispatch, and
  the `nm_subword4` S-box oracle moved out of the shim. There is no libc, no
  allocation, no data segment and no global. **One trap cost the first build
  half a day:** turning an arena offset into a pointer by adding it to a null
  base (`((unsigned char *)0)[off]`) is UB, and clang 18 folded the byte-wise
  partial-block loop to zero, so every GHASH with a partial AAD block was
  wrong while full-block cases passed. The fix is `inttoptr` (`(unsigned char
  *)(u64)off`); it is documented in `KERNEL.md` §4 with a comment in the source.
- **Round 1.** `wasi/nmsimd/nmsimd.wat` was rewritten as glue: 2,023 → 290
  lines, 44 → 42 exports, and the four algorithm exports (`ctr_xor`,
  `ctr_xor_buf`'s body, `ghash`, `ghash_buf`'s body) are gone. The build script
  (`build-nmsimd-wat.sh` → `build-nmsimd-kernel.sh`) now compiles the kernel,
  asserts its shape (≥100 v128, exactly one memory import, no memory
  declaration, no GC types, no data segments, exactly four exports), merges with
  the full binaryen proposal set, asserts the merged module declares no memory,
  greps the WAT for algorithm vocabulary, checks determinism by building twice,
  links the module into a real artifact and runs the five ABI shapes.
  `build-wasi.sh` passes the merged module instead of the `.wat`, requires ≥200
  SIMD instructions in each artifact, and `in-container.sh check` runs the
  kernel build as its own gate (same `--no-wasm` escape).
- **Round 1.** OCaml: `Nmsimd.ctr_xor`/`ghash` stage through `Nmbuf` for every
  size (one copy in, one out), `ghash_agg4` is exposed as opt-in,
  `Aes_gcm.arena_threshold` is 0 with the measurement that justifies it, and
  the wasm harness gained a GHASH agg4 differential (24 cases: random,
  all-zero, all-one, 4-block boundaries; against both the strict chain and the
  independent table path), a staging measurement and a GHASH rate measurement.
  The whole AEAD set passes through the C path, the shared 13-group selftest
  still binds every fine-grained operation to `Nmsimd_ref` and the direct code,
  and `P18-CHECK-OK` is the new harness marker.
- **Round 1.** Measured same host, 1 MiB / 8 MiB, `dist/nmcore.wasm bench`:
  CTR **125.2 / 125.9**, GHASH strict **37.9 / 37.5**, seal **30.3 / 30.8**,
  open **30.7 / 30.4**, `profile seal` **30.32** MiB/s — against P16's 88 / 32 /
  24.19 / 23.49 / 24.62. The C kernel is *faster* than the hand-written WAT
  (+43 % CTR, +19 % GHASH), which was not guaranteed: LLVM unrolled the round
  loop and kept the eight slice registers off the array path. The opt-in
  aggregation is 1.48–1.50x the strict chain (58.6 vs 39.5 MiB/s) but stays
  opt-in, so no shipped column depends on it. Staging is now unconditional and
  costs 4.19 ms/MiB; the legacy per-kernel path loses 1.03–1.08x at every size.
  Artifacts: `nmcore.wasm` 228,852 B, `nmkem.wasm` 241,954 B, deterministic
  across builds; seal-only audit PASS (unchanged imports and exports — the
  kernel shares the memory it owns). Deferred: wiring `ghash_agg4` into
  `default_ghash` (a measured ~40 MiB/s seal, but it is a policy change), and
  carry-less-multiply/AES-NI, which wasm 2.0 does not offer.

### P16 (`nmbuf`: a linear-memory buffer type, and kernels that take off/len)
- **Round 1.** `lib/nmbuf` is a new public library (`Bytes` natively, an arena
  in the shared linear memory in the v128 build).  The type is a handle —
  `{base; off; len; gen; view}` — and the bytes live outside the GC.  One
  allocator serves both stores: first fit over a sorted block list, two-way
  coalescing on release, split with a minimum remainder, growth in 64 KiB
  pages, and a 16-byte header (`magic, size, gen, state`) that `release`
  validates together with the OCaml table, so a double release or a stale
  handle returns `Released`/`Unknown_handle` instead of corrupting the free
  list.  Segments are tracked because linear memory does not grow contiguously
  — probe 13 measures the runtime growing it between our two grows — while the
  `Bytes` store always extends and the segment merger hides that.  `stats`
  (live bytes/blocks, allocs/frees, segments, grown pages, high-water) and
  `check_leaks` are asserted by every suite and by the NMC3 integration flow;
  `with_buffer`/`with_buffers` release in `Fun.protect`.  `test/unit/
  test_nmbuf.ml` adds 11 native groups, including a 10 000-operation mixed
  churn that ends at zero live bytes.
- **Round 1.** The wasm module imports the artifact's **single** memory (no
  multi-memory; Workers support unverified), grows pages and exports six tiny
  `caml_nmbuf_*` glue functions (one loop each: grow, get8, set8, fill,
  blit_in, blit_out) plus arena variants of both bulk kernels.  The probes were
  corrected on the way: OCaml `int`s cross as i31, not boxed int32 (probe 13's
  original `Int32_val` trapped), and every export needs a `(ref eq)`
  parameter.  The CTR kernel keeps the P15 8-block canonical batch and changes
  the I/O: one `v128.load` per round-key slice, and after the byte transpose a
  four-level two-source shuffle tree turns the column words into eight
  per-block 16-byte registers, so each full block is one load + xor + store; a
  partial tail goes through a 16-byte arena scratch.  GHASH reads a full block
  with one `v128.load` plus a constant byte-reversal shuffle and writes the
  result with one store.  The `$bytes` exports stay, byte for byte, for the
  small path and as the comparison oracle.
- **Round 1.** `Aes_gcm` gets `?arena:` (`Auto`/`Force`/`Never`) and
  `arena_threshold = 4096`, measured: the arena is at parity at 1 KiB
  (0.98–1.02x), wins 1.04x at 4 KiB and 1.04–1.10x from 16 KiB to 8 MiB.  Seal
  and open stage the round keys, J0, H and AAD once and do exactly one
  **message-sized** `blit_in` and one `blit_out`; the arena body is the same
  buffer for CTR and GHASH and the tag lands at `n`.  `Table` GHASH has no
  arena variant and `default_ghash` stays `Strict`.  Raw `ctr_xor`/
  `ghash_bytes` default to `Never` so their benchmark columns stay comparable.
- **Round 1.** Measured same-host A/B against the P15 artifact built from its
  commit (`188,650 B`, `9ca893ab…`), four interleaved 1 MiB `bench` runs:
  CTR 89.0→87.7 and GHASH 32.7→31.9 (both flat within noise; the kernels did
  not change), **seal 23.05→24.19 MiB/s (+5.0 %)**, open 22.48→23.49
  (+4.5 %), **`profile seal` 22.55→24.62 (+9.2 %)**; at 8 MiB seal
  23.18→24.57 (+6.0 %).  Inside the P16 artifact the arena pays 4.30–4.35 ms
  per 1 MiB of in+out staging (458–465 MiB/s) and the arena seal is 25.35 vs
  23.40 for `$bytes`; the arena GHASH is ~7 % faster (34.9 vs 32.2 with
  staging), the standalone arena CTR is slower because it pays staging around
  a kernel that is not the bottleneck.  The honest verdict: the arena is worth
  a measured ~5 % on seal / ~9 % on the ABI entry point, not a step change —
  GHASH is still ~73 % of a seal — and it ships as the default only above the
  measured 4 KiB crossover.  Artifacts are deterministic (`226,065 B`
  `411fe949…` / `239,166 B` `ee51c702…`), the seal-only audit passes with the
  refreshed export-table hash `af05460d…`, and `scripts/build-nmsimd-wat.sh`
  requires the new exports.  Deferred: the four-block-aggregated v128 GHASH
  (still the real next step), and streaming on top of `nmbuf` (the stable
  address is now there; no caller uses it yet).

### P15 (hand-written SIMD glue: canonical bitslice, logic back in OCaml)
- **Round 1.** Deleted `wasi/nmsimd/gen_nmsimd.py` and rewrote
  `wasi/nmsimd/nmsimd.wat` by hand (1,406 lines, 9.6 KB wasm vs 282 KB
  generated) in the canonical Käsper–Schwabe layout: 8 blocks per batch and 8
  v128 slice registers (slice `b` = bit `b` of all 128 bytes, bit `8k+blk` =
  bit `b` of byte `k` of block `blk`). That layout makes the whole cipher
  loop-structured: SubBytes is one 115-gate Boyar–Peralta network, ShiftRows
  one `i8x16.shuffle` per slice, MixColumns the xor/xtime network over the
  slices, AddRoundKey 8 xors, the 14 rounds a `loop`. The counter bytes of a
  group are built with one shuffle + `transpose8` per byte pair, and the
  ciphertext is turned back into bytes by a 24-shuffle byte transpose plus one
  bit transpose per column word.
- **Round 1.** The OCaml/WAT split is the deliverable: OCaml keeps the AES-256
  key schedule (`Aes.round_key`), the bitslicing of its 15 round keys into the
  canonical layout over `Int64` (`Aes_bs.v128_round_keys`, a 1920-byte blob,
  pinned by the wasm vector run), the J0 block, the byte length and the
  dispatch. `Nmsimd.ctr_xor` is now
  `round_keys/iv/src/dst/first/len`, and `Aes_gcm.gctr` makes **one** call per
  seal/open: the tail block is truncated inside wasm, so there is no second
  call and no per-batch boundary crossing. Native builds are unchanged.
- **Round 1.** Coverage: `scripts/build-nmsimd-wat.sh` no longer regenerates
  anything (no Python anywhere), and `scripts/in-container.sh check` now runs
  `check-nmsimd-v128.sh` + `wasi-smoke.sh` after `check-seal-only.sh` (with a
  `--no-wasm` escape hatch). The wasm harness runs the full AEAD set inside
  the artifact — S-box sweep, FIPS 197 C.3, SP 800-38A F.5.5, GCM 13–16, all
  66 Wycheproof AES-256 cases, 155 derived tamper cases, payload sizes
  0/1/15/16/17/32/64/257/1 MiB/1 MiB+1 — plus an NMC3 seal→group/wrap→open
  round trip, which no wasm test had exercised before. It immediately caught
  `Bytes_util.u32_be`'s `v > 0xFFFFFFFF` bound wrapping to `-1` on the 31-bit
  wasm build (fixed to compare through `Int64`).
- **Round 1.** Measured same-host A/B against the P14 artifact
  (`208,657 B`, built from the P14 commit): CTR 69.2→89.9 MiB/s at 1 MiB and
  69.1→92.1 at 8 MiB, seal 21.4–21.8→22.3–23.0, open 21.5–22.2→22.4–23.5,
  `profile seal` 21.1→23.2, GHASH flat (32); the AES-blocks column is flat by
  construction because it benchmarks the direct OCaml bitslice, not the wasm
  kernel (recorded in `NMSIMD.md` §6 and `AEAD.md` §6.5). No column regresses
  more than 5 %. New artifact: `188,650 B`, `9ca893ab…` (`nmkem` `201,729 B`,
  `d97ce8ac…`), deterministic across two builds; seal-only audit PASS.

### P14 (v128 backend: real SIMD in the Worker artifact)
- **Round 1.** The P13 "upstream blocker" was our own export typing. The
  documented wasm_of_ocaml contract is that every export of a primitive module
  takes and returns `(ref eq)`; the module exported raw `i32`/`i64`, which the
  merge reported as an exact-heap-type mismatch. Rewrote
  `wasi/nmsimd/nmsimd.wat` to 35 `(ref eq)` exports, generated by
  `wasi/nmsimd/gen_nmsimd.py` from the **same Boyar-Peralta gate list** as
  `lib/nmcore/aes_bs.ml`, and added the two bulk entry points
  `caml_nmsimd_ctr_xor` (key schedule + 16-block bitsliced AES + counter
  schedule + byte unpacking, all in v128, on `(array (mut i8))` buffers read in
  place) and `caml_nmsimd_ghash` (strict table-free 128-iteration multiply).
  `scripts/build-nmsimd-wat.sh` now *requires* the link: it regenerates the wat,
  assembles it, links it into a bytecode program with the `--enable-simd`
  wrappers, runs it under wasmtime and asserts five ABI-shape lines.
  `scripts/probes/12-refeq-abi.sh` records the discovery.
- **Round 1.** `lib/nmsimd`: `Nmsimd.V128` is real (fine-grained ops through
  the module, `Nmsimd.bulk_available`, `Nmsimd.ctr_xor`, `Nmsimd.ghash`), and
  `scripts/build-wasi.sh` builds both artifacts with `NMSIMD_BACKEND=v128` and
  the module as a `RUNTIME_FILE`. `Aes_gcm.gctr`/`ghash_strict` dispatch on
  `Nmsimd.bulk_available`, so native builds keep the direct kernels. A new
  `test/unit/test_nmsimd_v128.ml` (linked under wasmtime by
  `scripts/check-nmsimd-v128.sh`) pins the S-box sweep, SP 800-38A CTR-AES256,
  the GCM-spec seal, the bulk CTR against the direct bitslice and the bulk
  GHASH against the table implementation; the shared 13-group selftest also runs
  on v128 through a bytecode copy of the same source.
- **Round 1.** Measured in the artifact (1 MiB, same host, P13 -> P14): CTR
  10.8 -> **70.6** MiB/s, strict GHASH 3.1 -> **32.9**, `seal` 1.6 -> **22.0**,
  `open` 2.1 -> **21.7**; the Worker's `profile seal` 6.78 -> 12.78 (median of
  16 same-host pairs over three series, **1.89x**) because that profile still selects the table
  GHASH (16–26 MiB/s cap), which the strict v128 GHASH now beats. `NmSimd.v`
  §13 adds the 8x8 transpose identity and the CTR counter/rejection lemmas (no
  `Admitted`; extraction deterministic and fresh). Artifacts are deterministic
  (`6aefb19e...` / `1b0f680e...`, built twice) and the seal-only audit passes.
  Gate green (`nerdmail-work` + pristine `nerdmail-work-p14`).


- **Follow-up (lead review).** The round left the Worker on the table GHASH, so
  `profile seal` stopped at 12.8 MiB/s while the strict v128 kernel was already
  faster (32.4 vs 13.4 MiB/s GHASH in the same artifact) *and* constant-time.
  `lib/nmabi/seal.ml` now seals with `Strict` for every profile, which is a
  pure win on both axes: `profile seal` 13.6 -> **21.9 MiB/s** at 1 MiB (25 MiB
  in **1.14 s**), and the shipped tree no longer selects a table-indexed GHASH
  anywhere. `Table` stays in `aes_gcm` only as an explicit `~ghash` opt-in and
  as the equivalence-test fixture. Docs updated: `AEAD.md` §4.3, `BUDGET.md`
  §1-§6 (W = 22.0 MiB/s, the 25 MiB worst case is now 11.6 % of the Paid 30 s
  default), `NMSIMD.md` §7, `SPEC-MAP.md` §3.4, `README.md`.

### P13 (nmsimd: Coq-verified SIMD primitives with a v128 backend)
- **Round 2.** Closed the formalisation gap: §10 of `NmSimd.v` now proves the
  lane-level equations and the AES bitslice packing bijection — 37 new
  statements (86 -> 123), no `Admitted`, so the file has **no deferred statement at all**:
  `v_extract_replace_i32/i8`, `v_extract_splat32/8`, `v_extract_add32`,
  `v_extract_sub32`, `v_extract_cmp_eq32_true`/`_all_ones`,
  `v_shuffle8_compose`, `bs_pack_unpack`, `bs_unpack_pack`, `bs_pack_inj`,
  `bs_pack_surj`, and the supporting chunk/nat lemmas (`chunks_of_ws`,
  `chunks_concat_lanes`, `nth_to_ws`, `nth_bits`, `bit_of_of_bits`,
  `of_bits_bits_inj`, `mod16_add`, `div16_add`, ...). The round-1 blocker
  (`to_ws` cancellation under a concrete `nth`) was avoided by proving on the
  `chunks` view; the extraction was regenerated and the Coq gate is green.
- **Round 2.** `lib/nmcore/aes_bs.ml` gains `encrypt_batch_simd` /
  `encrypt_blocks_simd`: the same 4-row x 8-plane state, but as 16
  `Nmsimd.Int64x2` values (lane 0 = row 2r, lane 1 = row 2r+1); SubBytes is one
  115-gate network application per row pair, ShiftRows is two
  `Int8x16.shuffle` calls per round, MixColumns is the bit-plane `xtime`
  network with the lane swap as another shuffle, AddRoundKey is a vector
  `logxor`. `test/unit/test_nmsimd.ml` group `aes` proves it byte-identical to
  `encrypt_batch` for 1/3/16/17/32/33 blocks under four keys (all-zero,
  all-ones and two patterned keys). It is **not** the default path: 68.4 ms
  per 256-byte batch vs 5.6 µs direct (12 254x), and the GHASH multiply
  23.8 ms vs 1.59 µs (15 018x); both numbers are now printed by `bench_aead`, so the abstraction
  cost is a harness output rather than a note (`docs/NMSIMD.md` §6,
  `docs/BUDGET.md` §5). The shipped `encrypt_blocks` / GHASH paths are
  untouched.
- **Round 3.** Added a third, native backend `Nmsimd.Fast`
  (`lib/nmsimd/nmsimd_fast.ml`, `NMSIMD_BACKEND=fast`): the same API over
  `{ lo : int64; hi : int64 }` words instead of the proved `bool list`. The
  backend interface now exposes `of_u64_pair`/`to_u64_pair`, so the 64-bit lane
  boundary is O(1) on the fast/v128 backends and stays the bit-list conversion on
  the scalar reference. `test/unit/test_nmsimd.ml` runs **every** operation
  against both the independent direct code and `Nmsimd_ref`, so the fast
  backend is bound byte-for-byte to the model; it passes in 0.081 s (vs 6.3 s
  for the scalar backend's list representation). Adding it surfaced and fixed a
  real defect in the previously-unexercised v128 source: the `k >= 64` branch of
  the whole-vector *left* shift had the two words swapped (`lo <- hi`, `hi <- 0`
  instead of `lo <- 0`, `hi <- lo`); `test_whole_shifts` now exercises that path.
- **Round 3.** Measured the abstraction with the native backend over repeated
  runs: one 256-byte AES batch through `Nmsimd.Int64x2` costs **0.4–0.8 ms**
  (0.3–0.65 MiB/s) vs **5–7 µs** (~40 MiB/s) direct, and one GHASH multiply
  **0.17–0.24 ms** vs **~1.6 µs** — **~65–150x**, versus **~12 000–15 000x**
  for the proved scalar backend (~68–78 ms / ~23–27 ms). Still far over the 10 %
  rule, and routing the shipped AEAD through the API would also make the `aead`
  throughput test ~100x slower, so the shipped `encrypt_blocks` / GHASH paths
  remain direct and `bench_aead` now prints both the us and the MiB/s for the
  API batch. The Coq file gained `v_extract_add8`, so **every** primitive lane
  equation in `NmSimd.v` is now stated and proved (no deferred statement).
  `docs/NMSIMD.md` §1/§3/§5/§6/§7 and `docs/SIMD.md` §3 updated with the
  three-backend table and
  the measured cost.
- **Round 4.** The `Table` GHASH path is expressed over the API too:
  `Aes_gcm.Table_simd` carries each 128-bit table entry as one
  `Nmsimd.Int64x2`, so the per-lookup XOR pair of the direct code is one
  `Int64x2.logxor`, the mask-select build writes its AND/XOR network once
  instead of once per 64-bit word, and the table's multiply-by-x chain is the
  proved whole-vector shift (`NmSimd.v` §5) with the reduction folded into the
  high lane by a byte shuffle. `Aes_gcm.ghash_table_simd ~byte_tables` exposes
  both table shapes; selftest group `table` checks it byte-identical to
  `ghash_bytes ~ghash:Table` over empty, sub-block, aligned and partial-tail
  messages. Measured on the same host: a 240 B table GHASH *including the table
  build* costs **175 µs (nibble) / 403 µs (byte)** on the `fast` backend vs
  **38.3 µs** direct (5x / 11x), and 24.9 ms / 64.3 ms on the scalar backend
  (430x / 1111x); still over the 10 % rule, so the shipped paths stay direct
  (the ratio is smaller than the table-free multiply's because the direct table
  code is setup-dominated, and a v128 backend would make each lookup one
  hardware XOR instead of two). Also fixed two
  stale `aes_gcm.mli` claims that still called `Table` the default and implied
  it was constant time; the code and `docs/AEAD.md` have used `Strict` since
  P12. SHA-256 over `Int32x4` was **not** attempted: `sha256.ml` has no
  multi-block (4-way) path today, and a 4-way expression would be a fourth
  byte-checked-but-unshippable reference on an unlinkable backend; recorded as
  such in `docs/NMSIMD.md` §6.
- `lib/nmverified/theories/NmSimd.v` — §1 128-bit vector (`Vec128 := list bool`,
  LSB first, and the `to_ws k`/`of_ws k` lane views for `k = 8, 32`); §2/§3/§4
  the primitives and their laws — commutativity, associativity, xor self-inverse,
  involution of `v_not`, De Morgan, `v_andnot`, `bitselect`; §5 whole-vector
  shifts with zero-fill and composition; §6 bit/nat round trips; §7 chunks and the
  lane-view round trips (`to_ws_of_ws`, `of_ws_to_ws` via
  `chunks_concat_blocks`); §8/§9 the lane primitives and the i8x16 shuffle. 86
  statements, no `Admitted`/`Axiom`, checked by `scripts/check-coq.sh`, which
  also enforces extraction determinism and freshness. §10 of the file records the
  deferred lane-level equational lemmas (and why) — see `docs/NMSIMD.md` §5.
- Extraction: `theories/NmExtract.v` now emits `NmSimd.ml(i)`, which the
  Makefile copies out as `lib/nmverified_ocaml/Nmsimd_ref.ml(i)` (the rename and
  its rationale live in both the Makefile and `check-coq.sh`). The list
  primitives it runs on are mapped to the OCaml standard library in
  `NmExtract.v`; the extraction emits a spurious `open Datatypes` line, which
  both the Makefile and the gate strip deterministically.
- `lib/nmsimd` — the OxCaml-`Simd`-shaped API. `Nmsimd.Scalar` contains no
  arithmetic: every operation is the extracted model, so the default backend is
  the proof. `Nmsimd.V128` binds `caml_nmsimd_v128_*` (two i64 halves per
  operation, since a v128 cannot be an OCaml value); dune selects it only when
  `NMSIMD_BACKEND=v128`, so no artifact references an unresolved primitive.
- `wasi/nmsimd/nmsimd.wat` (30 exports, 75 v128 instructions) plus
  `scripts/build-nmsimd-wat.sh`: it assembles the module, checks the export and
  instruction counts, then attempts `wasm_of_ocaml`'s link with the
  `--enable-simd` wrappers and prints the upstream failure verbatim
  (`type (ref (exact .0)) is not a subtype of (ref .0)`). The blocker
  is the GC exact-heap-type bug in the merge step, not SIMD: a one-line i32
  module fails identically (`scripts/probes/10`). `docs/SIMD.md` §1.3 now
  records all six variants.
- `Aes_gcm.gmul_nmsimd` — the GHASH lane pair written once over
  `Nmsimd.Int64x2` (whole-vector `bit_shift_right_logical` for the
  multiply-by-x step, a byte `shuffle` to move the reduction mask into the high
  lane). Measured: 24.7 ms per multiply against 1.55 µs for the direct
  one-block `Strict` GHASH, i.e. the abstraction is *not* free with the only
  linkable backend, so the direct bitsliced AES/GHASH kernels stay the shipped
  path and the SIMD expression is tested for byte equality instead. That is the
  round's stated acceptance rule, applied and recorded rather than ignored.
- `test/unit/test_nmsimd.ml` — three-way comparison (library, direct code,
  extracted model) over edge and random vectors, shuffles and their composition,
  shifts 0/1/7/63/64/127, lane boundaries, the GHASH pair and the 16-block
  bitslice layout round trip; 10 groups then (12 today: `aes` was added in
  round 2, `table` in round 4).
- Deferred honestly: the AES batch kernel was *not* rewritten over
  `Int64x2` (the lane-0 = row 2r packing would halve the S-box network
  applications, but the only linkable backend makes it unusable); the
  lane-level Coq lemmas and the bitslice packing bijection are listed in
  `docs/NMSIMD.md` §5 with the reason.

### P12 (bitsliced AES-256, fast GHASH, Workers CPU budget)
- `lib/nmcore/aes_bs.ml` (+ `.mli`) — a 16-block **bitsliced** AES-256. The
  state is 4 rows x 8 bit-planes of `Int64` (bit `16c+b` of plane `p` is bit
  `p` of the byte at row `r`, column `c` of block `b`); `SubBytes` is the
  Boyar–Peralta 115-gate network, `ShiftRows` is `ror (16r)`, `MixColumns` is
  the bit-plane XOR/`xtime` network, and the 15 round keys are bitsliced once
  per `ctx` from the audited `Aes.round_key`. The network is written inline at
  the four row sites (a ref-taking helper is not inlined by the wasm JIT and
  boxes every gate; inline raised the wasm AES from 9.1 to 14.5 MiB/s and the
  native rate from 20 to 44 MiB/s). `encrypt_blocks` handles 1..n blocks with
  a padded, discarded tail; `transpose8` is exposed and tested bit-by-bit.
  Table-free and constant time: no S-box table, no secret-indexed access, no
  branch on key/plaintext; the key schedule still uses `Aes`'s algebraic
  S-box. `Aes` itself is unchanged and remains the oracle + the decrypt path.
- `lib/nmcore/aes_gcm.ml` — same public API (`seal`/`open_`/`max_plaintext_len`
  /nonce and key length policy), now on `Aes_bs`; a single 16-block batch
  yields both `H = AES_K(0^16)` and `AES_K(J0)`; CTR builds 16 counter blocks
  per batch with the same `inc32` overflow rule. Two GHASH implementations:
  - `Table` (default): 4-bit tables **per nibble position**
    (`tab[q*16+n] = n*H*x^(4q)`), and 256-entry byte-position tables for
    inputs >= 64 KiB. Every index is a nibble/byte of the ciphertext or AAD,
    so no secret-derived address exists (the textbook single-table form's
    per-nibble `x^4` reduction table would have been indexed by the secret
    accumulator — this replaces it). The tables hold only multiples of H: the
    nettle/OpenSSL `Htable` trade, documented in `AEAD.md` §4.2. AES stays
    table-free (§3.4).
  - `Strict`: table-free bit-serial GHASH with `H^2..H^4` precomputed and
    four-block aggregation (`Z' = (Z^X1)H^4 ^ X2H^3 ^ X3H^2 ^ X4H`), selected
    with `?ghash` and covered by the tests (both modes must be byte-identical).
    `Table` is the default because it is the faster of the two.
- Throughput (`bench_aead`, best of 3; the same table is printed by the
  artifact): **native 1 MiB seal 33.7 / open 35.2 MiB/s, 8 MiB 34.9 / 34.2**;
  **`dist/nmcore.wasm` 1 MiB seal 9.2 / open 9.4 MiB/s, 8 MiB 9.9 / 10.2**;
  before P12: 0.68 MiB/s (both directions, native). That is **49x native** and
  **13.6x in the artifact**, vs. the acceptance target of 8 MiB/s wasm (12x)
  and the 20 MiB/s native stretch.
- `lib/nmcore/bench_aead.ml` + `test/bench/bench_aead.ml` (+ dune): 9 B, 16 B,
  1 KiB, 64 KiB, 1 MiB, 8 MiB (extra sizes accepted on the command line);
  AES-blocks / CTR / GHASH-only / seal / open in MiB/s. Both WASI commands got
  a `bench` subcommand (`wasmtime -W=all-proposals=y dist/nmcore.wasm bench`),
  and `Aes_gcm.ctr_xor` / `Aes_gcm.ghash_bytes` are documented measurement
  helpers so CTR and GHASH are reported separately.
- `docs/BUDGET.md` — the §19 budget: measured wasm AEAD curve + MKEM.md mKEM
  (native) + 0.51 ms per 48-byte recipient wrap. Verdict: Paid (30 s default)
  fits every row up to 25 MiB/N=64 (3.3 s, 4.9 s pessimistic wasm-scaled
  mKEM); **Free (10 ms) cannot seal anything** — `encap N=1` alone is 16.2 ms.
  Recommended inbound cap **25 MiB** (5 MiB comfortable), well inside the
  128 MB memory limit. Before P12 a 25 MiB object needed 36.8 s of AEAD CPU,
  i.e. it did not fit the 30 s default at all.
- `docs/SIMD.md` — why the fast path is bitsliced scalar and not `v128`:
  Workers supports SIMD, but `wasm_of_ocaml 6.5.0` cannot emit `v128`
  (`wasm-objdump` finds none in the artifact), a hand-written `.wat` runtime
  file fails `wasm-merge` because its invocation does not pass
  `--enable-simd` (`scripts/probes/02-simd-link.sh`), and OCaml strings are
  WasmGC arrays, so a SIMD kernel would need a linear-memory staging bridge.
  Measured op costs (`scripts/probes/03..06`) are why all wide work is
  `Int64` (wasm32 `int` is 31-bit). A real v128 path would need a toolchain
  flag + bridge + hand-written WAT kernel; estimate 2–4x AES, 1.5–2.5x GHASH,
  clearly labelled as an estimate and not needed by the budget.
- Probes committed as evidence: `scripts/probes/01-int-widths.sh`,
  `02-simd-link.sh`, `03-op-costs.sh`, `04-hot-loop-shapes.sh`,
  `05-int64-layout.sh`, `06-sbox-call-shape.sh`, `07-sbox-bit-order.sh`
  (checks the 115-gate circuit against the FIPS 197 S-box for all 256 inputs),
  `08-ghash-table.sh` (mulx4/table/Horner vs the bit-serial reference).
- `docs/AEAD.md` §§3–6, 8, 10 rewritten: the two AES implementations, the
  GHASH table decision and its public-index proof, the constant-time/bitslicing
  section, the new throughput table, and the updated test map (15 cases; all
  43 valid + >=112 invalid vectors unchanged).
- Gate: `in-container.sh check` green **twice** (the reused `nerdmail-work`
  volume and the pristine `nerdmail-work-p12`), `in-container.sh wasi` and
  `scripts/wasi-smoke.sh` green, the seal-only audit unchanged (`nmcore.wasm`
  gained no decryption; canaries still absent/present as required), and the
  wasm `bench` output captured in `docs/BUDGET.md` §2 / `docs/AEAD.md` §6.
- Deferred: dudect (still), wasm mKEM timing (the budget's pessimistic column
  is an extrapolation), and the v128 kernel.
- **Correction after the phase commit (lead review).** The first P12 pass made
  the table GHASH the *default* and documented "every index is a nibble of the
  ciphertext/AAD, public by construction". That claim was wrong: GHASH chains as
  `Y_i = (Y_{i-1} ^ C_i) * H`, so the operand whose nibbles select a table entry
  is `Y_{i-1} ^ C_i` -- the index is derived from the *secret* GHASH state. The
  same review found that the `bench` "table vs strict" comparison line was
  measuring the default twice (it printed 7.5 vs 7.5 for the GHASH pair) and that
  a new test double-hexed its argument. Fixes: `default_ghash = Strict`; the
  table path is opt-in and only the seal-only profile asks for it
  (`lib/nmabi/seal.ml`, `aead_seal_with`), while `Full.aead_seal` is pinned to
  `Strict`; the bench comparison and main table now measure the intended paths;
  `Aead.seal/open_` gained `?ghash`; and both WASI artifacts print a
  `profile seal (1 MiB, ABI path)` line, so the budget number is measured on the
  artifact path the Worker actually calls. Re-measured at 1 MiB: Worker profile
  **11.4-11.6 MiB/s**, client full profile 5.4, library default 3.7-4.1, native
  21.3 (strict) / 36.2 (table). `docs/AEAD.md` §4.2/§4.3, `docs/BUDGET.md`
  §1-§5, `README.md` and `docs/SIMD.md` §3 were rewritten around these numbers.

### P11 (NMCA ABI, seal-only WASI artifacts, end-to-end flow)
- `lib/nmabi/` is a real public library (no longer `allow_empty`):
  `types.ml` (kinds/usages/§3.3 error taxonomy with stable int/text encodings,
  `info`), `handles.ml` (monotone never-reused ids, `(kind, usage)` binding,
  `drop` zeroizes the mutable key copies, exact-usage pin), `runtime.ml`
  (injectable entropy seam + SHAKE-256 DRBG over the host seed, §3.7.1
  `rho_id`→RHO table, platform-safe error mapping), `seal.ml` (the twelve §3.4
  operations only) and `full.ml` (the seal surface plus `aead_open`,
  `kem_generate`, `kem_from_seed`, `mkem_decap`, `ed_from_seed`, and the
  legacy RSA/ECDSA shapes returning `ERR_UNSUPPORTED`).  `seal.ml` never
  references `full.ml`, so the Worker executable's module graph cannot contain
  the full profile.  The P7 deviation is kept: `mkem_encap/decap` stay exactly
  §3.3 and resolve RHO from the registry; `kem_from_seed`/`kem_generate` have
  registry and explicit-`rho` forms.
- `test_nmabi.ml` (8 alcotest cases): the seal op set is exactly §3.4's twelve
  and contains no decryption op; full = seal + nine; the error taxonomy
  round-trips; kind/usage/drop/monotone-id gating; RFC 6234 SHA-256, RFC 4231
  HMAC, RFC 5869 HKDF, GCM-spec case 14 AEAD and RFC 8032 TEST 1 through the
  ABI; `seal.mkem_encap` → CBOR header → `full.mkem_decap` gives the same
  shared secret; entropy-seam errors; legacy deferrals.
- `wasi/` executables (`nmcore_worker`, `nmkem`) and the shared
  `wasi/driver/nmwasi_driver.ml` command protocol: `version` (info, one line
  per item), `selftest` (fixed vectors + an in-process KEM roundtrip in
  nmkem), `kat` (deterministic report) and `invoke <hex>` (strict CBOR
  `{op,args:[bstr…]}` → `{ok,out|err}`; `invoke -` reads stdin).  A probe
  (documented in docs/WASI.md §2) established what the prototype backend
  actually supports: `argv` and stdin work; wasmtime does not inherit the
  environment unless asked, so the ABI never depends on env.
- `scripts/build-wasi.sh`: dune `--profile release` + `wasm_of_ocaml 6.5.0
  --enable wasi` (retries `--effects=cps`; not needed here); copies
  `*.assets/code.wasm` to `dist/nmcore.wasm` / `dist/nmkem.wasm` plus the JS
  wrapper and assets, records the flags, and copies nmcore.wasm next to the
  Cloudflare shim.  Deterministic and idempotent: two builds gave identical
  SHA-256.  Sizes: **166,714 B** (seal) and **180,209 B** (full).
- `scripts/check-seal-only.sh`: builds if needed; asserts the nine-import
  WASI preview1 allow-list and the exactly-`_start`+`memory` export table for
  both artifacts; searches the binaries for six `NMSEAL_CANARY_*` literals and
  requires them absent from nmcore.wasm and present in nmkem.wasm (positive
  control — the audit fails if its detector misses them); writes
  `dist/nmcore.wasm.sha256`, `dist/nmcore.exports.txt`, `.sha256` and prints
  the sizes, SHA-256s and the export-table hash.
  **Finding:** wasm_of_ocaml stores OCaml strings as WasmGC arrays serialized
  as `41 (c|0x80) 00` per character, not ASCII, so a plain `grep` cannot
  detect a canary; the audit was built from a differential compilation and
  checks four encodings.  **This is why the export table alone cannot prove
  seal-only** for an OCaml-built module: every OCaml function is internal, so
  the export table is identical whether or not decryption code was linked.
- `scripts/wasi-smoke.sh` under `wasmtime -W=all-proposals=y`: nmcore version
  (seal/12 ops), selftest, and an `invoke` of SHA-256("abc") asserted against
  the exact response bytes; nmkem version (full/21 ops) and selftest; then a
  **cross-process** mKEM flow — nmkem derives a key, nmcore.wasm encapsulates
  to it (the seal-only artifact does the lattice work) and a third nmkem
  process decapsulates the same 32-byte secret.  The Node check of the
  Cloudflare shim is included when Node is available.
- `test/integration/test_flow.ml` (+ dune): the §5.2/§7.1/§8/§9/§16.2 story on
  the public APIs — RS → IK/ARCH/K_cert, the §2 device example (49 windows,
  s = 15,608,491), Root→device and device→ingest certificates verified by the
  extracted rules, an mKEM group over [ARCH, device window], `meta`+`body`
  NMC3 objects with an mKEM group plus one vault recipient signed by the
  ingest key, opening as the device (decap → wrap → DEK → commit/digest/sig),
  the §9.2 evidence record, two §9.3 checkpoints with inclusion proof and
  signature chain, a three-entry §16.2 log (cert_add/ingest_cp/countersign)
  with rollback detection, and the ARCH backup path recovering the same DEK.
  Prints the one-line summary; exits non-zero on any failure.
- `wasi/cloudflare/`: `wrangler.toml` (module worker with the `CompiledWasm`
  rule), `src/wasi.js` (WASI preview1 shim: fd_write/fd_read/fd_seek/proc_exit/
  random_get/args_*/environ_*, `crypto.getRandomValues` entropy, one instance
  per request, CBOR codec) and `src/index.js` (`POST /invoke`, `GET
  /version`).  `test-local.mjs` runs the shim under Node 22 against the real
  artifact and passes.  Wrangler/workerd is not in the dev image, so
  `wrangler dev/deploy` is documented but not run in CI.
- **wasm32 bug found and fixed in `nmcbor`:** OCaml `int` is 31-bit under
  wasm_of_ocaml, and the decoder's 4-byte head assembled `(b0 lsl 24) lor …`
  in `int`, so legitimate 4-byte integers ≥ 2^30 (e.g. Unix seconds in a CBOR
  `ctx`) failed or could wrap.  The 4- and 8-byte heads now assemble in
  `Int64`, reject anything above the platform's `max_int` with
  `Int_out_of_range`, and the doc comment states the wasm32 ceiling.  Native
  behaviour is unchanged; the login/object path uses slot-based `ctx`
  (s ≈ 1.56·10^7), which is in range.  Documented in docs/ABI.md §6 and
  docs/WASI.md §6.
- `docs/ABI.md` (surface, profiles, method→module→test table, usage matrix,
  RHO deviation, zeroization, wasm32 CBOR ceiling), `docs/WASI.md` (build,
  flags, probe, measured imports/exports, canary rationale and encoding,
  Workers shim + constraints, ocaml-devcontainer/wslc workflow, limitations,
  Cloudflare citation), `docs/SPEC-MAP.md` (§0–§20 map with explicit deferrals),
  `docs/ARCHITECTURE.md` and the README rewrite (status, artifacts, gates,
  docs index, known limitations).  `PROGRESS.md` records the final state.
- Gate: `in-container.sh check` green **twice**, exit 0 both times — the reused
  `nerdmail-work` volume and the pristine `nerdmail-work-p11` volume — with 22
  alcotest suites / **292** cases, the integration flow, the WASI build and the
  seal-only audit; `in-container.sh wasi` and `scripts/wasi-smoke.sh` green.
  Deferred: everything listed in docs/SPEC-MAP.md §19–§21 (ChaCha, RSA/ECDSA,
  DNSSEC/DKIM, BLS/SSZ LC, Worker email handler, JMAP/REST, dudect, browser
  differential, release pipeline, Workers CPU budget).

### P10 (ingest evidence, checkpoint chain, request auth, signed log, R8 arithmetic)
- `lib/nmverified/theories/NmTime.v` + regenerated `lib/nmverified_ocaml/
  NmTime.{ml,mli}` — §2's `F(k) = clamp(2^(k+2), 2^8, 2^15)` and §6.3 R8 were
  moved into the verified layer rather than re-implemented: `clamp`,
  `anchor_fresh_bound` (F), `anchor_delta`, `anchor_fresh_b` and
  `anchor_not_future_b`, with `clamp_eq_mid`, `anchor_fresh_bound_open`,
  `anchor_fresh_b_iff`, `anchor_not_future_b_iff`,
  `anchor_fresh_b_future`, `clamp_mono` and `anchor_fresh_bound_mono` proved and
  nine `vm_compute` examples for k = 0/6/11/13/14/16 plus the R8
  fresh/stale/future boundary. The extraction is regenerated by `make -C
  lib/nmverified`, so `check-coq.sh` keeps its determinism/freshness verdict.
  The `nat` → `int` extraction does not terminate on a negative exponent, which
  is why `Lc_fresh.f` guards `0..32` (the Root model's `k`).
- `lib/nmproto/wire.ml{,i}` — the shared strict-CBOR accessors of the four new
  records: exactly-required keys, no duplicates, exact value types, explicit
  `null` = absent, and typed errors that never carry input bytes. The P9
  modules keep their local copies; only P10's four records share this one.
- `lib/nmproto/evidence.ml{,i}` — §9.2 frozen: text-keyed map (`v`, `obj_id`,
  `raw_hash`, `env`, `s_recv`, `anchor` as null-or-map, `dns`, `spf`, `arc`),
  `dns_entry` (`qname`, `rrtype` frozen to `TXT`, `rrset`, `ttl`, `resolvers`,
  `dnssec` opaque CBOR or null, closed `status` enum
  `collected|insecure|split|fail`). Bounds: 16-byte `obj_id`, 32-byte hash,
  envelope limits, `s_recv >= 0`, 32-byte anchor root with `slot >= 0`, at most
  8 DNS entries, distinct resolvers (≥ 2 unless `fail`), non-CBOR `dnssec`
  rejected, and the whole canonical encoding capped at 64 KiB on both the
  builder and the decoder input. `create` computes `raw_hash = SHA-256(raw)`;
  `raw_matches` is the constant-time form; `leaf ev ~ctx ~digest ~s_created`
  is the §9.3 `H("ingest-leaf", [obj_id, ctx, trailer_digest, s_created])`.
- `lib/nmproto/checkpoint.ml{,i}` — §9.3 frozen: `ingest_cert` (16 B), `n`,
  `prev` (32 B, zeroes for n = 0), half-open `[s_from, s_to)` with
  `0 < s_to - s_from <= 2^6` (the interval width comes from the extracted
  `NmTime.pow2 6`), `root = MTH(leaves)` (RFC 6962 recursion over the §9.3
  leaves), `anchor` null-or-map. `cp_hash = H("ingest-cp", cbor)`,
  `sig_input = CBOR(["nm/v3/sig/ingest-cp", Bytes cbor])` — a recorded
  deviation from §9.3's `SIG(ingest_sk, "ingest", cp_n)` type label, so the
  checkpoint signature cannot be replayed as any other `ingest`-labelled
  signature; the log *entry type* keeps the spec's `ingest_cp`. `verify_chain`
  enforces contiguous `n`, `prev = hash`, `s_to(i-1) <= s_from(i)` (gaps
  allowed, overlaps not), recomputed roots and every signature; a chain that
  starts at `n > 0` is accepted as a prefix whose first `prev` is the caller's
  trusted head. `contains`/`contains_with_leaves`/`proof_of_leaves` give a
  device the RFC 6962 audit proof of its own leaf, and the frozen proof CBOR
  is documented (RFC 6962's walk is not size-binding, so the authenticated form
  pins the interval's leaf count).
- `lib/nmproto/request.ml{,i}` — §14.2 frozen `auth` (`cert`, `method`, `path`,
  `body_hash`, `s`, `nonce`; `sig_input = CBOR(["nm/v3/sig/req", Bytes cbor])`).
  Bounds: cert id 16 or 32 bytes (the Root `ik_pub`), method 1..16, path
  absolute and 1..1024, `body_hash` 32, `nonce` 16..64, `s >= 0`. `check`
  applies bounds → `|s - worker_slot| <= delta` (extracted `NmTime.coq_DELTA`)
  → caller's `seen_nonce` → 64-byte signature through the caller's
  `verify ~cert_id`; `check_with_body` adds `body_hash = SHA-256(body)`. The
  module is stateless and the replay store is documented as caller-owned
  (atomic insert-after-accept, scoping and pruning).
- `lib/nmproto/log.ml{,i}` — §16.2 frozen `entry` (`prev`, `s`, `type`,
  `body`) with `entry_hash = H("log", cbor)` and
  `sig_input = CBOR(["nm/v3/sig/log", Bytes cbor])`; the nine wire types and
  the signer-kind table (`allowed_signers`), opaque-CBOR `body` (≤ 1 MiB).
  `verify_chain` checks entries, the zero first `prev`, `prev = hash`,
  non-decreasing `s`, then hands the structural verdict to the extracted
  `NmLog.wf` over `to_nmlog` (the documented adaptation: the wire log is
  oldest-first, the Coq model newest-first), then the signer table and the
  signatures. `append` uses `NmLog.linkable`. `max_seen`/`max_seen_of`/
  `check_not_rollback` implement §16.2's anti-rollback comparison (older gen /
  seq, shorter log, same-length fork, impossible longer-same-head).
- `lib/nmproto/lc_fresh.ml{,i}` — §2/R8 arithmetic on the extracted `NmTime`:
  `f` (with the `0..32` guard), `anchor_not_future`, `anchor_fresh`
  (`0 <= first_seen - anchor_slot <= F(k)`), `check` with `Bad_k` /
  `Anchor_length` / `Bad_slot` / `Anchor_future` / `Anchor_stale`, and
  `cert_predicate` which wires the caller's canonicity proof into
  `Cert.check`'s `anchor_fresh` argument. The ICP/BLS proof stays out of
  scope.
- Tests (37 new alcotest cases): `test_evidence.ml` (8) — round trip, frozen
  CBOR/raw_hash/leaf goldens, the four statuses and an unknown one, the 64 KiB
  cap on the builder and the decoder, ≤ 8 DNS entries, every DNS bound, anchors,
  the strict decoder and leaf sensitivity. `test_checkpoint.ml` (7) — round
  trip, frozen hash/sig-input, a 3-checkpoint chain with real Ed25519 keys,
  tampered root/prev/n/signature/leaves, gaps/overlaps/interval bounds, prefix
  chains, inclusion at all five positions of a 5-leaf interval plus tampered
  paths. `test_request.ml` (9) — round trip, frozen sig-input, valid auth,
  skew exactly δ and δ+1 in both directions, a narrower delta, replayed nonce,
  body mismatch, 15/65-byte and non-bytes nonces, wrong-key/short/stale
  signatures, every length bound. `test_log.ml` (8) — round trip, goldens, the
  6-entry type chain with real signatures, the `NmLog.wf` wiring, broken prev /
  out-of-order `s` / tampered body / short signature, append, views, the
  signer table, rollback detection. `test_lc_fresh.ml` (5) — exact `F(k)`
  values and clamp boundaries, monotonicity, R8 boundaries for k = 6/11/16,
  the not-in-the-future rule, `check` errors, the `Cert.check` adapter.
- `docs/INGEST.md` — the frozen CBOR of evidence/DNS/checkpoint/proof/auth/log,
  the `H`/`sig_input` labels (including the `ingest-cp` deviation), the
  checkpoint interval and chain rules, the replay and rollback models, the
  `F(k)`/R8 arithmetic, the golden table and the explicit out-of-scope list
  (DNSSEC validation, DKIM/DMARC, BLS/SSZ LC proofs, DoH collection, SPF/ARC
  evaluation, replay persistence, signer resolution, the writer's LC-slot check,
  manifests, countersign bodies). `docs/VERIFICATION.md` §11 records the new
  Coq statements; `docs/CERTS.md` §7 now points R8 at `Lc_fresh`.
- Gate: `in-container.sh check` green **twice**, exit 0 both times — the reused
  `nerdmail-work` volume and the pristine `nerdmail-work-p10` volume. Coq
  proofs + extraction determinism/freshness green; 21 suites / **284** alcotest
  cases (247 earlier + 37 P10); seal-only audit unchanged. P11 (ABI/WASI) was
  not started.

### P9 (sub-certificates, window derivation, RFC 6962 Merkle, grants)
- `lib/nmproto/perm.ml{,i}` — the §6.1 `Perms` shape flattened (the `read`
  fields sit next to the capability booleans).  The ten booleans, `delegate`,
  `hist_from_e` and `since_s` are projected onto `NmPerms.coq_Perms` and
  decided by the extracted `NmPerms.subset`; the three §6.1 fields Coq does not
  model are frozen and handled in OCaml: `from_filter` is an AND of opaque text
  clauses, so a child must contain every parent clause; `mailboxes` is an
  allow-list that may only shrink; `max_msgs` may only shrink and `None`
  (unbounded) is allowed only under an unbounded parent.  `agent_ok` is exactly
  the extracted `agent_perms_ok` (the opaque read fields are narrowing and are
  checked by `subset` against the grant).  §5.2 presets
  `complete`, `readonly`, `readonly_recent ~vault_epoch` (hist = e−1) and
  `metadata_only`; the CBOR map omits optional fields (an explicit empty array
  is distinct from absence), and the decoder rejects unknown keys, missing
  required keys, `delegate` outside 0..255 and negative bounds.
- `lib/nmproto/merkle.ml{,i}` — RFC 6962 §2.1 unchanged:
  `SHA-256(0x00 || u64be w || pk)`, `SHA-256(0x01 || l || r)`, empty root
  `SHA-256("")`, split at the largest power of two below the length, audit
  path bottom-up.  `verify_inclusion` rejects wrong leaf/index/root, too-short
  and too-long paths; a `(root, size)` checkpoint binding, as RFC 9162 notes.
- `lib/nmproto/grant.ml{,i}` — §13.1 exactly (frozen text-key map; `read`
  includes `history`; `send` is `none|approve|auto`; rate and refresh maps).
  `hash = H("grant", cbor)` (32 B), `sig_input = CBOR(["nm/v3/sig/grant", …])`.
  Validation: v, issuer length/equality, `not_after` aligned to 2^6 and ≤
  `issuer.not_after` unless Root, agent key lengths, non-zero rates, `push`
  requires `read.meta ∧ read.body`, `send=auto` requires the documented
  rate/whitelist policy hook (default rejects), and grant perms ⊆ issuer
  perms through `Perm.subset`.  `perms_subset_of_cert` maps the enum to the
  certificate boolean (`none → false`, `approve/auto → true`).  `valid g s =
  s < g.not_after`; revocation is caller state.  `read.history` is a
  material-distribution switch, not a cert permission (documented).
- `lib/nmproto/cert.ml{,i}` — §6.1 record/layout with `role`, `parent`,
  `grant`, `holder`, `k`, windows, `anchor`, `perms`, `pk_root`; strict
  decoder (role/grant/pk_root presence rules).  `hash = H("cert", cbor)`,
  `cert_id` = its 16-byte prefix (the §8.1-style identifier used by `parent`
  and `grant.issuer`), `hash_sans_root = H("cert-sans-root", cbor \ pk_root)`,
  `sig_input = CBOR(["nm/v3/sig/cert", …])`.  Builders enforce k = 11/6/11,
  window order, agent span ≤ 2, holder/anchor lengths; `with_pk_root` attaches
  the chain root.  `check` builds `NmCert.coq_Cert` values and calls the
  extracted `NmCert.check` (R3–R7, R9–R11); the OCaml side supplies R1 (parent
  id `=` computed id / `ik_pub`), R2 (caller's Ed25519 over `sig_input`), R8
  (`anchor_fresh slot root`), and the §13.1 grant inputs (hash, expiry, issuer,
  holder, permissions, deadline).  On failure the extracted per-rule predicates
  identify the failing rule; 38 distinct errors.  `valid_at ?grant` adds the
  grant deadline; §6.4 helpers (`can_receive_inbound`, `can_vault`,
  `can_write_log`, `can_sign_nmc`, `can_dkim_send`,
  `can_sign_ingest_cert/grant/agent_cert`) follow the table.  The virtual Root
  is `k = 32` (the Coq infinity model), never encoded/signed; its secret is
  `K_cert`, passed in, not derived.  Documented boundary: R8's LC proof and
  the first-seen bound, strict Ed25519 verification, grant validity and filter
  evaluation are caller-supplied.
- `lib/nmproto/cert_chain.ml{,i}` — §6.2 exactly: seed (salt = anchor.root,
  fields sans-root hash/holder sig/k/w_first/w_last), `cert/tip`, `cert/step`
  keyed by the source window, `cert/kem`, `cert/deleg`, `kem_from_seed` with
  RHO, RFC 6962 leaves/root.  `window.sk` stores the 32-byte mKEM seed.
  `from_tip` regenerates the same windows backwards (tested byte-for-byte);
  `deleg_for_child` implements `pw = (not_after−1) >> parent_k` and fails
  cleanly outside the chain; the derivation is role-blind.  Root note: K_cert
  is passed directly, `k = 32` for the Coq model, optional synthetic singleton
  window `{w=0; deleg=K_cert}`.
- Tests (36 new alcotest cases): `test_merkle.ml` (6) — independent golden
  5-leaf root/leaves/path, sizes 1..33 every index with wrong
  leaf/index/root/short/long-path, duplicate public keys, empty tree and the
  1186-byte/ index guards.  `test_grant.ml` (7) — full-field round trip,
  golden CBOR digest/length/hash and signature digest, validity boundary, Root
  long grant, device deadline/alignment/issuer/lengths, push meta/body, auto
  policy, zero rates, the whole grant-vs-issuer matrix (all booleans, opaque
  fields, send enum), strict decoder.  `test_cert.ml` (17) — presets; every R6
  boolean plus hist/since direction, from_filter/mailboxes/max_msgs, agent
  perms; frozen perms CBOR; cert round trip/decoder; device positive and
  wrong parent hash, bad signature, missing parent, root key length, version,
  k, window order, holder/root/delegate lengths, missing pk_root, device
  lifetime, R7 start-before-anchor, R8, agent-at-Root; agent positive and
  k≠6, span 3, missing grant, holder/parent/signature, grant hash/expiry/
  holder/perms/issuer, outliving the grant, outliving the parent, anchor
  regression, k above parent, R6 under a Root grant; ingest positive and extra
  perms/pk_root/delegate/grant, k, parent without ingest, lifetime, anchor;
  valid_at/revocation; every §6.4 purpose; and a real-key Root → device →
  {agent, ingest} material chain (the two children are siblings; a valid
  agent → ingest certificate is impossible by R3/R5/R11).  `test_cert_chain.ml`
  (6) — the §2 example
  (49 windows, start 15,607,808, not_after 15,708,160), root = MTH(pk_w),
  sk→pk recomputation, tip equality, rho/salt/seed-material/K_cert
  sensitivity, clean failures, delegation (incl. Root K_cert) and agent/ingest
  chains.  Golden vectors are frozen in `docs/CERTS.md` §8.
- `docs/CERTS.md` — frozen cert/perms/grant CBOR, hash/signing inputs, the
  exact §6.2 formulas, RFC 6962 layout and golden vector, the Coq/OCaml
  boundary (R1/R2/R8/grant/filter), §6.4 table, Root k=32 note, the 16-byte
  cert-id decision and the `read.history` interpretation.
- `PLAN.md`/`PROGRESS.md`: P9 is certificates/Merkle/grants; the remainder is
  split into P10 (evidence §9, request auth §14.2, log §16.2, R8 LC) and P11
  (ABI + WASI + docs).  P10/P11 were not started.
- Gate: `in-container.sh check` green **twice**, exit 0 both times — the reused
  `nerdmail-work` volume and the pristine `nerdmail-work-p9` volume.  Coq proofs
  + extraction determinism/freshness green; 16 suites / **247** alcotest cases
  (211 earlier + 36 P9); seal-only audit unchanged.

### P8 (NMC3 object container with an injected crypto interface)
- `lib/nmproto/` is no longer `allow_empty` (and the package now depends on
  `nmcbor`).  Three modules, all standard library + in-tree:
  - `crypto.ml{,i}` — the §3.0 seam.  `Crypto.S` has `random`, `sha256`,
    `hmac_sha256`, `hkdf_extract`, `hkdf_expand`, `aead_seal`/`aead_open`,
    `ct_eq`, `domain_h`/`domain_kdf`/`expand`/`sig_input` (§3.2 CBOR info) and
    the suite registry helpers (`suite_to_int`/`suite_of_int`/`aead_available`).
    `Default` is `Nmcore`-backed; its `aead_available` probes the dispatcher so
    suite 0x0002 stays "registered but deferred" without a hard-coded table.
    `Default.random` **raises** — Nmcore has no CSPRNG (pure OCaml, no Unix, no
    FFI), and returning weak bytes would fail silently; P10 injects the ABI
    entropy source, tests wrap `Default` and override `random`.
  - `padme.ml{,i}` — the §8.1 byte frame `u32be(len) || payload || 0x00…` on
    top of the extracted `NmPad` class arithmetic.  `unpad` validates the
    embedded length with `frame_ok` (class-consistent total, padding below one
    size unit), then checks the zero tail.  Trusted gap: only the four-byte
    length write/read, the zero fill and the zero check are hand-written.
  - `nmc3.ml{,i}` — functor `Make (C : Crypto.S)` plus `Default`.  Wire format
    exactly §8.1: `"NMC3" ‖ u16 hdr_len ‖ header ‖ u32 rcp_len ‖ recipients ‖
    payload ‖ u16 trl_len ‖ trailer`.  Header is a CBOR map with integer keys
    1..10 (`v=3`, suite, ctx text, chunk, obj_id b16, salt b32, commit b32,
    origin, pad `"padme"`, s_created); origin is `{kind, signer b16}`;
    recipients are the `t=2` mKEM group (`grp b16`, `w:[{kid b16, ct b48}]`)
    and `t=1` vault entry (`kid b16`, `nonce b12`, `ct b48`); trailer is
    `{1: digest b32, 2: sig b64}`.  The trailer's two fixed-size fields make
    its canonical encoding exactly **103 bytes**, so the parser positions it
    from the end and validates the stored u16 against 103 — no scan, no
    ambiguous length.  Header/recipients/trailer encode/decode helpers,
    `commit_of_header`, `aad_of_header`, `serialise`, `parse`, `seal` and
    `open_` are exposed.  Sources of truth: PRK = Extract(salt, DEK), K_enc/
    K_commit/NP from HKDF-Expand with `["nm/v3/nmc/*", suite, ctx, obj_id]`,
    commit = HMAC(K_commit, CBOR(header\7)), AAD = SHA-256(CBOR(header)),
    nonce_i = NP‖u32be(i)‖last through `NmNonce`; chunks default 65536, range
    1..2^24.  `seal` takes `~chunk` explicitly (pass `Nmc3.default_chunk`):
    the API is all-labelled, so an optional argument would have to be
    re-supplied at every call site and could silently return a partial
    application.  `open_` follows §8.3 literally: expected ctx/obj_id, suite
    whitelist, **every** resolvable recipient entry tried, constant-time
    commit match from the accepted DEK, chunk decryption with the verified
    nonce/last/continuity, digest, signature **last**, then unpadding; every
    failure is a distinct error and no path returns partial plaintext.  One
    §8.2-vs-§3.7.3 inconsistency was resolved and documented: §8.2's wrap KDF
    omits `grp_id`, §3.7.3 (authoritative) includes it, so the wrapper binds
    `["nm/v3/mkem/wrap", grp, ctx, obj_id]` to the concrete group header.
    Also documented and tested: because recipient wraps use the full-header
    AAD, a third-party header flip fails at step 3 (`No_dek`); `Commit` is
    reached only by a party that re-wraps under the modified header (tested by
    re-wrapping a vault entry and keeping the stale commit), which is exactly
    §8.4's "one DEK per header" binding.  OCaml field name `signature` because
    `sig` is a keyword (wire name remains field 2).
- `lib/nmcore/domain.ml` — added `Domain.expand` (KDF-Expand with the same
  §3.2 CBOR info array), used by §8.2's `KDF-Expand(PRK, "nmc/enc"…)` forms;
  `Domain.kdf` and its tests are untouched.  No other nmcore change.
- Tests (21 new alcotest cases): `test_padme.ml` (3) — round trips 0..300 and
  65535/65536/65537/1 MiB, wrong class length, non-zero tail, truncation,
  embedded length overrun.  `test_nmc3.ml` (18) — sizes 0/1/65535/65536/
  65537/200000; chunk 1/16/65536; sym-only, mKEM-only (synthetic 32-byte
  shared secrets shared by seal/open, which pins the wrap wiring while the
  real mKEM composition stays P9/P10), mixed and empty recipient arrays;
  suites 0x0001 / 0x0002 fail-closed / 0x0003 + unknown rejected; tamper
  matrix (magic, header byte, commit, AAD field, recipient grp/kid/ct, sym
  nonce/ct, payload ct, tag, digest, sig, trailer length), truncation at every
  region boundary, appended bytes; recipient reorder (array and mKEM entries),
  forged same-kid shadowing, duplicate kids, unknown group; commit binding
  via rewrap; header/trailer helper round trips + canonical/duplicate key
  rejection; 200 000-byte nonce-schedule cross-check (`NmNonce.nonce` per
  chunk, resealed ciphertext equality, exactly one last flag); one
  self-generated frozen vector `test/vectors/nmc3/nmc3_aes_gcm.hex`
  (`test/vectors/README.md` §12; re-parsed, re-opened and re-serialised byte
  for byte).  Total suite: 211 alcotest cases.
- `docs/NMC3.md` — frozen field table, origin map, recipient variants,
  trailer layout and the 103-byte decision, the derivation ladder, the
  `grp_id` note, the Padmé frame, seal/open order (including the
  `No_dek`-before-`Commit` consequence), the full error taxonomy, limits,
  tests, vector provenance, timings and deferrals.
- Timing (native x86-64, `nerdmail/core-dev:latest`, `Sys.time`,
  `NMC3_TIMINGS=1`): **1 MiB seal 1.502 s / open 1.503 s** (0.666/0.665
  MiB/s); **25 MiB seal 37.092 s / open 36.926 s** (0.674/0.677 MiB/s),
  i.e. exactly the table-free AES-256-GCM cost of `docs/AEAD.md` §6 (the
  38 389-chunk nonce derivation is negligible).  The nc3 suite adds ~3.2 s
  and padme ~0.1 s to the gate; the benchmarks are env-gated.
- Gate: `in-container.sh check` green — standard `nerdmail-work` volume and a
  pristine `nerdmail-work-p8` volume (Coq 8.18 + extraction determinism +
  12 test suites / 211 cases + nmcore/nmproto builds), exit 0 both times.
- Deferred: ChaCha20-Poly1305 (0x0002) still unimplemented (NMC3 fails
  closed); the real `NmCrypto` and entropy source are P10; the §6.3 chain
  validity / ingest time / agent-ctx policy of §8.3 step 6 and the
  group-header `ctx`-references-mail check belong to the P9/P10 resolver and
  verifier (the container only passes `origin` to `verify`); sealed/open
  objects are held whole in memory (streaming-friendly chunks, no streaming
  API); dudect for the commit/tag comparisons remains P10.  Certificates/log
  (P9) were not started.

### P7 (FIPS 203 ML-KEM-768 and mMLKEM768-X25519)
- `lib/nmcore/mlkem.ml` (+ `.mli`) — FIPS 203 **final** ML-KEM-768
  (n = 256, q = 3329, k = 3, η1 = η2 = 2, du = 10, dv = 4) in pure OCaml on
  31-bit `int` (no Int64: the widest product is 3329² < 2^24).  NTT/NTT⁻¹
  with the Appendix A zeta table (pasted, and re-derived by the test as
  `17^BitRev7(i)` / `17^(2·BitRev7(i)+1)`), BaseCaseMultiply/MultiplyNTTs,
  SampleNTT (unbounded loop, so the "unlucky" vectors work), CBD_η,
  Compress_d/Decompress_d in exact integer round-half-up form,
  ByteEncode/ByteDecode_d for d = 1/4/10/12 (ByteDecode12 reduces mod q as
  Algorithm 6 says; a separate raw decoder serves the §7.2 modulus check),
  and K-PKE.KeyGen/Encrypt/Decrypt.  `A[i,j] = SampleNTT(ρ‖j‖i)` (column byte
  first; the final standard's order, documented in the module).  ML-KEM
  KeyGen from `d‖z`, Encaps, Decaps with implicit rejection `J(z‖c)`: the
  ciphertext comparison is a byte-wise XOR accumulator and the K selection is
  a byte mask, so no secret reaches a branch.  `keygen_derand`,
  `encaps_derand` and `Internal` expose the fixed-seed hooks; `keygen`/`encaps`
  take the ABI's `random(n)` callback and check its length.  Errors are
  `result` values that never carry input bytes.
- `lib/nmcore/mkem.ml` (+ `.mli`) — §3.7 mMLKEM768-X25519.  Public key
  `0xFF01 ‖ Encode12(t̂) ‖ pk_x` (1186 B); `derive_rho`; `kem_from_seed`
  ((σ,z,x) = KDF(seed, "mkem/kg", 96), shared/`e2`-keyed CBDs, X25519);
  `kem_generate`; `encap` (1 ≤ N ≤ 64 distinct keys checked by the extracted
  Coq predicate `NmMkem.group_ok`; shared `c1`, per-recipient
  `c2_i`/`ss_i`; whole group aborts on any all-zero X25519 share) and
  `decap` (all matching `kid` entries tried, explicit `rho_id` mismatch,
  constant-time implicit rejection, one `ss` per match).  `Comb` follows
  §3.7.3 [F11] (K_pq ‖ ss_x as HKDF IKM, public values in CBOR info,
  salt = Hs("mkem-rho", RHO)); `wrap_key` is the one-shot per-object KDF.
  Header CBOR is defined once (`header_to_cbor` / strict `header_of_cbor`
  with exactly six text keys, frozen lengths, ≤ 64 entries) and frozen in
  `docs/MKEM.md`, because `grp_id = Hs("mkem-grp", CBOR(header))[0..16)`.
  `Internal.encap_derand` injects m and esk (never in the ABI).
  **Deviation from the brief's signature, documented:** `encap`,
  `kem_from_seed` and `kem_generate` take an explicit `~rho`.  §3.7.3's Comb
  salt is `Hs("mkem-rho", RHO)` and `t̂ = Â ∘ ŝ + ê` needs the matrix seed,
  but the ABI only passes the 8-byte `rho_id`; the baseline resolves RHO by
  `rho_id`.  Every entry point re-derives `rho_id` from `~rho` and returns
  `Rho_mismatch` on a disagreement.  `decap` needs no extra argument because
  the handle stores RHO.
- Tests (27 new alcotest cases, `test_mlkem.ml` + `test_mkem.ml`) — FIPS 203
  KATs: the five pq-cryptography `kat_MLKEM_768.rsp` vectors byte for byte
  (ek/dk/c/K, all d/z/m-seeded), the C2SP CCTV intermediate trace (A[0,0],
  SampleNTT order, s[0]/NTT(s[0]), ek/dk from explicit (ρ,σ), u, v,
  compress(v), c1, c2, K, c, H(ek), K-PKE round trip), the CCTV unlucky
  SampleNTT and strcmp ciphertext vectors, and 780-line modulus suite (15
  vendored keys plus the derived 768-position × {q, q+1, 4095} matrix).
  Components: zeta tables, NTT round trip and negacyclic multiplication vs a
  schoolbook reference, CBD bounds, Compress/Decompress ranges + round trip,
  ByteEncode/Decode 1/4/10/12, SampleNTT determinism and index order, 100
  derandomised keygen/encaps/decaps round trips, tampered-ciphertext
  `J(z‖c)` checks, wrong dk, length checks.  mKEM: N = 1, 2, 3, 5, 64
  round trips with every recipient decapped and wrapping keys compared;
  N = 0/65, duplicate, wrong length/prefix/coefficient, standard ML-KEM ek
  and low-order pk_x rejected; c1/c2/ctx tamper is implicit rejection
  (checked against the recomputed reject value), epk tamper is **not** (the
  accept value with a moved `ss_x`, as §3.7.6 [F15] requires); reordering
  leaves every `ss_i` unchanged; a forged same-kid entry is tried but does
  not shadow the real one; kem/rho_id mismatch is explicit; N = 1 c1/c2_i
  equal the K-PKE components with `r = σ_r` and the same e2_i; header CBOR
  round trip and strictness; frozen self-KAT.
- **Vector provenance finding.**  The CCTV intermediate/unlucky/strcmp
  material was generated from the FIPS 203 **initial public draft**, whose
  K-PKE.KeyGen expands `G(d)`; the final standard (Appendix C.2) added the
  module-rank byte `G(d‖k)`.  The trace is therefore used for the components
  it pins given (ρ,σ) and for Encaps/Decaps with the supplied keys, while
  final key generation is pinned by the pq-cryptography vectors.  The same
  gap appears in the published pq-crystals accumulated digest: running the
  10 000-vector procedure with the ipd keygen reproduces
  `f7db260e…548d3` byte for byte (verified, ~52 s), while final mode produces
  `f959d18d…c1c1` (this implementation's own digest, recorded in the test).
  That localises the entire difference to that one byte and independently
  re-validates the lattice/FO pipeline against pq-crystals.
- `test/vectors/mlkem/` + `test/vectors/mkem_self_kat.txt` — vendored with
  source URL, licence, upstream SHA-256 and subset rule (README §11); the
  self-KAT (14 571 B: RHO, seeds, pks, kids, m, esk, c1 + its SHA3-256, epk,
  K_pq, every c2_i/ss_i, grp_id and the full header CBOR) was emitted by this
  implementation and is re-rendered by the test; no official mKEM vectors
  exist (§3.7.6).
- `docs/MKEM.md` — byte-level instantiation, frozen header layout, formulas
  as implemented, the three §3.7 deviations plus `ctx` in the coins, the
  abbreviated §3.7.5 security layering, vector provenance (including the ipd
  finding), the self-KAT procedure and the measured cost.  It also states
  that **ARCHA/ARCH keys are ordinary `kem_from_seed` keys** (same 1186-byte
  format, same kid, same seed persistence).
- Timing (native x86-64 in `nerdmail/core-dev:latest`, `Sys.time`,
  `MKEM_TIMINGS=1`): **kem_from_seed 6.62 ms**, **encap N = 1 16.2 ms**,
  **encap N = 64 604 ms**, **decap (one matching entry) 7.16 ms** (also
  7.17 ms on a 64-entry header, since only the matching entry does lattice
  work).  X25519 at 5.7 ms/scalarmult dominates; a 64-recipient group is
  ~0.6 s of CPU.  The two new suites add about 2.2 s to the gate.
- Gate: `in-container.sh check` green twice — from the reused
  `nerdmail-work` volume and from a pristine `nerdmail-work-p7` volume (Coq
  8.18 + extraction freshness + all earlier suites + seal-only audit).
- Deferred: dudect for the CT claims and the nmkem.wasm cross-browser
  differential run (P10); `Â` must be cached by `rho_id` in the ABI handle
  table (P10) — the module re-expands it per call; amKyber for the long-lived
  ARCH key (Q13), the HKP+21 Appendix G MLWER analysis at N = 64 and the
  §19 Worker CPU budget remain open; NMC3 (P8) was not started.

### P6 (table-free AES-256, AES-256-GCM and the AEAD dispatcher)
- `lib/nmcore/aes.ml` (+ `.mli`) — table-free AES-256 (Nk = 8, Nr = 14).
  GF(2^8) is the 8-step Russian-peasant multiply (fixed trip count,
  mask-selected adds); squaring is the linear map
  `sum a_i x^(2i) mod 0x11b` implemented as eight mask-selected constants and
  no multiplication; `x^254` is a fixed addition chain (7 squarings + 6
  multiplications). The S-box and inverse S-box are **computed**:
  `sbox x = affine (inv x)` with
  `affine a = a ^ rotl1 ^ rotl2 ^ rotl3 ^ rotl4 ^ 0x63` and
  `inv_affine a = rotl1 ^ rotl3 ^ rotl6 ^ 0x05`; there is no S-box table in
  the library. SubBytes uses **batch inversion** over the 16 round bytes
  (prefix products: 15 mults, one inversion, 31 mults = 59 instead of
  16 x 13 = 208); zeros are mapped to 1 with `x lor (1 - nz)` and masked back
  to 0 with `land (- nz)`, and the only array indices are the fixed
  round-byte positions, so no memory is indexed by a secret. MixColumns uses
  the `t = a0^a1^a2^a3` form; InvMixColumns builds `0e/0b/0d/09` from `xtime`.
  The 60-word (240 B) schedule uses the same computed S-box, and decryption is
  the straight InvCipher (round keys in reverse, no equivalent-inverse key
  transform). `key_size = 32`, `block_size = 16`; a wrong length is a
  programmer error (`Invalid_argument`, documented). `schedule_of_key` +
  `encrypt_scheduled` avoid re-expanding the key per block (AES-GCM uses them).
- `lib/nmcore/aes_gcm.ml` (+ `.mli`) — SP 800-38D with `J0 = nonce ||
  0x00000001`, GCTR from counter 2 with `inc32` on `Int32` (overflow is
  rejected, not wrapped), GHASH over two `Int64` limbs: the bit-serial
  SP 800-38D §6.3 multiply, 128 fixed iterations, both conditional steps
  masked, `R = 0xE1 || 0^120`, and **no table of any kind**; the final length
  block carries 64-bit bit lengths; empty AAD and empty plaintext are
  supported. The tag is compared with `Bytes_util.equal_ct` and decryption
  runs only after the comparison succeeds, so a failure never yields
  plaintext even partially. `ct` shorter than the 16-byte tag is `Error
  `Auth`. Only 12-byte nonces are accepted (`Invalid_argument` otherwise —
  NMC3 §8.2 fixes the layout; long-IV GCM would need the `J0 = GHASH(IV)`
  path, which is deliberately absent). `max_plaintext_len =
  (2^32 - 2) * 16 = 64 GiB - 32 B` is enforced with `Int64`.
- `lib/nmcore/aead.ml` (+ `.mli`) — the §3.1 registry and dispatcher:
  `0x0001` AES-256-GCM is compiled, `0x0002` ChaCha20-Poly1305 is recognised
  but returns `Error `Unsupported` (deferred, see below), `0x0003`
  (AES-256-GCM-SIV) and every unknown value are rejected by `of_int` with
  `Error `Unsupported`. `seal` returns a result so an unavailable suite is an
  error value instead of an exception; `open_` returns only `Auth` or
  `Unsupported`.
- `test/unit/test_aead.ml` (11 alcotest cases) + generated
  `test/unit/aead_vectors.ml` + `test/vectors/wycheproof/aes_gcm_aes256.txt`
  (39 valid + 27 invalid, with a header recording source, licence and subset
  rule): all 256 entries of FIPS 197 Figures 7 and 14 and
  `inv_sbox ∘ sbox = id`; the FIPS 197 C.3 AES-256 KAT; four SP 800-38A
  F.1.5 ECB-AES256 blocks; the four AES-256 GCM cases 13–16 with a 96-bit IV
  from the McGrew-Viega GCM specification; the Wycheproof AES-256 subset
  (every invalid case must be `Auth`); ≥ 85 derived tamper cases (tag bit
  flips, ciphertext flip, wrong key, wrong nonce, AAD flip, truncated tag,
  empty tag, truncated and extended ciphertext); round trips for 0, 1, 15,
  16, 17, 31, 32, 33, 63, 64, 65, 255, 256, 257 bytes, 1 MiB and 1 MiB + 1
  with bit flips on every axis; the length policy; and the dispatcher.
  Totals: **43 valid** AES-256-GCM vectors (39 Wycheproof + 4 GCM spec) and
  **≥ 112 invalid** (27 vendored + ≥ 85 derived).
- Provenance — the FIPS 197, NIST SP 800-38A and McGrew-Viega GCM PDFs were
  fetched inside the container and parsed mechanically (no hand
  transcription); Wycheproof came from the C2SP `testvectors_v1` file. Two
  findings recorded instead of papered over: NIST SP 800-38D has **no test
  vectors** (its Appendix B is "Authentication Assurance" — checked in the
  fetched text), so the NIST-lineage GCM anchors are the GCM specification
  cases; and the Wycheproof AES-256/96-bit-IV/128-bit-tag groups contain only
  `ModifiedTag` invalid cases, so the "modified ciphertext / wrong key /
  wrong IV / truncated tag" categories are derived structurally in the test
  rather than vendored. The two AES-256 invalid cases with `ivSize = 0` and
  all non-96-bit-IV groups are excluded because a non-12-byte nonce is a
  documented `Invalid_argument` before any tag check.
- `docs/AEAD.md` — registry, nonce/tag layout, the S-box and batch-inversion
  construction, GHASH, the constant-time argument with its gaps, the
  nonce/`inc32` limits, measured throughput, the ChaCha deferral and open
  items; `test/vectors/README.md` §10 — the provenance table for this group.
- Throughput: **0.68 MiB/s** for seal and for open on 1 MiB (seal 1.473 s,
  open 1.481 s; `Sys.time` CPU time, native x86-64 in
  `nerdmail/core-dev:latest`, one 64 KiB warm-up seal). That is about 0.09 s
  of AEAD work per 64 KiB NMC3 chunk and ~1.5 s per MiB, per direction.
  Table-free AES (59 GF multiplications per 16-byte block) plus a bit-serial
  128-iteration GHASH is the cost; §19's Workers CPU budget is still open and
  the number is recorded rather than tuned. The new suite adds about 10 s to
  the gate.
- Gate: `in-container.sh check` green from the reused `nerdmail-work` volume
  and again from a pristine `nerdmail-work-p6` volume; Coq proofs,
  extraction freshness, CBOR, hash/KDF, domain separation, X25519 and
  Ed25519 all stay green.
- Deferred: ChaCha20-Poly1305 (`0x0002`) is registered but returns
  `Unsupported` — there is no `chacha20_poly1305.ml` and no RFC 8439 §2.8.2
  or Wycheproof ChaCha vector set yet; dudect (spec §3.6) is P10; the ABI
  handle table should cache the expanded AES schedule (P10) so
  `encrypt_block`'s per-call expansion is not on the request path;
  AES-256-GCM-SIV (`0x0003`) remains reserved. ML-KEM/mKEM (P7) was not
  started.

### P5 (Ed25519 signing and strict verification)
- `lib/nmcore/scalar25519.ml` (+ `.mli`) — arithmetic modulo
  `L = 2^252 + 27742317777372353535851937790883648493` in 16 limbs of 16
  bits held in `Int64` (same wasm32-safe layout as the field). `mul_wide`
  is a 32-limb schoolbook product (columns < 2^36); reduction is the
  **MSB-first binary** method, with the invariant proved in the module:
  before each step `acc < L`, after doubling `2*acc+bit <= 2L-1 < 2L`, then a
  mask-based conditional subtraction restores `acc < L` (`2L < 2^253`, so no
  256-bit overflow). No division, no Montgomery or Barrett constants. Also
  `compare`/`is_zero`/`bit` (width-aware, so wide values work),
  `add_raw`/`sub_raw` with carries, `add_mod`/`sub_mod`, `mulmod`,
  `muladd` (adds `c` into the wide product, keeping it in 32 limbs) and
  `reduce512`.
- `lib/nmcore/ed25519.ml` (+ `.mli`) — extended twisted-Edwards
  `(X:Y:Z:T)` points with the RFC 8032 §5.1.4 complete add and double
  formulas, identity `(0,1,1,0)`, projective `point_equal`, `is_identity`,
  `is_small_order` (`8P == identity`). Encoding/decoding per §5.1.2/§5.1.3:
  canonical `y < p` enforced by comparing `to_bytes` with the sign-bit-stripped
  input (hence `Field25519.of_bytes_unmasked`), square root
  `u v^3 (u v^7)^((p-5)/8)` with the `sqrt(-1) = 2^((p-1)/4)` correction and a
  final `v x^2 = u` check, `x = 0` with the sign bit rejected, parity selects
  the root. `d = -121665/121666` and `sqrt(-1)` are recomputed from their
  expressions; only the base point `X`,`Y` are pasted (RFC §5.1, as
  little-endian bytes). `scalarmult` is fixed 256 iterations of
  double-then-add with both candidates computed and `Field25519.cswap`
  selecting, so no scalar bit reaches a branch or an index. `sign` follows
  §5.1.6 (`a = clamp(SHA-512(seed)[0..31])` not reduced; `r` and `h` from
  `reduce512`; `S = muladd a h r`), `verify` is the strict §3.3 variant:
  32/64-byte lengths, canonical and non-small-order `A`/`R`, `S < L` as a
  256-bit comparison, `[S]B = R + [h]A` with **no** cofactor. Every failure
  is `Error `Invalid`; the path raises on no input.
- `lib/nmcore/field25519.ml` — additive only: `read_bytes` extracted from
  `of_bytes` (which still masks bit 255), plus `of_bytes_unmasked` and
  `equal`. The RFC 7748 X25519 suite is unchanged and still green.
- `test/unit/test_ed25519.ml` + generated `test/unit/ed25519_vectors.ml`
  (8 alcotest cases): RFC §7.1 TEST 1, TEST 2, TEST 3 (2 bytes), TEST 1024
  (the 1023-byte message) and SHA(abc), with public key and signature checked
  in both directions and the message length asserted; the base point encodes
  to `5866…66`, decodes back, `[L]B = identity`, `8B != identity` and the
  small scalar laws; the eight small-order encodings (Wycheproof tcId
  152–159) decode and satisfy `8P = identity`, and each is a negative both
  as `A` and as `R`; sign→verify round trips for fixed-seed messages of
  length 0..300 plus sampled one-bit flips of `R`, `S`, `A` and `M`; strict
  negatives `S = L`, `L+1`, `2^255`, `2^256-1`, non-canonical `y = p` and
  `p+1` as `A` and `R`, wrong lengths 31/33 (pub) and 31/63/65 (sig), wrong
  message and wrong key; the scalar layer (`reduce(0)`, `reduce(L)`,
  `reduce(L+1)`, `2^256`, `2^512-1` by repeated doubling, `(L-1)^2 = 1`,
  `muladd` against repeated addition) and a 512-bit reduction cross-checked
  against an independent in-test reference written with plain `int` limbs.
- Vectors and provenance — the RFC text was fetched from
  <https://www.rfc-editor.org/rfc/rfc8032.txt> inside the container and
  parsed mechanically into `ed25519_vectors.ml` (no hand transcription);
  Wycheproof `ed25519_test.json` came from the C2SP mirror
  (`testvectors_v1/`, schema `eddsa_verify_schema_v1`, upstream 0.9rc5) and
  its **64 `invalid` cases** are vendored, with URL, Apache-2.0 licence,
  subset rule and format, at `test/vectors/wycheproof/ed25519_invalid.txt`;
  `test/vectors/README.md` §9 documents the group and the deliberate
  deviations. All 64 are rejected. Deviations: Ed25519ctx/ph vectors are
  not used (§3.1/§3.2 define plain Ed25519 only); the 21 `acceptable`
  mixed-order-public-key cases are neither required nor claimed, because
  §3.3 names only small-order and non-canonical encodings; non-strict `S`
  malleability (`s + kL`) is rejected by the `S < L` rule.
- `docs/CURVES.md` — Ed25519 point encoding/decoding, the modulo-L
  representation and the binary-reduction invariant (why there is no
  division), the strictness table with its §3.3/RFC 8032 sources, the
  signing constant-time argument and caveats, the trusted base (RFC
  constants, RFC §7.1 vectors, Wycheproof subset, independent reduction
  reference) and the measured cost.
- Timing: **sign 22.143 ms/op, verify 22.985 ms/op** (1000 iterations each
  after a 10-iteration warm-up, 256-byte message, native x86-64 in
  `nerdmail/core-dev:latest`); verify is well under the 100 ms budget. The
  new suite adds about 80 s to the gate (0..300 round trips plus 2000 timed
  operations).
- Gate: `in-container.sh check` green from the reused `nerdmail-work`
  volume and again from a pristine `nerdmail-work-p5` volume; Coq,
  extraction freshness, X25519, CBOR, hash/KDF and the seal-only audit all
  stay green.
- Deferred: no dudect measurement (spec §3.6 / P10); `ed_from_seed` and the
  handle/usage gating are the P10 ABI layer; certificate, log, ingest and
  request signatures only need the §3.2 CBOR input from P3 and are wired in
  P8/P9. AEAD (P6) was not started.

### P4 (X25519 over GF(2^255-19))
- `lib/nmcore/field25519.ml` — GF(2^255-19) in **route (b)**: 16 limbs of
  16 bits in `Int64` (no 63-bit `int` assumptions, so the same code is valid
  under wasm_of_ocaml's 31-bit `int`), lazy invariant `limb < 2^16` and
  `value < 2^256`. Reduction folds the carry above bit 256 with **38**
  (`2^256 = 38 mod p`), two fold rounds per operation; schoolbook multiply
  accumulates 16 products per column, digitises the 512-bit product, then
  forms `low + 38*high`; squaring doubles the 120 cross terms. `to_bytes` is
  canonical and total (two branch-free conditional subtractions of p).
  `sub` is `a + (p - b mod p)` with a borrow-masked selection, `invert` uses
  the 255-bit addition chain for `x^(p-2)`, `pow` takes a documented-public
  little-endian exponent for reuse by Ed25519, `cswap` swaps with a
  `0 - bool` mask. Exposes exactly the API requested by the brief.
- `lib/nmcore/x25519.ml` — RFC 7748 §5 ladder (fixed 255 iterations, final
  conditional swap after the loop), clamping, top-bit masking and
  non-canonical-u acceptance, all-zero rejection in `shared` with
  `Error \`Low_order`; wrong scalar/peer lengths are `Error \`Bad_scalar` /
  `Error \`Bad_peer` in `shared`, while `scalarmult`/`public` are total and
  right-pad a short scalar or u-coordinate (documented policy) so they never
  raise. `base_u` is `09 00 …`.
- `test/unit/test_x25519.ml` (8 alcotest cases, registered in
  `test/unit/dune`) — RFC 7748 §5.2 vectors 1 and 2; the iterated ladder at
  1 and 1,000 iterations (the 1,000,000 value
  `7c3911e0…4f665424` is recorded in the comment but disabled as too slow);
  §6.1 Alice/Bob public keys and shared secret; clamp rules and idempotence;
  field arithmetic (`p = 0`, `-1`, `sq = mul`, inversion, `mul_small`,
  `pow`, `cswap`); 64 fixed-seed DH commutativity pairs with length and
  `shared = scalarmult` checks; and negatives (all-zero peer, `u = 1`, top
  bit masking, wrong scalar/peer lengths, non-canonical `p+2` = `u = 2`).
  Every RFC byte string was fetched from rfc-editor.org, not recalled; all
  of them matched the values quoted in the brief.
- `docs/CURVES.md` — representation and wasm32 rationale, the constant-time
  argument (fixed trip count, masked cswap, no secret tables/branches,
  fixed inversion chain), the trusted arithmetic base, the known gap (no
  dudect yet; WASM/JIT give no CT guarantee, spec §3.6) and the measured
  cost.
- Timing: 5.709 ms per scalarmult in `nerdmail/core-dev:latest` on this
  machine (1000 iterations after a 100-iteration warm-up, 5709 ms total);
  a 64-recipient mKEM group is therefore about 0.37 s. Well below the 25 ms
  threshold, so no inner-loop optimisation was needed beyond the optimised
  squaring already in the module.
- Phase numbering: the §6 table now lists X25519 as P4, Ed25519 as P5 and
  AEAD as P6 (AEAD was previously P4); P7–P10 are unchanged. This matches
  the round objective ("P4 = X25519, do not start P5 = Ed25519").
- Deferred: Ed25519 (P5), AEAD (P6), ML-KEM/mKEM (P7). `Field25519.pow` is
  in place for Ed25519's fixed exponentiation; no dudect harness yet.

### P3 (CBOR, hash & KDF)
- `lib/nmcbor/` — RFC 8949 §4.2.1 deterministic CBOR in one wrapped module
  (`Nmcbor.t`): the seven-value model (integers restricted to `|v| < 2^62`, with
  the bound kept in `Int64` because `2^62` is not representable in a 63-bit
  OCaml `int`), shortest-form heads, definite lengths only, map keys sorted by
  the bytewise order of their *encoded* bytes. The encoder refuses duplicate
  map keys and invalid UTF-8; the decoder rejects indefinite lengths,
  non-minimal heads, duplicate keys, non-canonical key order, tags, floats,
  extended simple values, invalid UTF-8 (own validator, no overlong/surrogate/
  >U+10FFFF forms), trailing bytes, nesting deeper than 16 and inputs over
  16 MiB — the last two configurable. `error` is a small variant with fixed
  messages that never echo input bytes. Helpers: `equal`, `map_find`,
  `map_mem`, `map_bindings`, `map_get`, `map_iter`.
- `lib/nmcore/` — `bytes_util` (hex encode/decode, big-endian u32/u64,
  branch-free constant-time comparison, xor, zeroize, bounds-checked
  substrings, all documented); `sha256` (Int32) and `sha512` (Int64) with
  incremental contexts and `ctx_len`; `sha3` with Keccak-f[1600] (24 rounds,
  FIPS 202 rho offsets and round constants), SHA3-224/256/384/512 and
  SHAKE128/256 whose contexts can be updated and then squeezed repeatedly;
  `hmac` (generic ipad/opad construction plus SHA-256/512); `hkdf` (RFC 5869
  extract with the HashLen-zeros salt rule, expand with 1 ≤ L ≤ 255*32, a
  `derive` wrapper); `domain` (§3.2 `kdf` / `h` / `hs` / `sig_input`, §3.7
  `gm` / `jm` / `prf` / `prf_e2` / `h_sha3`). Every label is an element of a
  CBOR array; the only raw concatenations are the spec's own `PRF(s ‖ b)` and
  `PRF_e2(s ‖ 0xE2 ‖ h)` (documented in the module comment with the full
  function/label table).
- `dune-project` — `nmcore` and `nmcbor` are no longer `allow_empty`; the
  nmcore package declares its `nmcbor` dependency.
- Tests (24 new alcotest cases) — `test_cbor.ml`: RFC 8949 Appendix A
  examples (incl. `2^32`, `min_int + 1`), canonical map ordering and prefix
  rule, duplicate/unsorted key rejection (decode *and* encode), non-minimal
  `0x1800`/`0x190018`, indefinite lengths, trailing bytes, tags/floats/
  undefined, `±2^62` range errors, seven UTF-8 rejection forms, depth 16/17,
  the 16 MiB limit and its configurability, map helpers, and a 2 000-value
  random round-trip corpus (encode → decode → `equal` → identical re-encoding).
  `test_hash.ml`: FIPS 180-4/RFC 6234 SHA-256 and SHA-512 KATs including the
  10^6 × `'a'` messages, FIPS 202 SHA3-256/512 and SHAKE128/256 KATs, SHAKE
  prefix stability and multi-squeeze streaming, incremental-vs-one-shot
  equality at **every** split point (SHA-256, SHA-512, SHA3-256, SHA3-512),
  RFC 4231 HMAC cases 1–4/6/7 for both hashes (plus key-boundary and generic-
  construction checks), RFC 5869 HKDF cases 1–3 and the `L = 0 / 255*32 /
  255*32+1` bounds, and the `bytes_util` helpers. `test_domain.ml`: a
  hand-derived golden hex of the `kdf` info bytes (array of
  `"nm/v3/nmc/enc", 1, "mail/body", h'01020304'`) with the byte layout
  explained, a label × field-list matrix with no info collisions (and the
  `"a"/["b"]` vs `"a/b"/[]` anti-concatenation case), `h === hs`,
  `sig_input` ≠ digest, G_m/J_m label separation, `prf`/`prf_e2` byte layout,
  and the exact §3.7 sizes (prf/prf_e2 128 B, jm 32 B, h_sha3/gm as specified).
- `test/vectors/README.md` — source URL and licence for every vector group,
  and the C2SP CCTV note: `main` no longer contains SHA2/SHA3/SHAKE/HKDF/HMAC
  directories (`…/SHA3/SHA3-256.txt` is 404 as of 2026-11-15), so the extra
  vectors come from FIPS 202/RFC 6234 and every anchor was cross-checked
  against Python's OpenSSL-backed `hashlib`/`hmac`. All anchors matched; the
  single mismatch found was an error in *test input* (RFC 5869 A.2's `info` is
  80 octets, not 16), corrected from the RFC text with the implementation
  untouched.
- Gate: `in-container.sh check` green from the reused `nerdmail-work` volume
  and again from a pristine `nerdmail-work-p3` volume (Coq 8.18 + extraction
  freshness + 136 alcotest cases: 24 new, 94 P1, 18 P2). `docs/VERIFICATION.md`
  is unchanged because the trusted base did not move (no Coq work this phase).
- Deferred: AEAD (P4), X25519 (P5), Ed25519 (P6), ML-KEM/mKEM (P7); the CBOR
  encoder always builds a fresh buffer, so a streaming encoder can be added
  with `nmproto` if a call site needs it; the concrete certificate/NMC3/request
  labels remain P8/P9 work.

### P2 (verified core II)
- Added four Coq modules (Coq 8.18 stdlib only), extracted to
  `lib/nmverified_ocaml/` and wired into the same gate:
  - `NmPad.v` — §8.1 Padmé classes: a fuel `nlog2` (extracts cleanly, proved
    equal to `Nat.log2`), `padme_len`/`padme_size`, the NMC3
    `u32be(len) ‖ payload` frame (`frame_ok`, `unpadded_len`,
    `padded_frame_len`), with `padme_len_ge`, `padme_len_overhead`,
    `padme_len_low_bits_zero`, `padme_len_mono`, `padme_len_idem`, the frame
    validation/round-trip/class theorems and 14 `vm_compute` examples.
  - `NmNonce.v` — §8.2: `nchunks` (ceil), block lengths/offsets, the
    `u32be` index encoding with reconstruction and injectivity, `nonce_len`,
    `nonce_i_inj`, the unique last flag and `nonce_distinct` for one message.
  - `NmMkem.v` — §3.7.1–3.7.3/§7.1: 1186-byte public keys with the `0xFF01`
    prefix and FIPS 203 12-bit coefficient unpacking (`coeff_at_bound`),
    `group_ok_spec` (1 ≤ N ≤ 64, distinct, well formed), the access masks,
    grouping by class and the `N_MAX` split, and the composite `grouping_spec`.
  - `NmLog.v` — §16.2: entry record, `wf`, `linkable`/`append`, `wf_sorted`,
    `wf_prev_chain`, `wf_head_max`, `no_rollback` and
    `log_append_preserves_max`.
- `theories/NmExtract.v` now maps `Nat.min`/`Nat.max`/`Nat.modulo` and the
  list functions (`app`, `length`, `fst`, `snd`, `map`, `forallb`, `existsb`,
  `seq`) to the OCaml standard library, so the extracted code still compiles in
  an empty directory; `scripts/check-coq.sh` and the Makefile know the seven
  modules (`NmTime NmPerms NmCert NmPad NmNonce NmMkem NmLog`).
- `test/unit/test_verified_p2.ml` — 18 alcotest cases: the Padmé table and
  0..2000 properties against an independent transcription, the frame round
  trip, the nonce chunk partition/layout/distinctness, 12-bit coefficient
  decoding against an independent encoder, `group_ok` for N = 1..64 and its
  negative matrix, access masks, grouping/splitting up to 200 recipients, and
  the log chain/append/rebuild/rollback cases.
- `docs/VERIFICATION.md` — P2 statement inventory (§9), trusted-base additions
  (list/min/max/modulo mappings, the `nlog2` choice, the corrected
  `Nat.modulo 0` note), P2 deviations (§7b: the frame round trip is a class
  representative, `bytes_ok`, class-consistency hypotheses, opaque log hashes)
  and the P2 test map (§10).
- `NmTime.v` gained four generic `pow2` laws (`pow2_add`, `pow2_mono`,
  `pow2_gt`, `pow2_gt_succ`) used by the padding/nonce proofs; they are
  `Prop`-valued, so the extracted `NmTime.ml(i)` did not change.
- Deferred: byte-level pad/unpad and `u32be` frame reading live in `nmproto`
  (P8); the RFC 6962 log head/Merkle binding and cross-log fork detection are
  P9; converting OCaml strings to the `int list` key type is ABI glue (P10).

### P1 (verified core I)
- Coq model in `lib/nmverified/theories/` (Coq 8.18 stdlib only, built with
  `coq_makefile`):
  - `NmTime.v` — §2 constants and time algebra (`slot_at`, `win`, `expired`,
    `align_down`, `window_count`, `start_of`, `not_after_of`, `lifetime_ok`)
    with the alignment laws, `expired_iff`, the window-count formula and the
    three worked examples of §2 (proved by `vm_compute` on a reflected
    `Nat.eqb` identity).
  - `NmPerms.v` — the `Perms` record, the R6 subset order with its partial-order
    laws and per-field elimination lemmas, the R10 agent permission predicate
    (with its iff) and the R11 ingest-only predicate, plus the §5.2 presets.
  - `NmCert.v` — the `Cert` record, Root, validity, the declarative `spec_ok`
    (R1–R7, R9–R11) and the executable `check`, whose reflection is proved
    (`check_spec`, `check_sound`, `check_complete`); inheritance and grant
    containment theorems.
- Extraction (`theories/NmExtract.v`) maps `nat` to OCaml `int`, `string` to
  `string`, booleans/options/lists natively, and inlines the few `Nat`
  arithmetic constants; `make -C lib/nmverified` regenerates
  `lib/nmverified_ocaml/{NmTime,NmPerms,NmCert}.ml{,i}`, which are checked in
  and compiled by dune (the `nmverified` package is no longer `allow_empty`).
- `scripts/check-coq.sh` (wired into `in-container.sh check`): rejects
  `Admitted`/`admit`/`Axiom`/`Parameter`/`Conjecture`, builds the theories,
  checks extraction determinism (two fresh runs) and freshness of the committed
  OCaml, and compiles the three modules with `ocamlc -c` in an empty directory
  to prove they need only the OCaml standard library.
- `test/unit/test_verified.ml` — 94 alcotest cases: §2 examples and constants,
  property tests against independent transcriptions (2 000 random samples for
  the time algebra, subset and `agent_perms_ok`; 1 000 for `valid_at`), the
  R1–R11 rule matrix (positive + negative), the Root → device → agent
  inheritance chain, and grant-deadline containment.
- `docs/VERIFICATION.md` — statement inventory, trusted base (kernel, extraction
  mappings, R1/R2/grant inputs, numeral convention), regeneration steps, and the
  deviations/deferred list.
- Deferred: R8 (LC anchor freshness) needs the light-client/log layer (P2/P9);
  revocation closure and grant validity are inputs/flags here, as documented.
  R3 follows spec §6.3 exactly (parent `delegate >= 1`, child `< parent`);
  requiring `child.delegate >= 1` would contradict R10's `delegate = 0`.

### P0 (bootstrap)
- Added the derived dev image (`docker/Dockerfile`) on top of the Tarides
  `cuihtlauac/ocaml-devcontainer` image, with Coq 8.18, wabt, wasmtime v50,
  binaryen v133 and `wasm_of_ocaml-compiler` 6.5.0.
- Verified that `wasm_of_ocaml --enable wasi` in this image emits
  `foo.assets/code.wasm` that runs under wasmtime and imports only
  `fd_write`, `random_get`, `proc_exit`, `fd_seek` from `wasi_snapshot_preview1`
  (see `scripts/wasi-probe.sh`).
- Added `scripts/in-container.sh`, which mirrors `core/` into a container-local
  volume and runs the build gate from there.
- Wrote `PLAN.md` (constraints, layout, module contracts, phases, commit protocol).
- dune skeleton: `dune-project` with the five public packages`allow_empty` until the
  libraries land.


