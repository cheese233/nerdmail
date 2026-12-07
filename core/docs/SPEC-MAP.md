# Specification map

Section-by-section map from [docs/CRYPTO-CORE.md](../../docs/CRYPTO-CORE.md)
(all of §0–§20) to the code and tests in this monorepo, with explicit
"not implemented / out of scope" entries.  A section can be *specified* in a
library and still have non-library parts (UI, deployment, platform handlers)
that are out of scope here; the Status column says which.

Paths are relative to `core/`.

| § | Topic | Implementation | Tests / evidence | Status |
|---|---|---|---|---|
| 0 | Scope, parties, goals, limits | — (design text) | — | reference only |
| 0.1–0.4 | participants, goals, limits, v2 changes | README, this map | — | reference only |
| 1 | Decided decisions | constants in `lib/nmverified_ocaml/NmTime.ml`; docs | `test_verified*` | implemented where they are code |
| 2 | Constants and time algebra (`slot_at`, `win`, `expired`, `align_down`, `window_count`, `MAX_DEV`, `F(k)`, R8) | `lib/nmverified/theories/NmTime.v` → `NmTime.ml`; `lib/nmproto/lc_fresh.ml` | `test_verified`, `test_lc_fresh`, `test_cert_chain` (§2 example) | implemented (verified) |
| 3.0 | Layering, one protocol implementation, injected primitives | `lib/nmproto/crypto.ml` (`Crypto.S`, `Default`); libraries depend through it | `test_nmc3`, integration test | implemented |
| 3.1 | Registry: mKEM `0xFF01`, AEAD `0x0001/0x0002/0x0003`, Ed25519, RSA fallback | `lib/nmcore/mkem.ml`, `lib/nmcore/aead.ml`, `lib/nmcore/chacha20_poly1305.ml`, `lib/nmcore/ed25519.ml` | `test_mkem`, `test_aead`, `test_ed25519` | `0x0001`, `0x0002` (ChaCha20-Poly1305, P21) and mKEM implemented; `0x0003` reserved/rejected; RSA/ECDSA **out of scope** (client WebCrypto legacy) |
| 3.2 | Notation and domain separation (`KDF`, `SIG`, `H`, labels) | `lib/nmcore/domain.ml` (CBOR info arrays) | `test_domain` | implemented |
| 3.3 | NMCA v3 primitive ABI | `lib/nmabi/` (`types`, `handles`, `runtime`, `seal`, `full`) | `test_nmabi`, `docs/ABI.md` | implemented (legacy group returns `ERR_UNSUPPORTED`) |
| 3.4 | Worker `nmcore.wasm`, seal-only | `wasi/nmcore_worker`, `lib/nmabi/seal.ml` (seals with the v128 strict GHASH; no profile selects the table variant — `docs/AEAD.md` §4.3) | `scripts/check-seal-only.sh`, `scripts/wasi-smoke.sh` | implemented and audited |
| 3.4a | Worker SIMD capability (P13) | `lib/nmsimd` (`Int64x2`/`Int32x4`/`Int8x16`; backends: extracted `NmSimd.v` = default/proved, native OCaml `NMSIMD_BACKEND=fast`, or the `caml_nmsimd_v128_*` ABI) + `wasi/nmsimd/nmsimd.wat` | `test_nmsimd` (12 groups), `scripts/build-nmsimd-wat.sh`, `scripts/check-nmsimd-fast.sh`, `scripts/probes/09`-`11` | library only: the v128 backend cannot link (upstream), so the shipped kernels stay direct/`Int64`; the AES batch, the GHASH lane pair and both GHASH table shapes are also expressed over the API (`Aes_bs.encrypt_blocks_simd`, `Aes_gcm.gmul_nmsimd`, `Aes_gcm.ghash_table_simd`, byte-identical, tested in `test_nmsimd` groups `aes`/`ghash`/`table`) but cost 5–150x even on the fast backend, so they are not the default; SHA-256 has no 4-way expression (documented, not attempted); documented in `docs/SIMD.md` §1.3/§2/§3 and `docs/NMSIMD.md` |
| 3.5 | Client `nmweb` (WebCrypto) + `nmkem.wasm` | `wasi/nmkem` only | `wasi-smoke` cross-process mKEM | `nmkem.wasm` implemented; the WebCrypto `nmweb` implementation is **out of scope** for this repo |
| 3.6 | Consistency guarantees: KATs, differential, cross-implementation, static checks, mKEM | KATs in `test/`; static checks in `scripts/`; mKEM tests; constant-time discipline in `docs/AEAD.md` §5 | `docs/VERIFICATION.md`, `test/vectors/README.md` | KAT + static + mKEM done; **browser differential runs and dudect are not run** |
| 3.7 | mMLKEM768-X25519 | `lib/nmcore/mkem.ml` + `mlkem.ml`, `x25519.ml` | `test_mkem`, `test_mlkem`, `test/vectors/mkem_self_kat.txt`, `docs/MKEM.md` | implemented; no standard vectors exist (self-KAT); documented deviations (explicit RHO, ctx in coins, `grp_id` in wrap) |
| 4 | Release artifacts (L0): `nmcore.wasm`, `nmkem.wasm`, `nmlc.wasm`, export-table hash, reproducible Actions, release.json, SW model | `scripts/build-wasi.sh`, `dist/*` hashes | `check-seal-only.sh`, `wasi-smoke.sh` | all 3 WASM artifacts + hashes done; **GitHub Actions/Immutable Releases/Sigstore/Service-Worker pipeline out of scope** |
| 5.1 | Key hierarchy (RS→IK/ARCH/K_cert, vault keys, DKIM selectors, sub-certs) | `lib/nmcore/domain.ml`, `mkem.ml`, `ed25519.ml`; `lib/nmproto/cert_chain.ml`, `vault.ml` | `test_cert_chain`, `test_manifest_vault`, integration test | implemented (Root derivation, vault kid/wrap/unwrap, DKIM selectors); passkey PRF / escrow UI out of scope |
| 5.2 | Login ceremony (only RS moment), grouping, backlog, send, DNS tokens, manifest | integration test models the derivation + device cert + mKEM/vault + open + backup path | `test/integration/test_flow.ml` | the cryptographic/format core is implemented; **ceremony UI, passkey PRF, platform flows are out of scope** |
| 5.3–5.5 | Expiry/retire, no-device case, trade-offs | `Cert.valid_at`, `Lc_fresh`, `Log` retirement types | `test_cert`, `test_log` | rules implemented; client key deletion is out of scope |
| 6.1 | Certificate structure, roles, permissions | `lib/nmproto/cert.ml`, `perm.ml` | `test_cert`, `docs/CERTS.md` | implemented |
| 6.2 | Window derivation (`KDF` ladder, RFC 6962) | `lib/nmproto/cert_chain.ml`, `merkle.ml` | `test_cert_chain`, `test_merkle` | implemented |
| 6.3 | R1–R11 validation rules | `lib/nmproto/cert.ml` over `NmCert.check`; R1/R2/R8 wiring | `test_cert` (R1–R11 matrix) | implemented (R8's LC proof and R2's verifier are caller-supplied) |
| 6.4 | Certificate purposes | `Cert.can_*` | `test_cert` | implemented |
| 6.5 | Revocation | log entry types + `valid_at`; revocation set is caller state | `test_log`, `test_cert` | rule surface implemented; revocation store is out of scope |
| 7.1 | Inbound `email()` handler: slot, 2-of-3 anchor, groups, objects, ingest log | grouping/encap/wrap and NMC3 implemented; integration test models it | `test/integration/test_flow.ml`, `test_mkem`, `test_nmc3` | cryptographic/format core implemented; the **Cloudflare `email()` handler itself is out of scope** |
| 7.2–7.3 | Vaultisation, vault key creation | — | — | **not implemented** (client/platform flow) |
| 8.1 | NMC3 wire format | `lib/nmproto/nmc3.ml` | `test_nmc3`, `docs/NMC3.md` | implemented |
| 8.2 | NMC3 derivations (PRK, K_enc, K_commit, nonce, wraps) | `nmc3.ml`, `padme.ml`, extracted `NmNonce` | `test_nmc3`, `test_padme` | implemented |
| 8.3 | Open order and error taxonomy | `Nmc3.open_` | `test_nmc3` tamper matrix | implemented |
| 8.4 | Properties | design + tests | `test_nmc3` commit/recipient tests | implemented |
| 9.1 | Ingest certificate | `Cert.make_ingest`/R11 | `test_cert`, integration test | implemented |
| 9.2 | Evidence record | `lib/nmproto/evidence.ml` | `test_evidence`, integration test | record implemented; **DoH collection and DNSSEC chain building are out of scope** |
| 9.3 | Time: anchors, checkpoints, countersign | `lib/nmproto/checkpoint.ml`, `log.ml`, `lc_fresh.ml` | `test_checkpoint`, `test_log`, integration test | checkpoint/leaf/chain implemented; **BLS/SSZ anchor proofs are out of scope** |
| 10.1 | Client receive verification | pieces: `Evidence.raw_matches`, `Nmc3.open_`, `Cert`, `Checkpoint` | integration test | local composition implemented in the test; **DNS/DKIM/DMARC verifiers are out of scope** |
| 10.2 | Time checks (`T_lo`, `T_hi`, δ, Δ_LATE) | `Lc_fresh`, `Verify_grade`, `Nmlc.Light_client` | `test_lc_fresh`, `test_manifest_vault`, `test_nmlc` | implemented (arithmetic + LC block-root proof) |
| 10.3 | Result grading | `lib/nmproto/verify_grade.ml` | `test_manifest_vault` | implemented (5-level §10.3 evaluator) |
| 11 | Local search (index objects, shards, buckets) | — | — | **out of scope** |
| 12 | Sending and local DKIM (Ed25519 + RSA-2048, selector lifecycle, hold) | — | — | **out of scope** (RSA is deferred; DKIM/DNS not implemented) |
| 13.1 | Grant | `lib/nmproto/grant.ml`, `cert.ml` (R10) | `test_grant`, `test_cert` | implemented |
| 13.2–13.3 | Refresh protocol, material assignment | grant/cert/mKEM primitives available | `test_mkem`, `test_cert` | **relay protocol and rate/approval policy are out of scope** |
| 14.1 | Object API resources (replaces JMAP) | — | — | **out of scope** (no HTTP layer in this repo) |
| 14.2 | Request authentication | `lib/nmproto/request.ml` | `test_request` | implemented (replay store is caller-owned) |
| 14.3 | Encrypted mailbox state | — | — | **out of scope** (client state/CRDT) |
| 15.1 | Worker beacon anchor fetch | — | — | **out of scope** (platform HTTP) |
| 15.2 | Light client (BLS12-381, SSZ, gindex, `nmlc.wasm`) | `lib/nmverified/theories/NmLc.v` → `NmLc.ml`; `lib/nmlc/` (`bls12_381*`, `ssz`, `light_client`); `wasi/nmlc` | `test_nmlc`, `scripts/wasi-smoke.sh`, `docs/LIGHT-CLIENT.md` | implemented (verified rules + BLS12-381 + SSZ + multi-fork Deneb/Electra + `dist/nmlc.wasm`) |
| 16.1 | Manifest baseline | `lib/nmproto/manifest.ml` | `test_manifest_vault` | implemented (full §16.1 CBOR, IK sign/verify, anti-rollback, historical RHO) |
| 16.2 | Append-only signed log | `lib/nmproto/log.ml` over extracted `NmLog` | `test_log`, integration test | implemented incl. rollback detection |
| 17 | Memory hygiene | `lib/nmabi/handles.ml` (wipe on drop), nmcore transient wipes; `docs/ABI.md` §7 | `test_nmabi` drop; `docs/ABI.md` | best-effort implemented and documented; client-only parts out of scope |
| 18 | Security properties | ensured by the modules above; the table itself is a design claim | integration test, audit, `docs/*` | implemented to the extent the out-of-scope entries allow |
| 19 | Open items | see below | — | partially |
| 20 | Tunable parameters (Q1–Q14) | `NmTime` constants, `Mkem.n_max`, `Aead` registry | `test_verified`, `test_mkem`, `test_aead` | implemented where parameterised in code; the choices are documented in the linked docs |

---

## §19 open items, tracked

| item | status |
|---|---|
| CDDL for all wire objects | **not done** (the frozen CBOR is documented in `docs/*` instead) |
| Full NMCA error semantics / TypeScript declarations / export-table spec | **done**: `docs/ABI.md`, `docs/WASI.md` §3–§4 |
| Independent proof of the combiner's second layer | **not done** |
| mKEM Arora-Ge/BKW margin at N = 64 | **not done** |
| Lattice kernel vs official FIPS 203 KATs | **done** (`test_mlkem`, pq-cryptography vectors) |
| mKEM failure-rate calculation | done by the specification's reference; not re-run here |
| Test vectors: mKEM, NMC3, sub-certs, grant, checkpoint | **done** (self-KAT/goldens, `test/vectors/README.md`) |
| `nmkem.wasm` dedicated-worker handle protocol | **not done** (the command form re-imports seeds per call) |
| WebCrypto compatibility matrix | **out of scope** |
| DNSSEC chain serialization / trust anchors | **out of scope** |
| DKIM/DMARC test corpus | **out of scope** |
| Mailbox-state merge semantics | **out of scope** |
| DNS provider token capability research | **out of scope** |
| Workers CPU budget measurement | **done**: `docs/BUDGET.md` (measured wasm + native AEAD, the per-profile seal rates, MKEM.md mKEM timings, Paid/Free verdict and the 25 MiB cap); building blocks in `docs/AEAD.md` §6 and `docs/MKEM.md` §8 |
| Constant-time testing (dudect, Liftoff/TurboFan) | **not done** |
| Per-fork gindex table / block-root proof format | **out of scope** |
| Padmé size mapping / opaque object naming | Padmé frame **done** (`Padme`); listing size mapping out of scope |
| Tokenizer (NFKC, CJK bigrams) and bucket count | **out of scope** |
| DoS/rate limits | **not done** |
| Follow mKEM standardization | open by definition |

## §21 Explicit deferrals

* **JMAP replacement (§14.1)**, **Worker `email()` handler (§7)**, **DNSSEC
  validation (§10.1)**, **DKIM/DMARC (§12, §10.1)**, **ECDSA/RSA legacy
  primitives (§3.1, §3.3, client WebCrypto only)**, **dudect (§3.6)** — all are
  unimplemented or explicitly out of scope, and none is claimed anywhere.
* No Python or other-language crypto is used or referenced: the tree is
  self-contained OCaml plus public vectors, as `PLAN.md` requires.