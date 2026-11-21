# NerdMail Crypto Core — Monorepo Plan

This directory (`core/`) is the **from-scratch OCaml implementation** of the NerdMail
Crypto Core v3 framework specified in [`../docs/CRYPTO-CORE.md`](../docs/CRYPTO-CORE.md).

> **Provenance rule.** The specification is the only input. The existing Python
> reference code under `../algos/` and the review notes under `../docs/reviews/` are
> **out of scope**: do not read, copy, translate, or diff against them. The OCaml
> implementation, the Coq model and every test vector must be derived from the
> specification and from public standards (FIPS, RFC, NIST/ACVP, C2SP).

---

## 1. Hard constraints

1. **OCaml only.** The implementation language is OCaml (>= 5.2, toolchain pins OCaml
   5.4). No bindings, ports, subprocesses, or `ctypes` wrappers to code written in
   another language. No `openssl`, no `libsodium`, no Rust/C crypto crates, no
   `zarith`/GMP, no C stubs anywhere in the shipped libraries.
2. **No FFI crypto.** All primitives used by the protocol live in `lib/nmcore` and
   are written in pure OCaml. This is forced twice: (a) `wasm_of_ocaml` cannot link
   C stubs, and (b) the spec requires a self-contained, auditable `nmcore.wasm`
   (§3.4: no host dependencies, imports limited to entropy/abort).
   Popular **pure-OCaml** libraries are used where they fit (`alcotest`, `cmdliner`,
   `fmt`, `logs`, `dune`, Coq); a Bigarray-based library such as `cstruct` is
   avoided so the same code runs on the WASI target.
3. **Verified core.** Every *algorithmic rule* that can be stated mathematically —
   slot/window/expiry algebra (§2), permission lattice and certificate rules (§6.3),
   Padmé padding (§8), NMC3 nonce schedule (§8.2), mKEM group formation and size
   bounds (§3.7, §7.1), append-only log invariants (§16.2) — is defined in Coq,
   proved, and **extracted** to OCaml. The extracted module is the implementation;
   hand-written OCaml may only wrap it.
4. **WASI target.** The ABI layer builds to `wasm32-wasi` with `wasm_of_ocaml`
   (`--enable wasi`, from the WASI backend branch) and is executed under `wasmtime`
   in CI. Worker-facing artifacts are **seal-only** (§3.4): no `aead_open`, no
   `mkem_decap`, no `kem_generate`, no `ed_from_seed`, no RSA/ECDSA. The export
   table is audited statically with `wasm-objdump`.
5. **Monorepo.** One dune project with independently versioned libraries:
   `nmverified` (extracted Coq), `nmsimd` (128-bit SIMD primitives: OxCaml-shaped API
   over a proved scalar backend, a native-word `fast` backend, and a v128 ABI), `nmcore` (primitives), `nmproto` (wire
   formats and protocol rules), `nmabi` (the NMCA v3 surface), plus WASI executables and
   tests.

---

## 2. Toolchain

The development environment is the Tarides OCaml devcontainer, run through `wslc`
(WSL Containers, no Docker Desktop). The image is built from
[`docker/Dockerfile`](docker/Dockerfile) on top of `cuihtlauac/ocaml-devcontainer`.

Host-side commands (PowerShell, from the repository root
`C:\Users\meow\Desktop\nerdmail`):

```powershell
# one-time (re)build of the derived image
wslc build -t nerdmail/core-dev:latest -f core/docker/Dockerfile core/docker

# build + Coq + tests + seal-only audit (the gate for every phase)
wslc run --rm `
  -v C:\Users\meow\Desktop\nerdmail\core:/src `
  -v nerdmail-work:/work `
  nerdmail/core-dev:latest bash /src/scripts/in-container.sh check

# individual targets
wslc run --rm -v C:\Users\meow\Desktop\nerdmail\core:/src -v nerdmail-work:/work `
  nerdmail/core-dev:latest bash /src/scripts/in-container.sh build
# ... test | coq | wasi | sync | shell
```

`in-container.sh` copies `core/` into the container-local volume `/work` and builds
there (never in the Windows bind mount), then evaluates `opam env`. Tool versions in
the image: OCaml 5.4.0, dune 3.22, Coq 8.18, wabt, wasmtime v50, and
`wasm_of_ocaml-compiler`.

---

## 3. Repository layout

```
core/
├── docker/Dockerfile              reproducible dev image (Tarides base + Coq + wasmtime)
├── scripts/
│   ├── in-container.sh            build driver (sync → build → test → audit)
│   ├── check-seal-only.sh         wasm export/import audit for nmcore.wasm
│   └── wasi-smoke.sh              run the WASI binaries under wasmtime
├── lib/
│   ├── nmverified/                Coq model: theories/ + extraction
│   ├── nmverified_ocaml/          extracted OCaml (generated; checked in)
 │   ├── nmsimd/                    128-bit SIMD primitives (OxCaml-shaped API; proved
 │   │                              scalar backend + native `fast` backend + v128 symbol ABI; docs/NMSIMD.md)
│   ├── nmbuf/                      bigstringaf-style buffers: Bytes-backed natively, a
│   │                              linear-memory arena in the v128 build (docs/NMBUF.md)
│   ├── nmcore/                    pure-OCaml primitives (SHA-2/3, HKDF, AES-GCM,
│   │                              X25519, Ed25519, ML-KEM-768, mKEM)
│   ├── nmcbor/                    deterministic CBOR (RFC 8949 §4.2.1)
│   ├── nmproto/                   CBOR, NMC3, sub-certificates, grants, Merkle,
│   │                              evidence records, request auth, logs
│   └── nmabi/                     NMCA v3 ABI, profiles, handle table, op gating
├── wasi/
│   ├── nmcore_worker/             seal-only WASI command (nmcore.wasm)
│   ├── nmkem/                     client-side KEM module (nmkem.wasm)
│   └── cloudflare/                Worker glue + wrangler config
├── test/
│   ├── vectors/                   vendored public KATs (with source + license notes)
│   ├── unit/                      alcotest suites per library
│   └── diff/                      cross-profile differential tests
├── docs/
│   ├── ARCHITECTURE.md            module map + dataflow
│   ├── SPEC-MAP.md                § of CRYPTO-CORE.md → module / test
│   ├── VERIFICATION.md            Coq statements, proof inventory, extraction map
│   ├── NMBUF.md                    the linear-memory buffer, the arena allocator,
│   │                              the measured staging cost and the crossover
│   └── WASI.md                    wasm_of_ocaml→WASI, imports/exports, Workers
├── PLAN.md                        this file
├── PROGRESS.md                    phase checkboxes (updated by every phase)
└── dune-project
```

Package split (dune public libraries): `nmverified`, `nmsimd`, `nmbuf`, `nmcbor`, `nmcore`,
`nmproto`, `nmabi`.
Tests are private libraries/executables. Nothing depends on `Unix` inside the
libraries; `Unix` is allowed only in test drivers (`test/`) and the dev CLI.

---

## 4. Module contracts

### 4.1 `nmverified` (Coq → OCaml)

The extracted module exposes pure functions over `int`, `bool`, `string` and lists:

```ocaml
(* time algebra, §2 *)
val slot_at : int -> int                  (* floor((unix - GENESIS_TIME) / 12) *)
val win : int -> int -> int               (* s >> k *)
val expired : int -> int -> bool          (* not_after <= s *)
val align_down : int -> int -> int
val window_count : int -> int -> int -> int
val check_device_lifetime : int -> int -> int -> bool   (* k, start, not_after *)

(* permissions, §5.2/§6.3 *)
val perms_subset : perms -> perms -> bool
val agent_perms_ok : perms -> bool

(* certificates, §6.3 *)
val valid_at : cert -> int -> bool
val check_rules : parent option -> cert -> int -> rule_error list

(* padding, §8.1 *)
val pad : bytes -> bytes
val unpad : bytes -> bytes option
val pad_len : int -> int

(* nonce schedule, §8.2 *)
val nchunks : int -> int -> int
val nonce : bytes -> int -> int -> bool -> bytes   (* prefix, i, last *)

(* mKEM grouping, §3.7/§7.1 *)
val mkem_group_ok : string list -> bool    (* 1 ≤ N ≤ 64, NoDup, 1186 B, 0xFF01 *)
val group_by_access : ('a * int) list -> ('a * 'a list) list

(* log, §16.2 *)
val log_well_formed : log_entry list -> bool
val append_entry : log_entry list -> log_entry -> log_entry list option
```

Proof obligations (see `docs/VERIFICATION.md`): alignment and monotonicity lemmas,
`expired_iff`, window-count formula, child-validity-implies-parent-window theorem,
agent/ingest/device lifetime bounds, permission subset partial order, Padmé
round-trip and length bounds, nonce injectivity and unique `last`, mKEM size/distinctness
precondition and group-partition totality, append-only log monotonicity.

### 4.2 `nmcore` (primitives, pure OCaml)

* `sha256`, `sha512`, `sha3_256`, `sha3_512`, `shake256`, Keccak-f[1600]
* `hmac` (SHA-256/512), `hkdf` (RFC 5869: extract + expand, `L <= 255*32`)
* `aes256` (table-free S-box, branch-free), `aes_gcm` (GHASH without secret-dependent
  tables; 96-bit nonce, 128-bit tag), optional `chacha20_poly1305`
* `field25519` + `x25519` (constant-time Montgomery ladder, RFC 7748)
* `ed25519` (RFC 8032 sign/verify, strict verification per §3.3 incl. `S < L`,
  canonical `A`/`R`, small-order rejection)
* `mlkem768` (FIPS 203: K-PKE, NTT, CBD, compress/decompress, FO transform)
* `mkem` (§3.7 `mMLKEM768-X25519`: shared `c1`, per-recipient `c2_i`, `Comb`,
  implicit rejection, `kid`, `rho_id`); test hooks for fixed `m`/`esk` live in
  `Mkem.Internal`, never in the ABI.

`Nmcore.Domain` implements §3.2 exactly (CBOR info arrays, `KDF`, `SIG`, `H`,
`G_m`, `J_m`, `PRF`, `PRF_e2`, `H_sha3`). No ad-hoc string concatenation: the
decision sits on `nmcbor`, and every label is a CBOR array element.

### 4.3 `nmcbor` and `nmproto`

`nmcbor`: deterministic encoding (RFC 8949 §4.2.1) — shortest-form integers, definite
lengths only, canonical map ordering, UTF-8 text, no duplicate keys on decode, depth
and size limits. This is the only CBOR implementation in the tree; `nmcore` uses it
for §3.2/§3.7 domain separation and `nmproto` for every wire object.

`nmproto`:

* deterministic CBOR (RFC 8949 §4.2.1): encoder + strict decoder, canonical map
  ordering, no indefinite lengths, no duplicate keys, depth/size limits.
* NMC3 (§8): header/trailer schema, `commit`, AAD, chunked payload, recipient
  entries (`mkem` t=2, `sym` t=1), `open` ordering and error taxonomy.
* sub-certificates (§6): derivation chain, window keys, Merkle tree (RFC 6962
  `MTH` + inclusion/consistency proofs), certificate/grant hashing and rules wiring
  to `nmverified`.
* evidence (§9): record builder/parser, DNS-chain shape, checkpoint leaf/cp hash.
* request auth (§14.2), vault wrap (`sym`), log entries (§16.2).
* `nmproto` never calls `crypto.subtle` or a WASM export: all primitives come from
  an injected `Nmcore_abi.S` module.

### 4.4 `nmabi`

* the `NmCrypto` interface of §3.3 (synchronous core + `Result` error type),
* profiles `seal` / `full` / `legacy`, `ops` gating table, `KeyH` handle table with
  kind/usage binding, zeroization discipline,
* the exported operation surface is enumerated in one place so the WASI export
  audit can compare it against `seal.profile`.

---

## 5. Testing policy

* **KAT first.** Every primitive lands with official vectors: RFC 6234 (SHA-2),
  FIPS 202 (SHA-3/SHAKE), RFC 4231 (HMAC), RFC 5869 (HKDF), NIST GCM
  (`gcmEncryptExtIV256`), RFC 7748 (X25519), RFC 8032 (Ed25519), FIPS 203 / C2SP
  CCTV (ML-KEM-768). Vectors are vendored under `test/vectors/` with source URL and
  license.
* **Negative vectors** matter as much as positives: Wycheproof-style Ed25519 edge
  cases, GCM tag tampering, X25519 all-zero output, ML-KEM malformed keys, mKEM
  `epk`/`c1`/`c2` tampering and recipient reordering (§3.7.6).
* **Differential**: seal (Worker) profile vs full profile on the same inputs; mKEM
  `c1`/`c2` lattice ops cross-checked against the ML-KEM K-PKE path in-process.
* **Property tests** for the verified core: the extracted function and a direct
  OCaml transcription agree on random inputs (guards extraction mistakes).
* `scripts/check-seal-only.sh` fails the build if `nmcore.wasm` exports any
  decryption-capable symbol or imports anything outside the allow-list.
* No test may shell out to another language's crypto; oracles are the public
  vectors themselves.

---

## 6. Phases

Every phase is executed as its own Ralph round, ends with `scripts/in-container.sh
check` green, updates `PROGRESS.md`, and is committed.

| # | Phase | Deliverable | Acceptance |
|---|-------|-------------|------------|
| P0 | Bootstrap | `docker/`, `scripts/`, dune skeleton, this plan, `PROGRESS.md` | image builds; `in-container.sh sync` works |
| P1 | Verified core I | Coq: time algebra (§2), permission lattice, certificate rules (§6.3); extraction infra; property tests | `coq` target green; extracted lib builds; checker-reflection proofs |
| P2 | Verified core II | Coq: Padmé (§8), NMC3 nonce schedule (§8.2), mKEM group formation (§3.7/§7.1), log invariants (§16.2) | same gate, extended tests |
| P3 | CBOR, hash & KDF | `nmcbor`; `sha256`, `sha512`, `sha3`, `shake`, `hmac`, `hkdf`; §3.2 domain separation | RFC/FIPS/RFC 8949 KATs pass |
| P4 | X25519 | `field25519`, ladder, clamping, all-zero rejection | RFC 7748 §5.2/§6.1 vectors pass |
| P5 | Ed25519 | RFC 8032 sign/verify, strict checks, seed import helper | RFC 8032 vectors pass; negative small-order/non-canonical cases rejected |
| P6 | AEAD | table-free `aes256`, `aes_gcm`, optional ChaCha20-Poly1305 | NIST GCM + RFC 8439 KATs pass; tamper tests fail closed |
| P7 | ML-KEM + mKEM | FIPS 203 ML-KEM-768, then §3.7 mKEM with `Comb`, KAT hooks, negative cases | FIPS 203/C2SP vectors pass; N=1 component cross-check; tamper/reorder tests |
| P8 | NMC3 | NMC3 seal/open on top of `nmcbor` + `nmcore`, chunking, recipients, commit/AAD | round-trip; tampering detected; two suites |
| P9 | Sub-certificates | `perm` (§6.1/R6), RFC 6962 `merkle`, `cert` (§6.1/§6.3/§6.4) on the extracted rules, `cert_chain` (§6.2) and `grant` (§13.1); `docs/CERTS.md` | R1–R11 matrix incl. negatives; frozen CBOR goldens; Merkle tests sizes 1..33; tip-vs-full chain equality; gate |
| P10 | Evidence, request auth, log | ingest evidence records (§9), request authentication (§14.2), append-only log entries (§16.2), plus the R8 light-client integration that turns `anchor_fresh` into a real proof | gate; negative evidence/auth/log tests; docs |
| P11 | ABI + WASI | `nmabi`, `nmcore_worker`, seal-only export audit, WASI build, wasmtime smoke, Cloudflare shim, remaining docs | `wasi` target green; audit passes; docs complete |
| P12 | Bitsliced AES + fast GHASH + CPU budget | table-free bitsliced AES-256 (16-block batch), four-block aggregated `Strict` GHASH (made the default), `Table` GHASH as the opt-in, `bench` command and `docs/BUDGET.md` measurements | gate; FIPS/SP 800-38A/Wycheproof unchanged; no regression in the shipped paths |
| P13 | `nmsimd` | provable 128-bit SIMD primitives (`NmSimd.v` -> `Nmsimd_ref`), OxCaml-shaped API (`Int64x2`/`Int32x4`/`Int8x16`), scalar + fast backends, hand-written `wasi/nmsimd/nmsimd.wat` v128 ABI and the honest link blocker, AES/GHASH kernels expressed once over the API | gate (Coq no-`Admitted`, extraction determinism/freshness); selftest byte-identical to direct code and to the model; abstraction cost measured, direct paths kept if > 10 %; docs/NMSIMD.md |
| P14 | v128 in the artifact | the `(ref eq)` ABI that was the actual P13 blocker, `wasi/nmsimd/nmsimd.wat` rewritten and generated from the OCaml gate list, AES-256 key schedule + 16-block bitsliced AES + strict GHASH + two bulk entry points (`caml_nmsimd_ctr_xor`, `caml_nmsimd_ghash`) in v128; `Nmsimd.V128` real; both artifacts built with `NMSIMD_BACKEND=v128` and the AEAD hot path dispatching on `Nmsimd.bulk_available` | gate twice (standard + pristine); link+run smoke (`build-nmsimd-wat.sh`), v128 selftest (`check-nmsimd-v128.sh`); every existing vector through the bulk path in the artifact; measured: CTR 10.8 -> 70.6 MiB/s, strict GHASH 3.1 -> 32.9, seal 1.6 -> 22.0; Worker `profile seal` 1.89x (table-GHASH cap, documented); deterministic artifacts; seal-only audit; docs |
| P15 | hand-written SIMD glue, logic back in OCaml | `wasi/nmsimd/nmsimd.wat` rewritten **by hand** in the canonical Käsper–Schwabe layout (8 blocks, 8 v128 slice registers; SubBytes = the 115-gate network once, ShiftRows = one shuffle per slice, MixColumns = the xor/xtime network, 14 rounds = a loop), `gen_nmsimd.py` deleted (no Python in the build), the AES-256 key schedule and the bitslicing of its 15 round keys back in OCaml (`Aes_bs.v128_round_keys`, a 1920-byte blob), one bulk CTR call per seal/open including the tail, and the full AEAD/Wycheproof/NMC3 vector set run inside the wasm artifact | `in-container.sh check` runs `check-nmsimd-v128.sh` + `wasi-smoke.sh` by default; `build-nmsimd-wat.sh` green with no Python; same-host A/B: CTR +29 %, seal +5.6 %, `profile seal` +10 %, GHASH flat, no column > 5 % down; artifacts deterministic; seal-only audit; gate twice (standard + pristine) |
| P16 | `nmbuf`: a linear-memory buffer type, and kernels that take off/len | `lib/nmbuf` (package `nmbuf`): a bigstringaf-style handle on a byte range, `Bytes`-backed natively and an arena in linear memory in the v128 build, one first-fit/coalescing allocator with magic+generation headers; `wasi/nmsimd/nmsimd.wat` gains the `caml_nmbuf_*` glue and arena variants of both bulk kernels (`ctr_xor_buf`, `ghash_buf`) that read/write with `v128.load`/`v128.store` including the 8-block slice transposes; `Aes_gcm` selects the arena above a measured threshold, one payload blit each way per seal/open; `docs/NMBUF.md` | `test/unit/test_nmbuf.ml` (native allocator semantics, 10 000-op churn ending at zero live bytes), the whole AEAD/Wycheproof/tamper/payload/NMC3 set through the arena kernels under wasmtime, byte-identical arena vs `$bytes` vs direct, `Nmbuf` stats clean; `build-nmsimd-wat.sh` requires the new exports; seal-only audit; gate twice; honest measured A/B (arena ships as the default only if it wins, otherwise opt-in) |
| P18 | C SIMD kernel, WAT as ABI glue | rewrite the AES-256-CTR and GHASH kernels in `wasi/nmsimd/kernel.c` (clang -> wasm32 `-msimd128 -nostdlib --import-memory`), merge them with a `nmsimd.wat` that keeps only the GC-array/arena plumbing, the i31 conversions and the one-instruction primitives; four-block aggregated GHASH as an opt-in second implementation; `Aes_gcm`'s arena threshold revisited; `docs/KERNEL.md` | the WAT contains no AES/GHASH/transposition (grep gate), the kernel module has one imported memory, no GC types and real v128, the build is deterministic (two SHA-256s), the whole AEAD/Wycheproof/tamper/payload/NMC3 set passes through the C path, three-way byte identity against the OCaml direct path and the extracted model, `nm_ghash_agg4` byte-identical to strict, seal-only audit PASS, honest same-host C-vs-WAT numbers (including any column that got worse), gate twice |
| P19 | generate (part of) the C SIMD kernel from Coq, with a soundness proof | `lib/nmverified/theories/NmGen.v` (v128 bit model, shallow reg IR with `Repeat`, generic `trace`/`trace_sound`, `ghash_prog_correct` against the independent polynomial `ghash_spec`); `tools/gen_kernel` + `scripts/gen-kernel.sh` print the proven GHASH multiply to committed `wasi/nmsimd/kernel_gen.h`, which `kernel.c` includes; `docs/KERNELGEN.md` | `check-coq.sh` green with `NmGen.v` (no axioms); regeneration is stable (`build-nmsimd-kernel.sh` regenerates and diffs); generated and hand-written GHASH both pass the full GHASH vector set byte-identically; if generated is slower it is not the default; measure before/after; `git status` clean; gate twice (standard + pristine) |
| P20 | generate the whole C SIMD kernel from Coq; delete hand-written bodies | (in progress, round 5/5) AES S-box generated+proved (`lib/nmverified/theories/NmSbox.v`, `sbox_prog_correct` against the algebraic S-box), emitted as `nm_gen_sbox()` and shipped; hand-written network deleted. v128 byte reversal `reverse16` generated+proved (`lib/nmverified/theories/NmRev.v`, `reverse16_prog_correct` against the index spec `v_byte_reverse`), emitted as `nm_gen_reverse16()`, hand-written shuffle deleted. GHASH field
           multiply (`NmGen.ghash_prog`, `ghash_prog_correct`) is now the **shipped
           default**: the `-DNM_GEN_GHASH` switch and hand-written loop are deleted
           (measured slower, reported in `KERNELGEN.md` §8). The 8x8 bit transpose
           is generated+proved too: per-lane `Oshl64`/`Oshr64` IR ops,
           `NmGen.transpose8_prog`, `NmTp8.swar64_eq` and
           `transpose8_prog_correct : run_prog transpose8_prog (init1 v) = v_tp8x2 v`,
           emitted as `nm_gen_transpose8()`, hand-written SWAR body deleted
           (throughput unchanged). Pending: IR `If`/bounded-`While`, the
           `byte_transpose`/`slices_to_blocks` shuffle network, `aes_batch`,
           counter/CTR and GHASH `gmul4`/state machine | `check-coq.sh` green; full v128 vector set on the generated-only build; regeneration stable; docs; gate twice (standard + pristine) |

---

## 7. Commit protocol

Every phase commit is authored by the running model with the bot identity and
credits the repository's default identity:

```powershell
$BOT_NAME = "DeepSeek V4.1 Flash"; $BOT_EMAIL = "bot+git@c23.me"
$DN = git config --get user.name; $DE = git config --get user.email
git -c user.name="$BOT_NAME" -c user.email="$BOT_EMAIL" commit `
  -m "<phase>: <subject>" -m "<body: what/why/tests>" `
  -m "Co-Authored-By: $DN <$DE>"
```

One commit per phase, message prefix `core: P<N> — ...`. Do not amend or rewrite
earlier phases. Do not commit generated build output (`_build`, `.dune-cache`), the
dev-container image, or anything under `../algos`.

---

## 8. `PROGRESS.md` convention

`PROGRESS.md` is the durable memory across Ralph rounds. Each round:

1. read `PLAN.md` and `PROGRESS.md`;
2. pick the lowest-numbered phase whose status is not `done`;
3. implement it, run the gate, commit with subject `core: P<N> — ...`, mark the
   phase `done` in `PROGRESS.md` with a one-paragraph note (what changed, what is
   deferred). The commit hash is located with `git log --grep`; do **not** put the
   hash of the commit being created inside that same commit;
4. report completion of the *objective* only when all phases are `done`.