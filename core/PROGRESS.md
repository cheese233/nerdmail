# Progress

Durable memory across Ralph rounds. One line per phase, updated by the round that
finishes it. `done` requires the phase's gate green **and** a committed change whose
subject starts with `core: P<N> —` (find it with `git log --oneline --grep="core: P<N>"`).

| Phase | Status | Notes |
|-------|--------|-------|
| P0 — bootstrap | done | dev image, build driver, plan |
| P1 — verified core I (time, perms, cert) | done | Coq model + extraction + 94 tests; gate `check-coq.sh` wired into `in-container.sh check` |
| P2 — verified core II (pad, nonce, mKEM groups, log) | done | Coq `NmPad`/`NmNonce`/`NmMkem`/`NmLog` + extraction + 18 new tests; `nmverified` is now 7 modules |
| P3 — CBOR, hash & KDF | pending | |
| P4 — AEAD | pending | |
| P5 — X25519 | pending | |
| P6 — Ed25519 | pending | |
| P7 — ML-KEM-768 + mKEM | pending | |
| P8 — NMC3 | pending | |
| P9 — certificates & log | pending | |
| P10 — ABI + WASI | pending | |

## Round log

Append a short paragraph per round: what was attempted, what landed, what was
deferred to a later phase. Newest first.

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
