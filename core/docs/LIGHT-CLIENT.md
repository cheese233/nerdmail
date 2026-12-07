# Ethereum Beacon Chain Light Client (`lib/nmlc`, `dist/nmlc.wasm`)

Implements [docs/CRYPTO-CORE.md](../../docs/CRYPTO-CORE.md) §15.2, §3.0, and §4:
the client-side Ethereum consensus light client that provides the sole trusted
time source and canonical block-root proofs for certificate R8 anchors (§6.3),
ingest evidence anchors (§9.2, §10.2), and checkpoints (§9.3).

## Architecture

1. **Coq-verified rule layer (`lib/nmverified/theories/NmLc.v` → `NmLc.ml`)**:
   - Fork enum (`Altair`, `Bellatrix`, `Capella`, `Deneb`, `Electra`) and
     per-fork generalized index tables, each proved equal to `2^depth + index`:
     - Pre-Electra (`Altair`–`Deneb`): `FINALIZED_ROOT = 105`,
       `CURRENT_SYNC_COMMITTEE = 54`, `NEXT_SYNC_COMMITTEE = 55`,
       `BLOCK_ROOTS = 37`, `HISTORICAL_SUMMARIES = 59` (Capella/Deneb).
     - `Electra`: `FINALIZED_ROOT = 169`, `CURRENT_SYNC_COMMITTEE = 86`,
       `NEXT_SYNC_COMMITTEE = 87`, `BLOCK_ROOTS = 69`,
       `HISTORICAL_SUMMARIES = 91`.
   - Sync committee supermajority: proved `has_supermajority n = true <-> 3 * n >= 2 * 512` (`n >= 342`).
   - Weak subjectivity window (`WEAK_SUBJECTIVITY_SLOTS = 100800` ≈ 14 days),
     clock-drift threshold (`CLOCK_DRIFT_WARN_SLOTS = 4`, proved symmetric),
     update slot ordering (`finalized <= attested < signature_slot`), and
     `block_roots` window uniqueness (`block_roots_window_unique`).

2. **Pure-OCaml BLS12-381 (`lib/nmlc/bls12_381_fp.ml`, `bls12_381_ext.ml`, `bls12_381.ml`)**:
   - `Fp` (381-bit prime) in 14 × 28-bit `int64` limbs (Montgomery CIOS; max
     intermediate `< 2^57`, zero overflow on both native 64-bit and wasm32).
   - Extension tower `Fp2 = Fp[u]/(u^2+1)`, `Fp6 = Fp2[v]/(v^3-(1+u))`,
     `Fp12 = Fp6[w]/(w^2-v)` with Frobenius maps.
   - `G1` (`y^2 = x^3 + 4`) and `G2` (`y^2 = x^3 + 4(1+u)`) in Jacobian
     coordinates, ZCash/IETF compressed serialization (48 B / 96 B), and
     prime-order subgroup validation (`[r]P = O`).
   - RFC 9380 `hash_to_g2` (`BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`):
     `expand_message_xmd` (SHA-256), Simplified SWU on `E2'`, exact Vélu
     3-isogeny `E2' -> E2`, and exact `h_eff` cofactor clearing.
   - Optimal Ate pairing with sparse Miller loop (`|x| = 0xd201000000010000`)
     and final exponentiation; `verify` and Ethereum `fast_aggregate_verify`.

3. **SSZ & Light Client State Machine (`lib/nmlc/ssz.ml`, `light_client.ml`)**:
   - SSZ `merkleize`, `mix_in_length`, `is_valid_merkle_branch`,
     `hash_tree_root_header`, `hash_tree_root_sync_committee`,
     `compute_domain`, `compute_signing_root`.
   - `initialize_store`, `process_update`, `verify_block_root_proof` (both
     `Recent_block_roots` for the last 8,192 slots and `Historical_summary`
     for Capella+/Electra), and `r8_canonical_predicate` bridging directly into
     `Nmproto.Lc_fresh.cert_predicate`.

4. **WASI Artifact (`wasi/nmlc/nmlc.ml` → `dist/nmlc.wasm`, 144,563 B)**:
   - Public-data-only WASI preview1 command (`version`, `selftest`, `invoke`).
   - Exposed CBOR ops: `bls_verify`, `bls_fast_aggregate_verify`,
     `bls_sk_to_pk`, `bls_sign`, `bls_hash_to_g2`, `ssz_verify_branch`,
     `lc_gindex`, `lc_verify_block_root`.
   - Tested under `wasmtime -W=all-proposals=y` in `scripts/wasi-smoke.sh`.
