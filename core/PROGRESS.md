# Progress

Durable memory across Ralph rounds. One line per phase, updated by the round that
finishes it. `done` requires the phase's gate green **and** a committed change whose
subject starts with `core: P<N> —` (find it with `git log --oneline --grep="core: P<N>"`).

| Phase | Status | Notes |
|-------|--------|-------|
| P0 — bootstrap | done | dev image, build driver, plan |
| P1 — verified core I (time, perms, cert) | pending | |
| P2 — verified core II (pad, nonce, mKEM groups, log) | pending | |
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