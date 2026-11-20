#!/usr/bin/env bash
# Build driver for the NerdMail `core` monorepo.
#
# Runs *inside* the development container (see docker/Dockerfile). The Windows
# repository checkout is bind-mounted read-mostly at $SRC; everything is copied
# into the container-local volume at $WORK before building, because dune's
# `_build` tree on a 9p/Windows bind mount is slow and occasionally racy.
#
# Usage:
#   in-container.sh sync                 # mirror $SRC -> $WORK
#   in-container.sh build                # dune build @all
#   in-container.sh test                 # dune runtest
#   in-container.sh coq                  # Coq proofs + extraction
#   in-container.sh check                # build + test + coq + seal-only audit
#                                        # + the C SIMD kernel and wasm gates
#   in-container.sh wasi                 # build the WASI artifacts
#   in-container.sh shell                # interactive shell in $WORK
#
# Host side (PowerShell):
#   wslc run --rm -v C:\path\to\repo\core:/src -v nerdmail-work:/work \
#     nerdmail/core-dev:latest bash /src/scripts/in-container.sh check
set -euo pipefail

SRC="${SRC:-/src}"
WORK="${WORK:-/work}"
OPAM_ENV='eval "$(opam env --switch=ocaml --set-switch)"'

sync_src() {
  mkdir -p "$WORK"
  rsync -a --delete \
    --exclude '_build' \
    --exclude '.dune-cache' \
    --exclude '.git' \
    "$SRC"/ "$WORK"/
}

run_coq() {
  if [ -f "$WORK/lib/nmverified/Makefile.coq" ] || [ -f "$WORK/lib/nmverified/_CoqProject" ]; then
    make -C "$WORK/lib/nmverified" -j"$(nproc)" all
  else
    echo "in-container.sh: no Coq project yet, skipping" >&2
  fi
}

run_wasi() {
  if [ -f "$WORK/scripts/build-wasi.sh" ]; then
    bash "$WORK/scripts/build-wasi.sh"
  elif [ -d "$WORK/wasi" ]; then
    ( cd "$WORK" && dune build @wasi 2>/dev/null || dune build ./wasi/nmcore_worker/nmcore_worker.bc )
  else
    echo "in-container.sh: no wasi/ directory yet, skipping" >&2
  fi
}

cmd="${1:-check}"

case "$cmd" in
  sync)
    sync_src
    ;;
  shell)
    sync_src
    cd "$WORK"
    eval "$OPAM_ENV"
    exec bash -l
    ;;
  *)
    sync_src
    cd "$WORK"
    eval "$OPAM_ENV"
    export DUNE_CACHE_ROOT="$WORK/.dune-cache"
    case "$cmd" in
      build)  dune build @all ;;
      test)   dune runtest ;;
      coq)    run_coq ;;
      wasi)   run_wasi ;;
      check)
        # Coq gate: proofs, extraction, determinism and stdlib-only checks.
        # Falls back to a plain `make` if the gate script is not available.
        if [ -f "$WORK/scripts/check-coq.sh" ]; then
          bash "$WORK/scripts/check-coq.sh"
        else
          run_coq
        fi
        dune build @all
        dune runtest
        if [ -f "$WORK/scripts/check-seal-only.sh" ]; then
          bash "$WORK/scripts/check-seal-only.sh"
        fi
        # P15/P18: the wasm side is part of the default gate.  A kernel or
        # artifact regression must fail `check`, so the C-kernel build (clang
        # -> wasm32, merged with the ABI shim, deterministic, no AES in the
        # WAT) and the vector harness both run by default; --no-wasm is the
        # explicit escape hatch (e.g. a host without clang or wasmtime).
        if [ "${2:-}" = "--no-wasm" ]; then
          echo "in-container.sh: --no-wasm: skipping the wasm gates" >&2
        else
          bash "$WORK/scripts/build-nmsimd-kernel.sh"
          bash "$WORK/scripts/check-nmsimd-v128.sh"
          bash "$WORK/scripts/wasi-smoke.sh"
        fi
        ;;
      *)
        echo "in-container.sh: unknown command: $cmd" >&2
        exit 2
        ;;
    esac
    ;;
esac
