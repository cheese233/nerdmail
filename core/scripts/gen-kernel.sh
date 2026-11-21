#!/usr/bin/env bash
# Regenerate wasi/nmsimd/kernel_gen.h from the Coq-proved program
# NmGen.ghash_prog (docs/KERNELGEN.md).  The generated C is committed; the gate
# fails if regenerating it would produce a diff.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if command -v opam >/dev/null 2>&1; then
  eval "$(opam env --switch=ocaml --set-switch 2>/dev/null)" || true
fi
export DUNE_CACHE_ROOT="${DUNE_CACHE_ROOT:-$ROOT/.dune-cache}"
dune build tools/gen_kernel/gen_kernel.exe
dune exec tools/gen_kernel/gen_kernel.exe -- wasi/nmsimd/kernel_gen.h
