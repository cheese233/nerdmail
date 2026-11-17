#!/usr/bin/env bash
# Rebuild and test `lib/nmsimd` with the native `fast` backend.
#
# The default `in-container.sh check` builds the library with the *scalar*
# (extracted-Coq) backend, which is the proved reference and the shipping
# default.  The `fast` backend is a second, uncompelled implementation of the
# same API over `(int64 * int64)` words; it is bound to the model by the very
# same selftest (test/unit/test_nmsimd.ml compares every operation against both
# the independent direct code and `Nmsimd_ref`).  This script exercises that
# path:
#
#   * `NMSIMD_BACKEND=fast` dune-selected backend = nmsimd_fast.ml;
#   * `dune build @all` recompiles nmcore and downstream against it;
#   * the nmsimd selftest must pass with `Nmsimd.backend_name = "fast"`.
#
# It is intentionally NOT part of `in-container.sh check`: a different backend
# is a different dune build tree, so including it would double the gate's
# rebuild for a backend that is not shipped.  Run it from inside the container
# after a sync (see docs/NMSIMD.md §6):
#
#   wslc run --rm -v <core>:/src -v nerdmail-work:/work nerdmail/core-dev:latest \
#     bash /src/scripts/check-nmsimd-fast.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if command -v opam >/dev/null 2>&1; then
  eval "$(opam env --switch=ocaml --set-switch 2>/dev/null)" || true
fi
export DUNE_CACHE_ROOT="${DUNE_CACHE_ROOT:-$ROOT/.dune-cache}"

echo "check-nmsimd-fast: building with NMSIMD_BACKEND=fast"
NMSIMD_BACKEND=fast dune build @all
echo "check-nmsimd-fast: running the nmsimd selftest under the fast backend"
NMSIMD_BACKEND=fast dune exec test/unit/test_nmsimd.exe
echo "check-nmsimd-fast: OK (backend = fast)"
