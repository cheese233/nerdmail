#!/usr/bin/env bash
# Rebuild lib/nmsimd and nmcore with the wasm v128 backend, link the selftests
# against wasi/nmsimd/nmsimd.wat and run them under wasmtime — the P14/P15 gate
# for the SIMD backend and for the hand-written module.
#
#   * the shared selftest (test/unit/test_nmsimd.ml) runs its thirteen operation
#     groups on the v128 backend, where every fine-grained operation is one
#     hardware instruction in the linked module, and compares each result
#     byte-for-byte against Nmsimd_ref *and* the independent direct
#     implementation;
#   * test/unit/test_nmsimd_v128.ml adds the full cryptographic coverage inside
#     the wasm artifact: the S-box sweep through the int32 ABI, FIPS 197 C.3,
#     SP 800-38A F.5.5 CTR-AES256, GCM spec cases 13..16, the whole Wycheproof
#     AES-256-GCM subset (39 valid + 27 invalid), the >= 112 derived tamper
#     cases, payload sizes 0..1 MiB+1 (seal/open and bulk CTR against the
#     direct bitslice), the bulk strict GHASH against the table path, and an
#     end-to-end NMC3 seal -> group/wrap -> open round trip;
#   * with CHECK_NMSIMD_DETERMINISM=1 it also builds the two artifacts twice
#     and asserts byte-identical SHA-256 values.
#
# Why not alcotest's runner: it creates its log directory with
# Unix.mkdir/Unix.symlink, which WASI preview1 does not provide.  The test
# functions are driven directly in that build (see run_plain in
# test/unit/test_nmsimd.ml), so the comparisons are the same.
#
# Usage: bash scripts/check-nmsimd-v128.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if command -v opam >/dev/null 2>&1; then
  eval "$(opam env --switch=ocaml --set-switch 2>/dev/null)" || true
fi
export DUNE_CACHE_ROOT="${DUNE_CACHE_ROOT:-$ROOT/.dune-cache}"
export NMSIMD_BACKEND=v128
# P16: the linear-memory arena.  The two variables must agree: nmbuf's v128
# store binds to the caml_nmbuf_* exports of this same wasm module.
export NMBUF_BACKEND=v128

for t in clang dune wasm_of_ocaml wasm-merge wasm-opt wasm-as wasm-dis wasmtime; do
  command -v "$t" >/dev/null || { echo "check-nmsimd-v128: missing $t" >&2; exit 1; }
done

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin"
for t in wasm-merge wasm-opt wasm-as; do
  real="$(command -v "$t")"
  printf '#!/bin/bash\nexec %s --enable-simd "$@"\n' "$real" >"$WORK/bin/$t"
  chmod +x "$WORK/bin/$t"
done

echo "check-nmsimd-v128: building the C kernel + ABI shim (build-nmsimd-kernel.sh)"
bash scripts/build-nmsimd-kernel.sh --no-link >/dev/null

echo "check-nmsimd-v128: building the v128 selftests"
dune build test/unit/nmsimd_selftest_v128.bc test/unit/test_nmsimd_v128.bc

run_via_wasm() {
  local prog="$1" want="$2" stdin_from="${3:-}"
  PATH="$WORK/bin:$PATH" wasm_of_ocaml --enable wasi \
    wasi/nmsimd/_build/nmsimd.wasm wasi/nmsimd/alcotest_stub.wat \
    "_build/default/test/unit/$prog.bc" -o "$WORK/$prog.js" \
    2>"$WORK/$prog.link.log"
  local out
  if [ -n "$stdin_from" ]; then
    out=$(wasmtime -W=all-proposals=y "$WORK/$prog.assets/code.wasm" \
      <"$stdin_from" 2>&1) || true
  else
    out=$(wasmtime -W=all-proposals=y "$WORK/$prog.assets/code.wasm" 2>&1) || true
  fi
  printf '%s\n' "$out" | tail -6
  if ! printf '%s\n' "$out" | grep -qx "$want"; then
    echo "check-nmsimd-v128: FAIL: $prog did not print '$want'" >&2
    exit 1
  fi
  echo "check-nmsimd-v128: $prog OK ($want)"
}

echo "check-nmsimd-v128: running the shared 13-group selftest under wasmtime"
run_via_wasm nmsimd_selftest_v128 SELFTEST-OK

# The full vector harness also needs the vendored Wycheproof table, which it
# reads from stdin (the WASI build has no reliable filesystem view).
echo "check-nmsimd-v128: running the full vector harness under wasmtime"
run_via_wasm test_nmsimd_v128 P18-CHECK-OK \
  test/vectors/wycheproof/aes_gcm_aes256.txt

# P19: the shipped default is the hand-written GHASH multiply (the generated
# version is ~24% slower).  Also build the Coq-generated multiply and run the
# identical full vector set through it, so the two are shown byte-identical
# against the same reference (docs/KERNELGEN.md).
echo "check-nmsimd-v128: rebuilding with the Coq-generated GHASH (NM_GEN_GHASH=1)"
NM_GEN_GHASH=1 bash scripts/build-nmsimd-kernel.sh --no-link >/dev/null
run_via_wasm test_nmsimd_v128 P18-CHECK-OK \
  test/vectors/wycheproof/aes_gcm_aes256.txt
# restore the shipped (hand-written) kernel for the rest of the gate
bash scripts/build-nmsimd-kernel.sh --no-link >/dev/null

if [ "${CHECK_NMSIMD_DETERMINISM:-0}" = "1" ]; then
  echo "check-nmsimd-v128: building the artifacts twice"
  bash scripts/build-wasi.sh >/dev/null
  a=$(sha256sum dist/nmcore.wasm dist/nmkem.wasm | cut -d' ' -f1)
  bash scripts/build-wasi.sh >/dev/null
  b=$(sha256sum dist/nmcore.wasm dist/nmkem.wasm | cut -d' ' -f1)
  if [ "$a" != "$b" ]; then
    echo "check-nmsimd-v128: FAIL: artifacts are not deterministic" >&2
    printf 'first:\n%s\nsecond:\n%s\n' "$a" "$b" >&2
    exit 1
  fi
  echo "$a" | sed 's/^/  sha256 /'
  echo "check-nmsimd-v128: artifacts are deterministic"
fi

echo "check-nmsimd-v128: OK (backend = v128, C kernel linked and exercised)"