#!/usr/bin/env bash
# Assemble wasi/nmsimd/nmsimd.wat and report whether it can be linked into a
# wasm_of_ocaml artifact.
#
# What this script does:
#   1. assembles the hand-written v128 module with `wasm-as --enable-simd`
#      (the binaryen tools only accept SIMD instructions when the proposal is
#      enabled; scripts/probes/09 records the wrapper form);
#   2. lists and counts the exported `caml_nmsimd_v128_*` symbols and the
#      v128 instruction count, so the ABI cannot silently rot;
#   3. attempts the one thing the backend actually needs — linking the module
#      into a bytecode program with `wasm_of_ocaml [RUNTIME_FILE] prog.bc` —
#      and reports the outcome.
#
# Step 3 is EXPECTED TO FAIL today: every user runtime module is rejected by
# wasm_of_ocaml's merge step with the binaryen GC "exact heap type" mismatch
# (docs/SIMD.md §1.3, scripts/probes/10 and 11 reproduce it for six variants).
# The script therefore exits 0 but prints BLOCKED (upstream) and the exact
# first error line, so the status is reported rather than faked.
#
# Usage: bash scripts/build-nmsimd-wat.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$ROOT/wasi/nmsimd/nmsimd.wat"
OUTDIR="$ROOT/wasi/nmsimd/_build"
OUT="$OUTDIR/nmsimd.wasm"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

command -v wasm-as >/dev/null || { echo "build-nmsimd-wat: missing wasm-as (wabt)" >&2; exit 1; }
command -v wasm-objdump >/dev/null || { echo "build-nmsimd-wat: missing wasm-objdump" >&2; exit 1; }
mkdir -p "$OUTDIR"

echo "== assemble"
wasm-as --enable-simd --enable-multivalue "$SRC" -o "$OUT"
size=$(wc -c <"$OUT")
exports=$(wasm-objdump -x "$OUT" | grep -o 'caml_nmsimd_v128_[a-z0-9_]*' | sort -u | wc -l)
v128=$(wasm-objdump -d "$OUT" | grep -cE 'v128\.|i32x4\.|i64x2\.|i8x16\.' || true)
echo "nmsimd.wasm $size bytes, $exports exported symbols, $v128 v128 instructions"

echo "== ABI surface (docs/NMSIMD.md §4)"
wasm-objdump -x "$OUT" | grep 'caml_nmsimd_v128' | sed 's/.*<//; s/>.*//' | sort

expected=30
if [ "$exports" -lt "$expected" ]; then
  echo "build-nmsimd-wat: FAIL: $exports exports, expected at least $expected" >&2
  exit 1
fi

echo "== link attempt (expected to fail: upstream blocker)"
cat >"$WORK/probe.ml" <<'ML'
external xor_lo : int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_logxor_lo"

let () = Printf.printf "xor_lo = %Lx\n%!" (xor_lo 0x0fL 0L 0x33L 0L)
ML
cat >"$WORK/dune-project" <<'D'
(lang dune 3.22)
D
cat >"$WORK/dune" <<'D'
(executable (name probe) (modes byte) (flags (:standard -no-check-prims)))
D
if ( cd "$WORK" && dune build ./probe.bc ) >/dev/null 2>&1; then
  # binaryen only accepts v128 when the proposal is enabled; wasm_of_ocaml does
  # not pass --enable-simd to wasm-merge, so a wrapper is required to get past
  # blocker (a) and reach blocker (b), the GC exact-type mismatch.
  mkdir -p "$WORK/bin"
  for t in wasm-merge wasm-opt wasm-as; do
    real="$(command -v $t || true)"
    if [ -n "$real" ]; then
      printf '#!/bin/bash\nexec %s --enable-simd "$@"\n' "$real" >"$WORK/bin/$t"
      chmod +x "$WORK/bin/$t"
    fi
  done
  if PATH="$WORK/bin:$PATH" wasm_of_ocaml --enable wasi "$OUT" \
       "$WORK/_build/default/probe.bc" -o "$WORK/probe.js" 2>"$WORK/link.err"; then
    echo "build-nmsimd-wat: LINK+ASSEMBLE OK (unexpected: the blocker is gone)"
    wasm-objdump -x "$WORK/probe.assets/code.wasm" | grep -c caml_nmsimd_v128 || true
    exit 0
  fi
  echo "BLOCKED (upstream): wasm_of_ocaml cannot merge a user v128 runtime module"
  grep -m1 -E 'Type mismatch|is not a subtype|error|Fatal' "$WORK/link.err" | cut -c1-200 || true
  echo "  reproduced by scripts/probes/10-v128-link-variants.sh and 11-v128-link-wasm-file.sh"
  echo "  see docs/SIMD.md §1.3 and §2.1 for what unblocks it"
  exit 0
fi

echo "build-nmsimd-wat: could not build the bytecode probe (toolchain problem)" >&2
exit 1