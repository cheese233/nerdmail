#!/usr/bin/env bash
# Assemble wasi/nmsimd/nmsimd.wat, link it into a real wasm_of_ocaml artifact,
# and prove the result *runs* — the P14 gate.
#
# What this script does:
#   1. regenerates nmsimd.wat from wasi/nmsimd/gen_nmsimd.py and fails if the
#      checked-in file is stale (the kernel is generated from the same
#      Boyar-Peralta gate list as lib/nmcore/aes_bs.ml);
#   2. assembles it with `wasm-as --enable-simd ...` (binaryen rejects v128
#      without the proposal) and checks the export surface and the v128
#      instruction count, so the ABI cannot silently rot;
#   3. links a bytecode program that calls the ABI-shape exports into an
#      artifact with `wasm_of_ocaml nmsimd.wat prog.bc`, with `wasm-merge` /
#      `wasm-opt` / `wasm-as` wrappers that append `--enable-simd` (without
#      them binaryen reports "unrecognized instruction");
#   4. runs that artifact under wasmtime and asserts the expected five lines,
#      one per ABI shape: identity over `(ref eq)`, an i31 add, a `$bytes`
#      length/byte read, an Int64_val -> v128 -> caml_copy_int64 round trip,
#      and an int32 -> S-box -> int32 round trip.
#
# Until P14 step 3 exited 0 *because* the link was expected to fail (the
# upstream uploader typed the imports with an exact heap type).  That blocker
# was our export typing, not wasm_of_ocaml: every export here is `(ref eq)`
# and the module links, so a failed link is now a hard failure.
#
# Usage: bash scripts/build-nmsimd-wat.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$ROOT/wasi/nmsimd/nmsimd.wat"
OUTDIR="$ROOT/wasi/nmsimd/_build"
OUT="$OUTDIR/nmsimd.wasm"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

for t in wasm-as wasm-dis wasmtime python3; do
  command -v "$t" >/dev/null || {
    echo "build-nmsimd-wat: missing $t" >&2
    exit 1
  }
done
mkdir -p "$OUTDIR"

echo "== generate"
python3 "$ROOT/wasi/nmsimd/gen_nmsimd.py" --check

echo "== assemble"
wasm-as --enable-simd --enable-gc --enable-multivalue --enable-reference-types \
  "$SRC" -o "$OUT"
size=$(wc -c <"$OUT")
wasm-dis "$OUT" -o "$WORK/nm.dis"
exports=$(grep -c '(export "caml_' "$WORK/nm.dis")
v128=$(grep -oE 'i8x16\.[a-z_]+|i64x2\.[a-z_]+|i32x4\.[a-z_]+|v128\.[a-z]+' \
  "$WORK/nm.dis" | wc -l)
echo "nmsimd.wasm $size bytes, $exports exports, $v128 SIMD instructions"

echo "== ABI surface (docs/NMSIMD.md §4)"
grep -o '(export "caml_[a-z0-9_]*"' "$WORK/nm.dis" | sed 's/(export "//; s/"//' | sort

expected=25
if [ "$exports" -lt "$expected" ]; then
  echo "build-nmsimd-wat: FAIL: $exports exports, expected at least $expected" >&2
  exit 1
fi
for sym in caml_nmsimd_ctr_xor caml_nmsimd_ghash caml_nmsimd_v128_logxor_lo \
           caml_nmsimd_v128_logxor_hi caml_nmsimd_v128_shuffle8_lo \
           caml_nmsimd_abi_ident caml_nmsimd_abi_add caml_nmsimd_abi_blen \
           caml_nmsimd_abi_bget caml_nmsimd_abi_i64x2 caml_nmsimd_abi_subword4; do
  if ! grep -q "(export \"$sym\"" "$WORK/nm.dis"; then
    echo "build-nmsimd-wat: FAIL: missing export $sym" >&2
    exit 1
  fi
done

echo "== link into a real artifact"
cat >"$WORK/probe.ml" <<'ML'
external ident : 'a -> 'a = "caml_nmsimd_abi_ident"
external add : int -> int -> int = "caml_nmsimd_abi_add"
external blen : bytes -> int = "caml_nmsimd_abi_blen"
external bget : bytes -> int -> int = "caml_nmsimd_abi_bget"
external rt : int64 -> int64 = "caml_nmsimd_abi_i64x2"
external subword4 : int32 -> int32 = "caml_nmsimd_abi_subword4"

let () =
  Printf.printf "ABI-ident 7 = %d\n%!" (ident 7);
  Printf.printf "ABI-add 20 22 = %d\n%!" (add 20 22);
  let b = Bytes.of_string "hello" in
  Printf.printf "ABI-bytes len %d first %d last %d\n%!" (blen b) (bget b 0)
    (bget b 4);
  Printf.printf "ABI-i64x2 %Lx\n%!" (rt 0x1000000002L);
  Printf.printf "ABI-subword4 %lx\n%!" (subword4 0l)
ML
cat >"$WORK/dune-project" <<'D'
(lang dune 3.22)
D
cat >"$WORK/dune" <<'D'
(executable (name probe) (modes byte) (flags (:standard -no-check-prims)))
D
( cd "$WORK" && dune build ./probe.bc ) >/dev/null
mkdir -p "$WORK/bin"
for t in wasm-merge wasm-opt wasm-as; do
  real="$(command -v "$t" || true)"
  if [ -n "$real" ]; then
    printf '#!/bin/bash\nexec %s --enable-simd "$@"\n' "$real" >"$WORK/bin/$t"
    chmod +x "$WORK/bin/$t"
  fi
done
if ! PATH="$WORK/bin:$PATH" wasm_of_ocaml --enable wasi "$OUT" \
     "$WORK/_build/default/probe.bc" -o "$WORK/probe.js" 2>"$WORK/link.err"; then
  echo "build-nmsimd-wat: FAIL: wasm_of_ocaml could not link nmsimd.wat" >&2
  grep -m5 -E 'Type mismatch|is not a subtype|error|Fatal' "$WORK/link.err" >&2 || true
  exit 1
fi
echo "LINKED"

wasm_dis_artifact() { wasm-dis "$WORK/probe.assets/code.wasm" -o "$WORK/art.dis"; }
wasm_dis_artifact
imports=$(grep -c '(import "env" "caml_nmsimd' "$WORK/art.dis" || true)
artifact_v128=$(grep -oE 'i8x16\.[a-z_]+|i64x2\.[a-z_]+|v128\.[a-z]+' \
  "$WORK/art.dis" | wc -l)
echo "artifact: $imports resolved nmsimd symbols, $artifact_v128 SIMD instructions"
if [ "$artifact_v128" -lt 1 ]; then
  echo "build-nmsimd-wat: FAIL: no SIMD instruction survived the merge" >&2
  exit 1
fi

echo "== run under wasmtime"
got=$(wasmtime -W=all-proposals=y "$WORK/probe.assets/code.wasm" 2>&1)
want="ABI-ident 7 = 7
ABI-add 20 22 = 42
ABI-bytes len 5 first 104 last 111
ABI-i64x2 1000000002
ABI-subword4 63636363"
if [ "$got" != "$want" ]; then
  echo "build-nmsimd-wat: FAIL: the artifact did not print the expected lines" >&2
  printf 'got:\n%s\nwant:\n%s\n' "$got" "$want" >&2
  exit 1
fi
printf '%s\n' "$got" | sed 's/^/  /'
echo "build-nmsimd-wat: OK (linked, $exports exports, SIMD inside, all five ABI shapes run)"