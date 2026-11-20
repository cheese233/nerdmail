#!/usr/bin/env bash
# Build the two WASI artifacts.
#
#   dist/nmcore.wasm   seal-only Worker command  (§3.4)
#   dist/nmkem.wasm    full-profile client KEM   (§3.5)
#
# plus the wasm_of_ocaml JS wrappers and their `*.assets/` directories.
#
# Compiler: wasm_of_ocaml 6.5.0 with the prototype WASI backend
# (`--enable wasi`, WASI preview1).  Its output is a *command* module with
# `_start`; each request instantiates it once.  We build the OCaml side with
# dune's `release` profile (the whole-program dead-code elimination that drops
# Nmabi.Full from the Worker binary is the bytecode linker's module selection;
# wasm_of_ocaml itself has no `--profile` flag).  If `--enable wasi` fails we
# retry with `--effects=cps`; the flag actually used is recorded in
# dist/BUILD-INFO.txt and docs/WASI.md.
#
# The v128 backend.  The shipped artifacts are built with
# NMSIMD_BACKEND=v128, so lib/nmsimd binds to the module assembled by
# scripts/build-nmsimd-kernel.sh: the C kernel (wasi/nmsimd/kernel.c,
# compiled with clang) plus the ABI shim (wasi/nmsimd/nmsimd.wat), merged into
# wasi/nmsimd/_build/nmsimd.wasm.  The AEAD hot path (CTR and the strict
# GHASH) runs in that module.  It is passed as a wasm_of_ocaml RUNTIME_FILE,
# and because binaryen only accepts v128/GC when the proposals are enabled,
# this script puts `wasm-merge`, `wasm-opt` and `wasm-as` wrappers on PATH for
# the wasm_of_ocaml invocation.  Every export in the shim is `(ref eq)`-typed:
# raw i32/i64 exports fail to link with an exact heap-type mismatch
# (docs/NMSIMD.md §4, docs/KERNEL.md §3).
#
# The script is idempotent: two runs from the same source tree produce
# byte-identical wasm (verified by scripts/check-seal-only.sh and the
# build-twice SHA-256 check in scripts/check-nmsimd-v128.sh).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
DIST="$ROOT/dist"
BUILD="$ROOT/_build"
PROFILE="${DUNE_PROFILE:-release}"
STAGE="$BUILD/wasi-dist"
MODULE="$ROOT/wasi/nmsimd/_build/nmsimd.wasm"
NMSIMD_BACKEND="${NMSIMD_BACKEND:-v128}"
# P16: nmbuf's linear-memory store binds to the caml_nmbuf_* exports of the
# same runtime module, so the two backend variables must agree.
NMBUF_BACKEND="${NMBUF_BACKEND:-v128}"
export NMSIMD_BACKEND
export NMBUF_BACKEND

mkdir -p "$DIST"

# wasm_of_ocaml does not pass --enable-simd to the binaryen tools it shells
# out to, and binaryen rejects v128 without it.  Wrappers on PATH fix that.
WRAP="$BUILD/wasi-wrappers"
rm -rf "$WRAP"; mkdir -p "$WRAP"
for t in wasm-merge wasm-opt wasm-as; do
  real="$(command -v "$t" || true)"
  if [ -n "$real" ]; then
    printf '#!/bin/bash\nexec %s --enable-simd "$@"\n' "$real" >"$WRAP/$t"
    chmod +x "$WRAP/$t"
  fi
done

# Build the runtime module (clang -> wasm, merged with the ABI shim): a broken
# kernel or shim must fail here, not later with an opaque merge error.
bash "$ROOT/scripts/build-nmsimd-kernel.sh" >/dev/null

build_one() {
  local exe="$1"
  local stem="$2"
  local bc="$BUILD/default/wasi/$exe/$exe.bc"
  local stage="$STAGE/$exe"
  local flag_used="--enable wasi"

  echo "build-wasi: dune $exe ($PROFILE, NMSIMD_BACKEND=$NMSIMD_BACKEND)"
  dune build --profile "$PROFILE" "wasi/$exe/$exe.bc"

  rm -rf "$stage"
  mkdir -p "$stage"
  local js="$stage/$stem.js"
  if ! PATH="$WRAP:$PATH" wasm_of_ocaml --enable wasi "$MODULE" "$bc" \
       -o "$js" 2>"$stage/wasm_of_ocaml.log"; then
    echo "build-wasi: --enable wasi failed for $exe, retrying with --effects=cps" >&2
    if ! PATH="$WRAP:$PATH" wasm_of_ocaml --enable wasi --effects=cps "$MODULE" \
         "$bc" -o "$js" 2>>"$stage/wasm_of_ocaml.log"; then
      cat "$stage/wasm_of_ocaml.log" >&2
      echo "build-wasi: wasm_of_ocaml could not compile $exe" >&2
      exit 1
    fi
    flag_used="--enable wasi --effects=cps"
  fi

  if [ ! -f "$stage/$stem.assets/code.wasm" ]; then
    echo "build-wasi: missing $stage/$stem.assets/code.wasm" >&2
    exit 1
  fi

  # The runtime module must really be in the artifact: assert that the merged
  # module still contains nmsimd code and real v128 instructions before
  # shipping it.  (wasm-objdump cannot read the GC type section, so the
  # binaryen disassembler is used here.)
  wasm-dis "$stage/$stem.assets/code.wasm" -o "$stage/$stem.dis"
  local bulk v128
  bulk=$(grep -c 'caml_nmsimd' "$stage/$stem.dis" || true)
  v128=$(grep -oE 'i8x16\.[a-z_]+|i64x2\.[a-z_]+|i32x4\.[a-z_]+|v128\.[a-z]+' \
    "$stage/$stem.dis" | wc -l)
  rm -f "$stage/$stem.dis"
  # The merge renames the imported primitives, so the symbol count is not
  # meaningful; the SIMD instruction count is.  The shipped program calls the
  # bulk entry points, so the whole C kernel is reachable and must survive:
  # the P13 artifacts had 0, P15's hand-written WAT had ~500.
  if [ "$v128" -lt 200 ]; then
    echo "build-wasi: $stem.wasm kept only $v128 SIMD ops; the kernel is missing" >&2
    exit 1
  fi
  echo "build-wasi: $stem.wasm $v128 SIMD instructions, $bulk nmsimd refs"

  cp "$stage/$stem.assets/code.wasm" "$DIST/$stem.wasm"
  cp "$js" "$DIST/$stem.js"
  rm -rf "$DIST/$stem.assets"
  cp -R "$stage/$stem.assets" "$DIST/$stem.assets"

  local size
  size=$(wc -c <"$DIST/$stem.wasm")
  echo "build-wasi: $stem.wasm $size bytes ($flag_used, $bulk nmsimd symbols)"
  printf '%s\n' "$flag_used" >"$DIST/$stem.flags"
}

build_one nmcore_worker nmcore
build_one nmkem nmkem

# Wrangler's CompiledWasm rule resolves relative to the Worker project, so the
# canonical artifact is copied next to the shim (generated; gitignored).
cp "$DIST/nmcore.wasm" "$ROOT/wasi/cloudflare/src/nmcore.wasm"

{
  echo "wasm_of_ocaml $(wasm_of_ocaml --version 2>/dev/null | head -1)"
  echo "ocaml $(ocamlc -version)"
  echo "profile $PROFILE"
  echo "nmsimd-backend $NMSIMD_BACKEND (runtime module wasi/nmsimd/_build/nmsimd.wasm)"
  echo "wasi-backend preview1 --enable wasi"
  echo "nmcore.flags $(cat "$DIST/nmcore.flags")"
  echo "nmkem.flags $(cat "$DIST/nmkem.flags")"
  echo "nmcore.wasm $(wc -c <"$DIST/nmcore.wasm") bytes"
  echo "nmkem.wasm $(wc -c <"$DIST/nmkem.wasm") bytes"
} >"$DIST/BUILD-INFO.txt"

cat "$DIST/BUILD-INFO.txt"
echo "build-wasi: artifacts in $DIST"