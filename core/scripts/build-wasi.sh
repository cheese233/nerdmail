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
# The script is idempotent: re-running it replaces dist/ atomically enough for
# the gate, and two runs from the same source tree produce byte-identical wasm
# (verified by scripts/check-seal-only.sh's hashes and the P11 round log).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
DIST="$ROOT/dist"
BUILD="$ROOT/_build"
PROFILE="${DUNE_PROFILE:-release}"
STAGE="$BUILD/wasi-dist"

mkdir -p "$DIST"

build_one() {
  local exe="$1"
  local stem="$2"
  local bc="$BUILD/default/wasi/$exe/$exe.bc"
  local stage="$STAGE/$exe"
  local flag_used="--enable wasi"

  echo "build-wasi: dune $exe ($PROFILE)"
  dune build --profile "$PROFILE" "wasi/$exe/$exe.bc"

  rm -rf "$stage"
  mkdir -p "$stage"
  local js="$stage/$stem.js"
  if ! wasm_of_ocaml --enable wasi "$bc" -o "$js" 2>"$stage/wasm_of_ocaml.log"; then
    echo "build-wasi: --enable wasi failed for $exe, retrying with --effects=cps" >&2
    if ! wasm_of_ocaml --enable wasi --effects=cps "$bc" -o "$js" 2>>"$stage/wasm_of_ocaml.log"; then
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

  cp "$stage/$stem.assets/code.wasm" "$DIST/$stem.wasm"
  cp "$js" "$DIST/$stem.js"
  rm -rf "$DIST/$stem.assets"
  cp -R "$stage/$stem.assets" "$DIST/$stem.assets"

  local size
  size=$(wc -c <"$DIST/$stem.wasm")
  echo "build-wasi: $stem.wasm $size bytes ($flag_used)"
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
  echo "wasi-backend preview1 --enable wasi"
  echo "nmcore.flags $(cat "$DIST/nmcore.flags")"
  echo "nmkem.flags $(cat "$DIST/nmkem.flags")"
  echo "nmcore.wasm $(wc -c <"$DIST/nmcore.wasm") bytes"
  echo "nmkem.wasm $(wc -c <"$DIST/nmkem.wasm") bytes"
} >"$DIST/BUILD-INFO.txt"

cat "$DIST/BUILD-INFO.txt"
echo "build-wasi: artifacts in $DIST"