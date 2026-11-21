#!/usr/bin/env bash
# Build the P18 SIMD kernel and prove it: C -> wasm32 (clang) + ABI shim (WAT)
# -> one runtime module (wasm-merge) -> a real wasm_of_ocaml artifact -> run.
#
#   wasi/nmsimd/kernel.c   the whole algorithm, in C (docs/KERNEL.md §2)
#   wasi/nmsimd/nmsimd.wat ABI glue only: i31 <-> i32 conversion, the
#                          caml_nmbuf_* GC-interop loops, and the fine-grained
#                          single-instruction operations (docs/KERNEL.md §5)
#
# What this script enforces, in order:
#   1. clang compiles kernel.c with the exact flags the architecture needs
#      (wasm32, -O3, -msimd128, -nostdlib, no entry, imported memory);
#   2. the kernel module is a *plain wasm module with SIMD and one imported
#      memory*: real v128 instructions, exactly one `env.memory` import and no
#      memory of its own, no WasmGC types, no data segments, and exactly the
#      four exports the shim imports;
#   3. wasm-merge (with the full binaryen proposal set, because binaryen
#      rejects v128/GC without it) merges kernel + shim into nmsimd.wasm, and
#      that module also declares no memory — the shim *imports* the kernel's
#      `env.memory`, because `caml_nmbuf_blit_*` must touch the arena and only
#      WAT can read a GC `(array i8)` (scripts/probes/17);
#   4. the WAT contains no algorithm: a grep gate over the code part (comments
#      and string literals stripped) rejects AES/GHASH/transposition/round/
#      S-box vocabulary, and `i8x16.shuffle` is rejected outright — every
#      constant-index permutation network now lives in C;
#   5. the module is *deterministic*: the whole compile+merge runs twice and
#      the two SHA-256 values must match;
#   6. the module links into a real wasm_of_ocaml artifact and the five
#      ABI-shape exports run under wasmtime (identity over `(ref eq)`, an i31
#      add, a `$bytes` length/byte read, an Int64_val -> v128 -> int64 round
#      trip, and an int32 -> C S-box -> int32 round trip).
#
# The full cryptographic coverage (S-box sweep, FIPS 197 C.3, SP 800-38A F.5.5,
# GCM 13-16, Wycheproof, the derived tamper matrix, payload sizes, NMC3) is
# scripts/check-nmsimd-v128.sh, which links this module into the test harness.
#
# Usage: bash scripts/build-nmsimd-kernel.sh [--no-link]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_C="$ROOT/wasi/nmsimd/kernel.c"
SRC_WAT="$ROOT/wasi/nmsimd/nmsimd.wat"
OUTDIR="$ROOT/wasi/nmsimd/_build"
OUT="$OUTDIR/nmsimd.wasm"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# The feature set the merged module needs: v128 (--enable-simd), the WasmGC
# types the shim uses, and the rest of the proposals wasm_of_ocaml emits.
BO="--enable-gc --enable-multivalue --enable-exception-handling \
    --enable-reference-types --enable-tail-call --enable-bulk-memory \
    --enable-nontrapping-float-to-int --enable-strings --enable-multimemory \
    --enable-simd"

# The C compiler flags.  --import-memory is what makes the kernel share the
# artifact's memory; --no-entry + --allow-undefined keep it a library module.
CFLAGS=(--target=wasm32 -O3 -msimd128 -nostdlib -Wl,--no-entry
        -Wl,--import-memory -Wl,--allow-undefined)
# P19: the GHASH multiply is hand-written by default (the generated version is
# ~24% slower); -DNM_GEN_GHASH selects the Coq-generated multiply instead, so
# the gate can run both against the same vectors (docs/KERNELGEN.md).
if [ "${NM_GEN_GHASH:-0}" = "1" ]; then
  CFLAGS+=(-DNM_GEN_GHASH)
fi

fail() {
  echo "build-nmsimd-kernel: FAIL: $*" >&2
  exit 1
}

for t in clang wasm-merge wasm-objdump wasm-dis wasmtime; do
  command -v "$t" >/dev/null || fail "missing $t (docs/KERNEL.md §8)"
done
mkdir -p "$OUTDIR" "$WORK/bin"
# P19 regeneration discipline: the committed kernel_gen.h must equal a fresh
# print of the Coq program (docs/KERNELGEN.md).  Fails on any drift.
if command -v dune >/dev/null 2>&1; then
  export DUNE_CACHE_ROOT="${DUNE_CACHE_ROOT:-$ROOT/.dune-cache}"
  dune build tools/gen_kernel/gen_kernel.exe >/dev/null 2>&1 ||
    fail "could not build tools/gen_kernel"
  dune exec tools/gen_kernel/gen_kernel.exe -- "$WORK/kernel_gen.h" >/dev/null
  diff -q "$WORK/kernel_gen.h" "$ROOT/wasi/nmsimd/kernel_gen.h" >/dev/null ||
    fail "wasi/nmsimd/kernel_gen.h is stale; run: bash scripts/gen-kernel.sh"
fi
for t in wasm-merge wasm-opt wasm-as; do
  real="$(command -v "$t")"
  # shellcheck disable=SC2086
  printf '#!/bin/bash\nexec %s %s "$@"\n' "$real" "$BO" >"$WORK/bin/$t"
  chmod +x "$WORK/bin/$t"
done

echo "== clang: $(clang --version | head -1)"
clang "${CFLAGS[@]}" -o "$WORK/kernel.wasm" "$SRC_C"
kernel_size=$(wc -c <"$WORK/kernel.wasm")
wasm-objdump -x "$WORK/kernel.wasm" >"$WORK/kernel.dump" 2>/dev/null || true
wasm-objdump -d "$WORK/kernel.wasm" >"$WORK/kernel.dis" 2>/dev/null || true
kernel_v128=$(grep -ci 'v128' "$WORK/kernel.dis" || true)
kernel_shuffle=$(grep -c 'i8x16.shuffle' "$WORK/kernel.dis" || true)
echo "kernel.wasm $kernel_size B, $kernel_v128 v128 instructions ($kernel_shuffle i8x16.shuffle)"

# 2. the kernel module's own invariants
[ "$kernel_v128" -ge 100 ] || fail "kernel has only $kernel_v128 v128 instructions"
[ "$kernel_shuffle" -ge 8 ] || fail "kernel has only $kernel_shuffle i8x16.shuffle"
[ "$(grep -c '<- env.memory' "$WORK/kernel.dump" || true)" = 1 ] ||
  fail "the kernel must import exactly one env.memory"
grep -q '^Memory\[' "$WORK/kernel.dump" &&
  fail "the kernel declares a memory; it must import the host's (--import-memory)"
if grep -qE '^Data\[|struct\.new|array\.new|\(type \(struct|\(type \(array' "$WORK/kernel.dump"; then
  fail "the kernel carries data segments or WasmGC types; it must be a plain module"
fi
for sym in nm_arena_init nm_ctr_xor nm_ghash nm_subword4; do
  grep -q "<$sym> -> \"$sym\"" "$WORK/kernel.dump" ||
    fail "the kernel does not export $sym"
done

# 3. merge: kernel module + ABI shim -> one runtime module
echo "== merge (binaryen $(wasm-merge --version 2>&1 | head -1))"
PATH="$WORK/bin:$PATH" wasm-merge "$WORK/kernel.wasm" kernel "$SRC_WAT" shim \
  -o "$OUT" || fail "wasm-merge could not merge kernel + shim"
wasm-objdump -x "$OUT" >"$WORK/merged.dump" 2>/dev/null || true
merged_size=$(wc -c <"$OUT")
mem_imports=$(grep -c '<- env.memory' "$WORK/merged.dump" || true)
mem_decls=$(grep -c '^Memory\[' "$WORK/merged.dump" || true)
echo "nmsimd.wasm $merged_size B, $mem_imports memory imports, $mem_decls memory declarations"
[ "$mem_imports" = 2 ] ||
  fail "expected 2 aliasing env.memory imports (kernel + shim), found $mem_imports"
[ "$mem_decls" = 0 ] ||
  fail "the merged module declares $mem_decls memory; the shim must declare none"
[ "$merged_size" -lt 30000 ] || fail "the merged module grew past 30 KB: $merged_size B"

REQUIRED_EXPORTS=(
  caml_nmbuf_grow caml_nmbuf_memory_bytes caml_nmbuf_get8 caml_nmbuf_set8
  caml_nmbuf_fill caml_nmbuf_blit_in caml_nmbuf_blit_out
  caml_nmsimd_ctr_xor_buf caml_nmsimd_ghash_buf
  caml_nmsimd_v128_logand_lo caml_nmsimd_v128_logand_hi
  caml_nmsimd_v128_logor_lo caml_nmsimd_v128_logor_hi
  caml_nmsimd_v128_logxor_lo caml_nmsimd_v128_logxor_hi
  caml_nmsimd_v128_logandnot_lo caml_nmsimd_v128_logandnot_hi
  caml_nmsimd_v128_lognot_lo caml_nmsimd_v128_lognot_hi
  caml_nmsimd_v128_bitselect_lo caml_nmsimd_v128_bitselect_hi
  caml_nmsimd_v128_add32_lo caml_nmsimd_v128_add32_hi
  caml_nmsimd_v128_sub32_lo caml_nmsimd_v128_sub32_hi
  caml_nmsimd_v128_cmpeq32_lo caml_nmsimd_v128_cmpeq32_hi
  caml_nmsimd_v128_add8_lo caml_nmsimd_v128_add8_hi
  caml_nmsimd_v128_shl32_lo caml_nmsimd_v128_shl32_hi
  caml_nmsimd_v128_shr32_lo caml_nmsimd_v128_shr32_hi
  caml_nmsimd_v128_extract32_i32
  caml_nmsimd_v128_shuffle8_lo caml_nmsimd_v128_shuffle8_hi
  caml_nmsimd_abi_ident caml_nmsimd_abi_add caml_nmsimd_abi_blen
  caml_nmsimd_abi_bget caml_nmsimd_abi_i64x2 caml_nmsimd_abi_subword4
)
exports=$(grep -c '(export "caml_' "$SRC_WAT" || true)
echo "exports: $exports exported functions in the shim"
[ "$exports" = "${#REQUIRED_EXPORTS[@]}" ] ||
  fail "$exports exports, expected exactly ${#REQUIRED_EXPORTS[@]} (no dead exports)"
for sym in "${REQUIRED_EXPORTS[@]}"; do
  grep -q "(export \"$sym\"" "$SRC_WAT" || fail "missing export $sym in the shim"
done

# 4. the shim contains no algorithm.  Strip comments and string literals (the
#    export names legitimately say "ctr_xor"/"ghash"), then look for the
#    vocabulary of the cipher that used to live here.
sed -e 's/;;.*$//' -e 's/"[^"]*"//g' -e 's/\$nm_[a-z0-9_]*//g' "$SRC_WAT" >"$WORK/shim.code"
if grep -nEi 'aes|ghash|sbox|round|transpose|shuffle|gmul|ctr' "$WORK/shim.code" >"$WORK/shim.hits"; then
  echo "build-nmsimd-kernel: FAIL: the WAT still contains algorithm vocabulary:" >&2
  cat "$WORK/shim.hits" >&2
  exit 1
fi
grep -q 'i8x16.shuffle' "$SRC_WAT" && fail "the WAT contains an i8x16.shuffle network"
lines=$(grep -c '' "$SRC_WAT")
echo "shim: $lines lines, no AES/GHASH/transpose/round/shuffle vocabulary"
[ "$lines" -lt 300 ] || fail "the shim is $lines lines; ABI glue must stay under 300"

# 5. determinism: compile + merge twice from the same source, compare hashes
sha_of() {
  local dir="$1"
  clang "${CFLAGS[@]}" -o "$dir/kernel.wasm" "$SRC_C"
  PATH="$WORK/bin:$PATH" wasm-merge "$dir/kernel.wasm" kernel "$SRC_WAT" shim \
    -o "$dir/nmsimd.wasm"
  sha256sum "$dir/nmsimd.wasm" | cut -d' ' -f1
}
echo "== determinism (two independent builds)"
mkdir -p "$WORK/d1" "$WORK/d2"
sha1=$(sha_of "$WORK/d1")
sha2=$(sha_of "$WORK/d2")
[ "$sha1" = "$sha2" ] || fail "two builds differ: $sha1 vs $sha2"
sha=$(sha256sum "$OUT" | cut -d' ' -f1)
[ "$sha" = "$sha1" ] || fail "the shipped module hash does not match the rebuild ($sha vs $sha1)"
echo "sha256 $sha (identical across two builds)"

if [ "${1:-}" = "--no-link" ]; then
  echo "build-nmsimd-kernel: OK (kernel $kernel_size B, module $merged_size B, $lines-line shim; link skipped)"
  exit 0
fi

# 6. link into a real artifact and run the ABI shapes
echo "== link into a wasm_of_ocaml artifact"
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
eval "$(opam env --switch=ocaml --set-switch 2>/dev/null)" || true
( cd "$WORK" && dune build ./probe.bc ) >/dev/null

if ! PATH="$WORK/bin:$PATH" wasm_of_ocaml --enable wasi "$OUT" \
     "$WORK/_build/default/probe.bc" -o "$WORK/probe.js" 2>"$WORK/link.err"; then
  echo "build-nmsimd-kernel: FAIL: wasm_of_ocaml could not link nmsimd.wasm" >&2
  grep -m5 -E 'Type mismatch|is not a subtype|error|Fatal|conflict' "$WORK/link.err" >&2 || true
  exit 1
fi
echo "LINKED"
wasm-dis "$WORK/probe.assets/code.wasm" -o "$WORK/art.dis" 2>/dev/null || true
artifact_v128=$(grep -oE 'i8x16\.[a-z_]+|i64x2\.[a-z_]+|i32x4\.[a-z_]+|v128\.[a-z]+' \
  "$WORK/art.dis" | wc -l)
# The probe program calls only the abi_* shapes, so wasm_of_ocaml's whole-program
# DCE drops the CTR/GHASH kernels it never reaches; what this line proves is
# that SIMD instructions (the S-box splat path) survive the injection.  The
# kernels' presence in the shipped artifacts is asserted by build-wasi.sh, and
# their behaviour by scripts/check-nmsimd-v128.sh.
echo "artifact: $artifact_v128 SIMD instructions after the merge"
[ "$artifact_v128" -ge 1 ] || fail "no SIMD instruction survived the merge"

echo "== run under wasmtime"
got=$(wasmtime -W=all-proposals=y "$WORK/probe.assets/code.wasm" 2>&1)
want="ABI-ident 7 = 7
ABI-add 20 22 = 42
ABI-bytes len 5 first 104 last 111
ABI-i64x2 1000000002
ABI-subword4 63636363"
if [ "$got" != "$want" ]; then
  echo "build-nmsimd-kernel: FAIL: the artifact did not print the expected lines" >&2
  printf 'got:\n%s\nwant:\n%s\n' "$got" "$want" >&2
  exit 1
fi
printf '%s\n' "$got" | sed 's/^/  /'
echo "build-nmsimd-kernel: OK (C kernel $kernel_size B, module $merged_size B, $lines-line WAT shim, SIMD inside, five ABI shapes run)"