#!/usr/bin/env bash
# Static seal-only audit of the WASI artifacts (docs/CRYPTO-CORE.md §3.4, §4).
#
#   1. build dist/nmcore.wasm and dist/nmkem.wasm if absent (scripts/build-wasi.sh);
#   2. assert the WASI preview1 import surface is inside the justified allow-list;
#   3. assert the export table is exactly the OCaml/WASI baseline and has no
#      decryption-looking or custom entry point;
#   4. decryption canary: the "NMSEAL_CANARY_*" literals exist only in the
#      full-profile code.  The release build's dead-code elimination must keep
#      them out of nmcore.wasm and keep them in nmkem.wasm;
#   5. record dist/nmcore.wasm.sha256 and the export-table hash (dist/
#      nmcore.exports.txt + .sha256), the value §4's release.json carries.
#
# The canary search is not a naive `grep` of ASCII.  wasm_of_ocaml 6.5.0 stores
# OCaml string constants as WasmGC arrays of code points, serialized as
# `i32.const` init expressions with a non-canonical two-byte LEB128 per
# character: for each byte c the binary contains `41 (c|0x80) 00`.  The audit
# searches that encoding, the raw/UTF-16 forms, and the `(c|0x80) 00` form, and
# it fails loudly if its own detector cannot find the canaries in nmkem.wasm.
#
# Runs inside scripts/in-container.sh; exits non-zero with a clear message on
# any violation.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
DIST="$ROOT/dist"

CANARIES=(
  NMSEAL_CANARY_AEAD_OPEN
  NMSEAL_CANARY_MKEM_DECAP
  NMSEAL_CANARY_KEM_FROM_SEED
  NMSEAL_CANARY_KEM_GENERATE
  NMSEAL_CANARY_ED_FROM_SEED
  NMSEAL_CANARY_FULL_PROFILE
)

# Justified WASI preview1 allow-list, measured from the built modules:
#   fd_write             stdout/stderr (Printf, print_endline)
#   fd_read              stdin (the `invoke -` form)
#   fd_seek              the OCaml runtime's buffered channels
#   random_get           the host entropy behind `use_host_entropy`
#   proc_exit            `exit`
#   args_get/args_sizes_get     `Sys.argv` (the command interface)
#   environ_get/environ_sizes_get   environment probing (kept for the runtime)
#   clock_time_get       Sys.time in the bench throughput command (P12); a
#                        monotonic clock read, not a decryption capability
# Nothing else is imported: no filesystem, no sockets.
ALLOWED_IMPORTS=(
  fd_write fd_read fd_seek random_get proc_exit
  args_get args_sizes_get environ_get environ_sizes_get clock_time_get
)

# The OCaml/WASI command baseline.  The Worker artifact is a command, so the
# only exports are its memory and `_start`; there is no custom entry point.
ALLOWED_EXPORTS=( _start memory )

FAILURES=0
fail() {
  echo "FAIL: $*" >&2
  FAILURES=$((FAILURES + 1))
}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

if [ ! -f "$DIST/nmcore.wasm" ] || [ ! -f "$DIST/nmkem.wasm" ]; then
  echo "check-seal-only: artifacts absent, building"
  bash "$ROOT/scripts/build-wasi.sh"
fi

for art in nmcore nmkem; do
  [ -f "$DIST/$art.wasm" ] || fail "missing dist/$art.wasm after build"
done
if [ "$FAILURES" -ne 0 ]; then
  echo "check-seal-only: FAIL ($FAILURES violation(s))" >&2
  exit 1
fi

audit_imports() {
  local name=$1 file=$2
  local -a imports=()
  local imp ok
  # wasm-objdump does not understand WasmGC type sections and exits non-zero
  # after printing the sections we need; capture once and ignore its status.
  wasm-objdump -x "$file" >"$TMP/$name.dump" 2>/dev/null || true
  mapfile -t imports < <(
    sed -n '/^Import\[/,/^Function\[/p' "$TMP/$name.dump" |
      sed -n 's/^.*<- //p' |
      sort -u
  )
  echo "imports $name: ${imports[*]:-<none>}"
  for imp in "${imports[@]}"; do
    [ -n "$imp" ] || continue
    case "$imp" in
      wasi_snapshot_preview1.*)
        local fn="${imp#wasi_snapshot_preview1.}"
        ok=0
        for allowed in "${ALLOWED_IMPORTS[@]}"; do
          if [ "$fn" = "$allowed" ]; then ok=1; fi
        done
        if [ "$ok" -ne 1 ]; then
          fail "$name imports $imp, outside the WASI preview1 allow-list"
        fi
        ;;
      *)
        fail "$name imports $imp (only wasi_snapshot_preview1 is allowed)"
        ;;
    esac
  done
}

audit_exports() {
  local name=$1 file=$2
  local -a exports=()
  local exp ok
  wasm-objdump -x "$file" >"$TMP/$name.dump" 2>/dev/null || true
  mapfile -t exports < <(
    sed -n '/^Export\[/,/^Elem\[/p' "$TMP/$name.dump" |
      sed -n 's/^.*-> "\(.*\)"$/\1/p' |
      sort -u
  )
  echo "exports $name: ${exports[*]:-<none>}"
  for exp in "${exports[@]}"; do
    [ -n "$exp" ] || continue
    ok=0
    for allowed in "${ALLOWED_EXPORTS[@]}"; do
      if [ "$exp" = "$allowed" ]; then ok=1; fi
    done
    if [ "$ok" -ne 1 ]; then
      fail "$name exports \"$exp\": the artifact must be a plain WASI command"
    fi
    case "$exp" in
      *open* | *decap* | *kem_from* | *ed_from* | *rsa* | *ecdsa* | *full*)
        fail "$name exports a decryption-shaped entry point: $exp"
        ;;
    esac
  done
}

# The per-character encodings were observed by differential compilation of a
# two-line program (see docs/WASI.md §4); the raw and UTF-16 forms are kept so
# a future wasm_of_ocaml that stores literals differently is still covered.
canary_hex_patterns() {
  local s=$1
  local raw out i c code byte
  raw=$(printf '%s' "$s" | od -An -v -tx1 | tr -d ' \n')
  printf '%s\n' "$raw"

  out=""
  for ((i = 0; i < ${#s}; i++)); do
    c=${s:i:1}
    code=$(printf '%d' "'$c")
    printf -v byte '%02x' $(((code | 128) & 255))
    out+="41${byte}00"
  done
  printf '%s\n' "$out"

  out=""
  for ((i = 0; i < ${#s}; i++)); do
    c=${s:i:1}
    code=$(printf '%d' "'$c")
    printf -v byte '%02x' $(((code | 128) & 255))
    out+="${byte}00"
  done
  printf '%s\n' "$out"

  printf '%s' "$s" | iconv -f UTF-8 -t UTF-16LE 2>/dev/null |
    od -An -v -tx1 | tr -d ' \n' || true
  printf '\n'
}

canary_present() {
  local hexfile=$1 s=$2 pat
  while IFS= read -r pat; do
    [ -n "$pat" ] || continue
    if grep -q -F -- "$pat" "$hexfile"; then return 0; fi
  done < <(canary_hex_patterns "$s")
  return 1
}

echo "== imports / exports"
audit_imports nmcore "$DIST/nmcore.wasm"
audit_imports nmkem "$DIST/nmkem.wasm"
audit_exports nmcore "$DIST/nmcore.wasm"
audit_exports nmkem "$DIST/nmkem.wasm"

echo "== decryption canaries"
od -An -v -tx1 "$DIST/nmcore.wasm" | tr -d ' \n' >"$TMP/nmcore.hex"
od -An -v -tx1 "$DIST/nmkem.wasm" | tr -d ' \n' >"$TMP/nmkem.hex"
for canary in "${CANARIES[@]}"; do
  if canary_present "$TMP/nmcore.hex" "$canary"; then
    fail "nmcore.wasm contains $canary: decryption code reached the seal artifact"
  else
    echo "PASS $canary absent from nmcore.wasm"
  fi
  if canary_present "$TMP/nmkem.hex" "$canary"; then
    echo "PASS $canary present in nmkem.wasm"
  else
    fail "nmkem.wasm lacks $canary: the canary detector or the full build is broken"
  fi
done

echo "== hashes (§4 release record)"
nmcore_size=$(wc -c <"$DIST/nmcore.wasm")
nmkem_size=$(wc -c <"$DIST/nmkem.wasm")
nmcore_sha=$(sha256sum "$DIST/nmcore.wasm" | awk '{print $1}')
nmkem_sha=$(sha256sum "$DIST/nmkem.wasm" | awk '{print $1}')
printf '%s  nmcore.wasm\n' "$nmcore_sha" >"$DIST/nmcore.wasm.sha256"
printf '%s  nmkem.wasm\n' "$nmkem_sha" >"$DIST/nmkem.wasm.sha256"

wasm-objdump -x "$DIST/nmcore.wasm" >"$TMP/nmcore.dump" 2>/dev/null || true
sed -n '/^Export\[/,/^Elem\[/p' "$TMP/nmcore.dump" >"$DIST/nmcore.exports.txt"
exports_sha=$(sha256sum "$DIST/nmcore.exports.txt" | awk '{print $1}')
printf '%s  nmcore.exports.txt\n' "$exports_sha" >"$DIST/nmcore.exports.sha256"

echo "nmcore.wasm            $nmcore_size bytes  sha256 $nmcore_sha"
echo "nmkem.wasm             $nmkem_size bytes  sha256 $nmkem_sha"
echo "nmcore export table    sha256 $exports_sha"

if [ "$FAILURES" -ne 0 ]; then
  echo "check-seal-only: FAIL ($FAILURES violation(s))" >&2
  exit 1
fi

echo "check-seal-only: PASS"