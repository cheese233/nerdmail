#!/usr/bin/env bash
# Gate for the Coq-verified rule layer (lib/nmverified).
#
# Runs inside the development container (coqc, coq_makefile, ocamlc on PATH;
# scripts/in-container.sh evaluates `opam env` before calling this script).
#
# What it enforces:
#   1. no proof escape hatches: no Admitted / admit / Axiom / Parameter /
#      Conjecture anywhere in lib/nmverified/theories;
#   2. `make -C lib/nmverified` type-checks every theory and regenerates
#      lib/nmverified_ocaml/ (checked in, so dune needs no Coq);
#   3. extraction determinism: two independent fresh extractions must be
#      byte-identical;
#   4. the checked-in extracted OCaml must equal a fresh extraction (a stale
#      checked-in module fails the gate);
#   5. the extracted modules must compile against the OCaml standard library
#      alone (compiled with `ocamlc -c` in an otherwise empty directory).
#
# The list below pairs the checked-in OCaml module names with the Coq theory
# names.  The only rename is NmSimd -> Nmsimd_ref: the theory is NmSimd.v,
# the public reference module of lib/nmsimd is Nmsimd_ref.
#
# Usage: bash scripts/check-coq.sh   (or `wslc ... in-container.sh check`)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COQDIR="$ROOT/lib/nmverified"
OUTDIR="$ROOT/lib/nmverified_ocaml"
MODULES="NmTime NmPerms NmCert NmPad NmNonce NmMkem NmLog Nmsimd_ref NmGen NmLc"
COQMODULES="NmTime NmPerms NmCert NmPad NmNonce NmMkem NmLog NmSimd NmGen NmLc"
EXTRACT="$COQDIR/theories/NmExtract.v"

log() { printf 'check-coq: %s\n' "$*"; }
die() { printf 'check-coq: FAIL: %s\n' "$*" >&2; exit 1; }

[ -f "$EXTRACT" ] || die "missing extraction driver: $EXTRACT"
[ -f "$COQDIR/_CoqProject" ] || die "missing $COQDIR/_CoqProject"

# 1. No Admitted / admit / Axiom / Parameter / Conjecture.
if grep -RInE '\b(Admitted|admit|Axiom|Parameter|Conjecture)\b' \
     "$COQDIR/theories" --include='*.v'; then
  die "forbidden assumption keyword in lib/nmverified/theories"
fi
log "no Admitted / admit / Axiom / Parameter / Conjecture"

# 0. Snapshot the checked-in extraction before `make` rewrites it.
SNAP="$(mktemp -d)"
for m in $MODULES; do
  for ext in ml mli; do
    [ -f "$OUTDIR/$m.$ext" ] || die "missing checked-in extraction: $OUTDIR/$m.$ext"
    cp "$OUTDIR/$m.$ext" "$SNAP/"
  done
done

# 2. Build every theory and regenerate the extracted OCaml.  The Makefile also
#    compiles the generated modules with ocamlc in a scratch directory.
make -C "$COQDIR" all

# 3./4. Determinism and freshness.
T1="$(mktemp -d)"
T2="$(mktemp -d)"
extract_into() {
  local dir="$1" i m c
  ( cd "$dir" && coqc -q -Q "$COQDIR/theories" "" "$EXTRACT" )
  i=1
  for m in $MODULES; do
    c="$(echo "$COQMODULES" | cut -d' ' -f"$i")"
    if [ "$c" != "$m" ]; then
      mv "$dir/$c.ml" "$dir/$m.ml"
      mv "$dir/$c.mli" "$dir/$m.mli"
    fi
    sed -i '/^open Datatypes$/d' "$dir/$m.ml" "$dir/$m.mli"
    i=$((i + 1))
  done
  for m in $MODULES; do
    for ext in ml mli; do
      [ -f "$dir/$m.$ext" ] || die "fresh extraction did not produce $m.$ext"
    done
  done
}
extract_into "$T1"
extract_into "$T2"
for m in $MODULES; do
  for ext in ml mli; do
    if ! diff -u "$T1/$m.$ext" "$T2/$m.$ext" >/dev/null; then
      die "extraction is not deterministic: $m.$ext"
    fi
    if ! diff -u "$SNAP/$m.$ext" "$T1/$m.$ext" >/dev/null; then
      die "checked-in $m.$ext differs from a fresh extraction;" \
          "run 'make -C lib/nmverified' and commit the result"
    fi
  done
done
log "extraction is deterministic and matches the checked-in OCaml"

# 5. Standard library only: compile the modules in a clean directory.
PKG="$(mktemp -d)"
for m in $MODULES; do
  cp "$T1/$m.ml" "$T1/$m.mli" "$PKG/"
done
if ! ( cd "$PKG" && for m in $MODULES; do ocamlc -c "$m.mli" && ocamlc -c "$m.ml"; done ); then
  die "extracted modules do not compile against the OCaml standard library alone"
fi
log "extracted modules compile against the OCaml standard library alone"

rm -rf "$SNAP" "$T1" "$T2" "$PKG"
log "Coq gate green"