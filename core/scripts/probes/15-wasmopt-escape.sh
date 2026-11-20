#!/bin/bash
# Probe 15: can whole-program wasm-opt (inlining + heap2local) turn "boxed
# SIMD values" back into raw v128 operations?
#
# binaryen's GC passes need --closed-world (it is legitimate for a
# self-contained artifact), and wabt cannot read GC modules, so inspection goes
# through binaryen's own .wat output.
set -e
eval "$(opam env)"
W=/tmp/probe-opt; rm -rf $W; mkdir -p $W; cd $W
cp /src/scripts/probes/nm-probe15.wat in.wat

FEAT="--enable-gc --enable-simd --enable-reference-types --enable-multivalue --enable-strings --enable-tail-call"

wasm-as $FEAT in.wat -o in.wasm
echo "input: $(stat -c %s in.wasm) bytes"

show () {
  wasm-dis "$1" -o "$2.wat" >/dev/null 2>&1 || { echo "  (text dump failed)"; return; }
  printf "  struct.new=%-3s ref.cast=%-3s call=%-3s v128.op=%-3s size=%s\n" \
    "$(grep -c 'struct.new' "$2.wat" || true)" \
    "$(grep -c 'ref.cast' "$2.wat" || true)" \
    "$(grep -c '(call ' "$2.wat" || true)" \
    "$(grep -cE 'v128\.(xor|and)' "$2.wat" || true)" \
    "$(stat -c %s "$2.wat")"
}

echo "=== before"; show in.wasm before
for flags in "-O3" "-O3 --closed-world" "-O3 --closed-world --heap2local" "-O3 --closed-world --inlining-optimizing --heap2local" "-O3 --closed-world --inlining-optimizing --heap2local --gufa --type-refining"; do
  n=$(echo "$flags" | tr -d ' -')
  echo "=== $flags"
  if wasm-opt $FEAT $flags in.wasm -o "o$n.wasm" 2>"e$n.txt"; then
    show "o$n.wasm" "o$n"
  else
    echo "  FAILED:"; head -3 "e$n.txt" | sed 's/^/    /'
  fi
done

echo
echo "=== body of chain after the strongest pass set (if struct.new survives, escape analysis failed):"
grep -A24 'func \$chain\|(func (;2;)' "oO3closedworldinliningoptimizingheap2localgufatyperefining.wat" 2>/dev/null | head -26 \
  || ls *.wat