#!/bin/bash
# Probe 15b: which property blocks Heap2Local on boxed SIMD values?
#   a = (ref $reg) params, immutable field   (no ref.cast)
#   b = (ref $reg) params, mutable field
#   c = (ref eq)  params, immutable field    (ref.cast present)
set -e
eval "$(opam env)"
W=/tmp/probe-opt2; rm -rf $W; mkdir -p $W; cd $W
FEAT="--enable-gc --enable-simd --enable-reference-types --enable-multivalue --enable-strings --enable-tail-call"

counts () {
  wasm-dis "$1" -o "$1.wat" >/dev/null 2>&1 || { echo "  (no text)"; return; }
  printf "  struct.new=%-3s ref.cast=%-3s call=%-3s\n" \
    "$(grep -c 'struct.new' "$1.wat" || true)" \
    "$(grep -c 'ref.cast' "$1.wat" || true)" \
    "$(grep -c '(call ' "$1.wat" || true)"
}

for v in a b c; do
  cp "/src/scripts/probes/nm-probe15$v.wat" "$v.wat"
  wasm-as $FEAT "$v.wat" -o "$v.wasm"
  echo "=== variant $v  (input)"; counts "$v.wasm"
  for flags in "-O3 --closed-world" "-O3 --closed-world --inlining-optimizing --heap2local" "-O3 --closed-world --inlining-optimizing --heap2local --gufa"; do
    n=$(echo "$flags" | tr -d ' -')
    if wasm-opt $FEAT $flags "$v.wasm" -o "$v.$n.wasm" 2>"$v.$n.err"; then
      echo "  --- $(echo $flags | sed 's/--closed-world//;s/--inlining-optimizing//;s/--heap2local/H2L/;s/--gufa/+gufa/;s/-O3/O3/')"; counts "$v.$n.wasm"
    else
      echo "  --- $flags FAILED: $(head -1 "$v.$n.err")"
    fi
  done
done