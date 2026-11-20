#!/bin/bash
# Probe 15c — is the v128 field what blocks Heap2Local, or the exports?
#   d : struct with TWO i64 fields (v128-free), (ref $reg) params, only chain exported
#   e : struct with one v128 field,   (ref $reg) params, only chain exported
# If d collapses and e does not, Heap2Local does not handle v128 fields at all.
set -e
eval "$(opam env)"
W=/tmp/probe-opt3; rm -rf $W; mkdir -p $W; cd $W
FEAT="--enable-gc --enable-simd --enable-reference-types --enable-multivalue --enable-strings --enable-tail-call"

cat > d.wat <<'WAT'
(module
  (type $reg (struct (field i64) (field i64)))
  (func $mk (param $x i64) (result (ref $reg))
    (struct.new $reg (local.get $x) (local.get $x)))
  (func $xor (param $a (ref $reg)) (param $b (ref $reg)) (result (ref $reg))
    (struct.new $reg
      (i64.xor (struct.get $reg 0 (local.get $a)) (struct.get $reg 0 (local.get $b)))
      (i64.xor (struct.get $reg 1 (local.get $a)) (struct.get $reg 1 (local.get $b)))))
  (func (export "chain") (param $n i32) (result i64)
    (local $i i32) (local $a (ref $reg)) (local $b (ref $reg))
    (local.set $a (call $mk (i64.const 5)))
    (local.set $b (call $mk (i64.const 3)))
    (block $done (loop $l
      (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
      (local.set $a (call $xor (local.get $a) (local.get $b)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l)))
    (struct.get $reg 0 (local.get $a))))
WAT

cat > e.wat <<'WAT'
(module
  (type $reg (struct (field v128)))
  (func $mk (param $x i64) (result (ref $reg))
    (struct.new $reg (i64x2.splat (local.get $x))))
  (func $xor (param $a (ref $reg)) (param $b (ref $reg)) (result (ref $reg))
    (struct.new $reg
      (v128.xor (struct.get $reg 0 (local.get $a))
                (struct.get $reg 0 (local.get $b)))))
  (func (export "chain") (param $n i32) (result i64)
    (local $i i32) (local $a (ref $reg)) (local $b (ref $reg))
    (local.set $a (call $mk (i64.const 5)))
    (local.set $b (call $mk (i64.const 3)))
    (block $done (loop $l
      (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
      (local.set $a (call $xor (local.get $a) (local.get $b)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l)))
    (i64x2.extract_lane 0 (struct.get $reg 0 (local.get $a)))))
WAT

counts () {
  wasm-dis "$1" -o "$1.wat" >/dev/null 2>&1 || { echo "  (no text)"; return; }
  printf "  struct.new=%-3s call=%-3s  |  " \
    "$(grep -c 'struct.new' "$1.wat" || true)" "$(grep -c '(call ' "$1.wat" || true)"
  grep -cE 'i64\.xor|v128\.xor' "$1.wat" | sed 's/^/vector-op=/'
}

for v in d e; do
  wasm-as $FEAT "$v.wat" -o "$v.wasm"
  echo "=== $v input"; counts "$v.wasm"
  for flags in "-O3 --closed-world" "-O3 --closed-world --inlining-optimizing --heap2local" "-O3 --closed-world --inlining-optimizing --heap2local --gufa --type-refining --type-merging"; do
    n=$(echo "$flags" | tr -d ' -')
    if wasm-opt $FEAT $flags "$v.wasm" -o "$v.$n.wasm" 2>"$v.$n.err"; then
      echo "  after $(echo $flags | sed 's/--closed-world//;s/--inlining-optimizing//;s/--heap2local/H2L/;s/--gufa/+gufa/;s/--type-refining//;s/--type-merging//;s/-O3/O3/')"
      counts "$v.$n.wasm"
    else
      echo "  $flags FAILED: $(head -1 "$v.$n.err")"
    fi
  done
done