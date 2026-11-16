#!/bin/bash
# Probe 2b: link our own v128 .wat as a wasm_of_ocaml RUNTIME_FILE and call it
# through an `external`.  -no-check-prims is what makes the bytecode linker
# accept a primitive that only the wasm runtime provides.
set -e
eval "$(opam env)"
W=/tmp/probe3; rm -rf $W; mkdir -p $W/extp; cd $W

cat > nmprobe.wat <<'WAT'
(module
  (func (export "caml_nmprobe_add") (param $a i32) (param $b i32) (result i32)
    (local $v v128)
    (local.set $v (i32x4.splat (local.get $a)))
    (local.set $v (i32x4.add (local.get $v) (i32x4.splat (local.get $b))))
    (i32x4.extract_lane 0 (local.get $v)))
  (func (export "caml_nmprobe_hi") (param $a i32) (result i32)
    (local $v v128)
    (local.set $v (i8x16.splat (local.get $a)))
    (i8x16.extract_lane 15 (local.get $v))))
WAT

cat > extp/ext.ml <<'ML'
external nmprobe_add : int -> int -> int = "caml_nmprobe_add"
external nmprobe_hi : int -> int = "caml_nmprobe_hi"

let () =
  Printf.printf "nmprobe_add 20 22 = %d\n%!" (nmprobe_add 20 22);
  Printf.printf "nmprobe_hi 200 = %d\n%!" (nmprobe_hi 200)
ML
cat > extp/dune <<'D'
(executable (name ext) (modes byte)
 (flags (:standard -no-check-prims)))
D
cat > extp/dune-project <<'D'
(lang dune 3.22)
D
( cd extp && dune build ./ext.bc 2>&1 | tail -3 )

echo "--- compile with our wat as RUNTIME_FILE:"
wasm_of_ocaml --enable wasi nmprobe.wat extp/_build/default/ext.bc -o ext.js 2>&1 | tail -6
echo "--- exports containing nmprobe:"
wasm-objdump -x ext.assets/code.wasm 2>/dev/null | grep -i nmprobe | head
echo "--- run under wasmtime (all proposals, incl. simd):"
wasmtime -W=all-proposals=y ext.assets/code.wasm 2>&1 | tail -6
echo "--- run WITHOUT simd proposal enabled:"
wasmtime -W=all-proposals=y -W=simd=n ext.assets/code.wasm 2>&1 | tail -3 || true