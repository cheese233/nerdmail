#!/bin/bash
# Probe: can a user runtime module be linked if it is a pre-assembled .wasm with
# explicit function types instead of a .wat?  (the .wat path fails with a
# binaryen GC "exact heap type" mismatch)
set -e
eval "$(opam env)"
W=/tmp/p6; rm -rf $W; mkdir -p $W/bin $W/p; cd $W
for t in wasm-merge wasm-opt wasm-as; do
  R=$(command -v $t)
  printf '#!/bin/bash\nexec %s --enable-simd "$@"\n' "$R" > bin/$t
  chmod +x bin/$t
done
cat > p/dune-project <<'D'
(lang dune 3.22)
D
cat > p/dune <<'D'
(executable (name t) (modes byte) (flags (:standard -no-check-prims)))
D
cat > p/t.ml <<'ML'
external v1 : unit -> int = "caml_v1"
let () = Printf.printf "v1=%d\n" (v1 ())
ML
( cd p && dune build ./t.bc >/dev/null 2>&1 )

try_one () {
  label=$1; shift
  if PATH=$W/bin:$PATH wasm_of_ocaml --enable wasi "$@" p/_build/default/t.bc -o o.js 2>e.txt; then
    echo "[$label] LINKED"
    wasmtime -W=all-proposals=y o.assets/code.wasm 2>&1 | head -2 | sed 's/^/    /'
  else
    echo "[$label] MERGE FAILED: $(grep -m1 -E "Type mismatch|Fatal|error|mismatch" e.txt | cut -c1-150)"
  fi
  rm -rf o.js o.assets e.txt
}

cat > nm.wat <<'WAT'
(module
  (type $t (func (result i32)))
  (func $caml_v1 (type $t) (export "caml_v1") (i32.const 42)))
WAT
wasm-as --enable-gc --enable-reference-types --enable-multivalue nm.wat -o nm.wasm
try_one "A pre-assembled .wasm" nm.wasm
try_one "B .wat" nm.wat

cat > nm3.wat <<'WAT'
(module
  (type $t (func (result i32)))
  (func $caml_v1 (type $t) (export "caml_v1")
    (i32x4.extract_lane 0 (i32x4.splat (i32.const 42)))))
WAT
wasm-as --enable-gc --enable-simd --enable-reference-types nm3.wat -o nm3.wasm
try_one "C .wasm with v128" nm3.wasm

# D: does the house style help — the shipped runtime modules use a preprocessor
# and are passed by dune; try a module that *imports* libc memory like blake2.wat
cat > nm4.wat <<'WAT'
(module
  (import "libc" "memory" (memory $mem 1))
  (type $t (func (param i32) (result i32)))
  (func $caml_v1 (type $t) (export "caml_v1")
    (i32x4.extract_lane 0 (v128.load (local.get 0)))))
WAT
wasm-as --enable-gc --enable-simd --enable-multivalue nm4.wat -o nm4.wasm
try_one "D .wasm importing libc memory" nm4.wasm