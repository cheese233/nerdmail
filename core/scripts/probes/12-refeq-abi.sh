#!/bin/bash
# Probe 12: the documented ABI from
# https://ocsigen.org/js_of_ocaml/latest/js_of_ocaml/wasm_runtime.html
#   "Define a primitive by exporting a Wasm function with parameters and
#    return value of type `(ref eq)`"
# Earlier probes exported raw i32/i64, which the merge rejects with an
# exact-heap-type mismatch.  This one uses (ref eq) throughout, and also
# exercises the documented data representation:
#   (type $bytes (array (mut i8)))      -- strings/bytes
#   (import "env" "Int64_val" ...)      -- (ref eq) -> i64
#   (import "env" "caml_copy_int64" ...)-- i64 -> (ref eq)
set -e
eval "$(opam env)"
W=/tmp/probe-refeq; rm -rf $W; mkdir -p $W/bin $W/p; cd $W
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
external ident : 'a -> 'a = "caml_refeq_ident"
external int_add : int -> int -> int = "caml_refeq_int_add"
external v128_xor_hi : int64 -> int64 -> int64 = "caml_refeq_v128_xor_hi"
external bytes_sum : bytes -> int = "caml_refeq_bytes_sum"

let () =
  Printf.printf "ident 7 = %d\n%!" (ident 7);
  Printf.printf "int_add 20 22 = %d\n%!" (int_add 20 22);
  Printf.printf "v128_xor_hi 0x0f 0x33 = %Ld (expect 60)\n%!"
    (v128_xor_hi 0x0fL 0x33L);
  Printf.printf "bytes_sum = %d (expect 78)\n%!"
    (bytes_sum (Bytes.of_string "hello"))
ML
( cd p && dune build ./t.bc 2>&1 | tail -3 )

cat > nm.wat <<'WAT'
(module
  ;; The documented representation: bytes/strings are GC arrays of i8.
  (type $bytes (array (mut i8)))
  ;; Conversions the docs tell you to import.
  (import "env" "Int64_val" (func $Int64_val (param (ref eq)) (result i64)))
  (import "env" "caml_copy_int64" (func $caml_copy_int64 (param i64) (result (ref eq))))
  (import "env" "caml_copy_int32" (func $caml_copy_int32 (param i32) (result (ref eq))))

  ;; (ref eq) -> (ref eq), the identity: proves the import/export types line up.
  (func (export "caml_refeq_ident") (param $x (ref eq)) (result (ref eq))
    (local.get $x))

  ;; two OCaml ints (i31) -> OCaml int
  (func (export "caml_refeq_int_add") (param $a (ref eq)) (param $b (ref eq))
        (result (ref eq))
    (call $caml_copy_int32
      (i32.add (i31.get_s (ref.cast (ref i31) (local.get $a)))
               (i31.get_s (ref.cast (ref i31) (local.get $b))))))

  ;; v128 crossing the boundary as two i64 halves, with a real SIMD op
  (func (export "caml_refeq_v128_xor_hi") (param $lo (ref eq)) (param $hi (ref eq))
        (result (ref eq))
    (call $caml_copy_int64
      (i64x2.extract_lane 1
        (i64x2.replace_lane 1
          (i64x2.splat (call $Int64_val (local.get $hi)))
          (i64x2.extract_lane 0
            (i64x2.mul
              (i64x2.splat (call $Int64_val (local.get $lo)))
              (i64x2.splat (call $Int64_val (local.get $hi)))))))))

  ;; read a $bytes array from inside wasm (no copy, no linear memory)
  (func (export "caml_refeq_bytes_sum") (param $b (ref eq)) (result (ref eq))
    (local $i i32) (local $acc i32)
    (local $arr (ref $bytes))
    (local.set $arr (ref.cast (ref $bytes) (local.get $b)))
    (block $done
      (loop $l
        (br_if $done (i32.ge_u (local.get $i)
                      (array.len (local.get $arr))))
        (local.set $acc (i32.add (local.get $acc)
                          (array.get_u $bytes (local.get $arr) (local.get $i))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $l)))
    (call $caml_copy_int32 (local.get $acc))))
WAT

echo "=== link (with the --enable-simd wrappers on PATH) ==="
if PATH=$W/bin:$PATH wasm_of_ocaml --enable wasi nm.wat p/_build/default/t.bc -o o.js 2>err.txt; then
  echo "LINKED"
  echo "--- run:"
  wasmtime -W=all-proposals=y o.assets/code.wasm 2>&1 | head -8
  echo "--- v128 instructions in artifact:"
  wasm-objdump -d o.assets/code.wasm | grep -cE "i64x2|i32x4|i8x16|v128" || true
else
  echo "MERGE FAILED:"; grep -m3 -E "Type mismatch|Fatal|error|mismatch" err.txt | cut -c1-200
fi

echo
echo "=== same thing WITHOUT the simd wrapper (no v128 in the module yet) ==="
sed '/i64x2\|v128/p' /dev/null >/dev/null
cat > nm2.wat <<'WAT'
(module
  (type $bytes (array (mut i8)))
  (import "env" "caml_copy_int32" (func $caml_copy_int32 (param i32) (result (ref eq))))
  (func (export "caml_refeq_ident") (param $x (ref eq)) (result (ref eq))
    (local.get $x)))
WAT
for s in ident int_add bytes_sum v128_xor_hi; do :; done
# rebuild a program that only needs ident
cat > p/t2.ml <<'ML'
external ident : 'a -> 'a = "caml_refeq_ident"
let () = Printf.printf "ident 7 = %d\n" (ident 7)
ML
( cd p && sed -i 's/(name t)/(name t2)/' dune && dune build ./t2.bc 2>&1 | tail -2 )
if wasm_of_ocaml --enable wasi nm2.wat p/_build/default/t2.bc -o o2.js 2>err2.txt; then
  echo "LINKED (no simd wrapper needed)"
  wasmtime -W=all-proposals=y o2.assets/code.wasm 2>&1 | head -3
else
  echo "MERGE FAILED:"; grep -m2 -E "Type mismatch|Fatal|error" err2.txt | cut -c1-200
fi