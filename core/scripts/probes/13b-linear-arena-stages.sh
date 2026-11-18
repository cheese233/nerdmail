#!/bin/bash
# Probe 13b: isolate which linear-memory operation traps ("cast failure").
# Runs four separate programs so one trap does not hide the others.
set -e
eval "$(opam env)"
W=/tmp/probe-arena2; rm -rf $W; mkdir -p $W/bin $W/p; cd $W
for t in wasm-merge wasm-opt wasm-as; do
  R=$(command -v $t)
  printf '#!/bin/bash\nexec %s --enable-simd --enable-gc --enable-multimemory "$@"\n' "$R" > bin/$t
  chmod +x bin/$t
done
cat > p/dune-project <<'D'
(lang dune 3.22)
D
cat > p/dune <<'D'
(executables (names t1 t2 t3 t4) (modes byte) (flags (:standard -no-check-prims)))
D
cat > nm.wat <<'WAT'
(module
  (import "env" "memory" (memory $mem 1))
  (import "env" "Int32_val" (func $Int32_val (param (ref eq)) (result i32)))
  (import "env" "caml_copy_int32" (func $caml_copy_int32 (param i32) (result (ref eq))))
  (import "env" "caml_string_length"
    (func $caml_string_length (param (ref eq)) (result i32)))
  (import "env" "caml_string_get"
    (func $caml_string_get (param (ref eq)) (param i32) (result i32)))
  (type $bytes (array (mut i8)))

  (global $base (mut i32) (i32.const 0))
  (global $pages0 (mut i32) (i32.const 0))

  (func (export "caml_nmprobe_sizes") (result (ref eq))
    (global.set $pages0 (memory.size $mem))
    (call $caml_copy_int32 (global.get $pages0)))

  (func (export "caml_nmprobe_grow") (param $pages (ref eq)) (result (ref eq))
    (local $b i32) (local $r i32)
    (local.set $b (i32.mul (memory.size $mem) (i32.const 65536)))
    (local.set $r (memory.grow $mem (call $Int32_val (local.get $pages))))
    (if (i32.eq (local.get $r) (i32.const -1))
      (then (return (call $caml_copy_int32 (i32.const -1)))))
    (global.set $base (local.get $b))
    (call $caml_copy_int32 (local.get $b)))

  (func (export "caml_nmprobe_store_load") (param $off (ref eq)) (result (ref eq))
    (local $a i32)
    (local.set $a (i32.add (global.get $base) (call $Int32_val (local.get $off))))
    (v128.store (local.get $a) (i64x2.splat (i64.const 0x0102030405060708)))
    (call $caml_copy_int32
      (i32.wrap_i64 (i64x2.extract_lane 0 (v128.load (local.get $a))))))

  ;; read a string/bytes through the runtime's own accessors (no ref.cast)
  (func (export "caml_nmprobe_checksum") (param $b (ref eq)) (result (ref eq))
    (local $i i32) (local $n i32) (local $acc i32)
    (local.set $n (call $caml_string_length (local.get $b)))
    (block $done (loop $l
      (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
      (local.set $acc (i32.add (local.get $acc)
        (call $caml_string_get (local.get $b) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l)))
    (call $caml_copy_int32 (local.get $acc)))

  ;; string -> arena with the runtime accessors, then arena -> bytes via cast
  (func (export "caml_nmprobe_copy_in")
        (param $b (ref eq)) (param $len (ref eq)) (result (ref eq))
    (local $i i32) (local $n i32)
    (local.set $n (call $Int32_val (local.get $len)))
    (block $done (loop $l
      (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
      (i32.store8 (i32.add (global.get $base) (local.get $i))
        (call $caml_string_get (local.get $b) (local.get $i)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l)))
    (call $caml_copy_int32 (i32.const 0)))

  (func (export "caml_nmprobe_read_arena")
        (param $off (ref eq)) (param $i (ref eq)) (result (ref eq))
    (call $caml_copy_int32
      (i32.load8_u (i32.add (i32.add (global.get $base) (call $Int32_val (local.get $off)))
                            (call $Int32_val (local.get $i)))))))
WAT

cat > p/t1.ml <<'ML'
external sizes : unit -> int = "caml_nmprobe_sizes"
external grow : int -> int = "caml_nmprobe_grow"
let () =
  Printf.printf "pages=%d\n%!" (sizes ());
  let b = grow 2 in
  Printf.printf "grow -> base=%d\n%!" b
ML
cat > p/t2.ml <<'ML'
external grow : int -> int = "caml_nmprobe_grow"
external store_load : int -> int = "caml_nmprobe_store_load"
let () =
  ignore (grow 2);
  Printf.printf "v128 store/load = 0x%x\n%!" (store_load 0)
ML
cat > p/t3.ml <<'ML'
external checksum : bytes -> int = "caml_nmprobe_checksum"
let () = Printf.printf "checksum = %d (expect 500)\n%!" (checksum (Bytes.of_string "hello"))
ML
cat > p/t4.ml <<'ML'
external grow : int -> int = "caml_nmprobe_grow"
external copy_in : bytes -> int -> int = "caml_nmprobe_copy_in"
external read_arena : int -> int -> int = "caml_nmprobe_read_arena"
let () =
  ignore (grow 2);
  let s = "hello" in
  ignore (copy_in (Bytes.of_string s) 5);
  Printf.printf "arena[0]=%d arena[4]=%d (expect 104 111)\n%!"
    (read_arena 0 0) (read_arena 0 4)
ML

( cd p && dune build ./t1.bc ./t2.bc ./t3.bc ./t4.bc 2>&1 | tail -3 )

run () {
  prog=$1
  echo "=== $prog"
  if PATH=$W/bin:$PATH wasm_of_ocaml --enable wasi nm.wat "p/_build/default/$prog.bc" -o "$prog.js" 2>"$prog.err"; then
    wasmtime -W=all-proposals=y "$prog.assets/code.wasm" 2>&1 | head -6
  else
    echo "MERGE FAIL:"; head -4 "$prog.err"
  fi
}
run t1; run t2; run t3; run t4