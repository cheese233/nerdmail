#!/bin/bash
# Probe 1: cost of int vs Int64 vs Bytes ops, natively and in wasm.
# Probe 2: can we link a hand-written v128 .wat as a RUNTIME_FILE and call it
#          through an `external` primitive?
set -e
export OPAMYES=true
eval "$(opam env)"
W=/tmp/probe2; rm -rf $W; mkdir -p $W; cd $W

# ---------- probe 1 ----------
cat > bench.ml <<'ML'
let n = 5_000_000

let time_it name f =
  let t0 = Sys.time () in
  let r = f () in
  let t1 = Sys.time () in
  Printf.printf "%-28s %8.3f s   (%d)\n%!" name (t1 -. t0) r

let () =
  time_it "int xor x5e6" (fun () ->
      let x = ref 0x5a5a5a5a in
      for _ = 1 to n do x := !x lxor 0x1234_5678 done;
      !x land 1);
  time_it "int land/shift x5e6" (fun () ->
      let x = ref 0x5a5a5a5a in
      for _ = 1 to n do x := ((!x land 0xff) lsl 7) lxor (!x lsr 3) done;
      !x land 1);
  time_it "int64 xor x5e6" (fun () ->
      let x = ref 0x5a5a5a5a_5a5a5a5aL in
      for _ = 1 to n do x := Int64.logxor !x 0x12345678_12345678L done;
      Int64.to_int (Int64.logand !x 1L));
  time_it "int64 land/shift x5e6" (fun () ->
      let x = ref 0x5a5a5a5a_5a5a5a5aL in
      for _ = 1 to n do
        x := Int64.logxor (Int64.shift_left (Int64.logand !x 0xffL) 7) (Int64.shift_right_logical !x 3)
      done;
      Int64.to_int (Int64.logand !x 1L));
  time_it "bytes unsafe xor x5e6" (fun () ->
      let b = Bytes.make 16 '\000' in
      for i = 1 to n do
        let j = i land 15 in
        let k = (i + 1) land 15 in
        Bytes.unsafe_set b j (Char.chr (Char.code (Bytes.unsafe_get b j) lxor Char.code (Bytes.unsafe_get b k)))
      done;
      Char.code (Bytes.unsafe_get b 0));
  let t0 = Sys.time () in
  for _ = 1 to 1_000_000 do ignore (Bytes.make 16 '\000') done;
  Printf.printf "%-28s %8.3f s\n%!" "Bytes.make 16 x1e6" (Sys.time () -. t0)
ML
ocamlfind ocamlopt -package unix -linkpkg bench.ml -o bench.native 2>/dev/null || ocamlfind ocamlopt bench.ml -o bench.native
echo "=== NATIVE ==="; ./bench.native

cat > bp.ml <<'ML'
let () = print_string ""
ML
echo "=== building wasm bench ==="
mkdir -p bp && cp bench.ml bp/
cat > bp/dune <<'D'
(executable (name bench) (modes byte))
D
cat > bp/dune-project <<'D'
(lang dune 3.22)
D
( cd bp && dune build ./bench.bc 2>&1 | tail -3 )
wasm_of_ocaml --enable wasi bp/_build/default/bench.bc -o bench.js
echo "=== WASM (wasmtime) ==="
wasmtime -W=all-proposals=y bench.assets/code.wasm

# ---------- probe 2: custom v128 runtime module + external ----------
echo
echo "=== probe 2: v128 runtime module linkable as an `external`? ==="
cat > nmprobe.wat <<'WAT'
(module
  ;; v128 kernel: sum of 8 i32 lanes of a v128 built from scalar args, to prove
  ;; both (a) that our own runtime module is linked, and (b) v128 executes.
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
cat > ext.ml <<'ML'
external nmprobe_add : int -> int -> int = "caml_nmprobe_add"
external nmprobe_hi : int -> int = "caml_nmprobe_hi"
let () =
  Printf.printf "nmprobe_add 20 22 = %d\n" (nmprobe_add 20 22);
  Printf.printf "nmprobe_hi 200 = %d\n" (nmprobe_hi 200)
ML
mkdir -p extp && cp ext.ml extp/
cat > extp/dune <<'D'
(executable (name ext) (modes byte))
D
cat > extp/dune-project <<'D'
(lang dune 3.22)
D
( cd extp && dune build ./ext.bc 2>&1 | tail -3 )
echo "--- compile with our wat as a runtime file:"
wasm_of_ocaml --enable wasi nmprobe.wat extp/_build/default/ext.bc -o ext.js 2>&1 | tail -5 || true
echo "--- run:"
wasmtime -W=all-proposals=y ext.assets/code.wasm 2>&1 | tail -5 || true
echo "--- check exports of nmprobe module in the artifact:"
wasm-objdump -x ext.assets/code.wasm 2>/dev/null | sed -n '/^Export/,/^Elem/p' | head -20