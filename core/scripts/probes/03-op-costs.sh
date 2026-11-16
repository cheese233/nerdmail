#!/bin/bash
# Probe 3: per-operation cost of the primitives the bitsliced AES/GHASH path
# depends on, natively (x86-64) and under wasmtime.  This is what makes the
# bytes-per-second models in docs/AEAD.md / docs/BUDGET.md checkable: the
# numbers below are measured, not assumed.
#
#   bash scripts/probes/03-op-costs.sh
set -e
eval "$(opam env --switch=ocaml --set-switch 2>/dev/null || opam env)"
W=/tmp/probe-op; rm -rf $W; mkdir -p $W/bp; cd $W

cat > b.ml <<'ML'
let n = 20_000_000

let t name f =
  let a = Sys.time () in
  let r = f () in
  let d = Sys.time () -. a in
  Printf.printf "%-26s %8.4f s  %6.3f ns/op  (%d)\n%!" name d
    (d *. 1e9 /. float_of_int n) r

let () =
  let a = Array.init 64 (fun i -> Int64.of_int i) in
  t "Int64 array read+xor" (fun () ->
      let s = ref 0L in
      for i = 1 to n do s := Int64.logxor !s a.(i land 63) done;
      Int64.to_int !s);
  t "Int64 xors (register)" (fun () ->
      let s = ref 0L in
      for i = 1 to n do
        s := Int64.logxor !s (Int64.of_int (i land 0xff))
      done;
      Int64.to_int !s);
  t "Int64 shift+or" (fun () ->
      let s = ref 0L in
      for _ = 1 to n do
        s := Int64.logxor (Int64.shift_left !s 3) (Int64.shift_right_logical !s 5)
      done;
      Int64.to_int !s);
  t "Int64 to_int + land" (fun () ->
      let s = ref 0 in
      let x = ref 0x5a5a5a5a5a5a5a5aL in
      for _ = 1 to n do
        s := !s lxor
             (Int64.to_int (Int64.logand (Int64.shift_right_logical !x 17) 0xffL))
      done;
      !s);
  let bs = Bytes.make 1024 'x' in
  t "Bytes get/set/xor" (fun () ->
      for i = 1 to n do
        let j = i land 1023 in
        Bytes.unsafe_set bs j
          (Char.chr (Char.code (Bytes.unsafe_get bs j) lxor 7))
      done; 0);
  let x = ref 0 in
  t "int xor" (fun () -> for _ = 1 to n do x := !x lxor 0x1234 done; !x);
  let arr = Array.make 16 0 in
  t "int array read+xor" (fun () ->
      let s = ref 0 in
      for i = 1 to n do s := !s lxor arr.(i land 15) done; !s)
ML

printf '(executable (name b) (modes byte))\n' > bp/dune
printf '(lang dune 3.22)\n' > bp/dune-project

echo "=== NATIVE (ocamlopt) ==="
ocamlfind ocamlopt b.ml -o b.native >/dev/null 2>&1 || ocamlopt b.ml -o b.native
./b.native

echo "=== WASM (wasm_of_ocaml --enable wasi + wasmtime) ==="
cp b.ml bp/
( cd bp && dune build ./b.bc )
wasm_of_ocaml --enable wasi bp/_build/default/b.bc -o b.js
wasmtime -W=all-proposals=y b.assets/code.wasm