#!/bin/bash
# Probe 4: the shapes the bitsliced path actually uses, measured natively and
# under wasmtime.  These numbers decide the data-layout choices in
# lib/nmcore/aes_bs.ml and aes_gcm.ml (locals vs Int64 array, byte access vs
# 64-bit loads).
#
#   bash scripts/probes/04-hot-loop-shapes.sh
set -e
eval "$(opam env --switch=ocaml --set-switch 2>/dev/null || opam env)"
W=/tmp/probe-hot; rm -rf $W; mkdir -p $W/bp; cd $W

cat > b.ml <<'ML'
let n = 1_000_000

let t name ops f =
  let a = Sys.time () in
  let r = f () in
  let d = Sys.time () -. a in
  Printf.printf "%-34s %8.4f s  %6.3f ns/op  %8.1f Mops/s (%d)\n%!" name d
    (d *. 1e9 /. float_of_int ops) (float_of_int ops /. d /. 1e6) r

(* A stand-in for a 115-gate S-box: 8 in, 8 out, all Int64 locals. *)
let net a b c d e f g h =
  let a = Int64.logxor a b in
  let b = Int64.logxor b c in
  let c = Int64.logxor c d in
  let d = Int64.logxor d e in
  let e = Int64.logxor e f in
  let f = Int64.logxor f g in
  let g = Int64.logxor g h in
  let h = Int64.logxor h a in
  let t0 = Int64.logand a b in
  let t1 = Int64.logand c d in
  let t2 = Int64.logand e f in
  let t3 = Int64.logand g h in
  let a = Int64.logxor a t0 in
  let b = Int64.logxor b t1 in
  let c = Int64.logxor c t2 in
  let d = Int64.logxor d t3 in
  let e = Int64.logxor e t0 in
  let f = Int64.logxor f t1 in
  let g = Int64.logxor g t2 in
  let h = Int64.logxor h t3 in
  (a, b, c, d, e, f, g, h)

let net8 a b c d e f g h =
  let v0 = net a b c d e f g h in
  let a, b, c, d, e, f, g, h = v0 in
  let v1 = net a b c d e f g h in
  let a, b, c, d, e, f, g, h = v1 in
  let v2 = net a b c d e f g h in
  let a, b, c, d, e, f, g, h = v2 in
  let v3 = net a b c d e f g h in
  let a, b, c, d, e, f, g, h = v3 in
  let v4 = net a b c d e f g h in
  let a, b, c, d, e, f, g, h = v4 in
  let v5 = net a b c d e f g h in
  let a, b, c, d, e, f, g, h = v5 in
  let v6 = net a b c d e f g h in
  let a, b, c, d, e, f, g, h = v6 in
  let v7 = net a b c d e f g h in
  let a, b, c, d, e, f, g, h = v7 in
  let v8 = net a b c d e f g h in
  let a, b, c, d, e, f, g, h = v8 in
  let v9 = net a b c d e f g h in
  let a, b, c, d, e, f, g, h = v9 in
  (a, b, c, d, e, f, g, h)

let net8_arr st =
  for r = 0 to 3 do
    let o = r * 8 in
    let a = Array.unsafe_get st o and b = Array.unsafe_get st (o + 1) in
    let c = Array.unsafe_get st (o + 2) and d = Array.unsafe_get st (o + 3) in
    let e = Array.unsafe_get st (o + 4) and f = Array.unsafe_get st (o + 5) in
    let g = Array.unsafe_get st (o + 6) and h = Array.unsafe_get st (o + 7) in
    let a, b, c, d, e, f, g, h = net8 a b c d e f g h in
    Array.unsafe_set st o a;
    Array.unsafe_set st (o + 1) b;
    Array.unsafe_set st (o + 2) c;
    Array.unsafe_set st (o + 3) d;
    Array.unsafe_set st (o + 4) e;
    Array.unsafe_set st (o + 5) f;
    Array.unsafe_set st (o + 6) g;
    Array.unsafe_set st (o + 7) h
  done;
  Array.unsafe_get st 0

let () =
  let pt = String.make (1 lsl 20) 'A' in
  let out = Bytes.create (1 lsl 20) in
  t "bytes xor loop (1 MiB, 1 pass)" (1 lsl 20) (fun () ->
      let acc = ref 0 in
      for i = 0 to (1 lsl 20) - 1 do
        let c = Char.code (String.unsafe_get pt i) lxor 0x5a in
        Bytes.unsafe_set out i (Char.chr c);
        acc := !acc lxor c
      done;
      !acc);
  t "bytes get_int64_le xor (1 MiB)" ((1 lsl 20) / 8) (fun () ->
      let acc = ref 0L in
      for i = 0 to ((1 lsl 20) / 8) - 1 do
        let v = Int64.logxor (Bytes.get_int64_le (Bytes.unsafe_of_string pt) (i * 8)) 0x5a5a5a5a5a5a5a5aL in
        Bytes.set_int64_le out (i * 8) v;
        acc := Int64.logxor !acc v
      done;
      Int64.to_int !acc);
  t "sbox-net x8 on locals" 1 (fun () ->
      let a = ref 1L and b = ref 2L and c = ref 3L and d = ref 4L in
      let e = ref 5L and f = ref 6L and g = ref 7L and h = ref 8L in
      for _ = 1 to 100_000 do
        let a', b', c', d', e', f', g', h' = net8 !a !b !c !d !e !f !g !h in
        a := a'; b := b'; c := c'; d := d'; e := e'; f := f'; g := g'; h := h'
      done;
      Int64.to_int (Int64.logxor !a !h));
  let st = Array.init 32 (fun i -> Int64.of_int i) in
  t "sbox-net x8 via Int64 array" 1 (fun () ->
      for _ = 1 to 100_000 do
        ignore (net8_arr st)
      done;
      Int64.to_int (Array.unsafe_get st 0));
  let arr = Array.init 16 (fun i -> Int64.of_int (i * 7)) in
  t "Int64 array read x1e6 (no arith)" n (fun () ->
      let s = ref 0L in
      for i = 1 to n do s := Array.unsafe_get arr (i land 15) done;
      Int64.to_int !s)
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