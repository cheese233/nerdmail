#!/bin/bash
# Probe 5: does the hot loop stay unboxed?  Compares the three ways OCaml code
# can hold 8 Int64 bit-planes: mutable refs, an Int64 array, and a tail
# recursive function with 8 Int64 parameters.  The winner is the layout used
# by lib/nmcore/aes_bs.ml.
#
#   bash scripts/probes/05-int64-layout.sh
set -e
eval "$(opam env --switch=ocaml --set-switch 2>/dev/null || opam env)"
W=/tmp/probe-layout; rm -rf $W; mkdir -p $W/bp; cd $W

cat > b.ml <<'ML'
(* 20 gates, written inline; the caller varies how the 8 planes are held. *)
let m = 200_000

let time name f =
  let a = Sys.time () in
  let r = f () in
  let d = Sys.time () -. a in
  (* 8 blocks * 16 bytes per iteration *)
  Printf.printf "%-30s %8.4f s  %10.3f MiB/s (%d)\n%!" name d
    (float_of_int m *. 128. /. d /. 1048576.) r

let gate20 a b c d e f g h =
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

(* mutable refs, network inlined (no tuple) *)
let via_refs () =
  let a = ref 1L and b = ref 2L and c = ref 3L and d = ref 4L in
  let e = ref 5L and f = ref 6L and g = ref 7L and h = ref 8L in
  for _ = 1 to m do
    for _row = 1 to 4 do
      let a0 = !a and b0 = !b and c0 = !c and d0 = !d in
      let e0 = !e and f0 = !f and g0 = !g and h0 = !h in
      let a1 = Int64.logxor a0 b0 in
      let b1 = Int64.logxor b0 c0 in
      let c1 = Int64.logxor c0 d0 in
      let d1 = Int64.logxor d0 e0 in
      let e1 = Int64.logxor e0 f0 in
      let f1 = Int64.logxor f0 g0 in
      let g1 = Int64.logxor g0 h0 in
      let h1 = Int64.logxor h0 a0 in
      let t0 = Int64.logand a1 b1 in
      let t1 = Int64.logand c1 d1 in
      let t2 = Int64.logand e1 f1 in
      let t3 = Int64.logand g1 h1 in
      a := Int64.logxor a1 t1;
      b := Int64.logxor b1 t2;
      c := Int64.logxor c1 t3;
      d := Int64.logxor d1 t0;
      e := Int64.logxor e1 t1;
      f := Int64.logxor f1 t2;
      g := Int64.logxor g1 t3;
      h := Int64.logxor h1 t0
    done
  done;
  Int64.to_int !a

(* Int64 array (the state itself) *)
let via_array () =
  let st = Array.init 8 (fun i -> Int64.of_int (i + 1)) in
  let get i = Array.unsafe_get st i in
  for _ = 1 to m do
    for _row = 1 to 4 do
      let a0 = get 0 and b0 = get 1 and c0 = get 2 and d0 = get 3 in
      let e0 = get 4 and f0 = get 5 and g0 = get 6 and h0 = get 7 in
      let a1 = Int64.logxor a0 b0 in
      let b1 = Int64.logxor b0 c0 in
      let c1 = Int64.logxor c0 d0 in
      let d1 = Int64.logxor d0 e0 in
      let e1 = Int64.logxor e0 f0 in
      let f1 = Int64.logxor f0 g0 in
      let g1 = Int64.logxor g0 h0 in
      let h1 = Int64.logxor h0 a0 in
      let t0 = Int64.logand a1 b1 in
      let t1 = Int64.logand c1 d1 in
      let t2 = Int64.logand e1 f1 in
      let t3 = Int64.logand g1 h1 in
      Array.unsafe_set st 0 (Int64.logxor a1 t1);
      Array.unsafe_set st 1 (Int64.logxor b1 t2);
      Array.unsafe_set st 2 (Int64.logxor c1 t3);
      Array.unsafe_set st 3 (Int64.logxor d1 t0);
      Array.unsafe_set st 4 (Int64.logxor e1 t1);
      Array.unsafe_set st 5 (Int64.logxor f1 t2);
      Array.unsafe_set st 6 (Int64.logxor g1 t3);
      Array.unsafe_set st 7 (Int64.logxor h1 t0)
    done
  done;
  Int64.to_int (Array.unsafe_get st 0)

(* tail recursive: 8 Int64 parameters, network inlined *)
let rec via_params k a b c d e f g h =
  if k = 0 then (Int64.to_int a)
  else begin
    let a1 = Int64.logxor a b in
    let b1 = Int64.logxor b c in
    let c1 = Int64.logxor c d in
    let d1 = Int64.logxor d e in
    let e1 = Int64.logxor e f in
    let f1 = Int64.logxor f g in
    let g1 = Int64.logxor g h in
    let h1 = Int64.logxor h a in
    let t0 = Int64.logand a1 b1 in
    let t1 = Int64.logand c1 d1 in
    let t2 = Int64.logand e1 f1 in
    let t3 = Int64.logand g1 h1 in
    via_params (k - 1)
      (Int64.logxor a1 t1) (Int64.logxor b1 t2)
      (Int64.logxor c1 t3) (Int64.logxor d1 t0)
      (Int64.logxor e1 t1) (Int64.logxor f1 t2)
      (Int64.logxor g1 t3) (Int64.logxor h1 t0)
  end

let () =
  time "refs, inline net x4" via_refs;
  time "Int64 array, net x4" via_array;
  time "tail-rec 8 Int64 params x4"
    (fun () ->
      let rec go k a b c d e f g h =
        if k = 0 then Int64.to_int a
        else
          let a1 = Int64.logxor a b in
          let b1 = Int64.logxor b c in
          let c1 = Int64.logxor c d in
          let d1 = Int64.logxor d e in
          let e1 = Int64.logxor e f in
          let f1 = Int64.logxor f g in
          let g1 = Int64.logxor g h in
          let h1 = Int64.logxor h a in
          let t0 = Int64.logand a1 b1 in
          let t1 = Int64.logand c1 d1 in
          let t2 = Int64.logand e1 f1 in
          let t3 = Int64.logand g1 h1 in
          go (k - 1)
            (Int64.logxor a1 t1) (Int64.logxor b1 t2)
            (Int64.logxor c1 t3) (Int64.logxor d1 t0)
            (Int64.logxor e1 t1) (Int64.logxor f1 t2)
            (Int64.logxor g1 t3) (Int64.logxor h1 t0)
      in
      1L |> fun _ -> go (m * 4) 1L 2L 3L 4L 5L 6L 7L 8L)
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

echo "=== OCaml version / flambda ==="
ocamlopt -version
ocamlopt -config | grep -i flambda || true