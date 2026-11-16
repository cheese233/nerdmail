#!/bin/bash
# Probe 6: cost of the *call shape* used by aes_bs.ml -- a per-row function that
# reads 8 Int64 refs, applies a 20-gate stand-in for the S-box, and writes the 8
# refs back.  Compared with the same gates inlined, so the call/boxing overhead
# of the real 115-gate network is known before it is written.
#
#   bash scripts/probes/06-sbox-call-shape.sh
set -e
eval "$(opam env --switch=ocaml --set-switch 2>/dev/null || opam env)"
W=/tmp/probe-call; rm -rf $W; mkdir -p $W/bp; cd $W

cat > b.ml <<'ML'
let m = 100_000

let time name f =
  let a = Sys.time () in
  let r = f () in
  let d = Sys.time () -. a in
  Printf.printf "%-32s %8.4f s  %10.3f MiB/s (%d)\n%!" name d
    (float_of_int m *. 128. /. d /. 1048576.) r

(* 20 gates, out of place, on refs. *)
let sbox_refs q0 q1 q2 q3 q4 q5 q6 q7 =
  let a = !q0 and b = !q1 and c = !q2 and d = !q3 in
  let e = !q4 and f = !q5 and g = !q6 and h = !q7 in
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
  q0 := Int64.logxor a1 t1;
  q1 := Int64.logxor b1 t2;
  q2 := Int64.logxor c1 t3;
  q3 := Int64.logxor d1 t0;
  q4 := Int64.logxor e1 t1;
  q5 := Int64.logxor f1 t2;
  q6 := Int64.logxor g1 t3;
  q7 := Int64.logxor h1 t0

let inline_net q0 q1 q2 q3 q4 q5 q6 q7 =
  let a = !q0 and b = !q1 and c = !q2 and d = !q3 in
  let e = !q4 and f = !q5 and g = !q6 and h = !q7 in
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
  q0 := Int64.logxor a1 t1;
  q1 := Int64.logxor b1 t2;
  q2 := Int64.logxor c1 t3;
  q3 := Int64.logxor d1 t0;
  q4 := Int64.logxor e1 t1;
  q5 := Int64.logxor f1 t2;
  q6 := Int64.logxor g1 t3;
  q7 := Int64.logxor h1 t0

let () =
  let q = Array.init 32 (fun i -> ref (Int64.of_int (i + 1))) in
  let q0 = q.(0) and q1 = q.(1) and q2 = q.(2) and q3 = q.(3) in
  let q4 = q.(4) and q5 = q.(5) and q6 = q.(6) and q7 = q.(7) in
  let r0 = q.(8) and r1 = q.(9) and r2 = q.(10) and r3 = q.(11) in
  let r4 = q.(12) and r5 = q.(13) and r6 = q.(14) and r7 = q.(15) in
  let s0 = q.(16) and s1 = q.(17) and s2 = q.(18) and s3 = q.(19) in
  let s4 = q.(20) and s5 = q.(21) and s6 = q.(22) and s7 = q.(23) in
  let t0 = q.(24) and t1 = q.(25) and t2 = q.(26) and t3 = q.(27) in
  let t4 = q.(28) and t5 = q.(29) and t6 = q.(30) and t7 = q.(31) in
  let run () =
    for _ = 1 to m do
      sbox_refs q0 q1 q2 q3 q4 q5 q6 q7;
      sbox_refs r0 r1 r2 r3 r4 r5 r6 r7;
      sbox_refs s0 s1 s2 s3 s4 s5 s6 s7;
      sbox_refs t0 t1 t2 t3 t4 t5 t6 t7
    done;
    Int64.to_int !q0
  in
  time "call: 4 x sbox_refs(8 refs)" run;
  let run2 () =
    for _ = 1 to m do
      inline_net q0 q1 q2 q3 q4 q5 q6 q7;
      inline_net r0 r1 r2 r3 r4 r5 r6 r7;
      inline_net s0 s1 s2 s3 s4 s5 s6 s7;
      inline_net t0 t1 t2 t3 t4 t5 t6 t7
    done;
    Int64.to_int !q0
  in
  time "4 x inline_net(8 refs)" run2;
  (* 32 separate refs, no array indirection at all *)
  let a0 = ref 1L and a1 = ref 2L and a2 = ref 3L and a3 = ref 4L in
  let a4 = ref 5L and a5 = ref 6L and a6 = ref 7L and a7 = ref 8L in
  let b0 = ref 1L and b1 = ref 2L and b2 = ref 3L and b3 = ref 4L in
  let b4 = ref 5L and b5 = ref 6L and b6 = ref 7L and b7 = ref 8L in
  let c0 = ref 1L and c1 = ref 2L and c2 = ref 3L and c3 = ref 4L in
  let c4 = ref 5L and c5 = ref 6L and c6 = ref 7L and c7 = ref 8L in
  let d0 = ref 1L and d1 = ref 2L and d2 = ref 3L and d3 = ref 4L in
  let d4 = ref 5L and d5 = ref 6L and d6 = ref 7L and d7 = ref 8L in
  let run3 () =
    for _ = 1 to m do
      sbox_refs a0 a1 a2 a3 a4 a5 a6 a7;
      sbox_refs b0 b1 b2 b3 b4 b5 b6 b7;
      sbox_refs c0 c1 c2 c3 c4 c5 c6 c7;
      sbox_refs d0 d1 d2 d3 d4 d5 d6 d7
    done;
    Int64.to_int !a0
  in
  time "call: 4 x sbox_refs, 32 distinct refs" run3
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