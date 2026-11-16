#!/bin/bash
# Probe 7: the 115-gate Boyar–Peralta AES S-box circuit, checked gate by gate
# against the algebraic FIPS 197 S-box, in both bit orientations.  This is the
# circuit transcribed into lib/nmcore/aes_bs.ml; the probe exists because a
# single mistyped gate produces a plausible but wrong cipher.
#
#   bash scripts/probes/07-sbox-bit-order.sh
set -e
eval "$(opam env --switch=ocaml --set-switch 2>/dev/null || opam env)"
W=/tmp/probe-sbox; rm -rf $W; mkdir -p $W; cd $W

cat > s.ml <<'ML'
(* --- reference: algebraic S-box, same construction as lib/nmcore/aes.ml --- *)
let xtime a = ((a lsl 1) lxor (0x1b land - (a lsr 7))) land 0xff

let gf_mul a b =
  let rec go a b p n =
    if n = 0 then p land 0xff
    else go (xtime a) (b lsr 1) (p lxor (a land - (b land 1))) (n - 1)
  in
  go (a land 0xff) (b land 0xff) 0 8

let square a =
  let bit k = - ((a lsr k) land 1) in
  (0x01 land bit 0) lxor (0x04 land bit 1) lxor (0x10 land bit 2)
  lxor (0x40 land bit 3) lxor (0x1b land bit 4) lxor (0x6c land bit 5)
  lxor (0xab land bit 6) lxor (0x9a land bit 7)

let gf_inv x =
  let x2 = square x in
  let x3 = gf_mul x2 x in
  let x6 = square x3 in
  let x7 = gf_mul x6 x in
  let x14 = square x7 in
  let x15 = gf_mul x14 x in
  let x30 = square x15 in
  let x31 = gf_mul x30 x in
  let x62 = square x31 in
  let x63 = gf_mul x62 x in
  let x126 = square x63 in
  let x127 = gf_mul x126 x in
  square x127

let rotl8 x n = ((x lsl n) lor (x lsr (8 - n))) land 0xff

let sbox_ref x =
  (let a = gf_inv (x land 0xff) in
   (a lxor rotl8 a 1 lxor rotl8 a 2 lxor rotl8 a 3 lxor rotl8 a 4) lxor 0x63)
  land 0xff

(* --- the circuit, on 8 single-bit values --- *)
let circuit x0 x1 x2 x3 x4 x5 x6 x7 =
  let ( ^^ ) = ( lxor ) and ( &&& ) = ( land ) in
  let y14 = x3 ^^ x5 in
  let y13 = x0 ^^ x6 in
  let y9 = x0 ^^ x3 in
  let y8 = x0 ^^ x5 in
  let t0 = x1 ^^ x2 in
  let y1 = t0 ^^ x7 in
  let y4 = y1 ^^ x3 in
  let y12 = y13 ^^ y14 in
  let y2 = y1 ^^ x0 in
  let y5 = y1 ^^ x6 in
  let y3 = y5 ^^ y8 in
  let t1 = x4 ^^ y12 in
  let y15 = t1 ^^ x5 in
  let y20 = t1 ^^ x1 in
  let y6 = y15 ^^ x7 in
  let y10 = y15 ^^ t0 in
  let y11 = y20 ^^ y9 in
  let y7 = x7 ^^ y11 in
  let y17 = y10 ^^ y11 in
  let y19 = y10 ^^ y8 in
  let y16 = t0 ^^ y11 in
  let y21 = y13 ^^ y16 in
  let y18 = x0 ^^ y16 in
  let t2 = y12 &&& y15 in
  let t3 = y3 &&& y6 in
  let t4 = t3 ^^ t2 in
  let t5 = y4 &&& x7 in
  let t6 = t5 ^^ t2 in
  let t7 = y13 &&& y16 in
  let t8 = y5 &&& y1 in
  let t9 = t8 ^^ t7 in
  let t10 = y2 &&& y7 in
  let t11 = t10 ^^ t7 in
  let t12 = y9 &&& y11 in
  let t13 = y14 &&& y17 in
  let t14 = t13 ^^ t12 in
  let t15 = y8 &&& y10 in
  let t16 = t15 ^^ t12 in
  let t17 = t4 ^^ t14 in
  let t18 = t6 ^^ t16 in
  let t19 = t9 ^^ t14 in
  let t20 = t11 ^^ t16 in
  let t21 = t17 ^^ y20 in
  let t22 = t18 ^^ y19 in
  let t23 = t19 ^^ y21 in
  let t24 = t20 ^^ y18 in
  let t25 = t21 ^^ t22 in
  let t26 = t21 &&& t23 in
  let t27 = t24 ^^ t26 in
  let t28 = t25 &&& t27 in
  let t29 = t28 ^^ t22 in
  let t30 = t23 ^^ t24 in
  let t31 = t22 ^^ t26 in
  let t32 = t31 &&& t30 in
  let t33 = t32 ^^ t24 in
  let t34 = t23 ^^ t33 in
  let t35 = t27 ^^ t33 in
  let t36 = t24 &&& t35 in
  let t37 = t36 ^^ t34 in
  let t38 = t27 ^^ t36 in
  let t39 = t29 &&& t38 in
  let t40 = t25 ^^ t39 in
  let t41 = t40 ^^ t37 in
  let t42 = t29 ^^ t33 in
  let t43 = t29 ^^ t40 in
  let t44 = t33 ^^ t37 in
  let t45 = t42 ^^ t41 in
  let z0 = t44 &&& y15 in
  let z1 = t37 &&& y6 in
  let z2 = t33 &&& x7 in
  let z3 = t43 &&& y16 in
  let z4 = t40 &&& y1 in
  let z5 = t29 &&& y7 in
  let z6 = t42 &&& y11 in
  let z7 = t45 &&& y17 in
  let z8 = t41 &&& y10 in
  let z9 = t44 &&& y12 in
  let z10 = t37 &&& y3 in
  let z11 = t33 &&& y4 in
  let z12 = t43 &&& y13 in
  let z13 = t40 &&& y5 in
  let z14 = t29 &&& y2 in
  let z15 = t42 &&& y9 in
  let z16 = t45 &&& y14 in
  let z17 = t41 &&& y8 in
  let t46 = z15 ^^ z16 in
  let t47 = z10 ^^ z11 in
  let t48 = z5 ^^ z13 in
  let t49 = z9 ^^ z10 in
  let t50 = z2 ^^ z12 in
  let t51 = z2 ^^ z5 in
  let t52 = z7 ^^ z8 in
  let t53 = z0 ^^ z3 in
  let t54 = z6 ^^ z7 in
  let t55 = z16 ^^ z17 in
  let t56 = z12 ^^ t48 in
  let t57 = t50 ^^ t53 in
  let t58 = z4 ^^ t46 in
  let t59 = z3 ^^ t54 in
  let t60 = t46 ^^ t57 in
  let t61 = z14 ^^ t57 in
  let t62 = t52 ^^ t58 in
  let t63 = t49 ^^ t58 in
  let t64 = z4 ^^ t59 in
  let t65 = t61 ^^ t62 in
  let t66 = z1 ^^ t63 in
  let s0 = t59 ^^ t63 in
  let s6 = t56 ^^ (t62 lxor 1) in
  let s7 = t48 ^^ (t60 lxor 1) in
  let t67 = t64 ^^ t65 in
  let s3 = t53 ^^ t66 in
  let s4 = t51 ^^ t66 in
  let s5 = t47 ^^ t65 in
  let s1 = t64 ^^ (s3 lxor 1) in
  let s2 = t55 ^^ (t67 lxor 1) in
  (s0, s1, s2, s3, s4, s5, s6, s7)

(* orientation A: x0 = MSB (FIPS b0) *)
let sboxA b =
  let bits = Array.init 8 (fun i -> (b lsr (7 - i)) land 1) in
  let s = circuit bits.(0) bits.(1) bits.(2) bits.(3) bits.(4) bits.(5) bits.(6) bits.(7) in
  let r = Array.make 8 0 in
  let a, b, c, d, e, f, g, h = s in
  let s = [| a; b; c; d; e; f; g; h |] in
  for i = 0 to 7 do r.(i) <- s.(i) lsl (7 - i) done;
  Array.fold_left ( lor ) 0 r

(* orientation B: x0 = LSB *)
let sboxB b =
  let bits = Array.init 8 (fun i -> (b lsr i) land 1) in
  let s = circuit bits.(0) bits.(1) bits.(2) bits.(3) bits.(4) bits.(5) bits.(6) bits.(7) in
  let r = Array.make 8 0 in
  let a, b, c, d, e, f, g, h = s in
  let s = [| a; b; c; d; e; f; g; h |] in
  for i = 0 to 7 do r.(i) <- s.(i) lsl i done;
  Array.fold_left ( lor ) 0 r

let () =
  let okA = ref 0 and okB = ref 0 in
  let first = ref None in
  for b = 0 to 255 do
    let r = sbox_ref b in
    if sboxA b = r then incr okA;
    if sboxB b = r then incr okB;
    if !first = None && sboxA b <> r && sboxB b <> r then
      first := Some (b, r, sboxA b, sboxB b)
  done;
  Printf.printf "orientation A (x0=MSB): %d/256 correct\n" !okA;
  Printf.printf "orientation B (x0=LSB): %d/256 correct\n" !okB;
  (match !first with
   | Some (b, r, a, bb) ->
       Printf.printf "first mismatch: %02x -> want %02x, A %02x, B %02x\n" b r a bb
   | None -> ());
  (* also check sbox_ref against the published FIPS row 0 *)
  Printf.printf "ref sbox 0x00 = %02x (want 63), 0x01 = %02x (want 7c)\n"
    (sbox_ref 0) (sbox_ref 1)
ML

ocamlfind ocamlopt s.ml -o s.native >/dev/null 2>&1 || ocamlopt s.ml -o s.native
./s.native