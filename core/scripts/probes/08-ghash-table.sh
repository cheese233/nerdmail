#!/bin/bash
# Probe 8: GHASH arithmetic in isolation -- mulx4/red4, the 4-bit and 8-bit
# tables, and the table Horner chain against the 128-iteration bit-serial
# reference.  Used to debug lib/nmcore/aes_gcm.ml's table path.
#
#   bash scripts/probes/08-ghash-table.sh
set -e
eval "$(opam env --switch=ocaml --set-switch 2>/dev/null || opam env)"
W=/tmp/probe-ghash; rm -rf $W; mkdir -p $W; cd $W

cat > g.ml <<'ML'
let logxor = Int64.logxor
let r_hi = 0xE100000000000000L

let mulx (h, l) =
  let lsb = Int64.logand l 1L in
  let l' = Int64.logor (Int64.shift_right_logical l 1) (Int64.shift_left h 63) in
  let h' = logxor (Int64.shift_right_logical h 1) (Int64.logand r_hi (Int64.neg lsb)) in
  (h', l')

let red4 =
  let p0 = Int64.logor (Int64.shift_left 1L 56)
      (Int64.logor (Int64.shift_left 1L 61)
         (Int64.logor (Int64.shift_left 1L 62) (Int64.shift_left 1L 63))) in
  let p1 = Int64.logor (Int64.shift_left 1L 55)
      (Int64.logor (Int64.shift_left 1L 60)
         (Int64.logor (Int64.shift_left 1L 61) (Int64.shift_left 1L 62))) in
  let p2 = Int64.logor (Int64.shift_left 1L 54)
      (Int64.logor (Int64.shift_left 1L 59)
         (Int64.logor (Int64.shift_left 1L 60) (Int64.shift_left 1L 61))) in
  let p3 = Int64.logor (Int64.shift_left 1L 53)
      (Int64.logor (Int64.shift_left 1L 58)
         (Int64.logor (Int64.shift_left 1L 59) (Int64.shift_left 1L 60))) in
  let p = [| p0; p1; p2; p3 |] in
  Array.init 16 (fun n ->
      let acc = ref 0L in
      for i = 0 to 3 do
        let b = (n lsr (3 - i)) land 1 in
        acc := logxor !acc (Int64.logand p.(i) (Int64.neg (Int64.of_int b)))
      done; !acc)

let mulx4 (h, l) =
  let dropped = Int64.to_int (Int64.logand l 0xFL) in
  let l' = Int64.logor (Int64.shift_right_logical l 4) (Int64.shift_left h 60) in
  let h' = logxor (Int64.shift_right_logical h 4) red4.(dropped) in
  (h', l')

let gmul (xh, xl) (yh, yl) =
  let zh = ref 0L and zl = ref 0L in
  let vh = ref yh and vl = ref yl in
  for i = 63 downto 0 do
    let m = Int64.neg (Int64.logand (Int64.shift_right_logical xh i) 1L) in
    zh := logxor !zh (Int64.logand !vh m);
    zl := logxor !zl (Int64.logand !vl m);
    let lsb = Int64.neg (Int64.logand !vl 1L) in
    let nh = Int64.shift_right_logical !vh 1 in
    let nl = Int64.logor (Int64.shift_right_logical !vl 1) (Int64.shift_left !vh 63) in
    vh := logxor nh (Int64.logand r_hi lsb);
    vl := nl
  done;
  for i = 63 downto 0 do
    let m = Int64.neg (Int64.logand (Int64.shift_right_logical xl i) 1L) in
    zh := logxor !zh (Int64.logand !vh m);
    zl := logxor !zl (Int64.logand !vl m);
    let lsb = Int64.neg (Int64.logand !vl 1L) in
    let nh = Int64.shift_right_logical !vh 1 in
    let nl = Int64.logor (Int64.shift_right_logical !vl 1) (Int64.shift_left !vh 63) in
    vh := logxor nh (Int64.logand r_hi lsb);
    vl := nl
  done;
  (!zh, !zl)

let make_tab4 (h, l) =
  let p0 = (h, l) in
  let p1 = mulx p0 in
  let p2 = mulx p1 in
  let p3 = mulx p2 in
  let powers = [| p0; p1; p2; p3 |] in
  let thi = Array.make 16 0L and tlo = Array.make 16 0L in
  for m = 0 to 15 do
    let hi = ref 0L and lo = ref 0L in
    for j = 0 to 3 do
      let b = (m lsr (3 - j)) land 1 in
      let mask = Int64.neg (Int64.of_int b) in
      let ph, pl = powers.(j) in
      hi := logxor !hi (Int64.logand ph mask);
      lo := logxor !lo (Int64.logand pl mask)
    done;
    thi.(m) <- !hi; tlo.(m) <- !lo
  done;
  (thi, tlo)

let gmul_tab4 (thi, tlo) (xh, xl) =
  let zh = ref 0L and zl = ref 0L in
  let step (w : Int64.t) shift =
    let n = Int64.to_int (Int64.logand (Int64.shift_right_logical w shift) 0xFL) in
    let h', l' = mulx4 (!zh, !zl) in
    zh := logxor h' thi.(n);
    zl := logxor l' tlo.(n)
  in
  for t = 0 to 60 do if t land 3 = 0 then step xl t done;
  for t = 0 to 60 do if t land 3 = 0 then step xh t done;
  (!zh, !zl)

let poly_of_nibble m = (Int64.shift_left (Int64.of_int m) 60, 0L)

let rand64 st = Random.State.int64 st Int64.max_int

let () =
  let st = Random.State.make [| 0x6C |] in
  (* 1. mulx4 == mulx four times *)
  let bad1 = ref 0 in
  for _ = 1 to 5000 do
    let x = (rand64 st, rand64 st) in
    let a = mulx4 x in
    let b = mulx (mulx (mulx (mulx x))) in
    if a <> b then incr bad1
  done;
  Printf.printf "mulx4 == mulx^4: %s (%d mismatches)\n"
    (if !bad1 = 0 then "OK" else "FAIL") !bad1;
  (* 2. table entries == direct multiplication by H *)
  let bad2 = ref 0 in
  for _ = 1 to 200 do
    let h = (rand64 st, rand64 st) in
    let thi, tlo = make_tab4 h in
    for m = 0 to 15 do
      let want = gmul (poly_of_nibble m) h in
      if (thi.(m), tlo.(m)) <> want then incr bad2
    done
  done;
  Printf.printf "4-bit table entries: %s (%d bad)\n"
    (if !bad2 = 0 then "OK" else "FAIL") !bad2;
  (* 3. the Horner chain == bit-serial *)
  let bad3 = ref 0 in
  for _ = 1 to 2000 do
    let h = (rand64 st, rand64 st) in
    let x = (rand64 st, rand64 st) in
    let tab = make_tab4 h in
    let want = gmul x h in
    let got = gmul_tab4 tab x in
    if got <> want then incr bad3
  done;
  Printf.printf "4-bit Horner == bit-serial: %s (%d bad)\n"
    (if !bad3 = 0 then "OK" else "FAIL") !bad3;
  (* 4. GCM spec case 14: H = AES_K(0^16), gh = 0, gl = 128 *)
  let h = (0L, 0L) in ignore h;
  ()
ML

ocamlfind ocamlopt g.ml -o g.native >/dev/null 2>&1 || ocamlopt g.ml -o g.native
./g.native