(* BLS12-381 extension field tower: Fp2, Fp6, Fp12.

   - Fp2  = Fp[u]  / (u^2 + 1)
   - Fp6  = Fp2[v] / (v^3 - (1 + u))
   - Fp12 = Fp6[w] / (w^2 - v)

   All Frobenius constants are derived directly from [Fp] at module init so
   there are no hand-copied 381-bit magic tables to mistype. *)

module Fp = Bls12_381_fp

(* ------------------------------------------------------------------ *)
(* Fp2 = Fp[u] / (u^2 + 1)                                             *)
(* ------------------------------------------------------------------ *)

module Fp2 = struct
  type t = { c0 : Fp.t; c1 : Fp.t }

  let zero = { c0 = Fp.zero; c1 = Fp.zero }
  let one = { c0 = Fp.one; c1 = Fp.zero }
  let make c0 c1 = { c0; c1 }
  let is_zero a = Fp.is_zero a.c0 && Fp.is_zero a.c1
  let equal a b = Fp.equal a.c0 b.c0 && Fp.equal a.c1 b.c1
  let add a b = { c0 = Fp.add a.c0 b.c0; c1 = Fp.add a.c1 b.c1 }
  let sub a b = { c0 = Fp.sub a.c0 b.c0; c1 = Fp.sub a.c1 b.c1 }
  let neg a = { c0 = Fp.neg a.c0; c1 = Fp.neg a.c1 }
  let double a = { c0 = Fp.double a.c0; c1 = Fp.double a.c1 }
  let conjugate a = { c0 = a.c0; c1 = Fp.neg a.c1 }

  (* (a0 + a1*u)(b0 + b1*u) = (a0*b0 - a1*b1) + ((a0+a1)(b0+b1) - a0*b0 - a1*b1)*u *)
  let mul a b =
    let t0 = Fp.mul a.c0 b.c0 in
    let t1 = Fp.mul a.c1 b.c1 in
    let t2 = Fp.mul (Fp.add a.c0 a.c1) (Fp.add b.c0 b.c1) in
    { c0 = Fp.sub t0 t1; c1 = Fp.sub (Fp.sub t2 t0) t1 }

  let sq a =
    let ab = Fp.mul a.c0 a.c1 in
    let c0 = Fp.mul (Fp.add a.c0 a.c1) (Fp.sub a.c0 a.c1) in
    { c0; c1 = Fp.double ab }

  (* Multiply by non-residue (1 + u): (a0 + a1*u)(1 + u) = (a0 - a1) + (a0 + a1)*u *)
  let mul_by_nonresidue a = { c0 = Fp.sub a.c0 a.c1; c1 = Fp.add a.c0 a.c1 }

  let inv a =
    let norm = Fp.add (Fp.sq a.c0) (Fp.sq a.c1) in
    match Fp.inv norm with
    | None -> None
    | Some inv_n -> Some { c0 = Fp.mul a.c0 inv_n; c1 = Fp.mul (Fp.neg a.c1) inv_n }

  let inv_exn a =
    match inv a with Some v -> v | None -> invalid_arg "Fp2.inv_exn: zero"

  (* Exponentiate Fp2 by big-endian bytes *)
  let pow_be_bytes (base : t) (exp : string) : t =
    let res = ref one in
    let started = ref false in
    for i = 0 to String.length exp - 1 do
      let byte = Char.code (String.unsafe_get exp i) in
      for b = 7 downto 0 do
        if !started then res := sq !res;
        if (byte lsr b) land 1 = 1 then (
          res := if !started then mul !res base else base;
          started := true)
      done
    done;
    !res

  (* Square root in Fp2 using standard formula since p ≡ 3 (mod 4). *)
  let inv2 = Fp.inv_exn (Fp.of_int 2)

  let sqrt (a : t) : t option =
    if is_zero a then Some zero
    else if Fp.is_zero a.c1 then
      match Fp.sqrt a.c0 with
      | Some r -> Some { c0 = r; c1 = Fp.zero }
      | None -> (
          match Fp.sqrt (Fp.neg a.c0) with
          | Some r -> Some { c0 = Fp.zero; c1 = r }
          | None -> None)
    else
      (* norm = c0^2 + c1^2 must be a quadratic residue in Fp *)
      let norm = Fp.add (Fp.sq a.c0) (Fp.sq a.c1) in
      match Fp.sqrt norm with
      | None -> None
      | Some alpha ->
          let delta = Fp.mul (Fp.add a.c0 alpha) inv2 in
          let delta =
            match Fp.sqrt delta with
            | Some _ -> delta
            | None -> Fp.mul (Fp.sub a.c0 alpha) inv2
          in
          (match Fp.sqrt delta with
          | None -> None
          | Some x0 ->
              let x1 = Fp.mul a.c1 (Fp.inv_exn (Fp.double x0)) in
              let res = { c0 = x0; c1 = x1 } in
              if equal (sq res) a then Some res else None)

  (* RFC 9380 sgn0 for Fp2: sgn0(c0) || (c0 == 0 && sgn0(c1)) *)
  let sgn0 a =
    let s0 = Fp.sgn0 a.c0 in
    let z0 = Fp.is_zero a.c0 in
    let s1 = Fp.sgn0 a.c1 in
    if s0 = 1 || (z0 && s1 = 1) then 1 else 0

  (* ZCash/IETF compressed G2 sign: compare c1 first, tie-break c0. *)
  let lex_gt_neg a =
    if Fp.is_zero a.c1 then Fp.lex_gt_neg a.c0 else Fp.lex_gt_neg a.c1
end

(* ------------------------------------------------------------------ *)
(* Fp6 = Fp2[v] / (v^3 - (1 + u))                                      *)
(* ------------------------------------------------------------------ *)

module Fp6 = struct
  type t = { c0 : Fp2.t; c1 : Fp2.t; c2 : Fp2.t }

  let zero = { c0 = Fp2.zero; c1 = Fp2.zero; c2 = Fp2.zero }
  let one = { c0 = Fp2.one; c1 = Fp2.zero; c2 = Fp2.zero }
  let equal a b = Fp2.equal a.c0 b.c0 && Fp2.equal a.c1 b.c1 && Fp2.equal a.c2 b.c2

  let add a b =
    { c0 = Fp2.add a.c0 b.c0; c1 = Fp2.add a.c1 b.c1; c2 = Fp2.add a.c2 b.c2 }

  let sub a b =
    { c0 = Fp2.sub a.c0 b.c0; c1 = Fp2.sub a.c1 b.c1; c2 = Fp2.sub a.c2 b.c2 }

  let neg a = { c0 = Fp2.neg a.c0; c1 = Fp2.neg a.c1; c2 = Fp2.neg a.c2 }

  (* Multiply by v: (c0 + c1*v + c2*v^2)*v = (c2*(1+u)) + c0*v + c1*v^2 *)
  let mul_by_nonresidue a =
    { c0 = Fp2.mul_by_nonresidue a.c2; c1 = a.c0; c2 = a.c1 }

  let mul a b =
    let a0b0 = Fp2.mul a.c0 b.c0 in
    let a1b1 = Fp2.mul a.c1 b.c1 in
    let a2b2 = Fp2.mul a.c2 b.c2 in
    let c0 =
      Fp2.add a0b0
        (Fp2.mul_by_nonresidue
           (Fp2.sub
              (Fp2.sub (Fp2.mul (Fp2.add a.c1 a.c2) (Fp2.add b.c1 b.c2)) a1b1)
              a2b2))
    in
    let c1 =
      Fp2.add
        (Fp2.sub (Fp2.sub (Fp2.mul (Fp2.add a.c0 a.c1) (Fp2.add b.c0 b.c1)) a0b0) a1b1)
        (Fp2.mul_by_nonresidue a2b2)
    in
    let c2 =
      Fp2.add
        (Fp2.sub (Fp2.sub (Fp2.mul (Fp2.add a.c0 a.c2) (Fp2.add b.c0 b.c2)) a0b0) a2b2)
        a1b1
    in
    { c0; c1; c2 }

  let sq a =
    let s0 = Fp2.sq a.c0 in
    let ab = Fp2.mul a.c0 a.c1 in
    let s1 = Fp2.double ab in
    let s2 = Fp2.sq (Fp2.sub (Fp2.add a.c0 a.c2) a.c1) in
    let bc = Fp2.mul a.c1 a.c2 in
    let s3 = Fp2.double bc in
    let s4 = Fp2.sq a.c2 in
    let c0 = Fp2.add s0 (Fp2.mul_by_nonresidue s3) in
    let c1 = Fp2.add s1 (Fp2.mul_by_nonresidue s4) in
    let c2 = Fp2.sub (Fp2.sub (Fp2.add (Fp2.add s1 s2) s3) s0) s4 in
    { c0; c1; c2 }

  (* Multiply by (b0 + b1*v) *)
  let mul_by_01 a b0 b1 =
    let a0b0 = Fp2.mul a.c0 b0 in
    let a1b1 = Fp2.mul a.c1 b1 in
    let c0 = Fp2.add a0b0 (Fp2.mul_by_nonresidue (Fp2.mul a.c2 b1)) in
    let c1 =
      Fp2.sub (Fp2.sub (Fp2.mul (Fp2.add a.c0 a.c1) (Fp2.add b0 b1)) a0b0) a1b1
    in
    let c2 = Fp2.add (Fp2.mul a.c2 b0) a1b1 in
    { c0; c1; c2 }

  (* Multiply by b1*v *)
  let mul_by_1 a b1 =
    {
      c0 = Fp2.mul_by_nonresidue (Fp2.mul a.c2 b1);
      c1 = Fp2.mul a.c0 b1;
      c2 = Fp2.mul a.c1 b1;
    }

  let inv a =
    let c0 = Fp2.sub (Fp2.sq a.c0) (Fp2.mul_by_nonresidue (Fp2.mul a.c1 a.c2)) in
    let c1 = Fp2.sub (Fp2.mul_by_nonresidue (Fp2.sq a.c2)) (Fp2.mul a.c0 a.c1) in
    let c2 = Fp2.sub (Fp2.sq a.c1) (Fp2.mul a.c0 a.c2) in
    let t =
      Fp2.add
        (Fp2.mul a.c0 c0)
        (Fp2.mul_by_nonresidue (Fp2.add (Fp2.mul a.c2 c1) (Fp2.mul a.c1 c2)))
    in
    match Fp2.inv t with
    | None -> None
    | Some inv_t -> Some { c0 = Fp2.mul c0 inv_t; c1 = Fp2.mul c1 inv_t; c2 = Fp2.mul c2 inv_t }
end

(* ------------------------------------------------------------------ *)
(* Fp12 = Fp6[w] / (w^2 - v)                                           *)
(* ------------------------------------------------------------------ *)

module Fp12 = struct
  type t = { c0 : Fp6.t; c1 : Fp6.t }

  let zero = { c0 = Fp6.zero; c1 = Fp6.zero }
  let one = { c0 = Fp6.one; c1 = Fp6.zero }
  let equal a b = Fp6.equal a.c0 b.c0 && Fp6.equal a.c1 b.c1
  let add a b = { c0 = Fp6.add a.c0 b.c0; c1 = Fp6.add a.c1 b.c1 }
  let sub a b = { c0 = Fp6.sub a.c0 b.c0; c1 = Fp6.sub a.c1 b.c1 }
  let neg a = { c0 = Fp6.neg a.c0; c1 = Fp6.neg a.c1 }
  let conjugate a = { c0 = a.c0; c1 = Fp6.neg a.c1 }

  let mul a b =
    let aa = Fp6.mul a.c0 b.c0 in
    let bb = Fp6.mul a.c1 b.c1 in
    let c0 = Fp6.add aa (Fp6.mul_by_nonresidue bb) in
    let c1 =
      Fp6.sub (Fp6.sub (Fp6.mul (Fp6.add a.c0 a.c1) (Fp6.add b.c0 b.c1)) aa) bb
    in
    { c0; c1 }

  let sq a =
    let ab = Fp6.mul a.c0 a.c1 in
    let c0 =
      Fp6.sub
        (Fp6.sub
           (Fp6.mul (Fp6.add a.c0 a.c1) (Fp6.add a.c0 (Fp6.mul_by_nonresidue a.c1)))
           ab)
        (Fp6.mul_by_nonresidue ab)
    in
    { c0; c1 = Fp6.add ab ab }

  let inv a =
    let norm = Fp6.sub (Fp6.sq a.c0) (Fp6.mul_by_nonresidue (Fp6.sq a.c1)) in
    match Fp6.inv norm with
    | None -> None
    | Some inv_n -> Some { c0 = Fp6.mul a.c0 inv_n; c1 = Fp6.mul (Fp6.neg a.c1) inv_n }

  let inv_exn a =
    match inv a with Some v -> v | None -> invalid_arg "Fp12.inv_exn: zero"

  (* Sparse multiplication by (c0 + c1*v) + (c4*v)*w — used in Miller loop! *)
  let mul_by_014 a c0 c1 c4 =
    let aa = Fp6.mul_by_01 a.c0 c0 c1 in
    let bb = Fp6.mul_by_1 a.c1 c4 in
    let t0 = Fp6.add aa (Fp6.mul_by_nonresidue bb) in
    let t1 =
      Fp6.sub
        (Fp6.sub (Fp6.mul_by_01 (Fp6.add a.c0 a.c1) c0 (Fp2.add c1 c4)) aa)
        bb
    in
    { c0 = t0; c1 = t1 }

  (* Precompute Frobenius coefficients gamma_{1,j} = (1 + u)^(j*(p-1)/6) for j = 1..5.
     Computing them from p_limbs guarantees zero transcription errors. *)
  let div_by_6_bytes (raw : int64 array) : string =
    let q = Array.make Fp.nlimbs 0L in
    let rem = ref 0L in
    for i = Fp.nlimbs - 1 downto 0 do
      let cur = Int64.add (Int64.shift_left !rem 28) raw.(i) in
      q.(i) <- Int64.div cur 6L;
      rem := Int64.rem cur 6L
    done;
    Fp.raw_to_be_bytes48 q

  let p_minus_1_div_6_bytes =
    let raw = Array.copy Fp.p_limbs in
    raw.(0) <- Int64.sub raw.(0) 1L;
    div_by_6_bytes raw

  let gamma1 =
    let nonres = Fp2.make Fp.one Fp.one in
    let g1 = Fp2.pow_be_bytes nonres p_minus_1_div_6_bytes in
    let g2 = Fp2.sq g1 in
    let g3 = Fp2.mul g2 g1 in
    let g4 = Fp2.sq g2 in
    let g5 = Fp2.mul g4 g1 in
    [| Fp2.one; g1; g2; g3; g4; g5 |]

  (* Frobenius map a -> a^p in Fp12:
     For (a0 + a1*v + a2*v^2) + (b0 + b1*v + b2*v^2)*w:
       a_i^p = conj(a_i) * (1+u)^(2*i*(p-1)/6)
       b_i^p = conj(b_i) * (1+u)^((2*i+1)*(p-1)/6) *)
  let frobenius_p (a : t) : t =
    let c0 =
      {
        Fp6.c0 = Fp2.conjugate a.c0.c0;
        c1 = Fp2.mul (Fp2.conjugate a.c0.c1) gamma1.(2);
        c2 = Fp2.mul (Fp2.conjugate a.c0.c2) gamma1.(4);
      }
    in
    let c1 =
      {
        Fp6.c0 = Fp2.mul (Fp2.conjugate a.c1.c0) gamma1.(1);
        c1 = Fp2.mul (Fp2.conjugate a.c1.c1) gamma1.(3);
        c2 = Fp2.mul (Fp2.conjugate a.c1.c2) gamma1.(5);
      }
    in
    { c0; c1 }

  let frobenius_p2 a = frobenius_p (frobenius_p a)
  let frobenius_p3 a = frobenius_p (frobenius_p2 a)

  (* Raise to |x| = 0xd201000000010000 in Fp12 (used in final exponentiation).
     Because x = -|x| < 0, callers conjugate to raise to x. *)
  let pow_abs_x (a : t) : t =
    (* |x| = 0xd201000000010000 has 64 bits, MSB at bit 63 *)
    let x = 0xd201000000010000L in
    let res = ref a in
    for i = 62 downto 0 do
      res := sq !res;
      if Int64.logand (Int64.shift_right_logical x i) 1L <> 0L then
        res := mul !res a
    done;
    !res

  let pow_x (a : t) : t = conjugate (pow_abs_x a)
end
