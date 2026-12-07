(* Pure-OCaml BLS12-381 signature verification (min-pk, Ethereum Consensus).

   Implements:
   - G1 (E1: y^2 = x^3 + 4 over Fp) and G2 (E2: y^2 = x^3 + 4(1+u) over Fp2)
     in Jacobian coordinates with ZCash/IETF compressed serialization and
     prime-order subgroup checks ([r]P == O).
   - RFC 9380 hash_to_g2 for BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_:
     expand_message_xmd (SHA-256), hash_to_field, Simplified SWU on E2',
     exact Vélu 3-isogeny E2' -> E2 (RFC 9380 Appendix E.3), and cofactor
     clearing.
   - Optimal Ate pairing with Miller loop over |x| = 0xd201000000010000 and
     full final exponentiation. *)

module Fp = Bls12_381_fp
module Fp2 = Bls12_381_ext.Fp2
module Fp6 = Bls12_381_ext.Fp6
module Fp12 = Bls12_381_ext.Fp12

type error =
  | Invalid_length
  | Invalid_encoding
  | Not_on_curve
  | Not_in_subgroup
  | Point_at_infinity
  | Empty_pubkeys

let error_to_string = function
  | Invalid_length -> "bls12_381: invalid byte length"
  | Invalid_encoding -> "bls12_381: invalid point encoding flags"
  | Not_on_curve -> "bls12_381: point is not on curve"
  | Not_in_subgroup -> "bls12_381: point is not in prime-order subgroup"
  | Point_at_infinity -> "bls12_381: unexpected point at infinity"
  | Empty_pubkeys -> "bls12_381: empty public key list"

let dst_pop = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_"
let pk_size = 48
let sig_size = 96

let unhex h =
  match Nmcore.Bytes_util.hex_decode h with
  | Ok s -> s
  | Error `Hex -> invalid_arg "Bls12_381.unhex"

(* Prime subgroup order r (255 bits, 32 bytes big-endian) *)
let r_bytes = unhex "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001"

(* BLS parameter |x| = 0xd201000000010000 (8 bytes big-endian) *)
let abs_x_bytes = unhex "d201000000010000"

(* ------------------------------------------------------------------ *)
(* G1: y^2 = x^3 + 4 over Fp (Jacobian coordinates)                    *)
(* ------------------------------------------------------------------ *)

module G1 = struct
  type t = { x : Fp.t; y : Fp.t; z : Fp.t }

  let infinity = { x = Fp.one; y = Fp.one; z = Fp.zero }
  let is_infinity p = Fp.is_zero p.z
  let b_coeff = Fp.of_int 4

  let generator =
    {
      x =
        Fp.of_hex
          "17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb";
      y =
        Fp.of_hex
          "08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1";
      z = Fp.one;
    }

  let neg p = if is_infinity p then infinity else { p with y = Fp.neg p.y }

  let to_affine p =
    if is_infinity p then None
    else
      let z_inv = Fp.inv_exn p.z in
      let z_inv2 = Fp.sq z_inv in
      let z_inv3 = Fp.mul z_inv2 z_inv in
      Some (Fp.mul p.x z_inv2, Fp.mul p.y z_inv3)

  let double p =
    if is_infinity p || Fp.is_zero p.y then infinity
    else
      let a = Fp.sq p.x in
      let b = Fp.sq p.y in
      let c = Fp.sq b in
      let d = Fp.double (Fp.sub (Fp.sub (Fp.sq (Fp.add p.x b)) a) c) in
      let e = Fp.add (Fp.double a) a in
      let f = Fp.sq e in
      let x3 = Fp.sub f (Fp.double d) in
      let c8 = Fp.double (Fp.double (Fp.double c)) in
      let y3 = Fp.sub (Fp.mul e (Fp.sub d x3)) c8 in
      let z3 = Fp.double (Fp.mul p.y p.z) in
      { x = x3; y = y3; z = z3 }

  let add p q =
    if is_infinity p then q
    else if is_infinity q then p
    else
      let z1z1 = Fp.sq p.z in
      let z2z2 = Fp.sq q.z in
      let u1 = Fp.mul p.x z2z2 in
      let u2 = Fp.mul q.x z1z1 in
      let s1 = Fp.mul (Fp.mul p.y q.z) z2z2 in
      let s2 = Fp.mul (Fp.mul q.y p.z) z1z1 in
      if Fp.equal u1 u2 then
        if Fp.equal s1 s2 then double p else infinity
      else
        let h = Fp.sub u2 u1 in
        let i = Fp.sq (Fp.double h) in
        let j = Fp.mul h i in
        let r = Fp.double (Fp.sub s2 s1) in
        let v = Fp.mul u1 i in
        let x3 = Fp.sub (Fp.sub (Fp.sq r) j) (Fp.double v) in
        let y3 = Fp.sub (Fp.mul r (Fp.sub v x3)) (Fp.double (Fp.mul s1 j)) in
        let z3 = Fp.mul (Fp.sub (Fp.sub (Fp.sq (Fp.add p.z q.z)) z1z1) z2z2) h in
        { x = x3; y = y3; z = z3 }

  let mul_be_bytes (p : t) (scalar : string) : t =
    let acc = ref infinity in
    for i = 0 to String.length scalar - 1 do
      let byte = Char.code (String.unsafe_get scalar i) in
      for b = 7 downto 0 do
        acc := double !acc;
        if (byte lsr b) land 1 = 1 then acc := add !acc p
      done
    done;
    !acc

  let in_subgroup p = is_infinity (mul_be_bytes p r_bytes)

  let to_compressed p : string =
    match to_affine p with
    | None -> "\xc0" ^ String.make 47 '\000'
    | Some (x, y) ->
        let out = Bytes.of_string (Fp.to_be_bytes48 x) in
        let flag = 0x80 lor (if Fp.lex_gt_neg y then 0x20 else 0) in
        Bytes.unsafe_set out 0 (Char.chr (Char.code (Bytes.unsafe_get out 0) lor flag));
        Bytes.unsafe_to_string out

  let of_compressed ?(check_subgroup = true) (s : string) : (t, error) result =
    if String.length s <> 48 then Error Invalid_length
    else
      let b0 = Char.code (String.unsafe_get s 0) in
      let c_flag = (b0 lsr 7) land 1 in
      let i_flag = (b0 lsr 6) land 1 in
      let s_flag = (b0 lsr 5) land 1 in
      if c_flag <> 1 then Error Invalid_encoding
      else if i_flag = 1 then
        if s_flag <> 0 then Error Invalid_encoding
        else
          let rest_zero = ref ((b0 land 0x1f) = 0) in
          for i = 1 to 47 do
            if Char.code (String.unsafe_get s i) <> 0 then rest_zero := false
          done;
          if !rest_zero then Ok infinity else Error Invalid_encoding
      else
        let buf = Bytes.of_string s in
        Bytes.unsafe_set buf 0 (Char.chr (b0 land 0x1f));
        match Fp.of_be_bytes48 (Bytes.unsafe_to_string buf) with
        | None -> Error Invalid_encoding
        | Some x -> (
            let rhs = Fp.add (Fp.mul (Fp.sq x) x) b_coeff in
            match Fp.sqrt rhs with
            | None -> Error Not_on_curve
            | Some y0 ->
                let y =
                  if (Fp.lex_gt_neg y0) = (s_flag = 1) then y0 else Fp.neg y0
                in
                let pt = { x; y; z = Fp.one } in
                if (not check_subgroup) || in_subgroup pt then Ok pt
                else Error Not_in_subgroup)
end

(* ------------------------------------------------------------------ *)
(* G2: y^2 = x^3 + 4(1 + u) over Fp2 (Jacobian coordinates)            *)
(* ------------------------------------------------------------------ *)

module G2 = struct
  type t = { x : Fp2.t; y : Fp2.t; z : Fp2.t }

  let infinity = { x = Fp2.one; y = Fp2.one; z = Fp2.zero }
  let is_infinity p = Fp2.is_zero p.z
  let b_coeff = Fp2.make (Fp.of_int 4) (Fp.of_int 4)

  let generator =
    {
      x =
        Fp2.make
          (Fp.of_hex
             "024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8")
          (Fp.of_hex
             "13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e");
      y =
        Fp2.make
          (Fp.of_hex
             "0ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801")
          (Fp.of_hex
             "0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be");
      z = Fp2.one;
    }

  let neg p = if is_infinity p then infinity else { p with y = Fp2.neg p.y }

  let to_affine p =
    if is_infinity p then None
    else
      let z_inv = Fp2.inv_exn p.z in
      let z_inv2 = Fp2.sq z_inv in
      let z_inv3 = Fp2.mul z_inv2 z_inv in
      Some (Fp2.mul p.x z_inv2, Fp2.mul p.y z_inv3)

  let double p =
    if is_infinity p || Fp2.is_zero p.y then infinity
    else
      let a = Fp2.sq p.x in
      let b = Fp2.sq p.y in
      let c = Fp2.sq b in
      let d = Fp2.double (Fp2.sub (Fp2.sub (Fp2.sq (Fp2.add p.x b)) a) c) in
      let e = Fp2.add (Fp2.double a) a in
      let f = Fp2.sq e in
      let x3 = Fp2.sub f (Fp2.double d) in
      let c8 = Fp2.double (Fp2.double (Fp2.double c)) in
      let y3 = Fp2.sub (Fp2.mul e (Fp2.sub d x3)) c8 in
      let z3 = Fp2.double (Fp2.mul p.y p.z) in
      { x = x3; y = y3; z = z3 }

  let add p q =
    if is_infinity p then q
    else if is_infinity q then p
    else
      let z1z1 = Fp2.sq p.z in
      let z2z2 = Fp2.sq q.z in
      let u1 = Fp2.mul p.x z2z2 in
      let u2 = Fp2.mul q.x z1z1 in
      let s1 = Fp2.mul (Fp2.mul p.y q.z) z2z2 in
      let s2 = Fp2.mul (Fp2.mul q.y p.z) z1z1 in
      if Fp2.equal u1 u2 then
        if Fp2.equal s1 s2 then double p else infinity
      else
        let h = Fp2.sub u2 u1 in
        let i = Fp2.sq (Fp2.double h) in
        let j = Fp2.mul h i in
        let r = Fp2.double (Fp2.sub s2 s1) in
        let v = Fp2.mul u1 i in
        let x3 = Fp2.sub (Fp2.sub (Fp2.sq r) j) (Fp2.double v) in
        let y3 = Fp2.sub (Fp2.mul r (Fp2.sub v x3)) (Fp2.double (Fp2.mul s1 j)) in
        let z3 = Fp2.mul (Fp2.sub (Fp2.sub (Fp2.sq (Fp2.add p.z q.z)) z1z1) z2z2) h in
        { x = x3; y = y3; z = z3 }

  let mul_be_bytes (p : t) (scalar : string) : t =
    let acc = ref infinity in
    for i = 0 to String.length scalar - 1 do
      let byte = Char.code (String.unsafe_get scalar i) in
      for b = 7 downto 0 do
        acc := double !acc;
        if (byte lsr b) land 1 = 1 then acc := add !acc p
      done
    done;
    !acc

  let mul_x p = neg (mul_be_bytes p abs_x_bytes)

  let in_subgroup p = is_infinity (mul_be_bytes p r_bytes)

  let to_compressed p : string =
    match to_affine p with
    | None -> "\xc0" ^ String.make 95 '\000'
    | Some (x, y) ->
        let out = Bytes.of_string (Fp.to_be_bytes48 x.c1 ^ Fp.to_be_bytes48 x.c0) in
        let flag = 0x80 lor (if Fp2.lex_gt_neg y then 0x20 else 0) in
        Bytes.unsafe_set out 0 (Char.chr (Char.code (Bytes.unsafe_get out 0) lor flag));
        Bytes.unsafe_to_string out

  let of_compressed ?(check_subgroup = true) (s : string) : (t, error) result =
    if String.length s <> 96 then Error Invalid_length
    else
      let b0 = Char.code (String.unsafe_get s 0) in
      let c_flag = (b0 lsr 7) land 1 in
      let i_flag = (b0 lsr 6) land 1 in
      let s_flag = (b0 lsr 5) land 1 in
      if c_flag <> 1 then Error Invalid_encoding
      else if i_flag = 1 then
        if s_flag <> 0 then Error Invalid_encoding
        else
          let rest_zero = ref ((b0 land 0x1f) = 0) in
          for i = 1 to 95 do
            if Char.code (String.unsafe_get s i) <> 0 then rest_zero := false
          done;
          if !rest_zero then Ok infinity else Error Invalid_encoding
      else
        let buf1 = Bytes.of_string (String.sub s 0 48) in
        Bytes.unsafe_set buf1 0 (Char.chr (b0 land 0x1f));
        let s0 = String.sub s 48 48 in
        match (Fp.of_be_bytes48 (Bytes.unsafe_to_string buf1), Fp.of_be_bytes48 s0) with
        | Some c1, Some c0 -> (
            let x = Fp2.make c0 c1 in
            let rhs = Fp2.add (Fp2.mul (Fp2.sq x) x) b_coeff in
            match Fp2.sqrt rhs with
            | None -> Error Not_on_curve
            | Some y0 ->
                let y =
                  if (Fp2.lex_gt_neg y0) = (s_flag = 1) then y0 else Fp2.neg y0
                in
                let pt = { x; y; z = Fp2.one } in
                if (not check_subgroup) || in_subgroup pt then Ok pt
                else Error Not_in_subgroup)
        | _ -> Error Invalid_encoding
end

(* ------------------------------------------------------------------ *)
(* RFC 9380 hash_to_g2 (BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_)   *)
(* ------------------------------------------------------------------ *)

let str_xor (a : string) (b : string) : string =
  let n = String.length a in
  String.init n (fun i ->
      Char.chr (Char.code (String.unsafe_get a i) lxor Char.code (String.unsafe_get b i)))

(* RFC 9380 §5.3.1 expand_message_xmd with SHA-256 (b_in_bytes = 32, s_in_bytes = 64) *)
let expand_message_xmd ~dst ~msg ~len_in_bytes : string =
  let sha256 = Nmcore.Sha256.digest in
  let dst_prime =
    let d =
      if String.length dst > 255 then sha256 ("H2C-OVERSIZE-DST-" ^ dst) else dst
    in
    d ^ String.make 1 (Char.chr (String.length d))
  in
  let ell = (len_in_bytes + 31) / 32 in
  let z_pad = String.make 64 '\000' in
  let l_i_b_str =
    let b = Bytes.create 2 in
    Bytes.unsafe_set b 0 (Char.chr ((len_in_bytes lsr 8) land 0xff));
    Bytes.unsafe_set b 1 (Char.chr (len_in_bytes land 0xff));
    Bytes.unsafe_to_string b
  in
  let msg_prime = z_pad ^ msg ^ l_i_b_str ^ "\000" ^ dst_prime in
  let b0 = sha256 msg_prime in
  let b1 = sha256 (b0 ^ "\001" ^ dst_prime) in
  let chunks = Array.make ell "" in
  chunks.(0) <- b1;
  for i = 2 to ell do
    let bi = sha256 (str_xor b0 chunks.(i - 2) ^ String.make 1 (Char.chr i) ^ dst_prime) in
    chunks.(i - 1) <- bi
  done;
  String.sub (String.concat "" (Array.to_list chunks)) 0 len_in_bytes

let hash_to_field_fp2 ~dst ~msg : Fp2.t * Fp2.t =
  (* count = 2, m = 2, L = 64 -> len_in_bytes = 256 *)
  let uniform = expand_message_xmd ~dst ~msg ~len_in_bytes:256 in
  let e00 = Fp.of_be_bytes_mod (String.sub uniform 0 64) in
  let e01 = Fp.of_be_bytes_mod (String.sub uniform 64 64) in
  let e10 = Fp.of_be_bytes_mod (String.sub uniform 128 64) in
  let e11 = Fp.of_be_bytes_mod (String.sub uniform 192 64) in
  (Fp2.make e00 e01, Fp2.make e10 e11)

(* Simplified SWU on E2': y'^2 = x'^3 + 240u*x' + 1012(1+u), Z = -(2 + u) *)
let swu_a = Fp2.make Fp.zero (Fp.of_int 240)
let swu_b = Fp2.make (Fp.of_int 1012) (Fp.of_int 1012)
let swu_z = Fp2.make (Fp.of_int (-2)) (Fp.of_int (-1))
let swu_neg_b_over_a = Fp2.neg (Fp2.mul swu_b (Fp2.inv_exn swu_a))

let map_to_curve_simple_swu (u : Fp2.t) : Fp2.t * Fp2.t =
  let u2 = Fp2.sq u in
  let tv1 = Fp2.mul swu_z u2 in
  let tv2 = Fp2.sq tv1 in
  let denom = Fp2.add tv2 tv1 in
  let x1 =
    if Fp2.is_zero denom then Fp2.mul swu_neg_b_over_a (Fp2.inv_exn swu_z)
    else Fp2.mul swu_neg_b_over_a (Fp2.add Fp2.one (Fp2.inv_exn denom))
  in
  let gx1 = Fp2.add (Fp2.mul (Fp2.add (Fp2.sq x1) swu_a) x1) swu_b in
  let x2 = Fp2.mul tv1 x1 in
  let gx2 = Fp2.add (Fp2.mul (Fp2.add (Fp2.sq x2) swu_a) x2) swu_b in
  let x, y0 =
    match Fp2.sqrt gx1 with
    | Some y -> (x1, y)
    | None -> (
        match Fp2.sqrt gx2 with
        | Some y -> (x2, y)
        | None -> assert false)
  in
  let y = if Fp2.sgn0 u = Fp2.sgn0 y0 then y0 else Fp2.neg y0 in
  (x, y)

(* Exact Vélu 3-isogeny map E2' -> E2 (RFC 9380 Appendix E.3):
   Kernel x0 = -6 + 6u, t = 48u, u_v = 16(1+u), scaled by (1/9, 1/27)
   from y^2 = x^3 + 2916(1+u) to E2: y^2 = x^3 + 4(1+u). *)
let iso_x0 = Fp2.make (Fp.of_int (-6)) (Fp.of_int 6)
let iso_t = Fp2.make Fp.zero (Fp.of_int 48)
let iso_u = Fp2.make (Fp.of_int 16) (Fp.of_int 16)
let iso_u2 = Fp2.make (Fp.of_int 32) (Fp.of_int 32)
let iso_inv9 = Fp2.make (Fp.inv_exn (Fp.of_int 9)) Fp.zero
let iso_inv27 = Fp2.make (Fp.inv_exn (Fp.of_int 27)) Fp.zero

let iso_map_e2 (xp, yp) : G2.t =
  let d = Fp2.sub xp iso_x0 in
  if Fp2.is_zero d then G2.infinity
  else
    let d_inv = Fp2.inv_exn d in
    let d_inv2 = Fp2.sq d_inv in
    let d_inv3 = Fp2.mul d_inv2 d_inv in
    let xv =
      Fp2.add (Fp2.add xp (Fp2.mul iso_t d_inv)) (Fp2.mul iso_u d_inv2)
    in
    let yv =
      Fp2.mul yp
        (Fp2.sub (Fp2.sub Fp2.one (Fp2.mul iso_t d_inv2)) (Fp2.mul iso_u2 d_inv3))
    in
    { G2.x = Fp2.mul xv iso_inv9; y = Fp2.mul yv iso_inv27; z = Fp2.one }

(* RFC 9380 §8.8.2 exact effective cofactor h_eff for BLS12-381 G2 (80 bytes BE). *)
let h_eff_g2_bytes =
  unhex
    "0bc69f08f2ee75b3584c6a0ea91b352888e2a8e9145ad7689986ff031508ffe1329c2f178731db956d82bf015d1212b02ec0ec69d7477c1ae954cbc06689f6a359894c0adebbf6b4e8020005aaa95551"

let clear_cofactor_g2 (p : G2.t) : G2.t = G2.mul_be_bytes p h_eff_g2_bytes

let hash_to_g2_point ~dst ~msg : G2.t =
  let u0, u1 = hash_to_field_fp2 ~dst ~msg in
  let q0 = iso_map_e2 (map_to_curve_simple_swu u0) in
  let q1 = iso_map_e2 (map_to_curve_simple_swu u1) in
  clear_cofactor_g2 (G2.add q0 q1)

let hash_to_g2 ~dst msg : string = G2.to_compressed (hash_to_g2_point ~dst ~msg)

(* ------------------------------------------------------------------ *)
(* Optimal Ate Pairing + Final Exponentiation                          *)
(* ------------------------------------------------------------------ *)

(* Doubling step in Jacobian coordinates on G2 (M-type twist), returning
   (2*T, (c0, c1, c4)) for sparse Fp12.mul_by_014 evaluated at affine P = (px, py). *)
let doubling_step (t : G2.t) (px : Fp.t) (py : Fp.t) : G2.t * (Fp2.t * Fp2.t * Fp2.t) =
  let tmp0 = Fp2.sq t.x in
  let tmp1 = Fp2.sq t.y in
  let tmp2 = Fp2.sq tmp1 in
  let tmp3 = Fp2.double (Fp2.sub (Fp2.sub (Fp2.sq (Fp2.add tmp1 t.x)) tmp0) tmp2) in
  let tmp4 = Fp2.add (Fp2.double tmp0) tmp0 in
  let tmp6 = Fp2.add t.x tmp4 in
  let tmp5 = Fp2.sq tmp4 in
  let zsquared = Fp2.sq t.z in
  let rx = Fp2.sub tmp5 (Fp2.double tmp3) in
  let rz = Fp2.sub (Fp2.sub (Fp2.sq (Fp2.add t.z t.y)) tmp1) zsquared in
  let ry =
    Fp2.sub (Fp2.mul (Fp2.sub tmp3 rx) tmp4) (Fp2.double (Fp2.double (Fp2.double tmp2)))
  in
  let c0 =
    Fp2.sub (Fp2.sub (Fp2.sub (Fp2.sq tmp6) tmp0) tmp5) (Fp2.double (Fp2.double tmp1))
  in
  let t1_ = Fp2.mul (Fp2.neg (Fp2.double tmp4)) zsquared in
  let c1 = { Fp2.c0 = Fp.mul t1_.c0 px; c1 = Fp.mul t1_.c1 px } in
  let t4_ = Fp2.double (Fp2.mul rz zsquared) in
  let c4 = { Fp2.c0 = Fp.mul t4_.c0 py; c1 = Fp.mul t4_.c1 py } in
  ({ G2.x = rx; y = ry; z = rz }, (c0, c1, c4))

(* Addition step T + Q (Q affine), returning (T+Q, (c0, c1, c4)) evaluated at P. *)
let addition_step (t : G2.t) (qx : Fp2.t) (qy : Fp2.t) (px : Fp.t) (py : Fp.t) :
    G2.t * (Fp2.t * Fp2.t * Fp2.t) =
  let zsquared = Fp2.sq t.z in
  let ysquared = Fp2.sq qy in
  let t0 = Fp2.mul zsquared qx in
  let t1 = Fp2.mul (Fp2.sub (Fp2.sub (Fp2.sq (Fp2.add qy t.z)) ysquared) zsquared) zsquared in
  let t2 = Fp2.sub t0 t.x in
  let t3 = Fp2.sq t2 in
  let t4 = Fp2.double (Fp2.double t3) in
  let t5 = Fp2.mul t4 t2 in
  let t6 = Fp2.sub t1 (Fp2.double t.y) in
  let t9 = Fp2.mul t6 qx in
  let t7 = Fp2.mul t4 t.x in
  let rx = Fp2.sub (Fp2.sub (Fp2.sq t6) t5) (Fp2.double t7) in
  let rz = Fp2.sub (Fp2.sub (Fp2.sq (Fp2.add t.z t2)) zsquared) t3 in
  let t10 = Fp2.add qy rz in
  let ry = Fp2.sub (Fp2.mul (Fp2.sub t7 rx) t6) (Fp2.double (Fp2.mul t.y t5)) in
  let c0 =
    Fp2.sub
      (Fp2.double t9)
      (Fp2.sub (Fp2.sub (Fp2.sq t10) ysquared) (Fp2.sq rz))
  in
  let t1_ = Fp2.neg (Fp2.double t6) in
  let c1 = { Fp2.c0 = Fp.mul t1_.c0 px; c1 = Fp.mul t1_.c1 px } in
  let t4_ = Fp2.double rz in
  let c4 = { Fp2.c0 = Fp.mul t4_.c0 py; c1 = Fp.mul t4_.c1 py } in
  ({ G2.x = rx; y = ry; z = rz }, (c0, c1, c4))

(* Multi-Miller loop over [(P_i, Q_i)] pairs. *)
let multi_miller_loop (pairs : (G1.t * G2.t) list) : Fp12.t =
  let active =
    List.filter_map
      (fun (p, q) ->
        match (G1.to_affine p, G2.to_affine q) with
        | Some (px, py), Some (qx, qy) ->
            Some (px, py, qx, qy, ref { G2.x = qx; y = qy; z = Fp2.one })
        | _ -> None)
      pairs
  in
  if active = [] then Fp12.one
  else
    let x = 0xd201000000010000L in
    let f = ref Fp12.one in
    for i = 62 downto 0 do
      f := Fp12.sq !f;
      List.iter
        (fun (px, py, _qx, _qy, t_ref) ->
          let t', (c0, c1, c4) = doubling_step !t_ref px py in
          t_ref := t';
          f := Fp12.mul_by_014 !f c0 c1 c4)
        active;
      if Int64.logand (Int64.shift_right_logical x i) 1L <> 0L then
        List.iter
          (fun (px, py, qx, qy, t_ref) ->
            let t', (c0, c1, c4) = addition_step !t_ref qx qy px py in
            t_ref := t';
            f := Fp12.mul_by_014 !f c0 c1 c4)
          active
    done;
    (* Because x = -|x| < 0, conjugate the Miller loop output *)
    Fp12.conjugate !f

(* Final exponentiation f^((p^12 - 1)/r):
   1. Easy part: f1 = f^(p^6 - 1), f2 = f1^(p^2 + 1)
   2. Hard part (BLS12-381, Hayashida-Hayasaka-Teruya 2020):
      Compute f2^((p^4 - p^2 + 1)/r) using 3 * ((x-1)^2 * (x+p) * (x^2 + p^2 - 1) + 3) *)
let final_exponentiation (f : Fp12.t) : Fp12.t =
  (* Easy part *)
  let f_inv = Fp12.inv_exn f in
  let f1 = Fp12.mul (Fp12.conjugate f) f_inv in
  let f2 = Fp12.mul (Fp12.frobenius_p2 f1) f1 in
  (* Hard part *)
  let t0 = Fp12.sq f2 in
  let t1 = Fp12.pow_x f2 in
  let t3 = Fp12.mul (Fp12.conjugate f2) t1 in
  let t4 = Fp12.pow_x t3 in
  let t5 = Fp12.mul t4 (Fp12.conjugate t3) in (* f2^((x-1)^2) *)
  let t6 = Fp12.mul (Fp12.pow_x t5) (Fp12.frobenius_p t5) in (* ^ (x + p) *)
  let t7 = Fp12.pow_x t6 in
  let t8 = Fp12.pow_x t7 in
  let t9 = Fp12.mul (Fp12.mul t8 (Fp12.frobenius_p2 t6)) (Fp12.conjugate t6) in
  (* Multiply by f2^3 = t0 * f2 *)
  Fp12.mul t9 (Fp12.mul t0 f2)

let multi_pairing (pairs : (G1.t * G2.t) list) : Fp12.t =
  final_exponentiation (multi_miller_loop pairs)

(* ------------------------------------------------------------------ *)
(* Public BLS API (Ethereum Consensus min-pk)                          *)
(* ------------------------------------------------------------------ *)

let is_all_zero (s : string) : bool =
  let acc = ref 0 in
  for i = 0 to String.length s - 1 do
    acc := !acc lor Char.code (String.unsafe_get s i)
  done;
  !acc = 0

let sk_to_pk ~sk : (string, error) result =
  if String.length sk <> 32 then Error Invalid_length
  else if is_all_zero sk then Error Point_at_infinity
  else
    let pt = G1.mul_be_bytes G1.generator sk in
    if G1.is_infinity pt then Error Point_at_infinity else Ok (G1.to_compressed pt)

let sign ~sk ~msg : (string, error) result =
  if String.length sk <> 32 then Error Invalid_length
  else if is_all_zero sk then Error Point_at_infinity
  else
    let q = hash_to_g2_point ~dst:dst_pop ~msg in
    let sig_pt = G2.mul_be_bytes q sk in
    Ok (G2.to_compressed sig_pt)

let aggregate_pks (pks : string list) : (string, error) result =
  match pks with
  | [] -> Error Empty_pubkeys
  | _ ->
      let rec go acc = function
        | [] ->
            if G1.is_infinity acc then Error Point_at_infinity
            else Ok (G1.to_compressed acc)
        | pk :: rest -> (
            match G1.of_compressed pk with
            | Error e -> Error e
            | Ok pt ->
                if G1.is_infinity pt then Error Point_at_infinity
                else go (G1.add acc pt) rest)
      in
      go G1.infinity pks

let aggregate_sigs (sigs : string list) : (string, error) result =
  match sigs with
  | [] -> Error Empty_pubkeys
  | _ ->
      let rec go acc = function
        | [] -> Ok (G2.to_compressed acc)
        | s :: rest -> (
            match G2.of_compressed s with
            | Error e -> Error e
            | Ok pt -> go (G2.add acc pt) rest)
      in
      go G2.infinity sigs

let verify_point ~(pk_pt : G1.t) ~msg ~(sig_pt : G2.t) : bool =
  if G1.is_infinity pk_pt then false
  else
    let q = hash_to_g2_point ~dst:dst_pop ~msg in
    let res = multi_pairing [ (G1.neg G1.generator, sig_pt); (pk_pt, q) ] in
    Fp12.equal res Fp12.one

let verify ~pk ~msg ~signature : bool =
  match (G1.of_compressed pk, G2.of_compressed signature) with
  | Ok pk_pt, Ok sig_pt -> verify_point ~pk_pt ~msg ~sig_pt
  | _ -> false

let fast_aggregate_verify ~pks ~msg ~signature : bool =
  match (aggregate_pks pks, G2.of_compressed signature) with
  | Ok agg_pk_bytes, Ok sig_pt -> (
      match G1.of_compressed ~check_subgroup:false agg_pk_bytes with
      | Ok agg_pt -> verify_point ~pk_pt:agg_pt ~msg ~sig_pt
      | Error _ -> false)
  | _ -> false

let fast_aggregate_verify_with_agg_pk ~agg_pk ~msg ~signature : bool =
  verify ~pk:agg_pk ~msg ~signature
