(* FIPS 203 ML-KEM-768 — pure OCaml, standard library only.

   This module is the FIPS 203 final (August 2024) ML-KEM-768 parameter set:
   n = 256, q = 3329, k = 3, eta1 = eta2 = 2, du = 10, dv = 4.  It also exposes
   the K-PKE component over the same parameters, because the mKEM of §3.7
   reuses those lattice operations with different seeds (§3.7.2, §3.4 of the
   NerdMail spec: "mKEM 的格运算……复用经过形式化验证的 ML-KEM-768 内核，只替换
   keygen / encaps / decaps 三个外层函数").

   **No Int64.**  Every product is below 3329^2 = 11 075 584 < 2^24, and the
   widest intermediate is the Compress/Decompress numerator (2^11 * 3329 < 2^23),
   so the arithmetic runs on 31-bit `int` and is valid under wasm_of_ocaml.

   **Conventions taken verbatim from FIPS 203 (not from memory):**

   - `A[i,j] <- SampleNTT(rho || j || i)` (Algorithm 13 line 5, Algorithm 14
     line 6): the *column* index j is byte 33 and the *row* index i is byte 34
     of the 34-byte XOF input.  FIPS 203 Appendix C says the ipd had these
     swapped and the final version reverted to the CRYSTALS-Kyber order; the
     vector `A[0,0]` in the vendored CCTV trace pins this.
   - `G(d || k)` (Algorithm 13 line 1): byte 33 of the G input is the module
     rank k (here 0x03).
   - `ByteDecode_d` reduces modulo q when d = 12 (Algorithm 6); the modulus
     check of §7.2 is `ByteEncode12(ByteDecode12(ek[0:384k])) = ek[0:384k]`,
     which we implement as "every raw 12-bit value is < q".
   - `Compress_d(x) = round(2^d x / q) mod 2^d`, `Decompress_d(y) =
     round(q y / 2^d)`, with rounding half up and no floating point.  We use
     the exact integer forms `floor((2^(d+1) x + q) / 2q)` and
     `floor((q y + 2^(d-1)) / 2^d)`; q is odd, and ties in Compress_d cannot
     occur for x < q at d <= 11.
   - The zeta tables are pasted from FIPS 203 Appendix A and re-derived by the
     test suite (`zetas[i] = 17^BitRev7(i) mod q`, `gammas[i] =
     17^(2 BitRev7(i)+1) mod q`).

   **Constant-time notes.**  The lattice arithmetic uses data-dependent
   branches only in the modular add/sub helpers; FIPS 203 does not require
   constant-time field arithmetic and the spec's dudect programme (§3.6) is
   P10.  The two places where NerdMail §3.7.5 does require constant-time
   behaviour are implemented without branches on secrets here: the
   ciphertext comparison of `Decaps` accumulates the XOR of all bytes, and the
   implicit-rejection selection is a byte mask, not a conditional.  A secret
   value never indexes an array.

   **Randomness.**  The module contains no CSPRNG: `keygen` and `encaps` take
   the ABI's `random(n)` callback (P10 wires the entropy import) and check
   that it returned the requested number of bytes.  The derandomised entry
   points (`keygen_derand`, `encaps_derand`) exist for KATs only and are
   *not* part of the future ABI. *)

let n = 256
let q = 3329
let k = 3
let eta1 = 2
let eta2 = 2
let du = 10
let dv = 4

let seed_bytes = 32
let ss_bytes = 32
let ek_bytes = 384 * k + 32 (* 1184 *)
let dk_bytes = 768 * k + 96 (* 2400 *)
let ct_bytes = 32 * ((du * k) + dv) (* 1088 *)

type error =
  | Seed_length
  | Encapsulation_key_length
  | Encapsulation_key_modulus
  | Decapsulation_key_length
  | Decapsulation_key_hash
  | Ciphertext_length
  | Randomness_length

let error_to_string = function
  | Seed_length -> "a seed or message is not 32 bytes"
  | Encapsulation_key_length -> "the encapsulation key is not 1184 bytes"
  | Encapsulation_key_modulus ->
      "an encapsulation key coefficient is not in [0, q)"
  | Decapsulation_key_length -> "the decapsulation key is not 2400 bytes"
  | Decapsulation_key_hash -> "the decapsulation key hash check failed"
  | Ciphertext_length -> "the ciphertext is not 1088 bytes"
  | Randomness_length -> "the randomness callback returned the wrong length"

(* ------------------------------------------------------------------ *)
(* Modular arithmetic                                                  *)
(* ------------------------------------------------------------------ *)

let add_mod a b =
  let s = a + b in
  if s >= q then s - q else s

let sub_mod a b =
  let d = a - b in
  if d < 0 then d + q else d

let mul_mod a b = a * b mod q

(* ------------------------------------------------------------------ *)
(* FIPS 203 Appendix A                                                 *)
(* ------------------------------------------------------------------ *)

(* zetas.(i) = 17^BitRev7(i) mod q, used by NTT (Algorithm 9) and NTT^-1
   (Algorithm 10).  zetas.(0) = 1 is never read: the NTT counter starts at 1. *)
let zetas = [|
  1; 1729; 2580; 3289; 2642; 630; 1897; 848;
  1062; 1919; 193; 797; 2786; 3260; 569; 1746;
  296; 2447; 1339; 1476; 3046; 56; 2240; 1333;
  1426; 2094; 535; 2882; 2393; 2879; 1974; 821;
  289; 331; 3253; 1756; 1197; 2304; 2277; 2055;
  650; 1977; 2513; 632; 2865; 33; 1320; 1915;
  2319; 1435; 807; 452; 1438; 2868; 1534; 2402;
  2647; 2617; 1481; 648; 2474; 3110; 1227; 910;
  17; 2761; 583; 2649; 1637; 723; 2288; 1100;
  1409; 2662; 3281; 233; 756; 2156; 3015; 3050;
  1703; 1651; 2789; 1789; 1847; 952; 1461; 2687;
  939; 2308; 2437; 2388; 733; 2337; 268; 641;
  1584; 2298; 2037; 3220; 375; 2549; 2090; 1645;
  1063; 319; 2773; 757; 2099; 561; 2466; 2594;
  2804; 1092; 403; 1026; 1143; 2150; 2775; 886;
  1722; 1212; 1874; 1029; 2110; 2935; 885; 2154;
|]

(* gammas.(i) = 17^(2 BitRev7(i)+1) mod q, used by MultiplyNTTs (Algorithm
   11).  The standard prints the second element of each pair as a negative
   residue; all entries are stored reduced into [0, q). *)
let gammas = [|
  17; 3312; 2761; 568; 583; 2746; 2649; 680;
  1637; 1692; 723; 2606; 2288; 1041; 1100; 2229;
  1409; 1920; 2662; 667; 3281; 48; 233; 3096;
  756; 2573; 2156; 1173; 3015; 314; 3050; 279;
  1703; 1626; 1651; 1678; 2789; 540; 1789; 1540;
  1847; 1482; 952; 2377; 1461; 1868; 2687; 642;
  939; 2390; 2308; 1021; 2437; 892; 2388; 941;
  733; 2596; 2337; 992; 268; 3061; 641; 2688;
  1584; 1745; 2298; 1031; 2037; 1292; 3220; 109;
  375; 2954; 2549; 780; 2090; 1239; 1645; 1684;
  1063; 2266; 319; 3010; 2773; 556; 757; 2572;
  2099; 1230; 561; 2768; 2466; 863; 2594; 735;
  2804; 525; 1092; 2237; 403; 2926; 1026; 2303;
  1143; 2186; 2150; 1179; 2775; 554; 886; 2443;
  1722; 1607; 1212; 2117; 1874; 1455; 1029; 2300;
  2110; 1219; 2935; 394; 885; 2444; 2154; 1175;
|]

(* ------------------------------------------------------------------ *)
(* Polynomials and vectors                                             *)
(* ------------------------------------------------------------------ *)

type poly = int array
type vec = poly array
type matrix = vec array (* matrix.(i).(j) is the row-i, column-j entry *)

let poly_zero () = Array.make n 0

let poly_add a b = Array.init n (fun i -> add_mod a.(i) b.(i))
let poly_sub a b = Array.init n (fun i -> sub_mod a.(i) b.(i))

(* ------------------------------------------------------------------ *)
(* NTT / NTT^-1 / MultiplyNTTs (FIPS 203 Algorithms 9-12)              *)
(* ------------------------------------------------------------------ *)

let ntt (f : poly) : poly =
  let f = Array.copy f in
  let idx = ref 1 in
  let len = ref 128 in
  while !len >= 2 do
    let start = ref 0 in
    while !start < n do
      let zeta = zetas.(!idx) in
      incr idx;
      let stop = !start + !len in
      for j = !start to stop - 1 do
        let t = mul_mod zeta f.(j + !len) in
        f.(j + !len) <- sub_mod f.(j) t;
        f.(j) <- add_mod f.(j) t
      done;
      start := !start + (2 * !len)
    done;
    len := !len / 2
  done;
  f

let intt (f : poly) : poly =
  let f = Array.copy f in
  let idx = ref 127 in
  let len = ref 2 in
  while !len <= 128 do
    let start = ref 0 in
    while !start < n do
      let zeta = zetas.(!idx) in
      decr idx;
      let stop = !start + !len in
      for j = !start to stop - 1 do
        let t = f.(j) in
        f.(j) <- add_mod t f.(j + !len);
        f.(j + !len) <- mul_mod zeta (sub_mod f.(j + !len) t)
      done;
      start := !start + (2 * !len)
    done;
    len := 2 * !len
  done;
  (* 3303 = 128^-1 mod q (Algorithm 10 line 14). *)
  Array.map (fun x -> mul_mod x 3303) f

(* BaseCaseMultiply (Algorithm 12): the product of two degree-one polynomials
   modulo X^2 - gamma. *)
let basemul a0 a1 b0 b1 gamma : int * int =
  let c0 = add_mod (mul_mod a0 b0) (mul_mod (mul_mod a1 b1) gamma) in
  let c1 = add_mod (mul_mod a0 b1) (mul_mod a1 b0) in
  (c0, c1)

(* MultiplyNTTs (Algorithm 11). *)
let mul_ntts (f : poly) (g : poly) : poly =
  let h = Array.make n 0 in
  for i = 0 to 127 do
    let c0, c1 = basemul f.(2 * i) f.((2 * i) + 1) g.(2 * i) g.((2 * i) + 1) gammas.(i) in
    h.(2 * i) <- c0;
    h.((2 * i) + 1) <- c1
  done;
  h

(* ------------------------------------------------------------------ *)
(* Sampling (Algorithms 7 and 8) and the PRF (eq. 4.3)                 *)
(* ------------------------------------------------------------------ *)

let prf eta s b =
  if eta <> 2 && eta <> 3 then invalid_arg "Mlkem.prf: eta must be 2 or 3";
  if b < 0 || b > 255 then invalid_arg "Mlkem.prf: counter must be one byte";
  Sha3.shake256 ~out_len:(64 * eta) (s ^ String.make 1 (Char.chr b))

(* §3.7's PRF_e2(s, h) = SHAKE256(s || 0xE2 || h, 64*eta2), the mKEM
   per-recipient noise derivation (KKPP20 r_i = G2(pk_i, M)). *)
let prf_e2 s h = Sha3.shake256 ~out_len:(64 * eta2) (s ^ "\xe2" ^ h)

(* Algorithm 7 SampleNTT: input is the 34-byte string rho || j || i.  The loop
   is unbounded, as FIPS 203 Appendix B recommends (an implementation may cap
   it at 280 iterations with probability 2^-261 of a false failure; we do not
   cap it, so the "unlucky" vector with > 575 bytes of XOF output works). *)
let sample_ntt (b : string) : poly =
  if String.length b <> 34 then invalid_arg "Mlkem.sample_ntt: input must be 34 bytes";
  let ctx = Sha3.init ~rate:Sha3.rate_shake128 ~domain:Sha3.domain_shake () in
  Sha3.update ctx b;
  let out = Array.make n 0 in
  let j = ref 0 in
  while !j < n do
    let c = Sha3.squeeze ctx 3 in
    let c0 = Char.code (String.unsafe_get c 0) in
    let c1 = Char.code (String.unsafe_get c 1) in
    let c2 = Char.code (String.unsafe_get c 2) in
    let d1 = c0 + (256 * (c1 land 15)) in
    let d2 = (c1 lsr 4) + (16 * c2) in
    if d1 < q then begin
      out.(!j) <- d1;
      incr j
    end;
    if d2 < q && !j < n then begin
      out.(!j) <- d2;
      incr j
    end
  done;
  out

(* Algorithm 8 SamplePolyCBD_eta. *)
let cbd eta (bytes : string) : poly =
  if eta <> 2 && eta <> 3 then invalid_arg "Mlkem.cbd: eta must be 2 or 3";
  if String.length bytes <> 64 * eta then invalid_arg "Mlkem.cbd: wrong seed length";
  let bit i = (Char.code (String.unsafe_get bytes (i lsr 3)) lsr (i land 7)) land 1 in
  Array.init n (fun i ->
      let x = ref 0 and y = ref 0 in
      let base = 2 * i * eta in
      for j = 0 to eta - 1 do
        x := !x + bit (base + j);
        y := !y + bit (base + eta + j)
      done;
      sub_mod !x !y)

(* ------------------------------------------------------------------ *)
(* Rounding (Compress_d / Decompress_d, equations 4.7 and 4.8)         *)
(* ------------------------------------------------------------------ *)

(* floor((2^(d+1) x + q) / 2q) mod 2^d, exact for 0 <= x < q, 1 <= d <= 11.
   A tie needs 2^(d+1) x = q (2t+1), impossible for x < q with q odd. *)
let compress d x =
  if d < 1 || d > 11 then invalid_arg "Mlkem.compress: d must be in 1..11";
  ((x lsl (d + 1)) + q) / (2 * q) land ((1 lsl d) - 1)

(* floor((q y + 2^(d-1)) / 2^d): round half up, matching the standard's
   ceiling/rounding notation. *)
let decompress d y =
  if d < 1 || d > 11 then invalid_arg "Mlkem.decompress: d must be in 1..11";
  let y = y land ((1 lsl d) - 1) in
  (* y * q < 2^11 * 3329 < 2^23, safe on 31-bit ints. *)
  (y * q + (1 lsl (d - 1))) lsr d

(* ------------------------------------------------------------------ *)
(* ByteEncode_d / ByteDecode_d (Algorithms 5 and 6)                    *)
(* ------------------------------------------------------------------ *)

(* Little-endian d-bit packing: bit (d*i + t) of the output stream is bit t of
   coefficient i.  For d = 11 the accumulator stays below 2^19. *)
let byte_encode d (f : poly) : string =
  if d < 1 || d > 12 then invalid_arg "Mlkem.byte_encode: d must be in 1..12";
  let out = Bytes.create (32 * d) in
  let acc = ref 0 and nbits = ref 0 and pos = ref 0 in
  let mask = (1 lsl d) - 1 in
  for i = 0 to n - 1 do
    acc := !acc lor ((f.(i) land mask) lsl !nbits);
    nbits := !nbits + d;
    while !nbits >= 8 do
      Bytes.unsafe_set out !pos (Char.chr (!acc land 0xFF));
      incr pos;
      acc := !acc lsr 8;
      nbits := !nbits - 8
    done
  done;
  Bytes.unsafe_to_string out

(* Raw d-bit unpacking: for d = 12 the result is the 12-bit value before the
   modulo-q reduction of Algorithm 6.  Needed for the §7.2 modulus check. *)
let byte_decode_raw d (s : string) : poly =
  if d < 1 || d > 12 then invalid_arg "Mlkem.byte_decode_raw: d must be in 1..12";
  if String.length s <> 32 * d then
    invalid_arg "Mlkem.byte_decode_raw: wrong byte length";
  let f = Array.make n 0 in
  let acc = ref 0 and nbits = ref 0 and pos = ref 0 in
  let mask = (1 lsl d) - 1 in
  for i = 0 to n - 1 do
    while !nbits < d do
      acc := !acc lor (Char.code (String.unsafe_get s !pos) lsl !nbits);
      incr pos;
      nbits := !nbits + 8
    done;
    f.(i) <- !acc land mask;
    acc := !acc lsr d;
    nbits := !nbits - d
  done;
  f

(* Algorithm 6 as specified: for d = 12 the coefficients are reduced mod q. *)
let byte_decode d (s : string) : poly =
  let f = byte_decode_raw d s in
  if d = 12 then Array.map (fun v -> v mod q) f else f

(* The §7.2 modulus check: `ByteEncode12(ByteDecode12(ek[0:384k])) = ek[0:384k]`
   is equivalent to "every raw 12-bit value is < q". *)
let coefficients_ok (s : string) : bool =
  if String.length s < 384 * k then false
  else begin
    let ok = ref true in
    for i = 0 to k - 1 do
      let raw = byte_decode_raw 12 (String.sub s (384 * i) 384) in
      if not (Array.for_all (fun v -> v < q) raw) then ok := false
    done;
    !ok
  end

let encode12_vec (v : vec) : string =
  let out = Bytes.create (384 * k) in
  Array.iteri
    (fun i p -> Bytes.blit_string (byte_encode 12 p) 0 out (384 * i) 384)
    v;
  Bytes.unsafe_to_string out

let decode12_vec (s : string) : vec =
  if String.length s <> 384 * k then
    invalid_arg "Mlkem.decode12_vec: wrong byte length";
  Array.init k (fun i -> byte_decode 12 (String.sub s (384 * i) 384))

(* ------------------------------------------------------------------ *)
(* Matrix expansion and linear algebra in the NTT domain               *)
(* ------------------------------------------------------------------ *)

(* A[i,j] = SampleNTT(rho || j || i): column index first (FIPS 203 Alg. 13
   line 5, Alg. 14 line 6). *)
let matrix_from_rho (rho : string) : matrix =
  if String.length rho <> 32 then invalid_arg "Mlkem.matrix_from_rho: rho must be 32 bytes";
  Array.init k (fun i ->
      Array.init k (fun j ->
          sample_ntt (rho ^ String.make 1 (Char.chr j) ^ String.make 1 (Char.chr i))))

(* t = A o s, one row at a time. *)
let matrix_mul_vec (a : matrix) (v : vec) : vec =
  Array.init k (fun i ->
      let acc = ref (poly_zero ()) in
      for j = 0 to k - 1 do
        acc := poly_add !acc (mul_ntts a.(i).(j) v.(j))
      done;
      !acc)

(* u = A^T o y. *)
let matrix_transpose_mul_vec (a : matrix) (v : vec) : vec =
  Array.init k (fun i ->
      let acc = ref (poly_zero ()) in
      for j = 0 to k - 1 do
        acc := poly_add !acc (mul_ntts a.(j).(i) v.(j))
      done;
      !acc)

(* v = t^T o y. *)
let dot (t : vec) (y : vec) : poly =
  let acc = ref (poly_zero ()) in
  for j = 0 to k - 1 do
    acc := poly_add !acc (mul_ntts t.(j) y.(j))
  done;
  !acc

(* ------------------------------------------------------------------ *)
(* FIPS 203 hash wrappers (equations 4.4 and 4.5)                      *)
(* ------------------------------------------------------------------ *)

let h = Sha3.sha3_256

let g c =
  let d = Sha3.sha3_512 c in
  (String.sub d 0 32, String.sub d 32 32)

let j c = Sha3.shake256 ~out_len:32 c

let g_of_seed d =
  (* K-PKE.KeyGen line 1: (rho, sigma) = G(d || k). *)
  g (d ^ String.make 1 (Char.chr k))

(* ------------------------------------------------------------------ *)
(* K-PKE (FIPS 203 §5)                                                 *)
(* ------------------------------------------------------------------ *)

type kpke_key = {
  rho : string;
  s_hat : vec; (* NTT(s), the K-PKE decryption key *)
  e_hat : vec; (* NTT(e), kept for the mKEM cross-check *)
  t_hat : vec; (* A o s_hat + e_hat, the K-PKE encryption key body *)
  ek : string;
  dk : string;
}

let kpke_keygen (d : string) : kpke_key =
  if String.length d <> seed_bytes then
    invalid_arg "Mlkem.kpke_keygen: d must be 32 bytes";
  let rho, sigma = g_of_seed d in
  let a = matrix_from_rho rho in
  let s = Array.init k (fun i -> cbd eta1 (prf eta1 sigma i)) in
  let e = Array.init k (fun i -> cbd eta1 (prf eta1 sigma (k + i))) in
  let s_hat = Array.map ntt s in
  let e_hat = Array.map ntt e in
  let prod = matrix_mul_vec a s_hat in
  let t_hat = Array.init k (fun i -> poly_add prod.(i) e_hat.(i)) in
  let ek = encode12_vec t_hat ^ rho in
  let dk = encode12_vec s_hat in
  { rho; s_hat; e_hat; t_hat; ek; dk }

(* The shared u/v computation of K-PKE.Encrypt and the mKEM.  `r_seed` is the
   32-byte PRF seed (FIPS 203's `r`); `e2` overrides the last CBD sample so the
   mKEM can key it to a recipient public key (§3.7.2, PRF_e2). *)
let kpke_encrypt_parts ~(rho : string) ~(t_hat : vec) ~(m : string)
    ~(r_seed : string) ~(e2 : poly option) : string * string =
  if String.length m <> seed_bytes then
    invalid_arg "Mlkem.kpke_encrypt_parts: m must be 32 bytes";
  if String.length r_seed <> seed_bytes then
    invalid_arg "Mlkem.kpke_encrypt_parts: r must be 32 bytes";
  let a = matrix_from_rho rho in
  let y = Array.init k (fun i -> cbd eta1 (prf eta1 r_seed i)) in
  let e1 = Array.init k (fun i -> cbd eta2 (prf eta2 r_seed (k + i))) in
  let e2 =
    match e2 with Some p -> p | None -> cbd eta2 (prf eta2 r_seed (2 * k))
  in
  let y_hat = Array.map ntt y in
  let u_hat = matrix_transpose_mul_vec a y_hat in
  let u = Array.init k (fun i -> poly_add (intt u_hat.(i)) e1.(i)) in
  let mu = byte_decode 1 m |> Array.map (decompress 1) in
  let v = poly_add (poly_add (intt (dot t_hat y_hat)) e2) mu in
  let c1 = Bytes.create (320 * k) in
  Array.iteri
    (fun i p ->
      Bytes.blit_string (byte_encode du (Array.map (compress du) p)) 0 c1 (320 * i) 320)
    u;
  let c2 = byte_encode dv (Array.map (compress dv) v) in
  (Bytes.unsafe_to_string c1, c2)

let kpke_encrypt (ek : string) (m : string) (r_seed : string) : string =
  if String.length ek <> ek_bytes then
    invalid_arg "Mlkem.kpke_encrypt: ek must be 1184 bytes";
  let t_hat = decode12_vec (String.sub ek 0 (384 * k)) in
  let rho = String.sub ek (384 * k) 32 in
  let c1, c2 = kpke_encrypt_parts ~rho ~t_hat ~m ~r_seed ~e2:None in
  c1 ^ c2

let kpke_decrypt (dk : string) (c : string) : string =
  if String.length dk <> 384 * k then
    invalid_arg "Mlkem.kpke_decrypt: dk must be 1152 bytes";
  if String.length c <> ct_bytes then
    invalid_arg "Mlkem.kpke_decrypt: ciphertext must be 1088 bytes";
  let s_hat = decode12_vec dk in
  let u = Array.init k (fun i -> Array.map (decompress du) (byte_decode du (String.sub c (320 * i) 320))) in
  let v = Array.map (decompress dv) (byte_decode dv (String.sub c (320 * k) 128)) in
  let u_hat = Array.map ntt u in
  let w = poly_sub v (intt (dot s_hat u_hat)) in
  byte_encode 1 (Array.map (compress 1) w)

(* ------------------------------------------------------------------ *)
(* Constant-time helpers                                               *)
(* ------------------------------------------------------------------ *)

(* Byte-wise OR of XORs: 0 exactly when the two strings are equal.  Lengths
   are public (both ciphertexts are 1088 bytes) and there is no early exit. *)
let diff_bytes (a : string) (b : string) : int =
  if String.length a <> String.length b then 255
  else begin
    let acc = ref 0 in
    for i = 0 to String.length a - 1 do
      acc :=
        !acc
        lor (Char.code (String.unsafe_get a i) lxor Char.code (String.unsafe_get b i))
    done;
    !acc
  end

(* 0xFF when acc = 0 (equal), 0x00 otherwise; acc is a byte-wise OR, so
   acc + 255 is 0 only for acc = 0 and 256..510 otherwise. *)
let eq_mask (acc : int) : int = 255 * (1 - ((acc + 255) lsr 8))

(* a where mask = 0xFF, b where mask = 0x00, branch-free. *)
let select_bytes ~(mask : int) (a : string) (b : string) : string =
  let len = String.length a in
  let out = Bytes.create len in
  for i = 0 to len - 1 do
    Bytes.unsafe_set out i
      (Char.unsafe_chr
         ((Char.code (String.unsafe_get a i) land mask)
         lor (Char.code (String.unsafe_get b i) land (mask lxor 0xFF))))
  done;
  Bytes.unsafe_to_string out

(* ------------------------------------------------------------------ *)
(* ML-KEM (§6 and §7)                                                  *)
(* ------------------------------------------------------------------ *)

let keygen_derand ~(d : string) ~(z : string) : (string * string, error) result =
  if String.length d <> seed_bytes || String.length z <> seed_bytes then
    Error Seed_length
  else begin
    let kpke = kpke_keygen d in
    let hh = h kpke.ek in
    Ok (kpke.ek, kpke.dk ^ kpke.ek ^ hh ^ z)
  end

(* Encapsulation key check (§7.2): type check and modulus check. *)
let check_ek (ek : string) : (unit, error) result =
  if String.length ek <> ek_bytes then Error Encapsulation_key_length
  else if not (coefficients_ok ek) then Error Encapsulation_key_modulus
  else Ok ()

let encaps_derand ~(ek : string) ~(m : string) : (string * string, error) result =
  match check_ek ek with
  | Error e -> Error e
  | Ok () ->
      if String.length m <> seed_bytes then Error Seed_length
      else begin
        let kk, r = g (m ^ h ek) in
        let c = kpke_encrypt ek m r in
        Ok (kk, c)
      end

let keygen ~(random : int -> string) : (string * string, error) result =
  let d = random seed_bytes and z = random seed_bytes in
  if String.length d <> seed_bytes || String.length z <> seed_bytes then
    Error Randomness_length
  else keygen_derand ~d ~z

let encaps ~(random : int -> string) ~(ek : string) : (string * string, error) result =
  match check_ek ek with
  | Error e -> Error e
  | Ok () ->
      let m = random seed_bytes in
      if String.length m <> seed_bytes then Error Randomness_length
      else encaps_derand ~ek ~m

let decaps ~(dk : string) ~(c : string) : (string, error) result =
  if String.length c <> ct_bytes then Error Ciphertext_length
  else if String.length dk <> dk_bytes then Error Decapsulation_key_length
  else begin
    let dk_pke = String.sub dk 0 (384 * k) in
    let ek = String.sub dk (384 * k) (384 * k + 32) in
    let hh = String.sub dk (768 * k + 32) 32 in
    let z = String.sub dk (768 * k + 64) 32 in
    (* §7.3 hash check: H(ek) must match the stored hash. *)
    if not (Bytes_util.equal_ct (h ek) hh) then Error Decapsulation_key_hash
    else begin
      let m' = kpke_decrypt dk_pke c in
      let k', r' = g (m' ^ hh) in
      let k_bar = j (z ^ c) in
      let c' = kpke_encrypt ek m' r' in
      let mask = eq_mask (diff_bytes c c') in
      Ok (select_bytes ~mask k' k_bar)
    end
  end

(* ------------------------------------------------------------------ *)
(* Internal hooks (mKEM and tests; not part of the ABI)                *)
(* ------------------------------------------------------------------ *)

module Internal = struct
  let q = q
  let n = n
  let k = k
  let eta1 = eta1
  let eta2 = eta2
  let du = du
  let dv = dv
  let zetas = zetas
  let gammas = gammas
  let add_mod = add_mod
  let sub_mod = sub_mod
  let mul_mod = mul_mod
  let ntt = ntt
  let intt = intt
  let basemul = basemul
  let mul_ntts = mul_ntts
  let poly_add = poly_add
  let poly_sub = poly_sub
  let poly_zero = poly_zero
  let cbd = cbd
  let prf = prf
  let prf_e2 = prf_e2
  let sample_ntt = sample_ntt
  let matrix_from_rho = matrix_from_rho
  let matrix_mul_vec = matrix_mul_vec
  let matrix_transpose_mul_vec = matrix_transpose_mul_vec
  let dot = dot
  let compress = compress
  let decompress = decompress
  let byte_encode = byte_encode
  let byte_decode = byte_decode
  let byte_decode_raw = byte_decode_raw
  let coefficients_ok = coefficients_ok
  let h = h
  let g = g
  let j = j
  let kpke_keygen = kpke_keygen
  let kpke_encrypt_parts = kpke_encrypt_parts
  let kpke_encrypt = kpke_encrypt
  let kpke_decrypt = kpke_decrypt
  let encode12_vec = encode12_vec
  let decode12_vec = decode12_vec
  let diff = diff_bytes
  let eq_mask = eq_mask
  let select_bytes = select_bytes
end
