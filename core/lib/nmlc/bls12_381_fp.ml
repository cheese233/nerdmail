(* BLS12-381 base field Fp (381-bit prime).

   Pure OCaml, no Bigarray, no Zarith/GMP: runs natively and on wasm32-wasi.
   Representation: 14 limbs of 28 bits in [int64] (14 * 28 = 392 >= 381),
   stored in Montgomery form [a * R mod p] with [R = 2^392].
   Max intermediate value during CIOS multiply is < 2^57 + 2^30 < 2^63 - 1,
   so signed 64-bit arithmetic never overflows. *)

type t = int64 array

let nlimbs = 14
let mask28 = 0x0fffffffL

(* p = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab *)
let p_hex =
  "1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab"

let raw_of_be_bytes48 (s : string) : int64 array =
  if String.length s <> 48 then invalid_arg "Fp.raw_of_be_bytes48: expected 48 bytes";
  let a = Array.make nlimbs 0L in
  (* Extract 384 bits (bytes 0..47, big-endian) into 14 x 28-bit little-endian limbs *)
  for bit = 0 to 383 do
    let byte_idx = 47 - (bit lsr 3) in
    let bit_in_byte = bit land 7 in
    let b = (Char.code (String.unsafe_get s byte_idx) lsr bit_in_byte) land 1 in
    if b <> 0 then
      let limb = bit / 28 in
      let pos = bit mod 28 in
      a.(limb) <- Int64.logor a.(limb) (Int64.shift_left 1L pos)
  done;
  a

let raw_to_be_bytes48 (a : int64 array) : string =
  let out = Bytes.make 48 '\000' in
  for bit = 0 to 383 do
    let limb = bit / 28 in
    let pos = bit mod 28 in
    let b = Int64.to_int (Int64.logand (Int64.shift_right_logical a.(limb) pos) 1L) in
    if b <> 0 then (
      let byte_idx = 47 - (bit lsr 3) in
      let bit_in_byte = bit land 7 in
      let cur = Char.code (Bytes.unsafe_get out byte_idx) in
      Bytes.unsafe_set out byte_idx (Char.chr (cur lor (1 lsl bit_in_byte))))
  done;
  Bytes.unsafe_to_string out

let raw_of_hex (h : string) : int64 array =
  let len = String.length h in
  let padded =
    if len < 96 then String.make (96 - len) '0' ^ h
    else if len = 96 then h
    else invalid_arg "Fp.raw_of_hex: > 96 hex chars"
  in
  match Nmcore.Bytes_util.hex_decode padded with
  | Ok b -> raw_of_be_bytes48 b
  | Error `Hex -> invalid_arg "Fp.raw_of_hex: invalid hex"

let p_limbs : int64 array = raw_of_hex p_hex

let raw_cmp (a : int64 array) (b : int64 array) : int =
  let rec loop i =
    if i < 0 then 0
    else if a.(i) < b.(i) then -1
    else if a.(i) > b.(i) then 1
    else loop (i - 1)
  in
  loop (nlimbs - 1)

let raw_add_mod (a : int64 array) (b : int64 array) : int64 array =
  let out = Array.make nlimbs 0L in
  let carry = ref 0L in
  for i = 0 to nlimbs - 1 do
    let s = Int64.add (Int64.add a.(i) b.(i)) !carry in
    out.(i) <- Int64.logand s mask28;
    carry := Int64.shift_right_logical s 28
  done;
  if !carry <> 0L || raw_cmp out p_limbs >= 0 then (
    let borrow = ref 0L in
    for i = 0 to nlimbs - 1 do
      let d = Int64.sub (Int64.sub out.(i) p_limbs.(i)) !borrow in
      if d < 0L then (
        out.(i) <- Int64.add d 0x10000000L;
        borrow := 1L)
      else (
        out.(i) <- d;
        borrow := 0L)
    done);
  out

let raw_sub_mod (a : int64 array) (b : int64 array) : int64 array =
  let out = Array.make nlimbs 0L in
  let borrow = ref 0L in
  for i = 0 to nlimbs - 1 do
    let d = Int64.sub (Int64.sub a.(i) b.(i)) !borrow in
    if d < 0L then (
      out.(i) <- Int64.add d 0x10000000L;
      borrow := 1L)
    else (
      out.(i) <- d;
      borrow := 0L)
  done;
  if !borrow <> 0L then (
    let carry = ref 0L in
    for i = 0 to nlimbs - 1 do
      let s = Int64.add (Int64.add out.(i) p_limbs.(i)) !carry in
      out.(i) <- Int64.logand s mask28;
      carry := Int64.shift_right_logical s 28
    done);
  out

let raw_is_zero (a : int64 array) : bool =
  let acc = ref 0L in
  for i = 0 to nlimbs - 1 do
    acc := Int64.logor !acc a.(i)
  done;
  !acc = 0L

(* Compute -p^{-1} mod 2^28 via Hensel lifting (Newton's method mod 2^k). *)
let p_inv28 : int64 =
  let p0 = p_limbs.(0) in
  let inv = ref 1L in
  for _ = 1 to 5 do
    (* inv <- inv * (2 - p0 * inv) mod 2^28 *)
    let t = Int64.logand (Int64.mul p0 !inv) mask28 in
    let two_minus = Int64.logand (Int64.sub 2L t) mask28 in
    inv := Int64.logand (Int64.mul !inv two_minus) mask28
  done;
  (* negate mod 2^28 *)
  Int64.logand (Int64.sub 0x10000000L !inv) mask28

(* Compute R mod p = 2^392 mod p and R^2 mod p = 2^784 mod p by repeated doubling. *)
let r_mod_p, r2_mod_p =
  let cur = Array.make nlimbs 0L in
  cur.(0) <- 1L;
  let r1 = ref cur in
  for _ = 1 to 392 do
    r1 := raw_add_mod !r1 !r1
  done;
  let r2 = ref !r1 in
  for _ = 1 to 392 do
    r2 := raw_add_mod !r2 !r2
  done;
  (!r1, !r2)

(* Montgomery CIOS multiplication: returns a * b * R^{-1} mod p. *)
let mont_mul (a : int64 array) (b : int64 array) : int64 array =
  let t = Array.make (nlimbs + 1) 0L in
  let ( + ) = Int64.add in
  let ( * ) = Int64.mul in
  for i = 0 to nlimbs - 1 do
    let ai = a.(i) in
    let c = ref 0L in
    for j = 0 to nlimbs - 1 do
      let u = t.(j) + (ai * b.(j)) + !c in
      t.(j) <- Int64.logand u mask28;
      c := Int64.shift_right_logical u 28
    done;
    t.(nlimbs) <- t.(nlimbs) + !c;
    let m = Int64.logand (t.(0) * p_inv28) mask28 in
    let u0 = t.(0) + (m * p_limbs.(0)) in
    let c2 = ref (Int64.shift_right_logical u0 28) in
    for j = 1 to nlimbs - 1 do
      let u = t.(j) + (m * p_limbs.(j)) + !c2 in
      t.(j - 1) <- Int64.logand u mask28;
      c2 := Int64.shift_right_logical u 28
    done;
    let u_top = t.(nlimbs) + !c2 in
    t.(nlimbs - 1) <- Int64.logand u_top mask28;
    t.(nlimbs) <- Int64.shift_right_logical u_top 28
  done;
  let out = Array.sub t 0 nlimbs in
  if t.(nlimbs) <> 0L || raw_cmp out p_limbs >= 0 then (
    let borrow = ref 0L in
    for i = 0 to nlimbs - 1 do
      let d = Int64.sub (Int64.sub out.(i) p_limbs.(i)) !borrow in
      if d < 0L then (
        out.(i) <- Int64.add d 0x10000000L;
        borrow := 1L)
      else (
        out.(i) <- d;
        borrow := 0L)
    done);
  out

let to_mont (raw : int64 array) : t = mont_mul raw r2_mod_p

let raw_one =
  let a = Array.make nlimbs 0L in
  a.(0) <- 1L;
  a

let from_mont (a : t) : int64 array = mont_mul a raw_one

let zero : t = Array.make nlimbs 0L
let one : t = r_mod_p

let of_int (n : int) : t =
  if n = 0 then zero
  else if n > 0 then (
    let a = Array.make nlimbs 0L in
    a.(0) <- Int64.logand (Int64.of_int n) mask28;
    a.(1) <- Int64.shift_right_logical (Int64.of_int n) 28;
    to_mont a)
  else
    let a = Array.make nlimbs 0L in
    let pos = -n in
    a.(0) <- Int64.logand (Int64.of_int pos) mask28;
    a.(1) <- Int64.shift_right_logical (Int64.of_int pos) 28;
    raw_sub_mod zero (to_mont a)

let is_zero = raw_is_zero
let equal (a : t) (b : t) : bool = raw_cmp a b = 0
let add = raw_add_mod
let sub = raw_sub_mod
let neg (a : t) : t = if raw_is_zero a then zero else raw_sub_mod p_limbs a
let mul = mont_mul
let sq (a : t) : t = mont_mul a a
let double (a : t) : t = raw_add_mod a a

let of_be_bytes48 (s : string) : t option =
  if String.length s <> 48 then None
  else
    let raw = raw_of_be_bytes48 s in
    if raw_cmp raw p_limbs < 0 then Some (to_mont raw) else None

let to_be_bytes48 (a : t) : string = raw_to_be_bytes48 (from_mont a)

let of_hex (h : string) : t =
  let raw = raw_of_hex h in
  if raw_cmp raw p_limbs >= 0 then invalid_arg "Fp.of_hex: >= p";
  to_mont raw

let to_hex (a : t) : string = Nmcore.Bytes_util.hex_encode (to_be_bytes48 a)

(* Reduce arbitrary big-endian byte string mod p (used by hash_to_field for 64 B). *)
let of_be_bytes_mod (s : string) : t =
  let acc = ref zero in
  let b256 = of_int 256 in
  for i = 0 to String.length s - 1 do
    acc := add (mul !acc b256) (of_int (Char.code (String.unsafe_get s i)))
  done;
  !acc

(* Exponentiate by an exponent given as big-endian bytes. *)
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

(* p - 2 in big-endian bytes *)
let p_minus_2_bytes : string =
  let raw = Array.copy p_limbs in
  raw.(0) <- Int64.sub raw.(0) 2L;
  raw_to_be_bytes48 raw

(* (p + 1) / 4 in big-endian bytes (p ≡ 3 mod 4) *)
let p_plus_1_div_4_bytes : string =
  let raw = Array.copy p_limbs in
  let carry = ref 1L in
  for i = 0 to nlimbs - 1 do
    let s = Int64.add raw.(i) !carry in
    raw.(i) <- Int64.logand s mask28;
    carry := Int64.shift_right_logical s 28
  done;
  for i = 0 to nlimbs - 2 do
    let lo = Int64.shift_right_logical raw.(i) 2 in
    let hi = Int64.shift_left (Int64.logand raw.(i + 1) 3L) 26 in
    raw.(i) <- Int64.logor lo hi
  done;
  raw.(nlimbs - 1) <- Int64.shift_right_logical raw.(nlimbs - 1) 2;
  raw_to_be_bytes48 raw

let inv (a : t) : t option =
  if is_zero a then None else Some (pow_be_bytes a p_minus_2_bytes)

let inv_exn (a : t) : t =
  match inv a with Some v -> v | None -> invalid_arg "Fp.inv_exn: zero"

let sqrt (a : t) : t option =
  if is_zero a then Some zero
  else
    let r = pow_be_bytes a p_plus_1_div_4_bytes in
    if equal (sq r) a then Some r else None

(* RFC 9380 sgn0(x) = x mod 2 (1 if odd, 0 if even). *)
let sgn0 (a : t) : int =
  let raw = from_mont a in
  Int64.to_int (Int64.logand raw.(0) 1L)

(* ZCash/IETF compressed point lexicographical sign: true iff a > -a (i.e. a > (p-1)/2). *)
let lex_gt_neg (a : t) : bool =
  let raw_a = from_mont a in
  let raw_neg = from_mont (neg a) in
  raw_cmp raw_a raw_neg > 0
