(* Arithmetic modulo the edwards25519 group order

     L = 2^252 + 27742317777372353535851937790883648493.

   **Why this module exists.**  Ed25519 needs three operations modulo L:
   reducing a 512-bit SHA-512 output, multiplying two reduced scalars, and
   `a*h + r` for the signature equation.  Doing that with a generic bignum
   routine would need division (or Montgomery multiplication with a separate
   representation), which is the fragile part of every hand-written modular
   layer.  Instead this module uses the textbook **MSB-first binary
   reduction**: a 16-limb value is walked from its most significant bit down,
   maintaining `acc < L` with one doubling and one conditional subtraction per
   bit.  The proof:

     - invariant before step: `0 <= acc < L`;
     - `next = 2*acc + bit`, so `0 <= next <= 2*(L-1) + 1 = 2L - 1 < 2L`;
     - the conditional subtraction maps `next` into `[0, L)`, restoring the
       invariant.

   The doubling cannot overflow the 16-limb (256-bit) representation because
   `2L < 2^253`.  The conditional subtraction is implemented with a borrow
   mask (`cond_sub_order`), so the reduction has no data-dependent branch.
   Cost is linear in the bit width (512 steps for a digest), which is small
   next to one point multiplication.

   **Representation.**  16 limbs of 16 bits, little-endian, each an
   `Int64.t`:

     value(a) = sum(i = 0..15) a.(i) * 2^(16*i)

   This matches `Field25519` and is exact under wasm_of_ocaml's 31-bit `int`
   (see docs/CURVES.md).  The representation invariant is `0 <= a.(i) < 2^16`
   and `0 <= value(a) < 2^256`; `mul_wide` deliberately returns 32 limbs (a
   512-bit value) which `reduce` accepts.  Every other function requires the
   16-limb form.

   The arithmetic is not formally verified.  The trusted base is OCaml
   `Int64` plus the tests in `test/unit/test_ed25519.ml`, which check known
   reductions, a 512-bit reduction against an independent bit-by-bit
   reference, and `muladd` against repeated addition. *)

type t = Int64.t array

let limb_count = 16
let limb_bits = 16
let limb_mask = 0xFFFFL

(** 32, the byte length of a scalar / of the group order. *)
let order_len_bytes = 32

let zero = Array.make limb_count 0L

let one =
  let a = Array.make limb_count 0L in
  a.(0) <- 1L;
  a

(* L in radix 2^16, little-endian.  The low 128 bits are
   0x14def9dea2f79cd65812631a5cf5d3ed, so limbs 0..7 hold that value and
   limbs 8..11 are zero; bit 252 is limb 12 bit 12. *)
let order =
  [|
    0xD3EDL; 0x5CF5L; 0x631AL; 0x5812L;
    0x9CD6L; 0xA2F7L; 0xF9DEL; 0x14DEL;
    0x0000L; 0x0000L; 0x0000L; 0x0000L;
    0x0000L; 0x0000L; 0x0000L; 0x1000L;
  |]

(** Shift-carry a limb array to 16-bit digits, returning the surviving carry.
    Signed lanes are handled by `Int64.shift_right`, which is arithmetic. *)
let masked_limbs (a : Int64.t array) : t * Int64.t =
  let n = Array.length a in
  let r = Array.make n 0L in
  let carry = ref 0L in
  for i = 0 to n - 1 do
    let s = Int64.add a.(i) !carry in
    r.(i) <- Int64.logand s limb_mask;
    carry := Int64.shift_right s limb_bits
  done;
  (r, !carry)

(** [of_bytes_le s] reads exactly 32 little-endian bytes. *)
let of_bytes_le (s : string) : t =
  if String.length s <> order_len_bytes then
    invalid_arg "Scalar25519.of_bytes_le: need 32 bytes";
  Array.init limb_count (fun i ->
      let lo = Char.code (String.unsafe_get s (2 * i)) in
      let hi = Char.code (String.unsafe_get s ((2 * i) + 1)) in
      Int64.of_int (lo lor (hi lsl 8)))

(** [to_bytes_le a] serialises a 16-limb value as 32 little-endian bytes.
    A wide (32-limb) value is rejected: serialising half of it would silently
    discard the high bits. *)
let to_bytes_le (a : t) : string =
  if Array.length a <> limb_count then
    invalid_arg "Scalar25519.to_bytes_le: not a 16-limb value";
  let out = Bytes.create order_len_bytes in
  for i = 0 to limb_count - 1 do
    let v = Int64.to_int a.(i) in
    Bytes.unsafe_set out (2 * i) (Char.chr (v land 0xFF));
    Bytes.unsafe_set out ((2 * i) + 1) (Char.chr ((v lsr 8) land 0xFF))
  done;
  Bytes.unsafe_to_string out

(** Unsigned 256-bit comparison: -1, 0 or 1. *)
let compare (a : t) (b : t) =
  if Array.length a <> limb_count || Array.length b <> limb_count then
    invalid_arg "Scalar25519.compare: need 16-limb values";
  let rec go i =
    if i < 0 then 0
    else
      let c = Int64.compare a.(i) b.(i) in
      if c <> 0 then c else go (i - 1)
  in
  go (limb_count - 1)

let is_zero (a : t) : bool =
  if Array.length a <> limb_count then
    invalid_arg "Scalar25519.is_zero: need a 16-limb value";
  let acc = ref 0L in
  for i = 0 to limb_count - 1 do
    acc := Int64.logor !acc a.(i)
  done;
  Int64.equal !acc 0L

(** Bit [i] of a limb vector (0 or 1); bits outside the array's width are 0.
    The width is `16 * Array.length a`, so this works for the wide 32-limb
    values `reduce` accepts as well as for 16-limb scalars. *)
let bit (a : t) (i : int) : int =
  if i < 0 || i >= Array.length a * limb_bits then 0
  else
    Int64.to_int
      (Int64.logand (Int64.shift_right a.(i / limb_bits) (i mod limb_bits)) 1L)

(** [add_raw a b] is `a + b`; every lane stays below 2^16.  The caller must
    guarantee `value(a) + value(b) < 2^256` (true for every sum of two values
    below L, and for the wide accumulator in `muladd`). *)
let add_raw (a : t) (b : t) : t =
  if Array.length a <> limb_count || Array.length b <> limb_count then
    invalid_arg "Scalar25519.add_raw: need 16-limb values";
  let r = Array.make limb_count 0L in
  let carry = ref 0L in
  for i = 0 to limb_count - 1 do
    let s = Int64.add (Int64.add a.(i) b.(i)) !carry in
    r.(i) <- Int64.logand s limb_mask;
    carry := Int64.shift_right s limb_bits
  done;
  if not (Int64.equal !carry 0L) then
    invalid_arg "Scalar25519.add_raw: sum overflows 256 bits";
  r

(** [sub_raw a b] is `a - b`, requiring `a >= b` (otherwise it raises). *)
let sub_raw (a : t) (b : t) : t =
  if Array.length a <> limb_count || Array.length b <> limb_count then
    invalid_arg "Scalar25519.sub_raw: need 16-limb values";
  let r = Array.make limb_count 0L in
  let borrow = ref 0L in
  for i = 0 to limb_count - 1 do
    let x = Int64.sub (Int64.sub a.(i) b.(i)) !borrow in
    r.(i) <- Int64.logand x limb_mask;
    borrow := Int64.logand (Int64.shift_right x 63) 1L
  done;
  if not (Int64.equal !borrow 0L) then
    invalid_arg "Scalar25519.sub_raw: negative result";
  r

(** [cond_sub_order a] returns `a - L` when `a >= L` and `a` otherwise.  Both
    branches of the select are computed; only the borrow mask chooses, so the
    reduction has no data-dependent control flow. *)
let cond_sub_order (a : t) : t =
  if Array.length a <> limb_count then
    invalid_arg "Scalar25519.cond_sub_order: need a 16-limb value";
  let d = Array.make limb_count 0L in
  let borrow = ref 0L in
  for i = 0 to limb_count - 1 do
    let x = Int64.sub (Int64.sub a.(i) order.(i)) !borrow in
    d.(i) <- Int64.logand x limb_mask;
    borrow := Int64.logand (Int64.shift_right x 63) 1L
  done;
  (* mask = 0 when a >= L (take the difference), -1 when a < L (keep a). *)
  let mask = Int64.sub 0L !borrow in
  Array.init limb_count (fun i ->
      Int64.logor
        (Int64.logand a.(i) mask)
        (Int64.logand d.(i) (Int64.lognot mask)))

(** [2*a + bit] as a 16-limb value.  The caller keeps `a < L`, hence the
    result is below `2L < 2^253` and the final carry is zero. *)
let shl1_add (a : t) (b : int) : t =
  let r = Array.make limb_count 0L in
  let carry = ref (Int64.of_int (b land 1)) in
  for i = 0 to limb_count - 1 do
    let s = Int64.add (Int64.add a.(i) a.(i)) !carry in
    r.(i) <- Int64.logand s limb_mask;
    carry := Int64.shift_right s limb_bits
  done;
  if not (Int64.equal !carry 0L) then
    invalid_arg "Scalar25519.shl1_add: doubling overflowed 256 bits";
  r

let add_mod (a : t) (b : t) : t = cond_sub_order (add_raw a b)

let sub_mod (a : t) (b : t) : t =
  if compare a b >= 0 then sub_raw a b
  else sub_raw (add_raw a order) b

(** 512-bit schoolbook product: 32 limbs, each column below `16 * 2^32`).  The
    result is a *wide* value and must go through `reduce` before use. *)
let mul_wide (a : t) (b : t) : t =
  if Array.length a <> limb_count || Array.length b <> limb_count then
    invalid_arg "Scalar25519.mul_wide: need 16-limb values";
  let prod = Array.make (2 * limb_count) 0L in
  for i = 0 to limb_count - 1 do
    let ai = a.(i) in
    for j = 0 to limb_count - 1 do
      prod.(i + j) <- Int64.add prod.(i + j) (Int64.mul ai b.(j))
    done
  done;
  prod

(** MSB-first binary reduction.  Accepts the 16-limb form (`reduce (of_bytes_le
    s)`) and the 32-limb form returned by `mul_wide` / the 64-byte case.  See
    the invariant proof at the top of this file. *)
let reduce (w : t) : t =
  let n = Array.length w in
  if n = 0 then invalid_arg "Scalar25519.reduce: empty value";
  let limbs, carry = masked_limbs w in
  if not (Int64.equal carry 0L) then
    invalid_arg "Scalar25519.reduce: value wider than its limbs";
  let acc = ref zero in
  for i = (limb_bits * n) - 1 downto 0 do
    let b = bit limbs i in
    acc := cond_sub_order (shl1_add !acc b)
  done;
  !acc

(** [reduce512 s] reduces a 64-byte little-endian value (a SHA-512 digest). *)
let reduce512 (s : string) : t =
  if String.length s <> 64 then
    invalid_arg "Scalar25519.reduce512: need 64 bytes";
  let w =
    Array.init (2 * limb_count) (fun i ->
        let lo = Char.code (String.unsafe_get s (2 * i)) in
        let hi = Char.code (String.unsafe_get s ((2 * i) + 1)) in
        Int64.of_int (lo lor (hi lsl 8)))
  in
  reduce w

let mulmod (a : t) (b : t) : t = reduce (mul_wide a b)

(** [muladd a b c] = (a * b + c) mod L.  `c` is added into the wide product
    before reduction, so no intermediate reduction is needed; the sum stays
    below `2^508 + 2^256` and fits in the 32 limbs. *)
let muladd (a : t) (b : t) (c : t) : t =
  if Array.length c <> limb_count then
    invalid_arg "Scalar25519.muladd: c must be a 16-limb value";
  let w = mul_wide a b in
  for i = 0 to limb_count - 1 do
    w.(i) <- Int64.add w.(i) c.(i)
  done;
  reduce w

(** Optional health check: 2^256 mod L computed by repeated doubling must
    equal `reduce512` of the 256-bit value, and L must reduce to zero. *)
let selftest () =
  let two256 =
    String.make 32 '\000' ^ "\x01" ^ String.make 31 '\000'
  in
  let acc = ref one in
  for _ = 1 to 256 do
    acc := add_mod !acc !acc
  done;
  [ ( "2^256 mod L: doubling = reduce512",
      compare !acc (reduce512 two256) = 0 );
    ( "L reduces to zero",
      is_zero (reduce512 (to_bytes_le order ^ String.make 32 '\000')) );
    ("compare is reflexive", compare order order = 0) ]