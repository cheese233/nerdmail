(* Arithmetic in GF(2^255 - 19), the field of Curve25519 / edwards25519.

   **Representation (route (b) of the phase brief).**  An element is 16
   limbs of 16 bits, `a.(i)` holding bits `[16*i, 16*i+16)`:

     value(a) = sum(i = 0..15) a.(i) * 2^(16*i)

   Every limb is an `Int64.t`.  This is the whole point of the layout: OCaml's
   native `int` is 63 bits on x86-64 but only **31 bits under wasm_of_ocaml**
   (wasm32), so a 32-bit limb product does not fit in `int`.  `Int64` is exact
   on both targets, and no operation below ever needs an intermediate wider
   than 64 bits:

     - a limb product is < 2^32;
     - a schoolbook column sums at most 16 of them, < 2^36;
     - after digitising the 512-bit product, the reduction column is
       `low_i + 38 * high_i` < 2^22.

   **Lazy representation.**  Functions never mutate an argument (a `t` is
   immutable by convention; `zero`/`one` are shared and must not be written
   through).  The result of `add`/`sub`/`mul`/`sq`/`mul_small` is *lazy*: all
   16 limbs are in `[0, 2^16)`, so the value lies in `[0, 2^256)`, but it is
   not necessarily smaller than p.  The invariant after every public
   operation is therefore exactly:

     0 <= limb_i < 2^16   and   0 <= value < 2^256.

   Reduction uses `2^256 = 38 (mod p)`: the carry out of limb 15 is folded
   back with the constant 38 (not 19, which belongs to a 255-bit split).  Two
   fold rounds are enough for every operation here (the initial carry is at
   most 38 for a product, at most 2^30 for `mul_small`, and the first fold
   leaves a carry of at most 1); `normalize_limbs` performs exactly two.

   `to_bytes` is canonical and total for every reachable representation: it
   conditionally subtracts p twice (branch-free, by borrow mask), which maps
   any value < 2^256 into `[0, p)`, and only then serialises 32 little-endian
   bytes.  The top bit of the last byte is consequently always zero.

   **Constant-time intent.**  Every loop has a fixed trip count that depends
   only on the public shape (16 limbs, 32 product limbs, 255 ladder bits).
   There are no data-dependent branches in the field layer: `cond_sub_p`
   selects with a borrow mask, and `cswap` swaps with an XOR mask.  The only
   value-dependent choices in this module are in `pow`, whose exponent is
   public by contract (p-2, or a fixed Ed25519 exponent), and in the final
   boolean of `is_zero`.  `mul_small` takes a public small integer.

   The arithmetic is not formally verified; the trusted base is the OCaml
   `Int64` semantics plus the RFC 7748 vectors in `test_x25519.ml`.  See
   `docs/CURVES.md` for the constant-time argument and its known gap. *)

type t = Int64.t array

let limb_count = 16
let limb_bits = 16
let limb_mask = 0xFFFFL

(* 2^256 mod p, with p = 2^255 - 19.  A split at bit 256 (16 * 16) must use
   38; the familiar 19 belongs to a split at bit 255. *)
let reduce_const = 38L

let zero = Array.make limb_count 0L
let one =
  let a = Array.make limb_count 0L in
  a.(0) <- 1L;
  a

(* Limbs of p = 2^255 - 19 in radix 2^16: the top limb is only 15 bits. *)
let p_limbs =
  let p = Array.make limb_count 0xFFFFL in
  p.(0) <- 0xFFEDL; (* 65536 - 19 *)
  p.(15) <- 0x7FFFL;
  p

(** [carry_chain a] normalises every lane to a 16-bit digit and returns the
    surviving carry above the top lane.  Works for signed lanes too: the
    arithmetic shift gives floor division, which is what a borrow chain
    needs. *)
let carry_chain (a : Int64.t array) =
  let n = Array.length a in
  let r = Array.make n 0L in
  let carry = ref 0L in
  for i = 0 to n - 1 do
    let s = Int64.add a.(i) !carry in
    r.(i) <- Int64.logand s limb_mask;
    carry := Int64.shift_right s limb_bits
  done;
  (r, !carry)

(** Fold the (small, possibly zero) carry above bit 256 back in with 38 and
    normalise again, twice.  Input lanes may already contain a little more
    than 16 bits (the reduction column of a product, or a `mul_small` carry
    folded into lane 0);  the first call to `carry_chain` fixes that. *)
let normalize_limbs (a : t) : t =
  let r, c = carry_chain a in
  let r = ref r and c = ref c in
  for _ = 1 to 2 do
    let b = Array.copy !r in
    b.(0) <- Int64.add b.(0) (Int64.mul reduce_const !c);
    let r', c' = carry_chain b in
    r := r';
    c := c'
  done;
  (* For every caller the carry is provably 0 here: after the first fold it
     is at most 1, and after the second it is 0 because the low part is then
     smaller than 2^256 - 38. *)
  ignore !c;
  !r

(** [cond_sub_p a] returns `a - p` when `a >= p` and `a` otherwise, without
    branching.  `a` must have 16-bit limbs. *)
let cond_sub_p (a : t) : t =
  let d = Array.make limb_count 0L in
  let borrow = ref 0L in
  for i = 0 to limb_count - 1 do
    let x = Int64.sub (Int64.sub a.(i) p_limbs.(i)) !borrow in
    d.(i) <- Int64.logand x limb_mask;
    (* sign is 0 for a non-negative difference and -1 for a borrow. *)
    let sign = Int64.shift_right x 63 in
    borrow := Int64.logand sign 1L
  done;
  let mask = Int64.sub 0L !borrow in
  (* mask = 0 when a >= p (take the difference), -1 when a < p (keep a). *)
  Array.init limb_count (fun i ->
      Int64.logor (Int64.logand a.(i) mask)
        (Int64.logand d.(i) (Int64.lognot mask)))

(** Fully canonical representative in `[0, p)`.  Any input below 2^256 needs
    at most two conditional subtractions: after the first, the value is
    either already < p or < p + 38. *)
let reduce_canonical (a : t) : t =
  let a = cond_sub_p a in
  cond_sub_p a

(** Reduce a 32-limb (512-bit) product: digitise it, then fold the high
    half with 2^256 = 38. *)
let reduce_product (prod : Int64.t array) : t =
  let digits, _ = carry_chain prod in
  let c = Array.make limb_count 0L in
  for i = 0 to limb_count - 1 do
    c.(i) <- Int64.add digits.(i) (Int64.mul reduce_const digits.(i + limb_count))
  done;
  normalize_limbs c

let read_bytes (s : string) : t =
  if String.length s <> 32 then invalid_arg "Field25519.of_bytes: need 32 bytes";
  let a = Array.make limb_count 0L in
  for i = 0 to limb_count - 1 do
    let lo = Char.code (String.unsafe_get s (2 * i)) in
    let hi = Char.code (String.unsafe_get s ((2 * i) + 1)) in
    a.(i) <- Int64.of_int (lo lor (hi lsl 8))
  done;
  a

let of_bytes (s : string) : t =
  let a = read_bytes s in
  (* RFC 7748: the unused most significant bit MUST be masked. *)
  a.(15) <- Int64.logand a.(15) 0x7FFFL;
  a

(** [of_bytes_unmasked s] reads 32 little-endian bytes as a 256-bit integer
    *without* masking bit 255.  Ed25519 point decoding needs exactly this:
    bit 255 carries the x sign and must be stripped by the caller, while the
    remaining 255-bit y must be range-checked against p (a canonicality test
    that `of_bytes`'s implicit reduction would hide).  X25519's masking
    semantics in `of_bytes` are unchanged. *)
let of_bytes_unmasked (s : string) : t = read_bytes s

let to_bytes (a : t) : string =
  let c = reduce_canonical a in
  let out = Bytes.create 32 in
  for i = 0 to limb_count - 1 do
    let v = Int64.to_int c.(i) in
    Bytes.unsafe_set out (2 * i) (Char.chr (v land 0xFF));
    Bytes.unsafe_set out ((2 * i) + 1) (Char.chr ((v lsr 8) land 0xFF))
  done;
  Bytes.unsafe_to_string out

let add (a : t) (b : t) : t =
  normalize_limbs
    (Array.init limb_count (fun i -> Int64.add a.(i) b.(i)))

let sub (a : t) (b : t) : t =
  (* a + (p - (b mod p)).  Canonicalising b makes p - b strictly positive,
     so the lane-wise value is non-negative as a whole even though individual
     lanes may borrow. *)
  let b = reduce_canonical b in
  let d = Array.make limb_count 0L in
  for i = 0 to limb_count - 1 do
    d.(i) <- Int64.add a.(i) (Int64.sub p_limbs.(i) b.(i))
  done;
  let r, c = carry_chain d in
  (* The true value is < 2^256 + p < 2^257, hence c is 0 or 1; fold it. *)
  r.(0) <- Int64.add r.(0) (Int64.mul reduce_const c);
  normalize_limbs r

let mul (a : t) (b : t) : t =
  let prod = Array.make (2 * limb_count) 0L in
  for i = 0 to limb_count - 1 do
    let ai = a.(i) in
    for j = 0 to limb_count - 1 do
      prod.(i + j) <- Int64.add prod.(i + j) (Int64.mul ai b.(j))
    done
  done;
  reduce_product prod

let sq (a : t) : t =
  let prod = Array.make (2 * limb_count) 0L in
  for i = 0 to limb_count - 1 do
    let ai = a.(i) in
    prod.(2 * i) <- Int64.add prod.(2 * i) (Int64.mul ai ai)
  done;
  for i = 0 to limb_count - 1 do
    let ai = a.(i) in
    for j = i + 1 to limb_count - 1 do
      let p = Int64.mul ai a.(j) in
      prod.(i + j) <- Int64.add prod.(i + j) (Int64.add p p)
    done
  done;
  reduce_product prod

(** Multiply by a public small integer in `[0, 2^30)`.  That bound is chosen
    so the multiplier itself is representable on a 31-bit OCaml `int`. *)
let mul_small (n : int) (a : t) : t =
  if n < 0 || n > 0x3FFFFFFF then
    invalid_arg "Field25519.mul_small: multiplier out of range";
  if n = 0 then Array.make limb_count 0L
  else begin
    let n64 = Int64.of_int n in
    let r = Array.make limb_count 0L in
    let carry = ref 0L in
    for i = 0 to limb_count - 1 do
      let s = Int64.add (Int64.mul a.(i) n64) !carry in
      r.(i) <- Int64.logand s limb_mask;
      carry := Int64.shift_right s limb_bits
    done;
    r.(0) <- Int64.add r.(0) (Int64.mul reduce_const !carry);
    normalize_limbs r
  end

(** Exponentiation by a public little-endian exponent.  Bits are consumed
    LSB first; the exponent's value and length are not secret by contract
    (X25519 and Ed25519 exponents are fixed constants, not attacker input). *)
let pow (base : t) (exponent : string) : t =
  let acc = ref one in
  let b = ref base in
  String.iter
    (fun ch ->
      let v = Char.code ch in
      for j = 0 to 7 do
        if (v lsr j) land 1 = 1 then acc := mul !acc !b;
        b := sq !b
      done)
    exponent;
  !acc

let invert (a : t) : t =
  (* x^(p-2) = x^(2^255 - 21) by the standard 255-bit addition chain. *)
  let pow2 x n =
    let r = ref x in
    for _ = 1 to n do
      r := sq !r
    done;
    !r
  in
  let z2 = sq a in
  let z9 = mul (pow2 z2 2) a in
  let z11 = mul z9 z2 in
  let z22 = sq z11 in
  let z_5_0 = mul z22 z9 in
  let z_10_0 = mul (pow2 z_5_0 5) z_5_0 in
  let z_20_0 = mul (pow2 z_10_0 10) z_10_0 in
  let z_40_0 = mul (pow2 z_20_0 20) z_20_0 in
  let z_50_0 = mul (pow2 z_40_0 10) z_10_0 in
  let z_100_0 = mul (pow2 z_50_0 50) z_50_0 in
  let z_200_0 = mul (pow2 z_100_0 100) z_100_0 in
  let z_250_0 = mul (pow2 z_200_0 50) z_50_0 in
  mul (pow2 z_250_0 5) z11

(** True iff the canonical residue is zero.  The OR accumulation is fixed
    length; only the single final comparison branches. *)
let is_zero (a : t) : bool =
  let c = reduce_canonical a in
  let acc = ref 0L in
  for i = 0 to limb_count - 1 do
    acc := Int64.logor !acc c.(i)
  done;
  Int64.equal !acc 0L

(** True iff the canonical residues are equal.  Used by Ed25519's projective
    equality and decoding checks; it branches only on a public result. *)
let equal (a : t) (b : t) : bool = is_zero (sub a b)

(** Constant-time conditional swap.  The boolean is turned into an all-ones
    or all-zero mask once (0 - bool); from then on only XOR/AND are used, so
    there is no branch or memory-index dependence on the boolean. *)
let cswap (b : bool) (x : t) (y : t) : t * t =
  let mask = Int64.sub 0L (Int64.of_int (Bool.to_int b)) in
  let x' = Array.make limb_count 0L in
  let y' = Array.make limb_count 0L in
  for i = 0 to limb_count - 1 do
    let t = Int64.logand mask (Int64.logxor x.(i) y.(i)) in
    x'.(i) <- Int64.logxor x.(i) t;
    y'.(i) <- Int64.logxor y.(i) t
  done;
  (x', y')