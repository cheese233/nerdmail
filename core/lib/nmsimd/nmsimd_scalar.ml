(* The scalar backend of `nmsimd`: **the proved reference**.

   Every operation here is the extracted Coq model of
   lib/nmverified/theories/NmSimd.v (module [Nmsimd_ref]) — there is no
   hand-written arithmetic in this file.  The representation is the model's:
   a 128-bit vector is a [bool list] of length 128, least significant bit
   first, so [t] is exactly [Nmsimd_ref.coq_Vec128] and the conversions are
   the identity.

   It is slow (a bit list is a list), and deliberately so: docs/NMSIMD.md §3
   records that the *default* nmcore kernels stay on their direct [Int64]
   fast path, and this backend is the correctness oracle the selftest
   compares everything against. *)

type t = Nmsimd_ref.coq_Vec128

let name = "scalar"

let of_bits (l : bool list) : t =
  if List.length l <> Nmsimd_ref.n128 then
    invalid_arg "Nmsimd.Scalar.of_bits: 128 bits expected";
  l

let to_bits (v : t) : bool list = v

let zero = Nmsimd_ref.v_zero

(* bit-level *)
let logand = Nmsimd_ref.v_and
let logor = Nmsimd_ref.v_or
let logxor = Nmsimd_ref.v_xor
let logandnot = Nmsimd_ref.v_andnot
let lognot = Nmsimd_ref.v_not
let bitselect = Nmsimd_ref.v_bitselect

(* whole-vector logical shifts (the model takes the shift amount first) *)
let shl v k = Nmsimd_ref.v_shl k v
let shr v k = Nmsimd_ref.v_shr k v

(* 32-bit lanes *)
let splat32 = Nmsimd_ref.v_splat32
let extract32 v i = Nmsimd_ref.v_extract_i32 i v
let replace32 v i x = Nmsimd_ref.v_replace_i32 i x v
let add32 = Nmsimd_ref.v_add32
let sub32 = Nmsimd_ref.v_sub32
let cmpeq32 = Nmsimd_ref.v_cmp_eq32

(* 8-bit lanes *)
let splat8 = Nmsimd_ref.v_splat8
let extract8 v i = Nmsimd_ref.v_extract_i8 i v
let replace8 v i x = Nmsimd_ref.v_replace_i8 i x v
let add8 = Nmsimd_ref.v_add8
let shuffle8 = Nmsimd_ref.v_shuffle8

(* the 32-bit word view, for the OCaml-level lane helpers of nmsimd.ml *)
let of_words (ws : int list) : t =
  if List.length ws <> 4 then invalid_arg "Nmsimd.Scalar.of_words: 4 lanes";
  Nmsimd_ref.of_ws 32 ws

let to_words (v : t) : int list = Nmsimd_ref.to_ws 32 v