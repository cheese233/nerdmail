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

(* The bulk entry points belong to the wasm v128 backend (the shipped
   artifacts); this backend is the proved reference, so it only ever reports
   them unavailable and the AEAD path keeps its direct code. *)
let bulk_available = false

let ctr_xor ~round_keys:_ ~iv:_ ~src:_ ~dst:_ ~first:_ ~len:_ =
  invalid_arg "Nmsimd.ctr_xor: the v128 backend is not compiled in"

let ghash ~h:_ ~aad:_ ~ct:_ ~out:_ =
  invalid_arg "Nmsimd.ghash: the v128 backend is not compiled in"

let ghash_agg4 ~h:_ ~aad:_ ~ct:_ ~out:_ =
  invalid_arg "Nmsimd.ghash_agg4: the v128 backend is not compiled in"

(* The arena kernels are v128-only: this backend's [Nmbuf] is a [Bytes.t],
   which no wasm instruction can address. *)
let buf_available = false

let ctr_xor_buf ~rk:_ ~iv:_ ~src:_ ~dst:_ ~first_block:_ ~len:_ =
  invalid_arg "Nmsimd.ctr_xor_buf: the v128 arena backend is not compiled in"

let ghash_buf ~h:_ ~aad:_ ~ct:_ ~out:_ =
  invalid_arg "Nmsimd.ghash_buf: the v128 arena backend is not compiled in"

let chacha20_xor ~key:_ ~nonce:_ ~counter:_ ~src:_ ~dst:_ ~len:_ =
  invalid_arg "Nmsimd.chacha20_xor: the v128 backend is not compiled in"

let chacha20_xor_buf ~key:_ ~nonce:_ ~counter:_ ~src:_ ~dst:_ ~len:_ =
  invalid_arg "Nmsimd.chacha20_xor_buf: the v128 arena backend is not compiled in"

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

(* The 64-bit lane boundary (docs/NMSIMD.md §3): the model's [nat] lanes are
   only sound to 32 bits, so [Int64x2]'s 64-bit conversions are OCaml [Int64]
   here, expressed through the same bit list the backend stores.  Keeping them
   in the backend (rather than in nmsimd.ml) lets the [fast] backend make them
   O(1); this one is the reference and stays a list. *)
let bits_of_int64 (x : int64) : bool list =
  List.init 64 (fun i ->
      Int64.equal (Int64.logand (Int64.shift_right_logical x i) 1L) 1L)

let int64_of_bits (l : bool list) : int64 =
  if List.length l <> 64 then invalid_arg "Nmsimd.Scalar: a lane needs 64 bits";
  let rec go i acc = function
    | [] -> acc
    | b :: tl ->
        go (i + 1)
          (if b then Int64.logor acc (Int64.shift_left 1L i) else acc)
          tl
  in
  go 0 0L l

let of_u64_pair (lo : int64) (hi : int64) : t =
  of_bits (bits_of_int64 lo @ bits_of_int64 hi)

let to_u64_pair (v : t) : int64 * int64 =
  let bits = to_bits v in
  ( int64_of_bits (List.filteri (fun i _ -> i < 64) bits),
    int64_of_bits (List.filteri (fun i _ -> i >= 64) bits) )

(* --- 32-bit lane hooks (docs/NMSIMD.md §3) ------------------------------- *)
let extract32_i32 (v : t) (i : int) : int32 =
  let n = Nmsimd_ref.v_extract_i32 i v in
  Int32.of_int (if n >= 1 lsl 31 then n - (1 lsl 32) else n)

let shl32 (v : t) (k : int) : t =
  of_words (List.map (fun w -> (w * (1 lsl k)) land 0xFFFF_FFFF) (to_words v))

let shr32 (v : t) (k : int) : t = of_words (List.map (fun w -> w lsr k) (to_words v))

(* 32-bit splat that stays in Int64: the proved [v_splat32] takes a nat lane,
   which [Int64] holds without the 31-bit-int hole of a wasm build. *)
let splat32_i32 (x : int32) : t =
  let w = Int64.to_int (Int64.logand (Int64.of_int32 x) 0xFFFF_FFFFL) in
  Nmsimd_ref.v_splat32 w

(* 32-bit lane write, through the extracted reference. *)
let replace32_i32 (v : t) (i : int) (x : int32) : t =
  Nmsimd_ref.v_replace_i32 i
    (Int64.to_int (Int64.logand (Int64.of_int32 x) 0xFFFF_FFFFL)) v
