(* The `fast` backend of `nmsimd`: a pure-OCaml 128-bit value carried in two
   [Int64] registers, selected with NMSIMD_BACKEND=fast (see ./dune).

   It exists for one reason: the *default* backend is the extracted Coq model
   (a [bool list]), which is the correctness oracle but thousands of times
   slower than hand-written [Int64] code.  That made the P13 SIMD kernels
   "expressed in the API but never the default path".  This backend keeps the
   exact same API and the same semantics — every operation is also checked
   against [Nmsimd_ref] by test/unit/test_nmsimd.ml — but stores the 128 bits
   as a record of two [Int64] halves, so the boolean operations, the
   whole-vector shifts and the lane arithmetic are O(1) word operations
   instead of 128-element list traversals.

   It is *not* the proved backend: [Scalar] remains the default and the
   reference.  The two are related by the selftest, which compares this module
   to both the independent direct implementation and to [Nmsimd_ref] for every
   operation over edge and random vectors.  docs/NMSIMD.md §6 records what the
   abstraction costs under each backend.

   Representation and ABI are identical to the v128 module: a value is the
   little-endian pair [(lo, hi)], lane 0 of [Int64x2] is [lo], byte 0 of the
   [Int8x16] view is the least significant byte of [lo] — i.e. a [v128.load].
   Unlike the v128 backend there are no [external]s here: the operations are
   plain OCaml, so the module links and runs today. *)

type t = { lo : int64; hi : int64 }

let name = "fast"

(* The bulk entry points belong to the wasm v128 backend (the shipped
   artifacts); a native build has no v128 to run them on. *)
let bulk_available = false

let ctr_xor ~round_keys:_ ~iv:_ ~src:_ ~dst:_ ~first:_ ~len:_ =
  invalid_arg "Nmsimd.ctr_xor: the v128 backend is not compiled in"

let ghash ~h:_ ~aad:_ ~ct:_ ~out:_ =
  invalid_arg "Nmsimd.ghash: the v128 backend is not compiled in"

let ghash_agg4 ~h:_ ~aad:_ ~ct:_ ~out:_ =
  invalid_arg "Nmsimd.ghash_agg4: the v128 backend is not compiled in"

(* Arena kernels: not available on a native build (the buffer is a Bytes.t). *)
let buf_available = false

let ctr_xor_buf ~rk:_ ~iv:_ ~src:_ ~dst:_ ~first_block:_ ~len:_ =
  invalid_arg "Nmsimd.ctr_xor_buf: the v128 arena backend is not compiled in"

let ghash_buf ~h:_ ~aad:_ ~ct:_ ~out:_ =
  invalid_arg "Nmsimd.ghash_buf: the v128 arena backend is not compiled in"

let chacha20_xor ~key:_ ~nonce:_ ~counter:_ ~src:_ ~dst:_ ~len:_ =
  invalid_arg "Nmsimd.chacha20_xor: the v128 backend is not compiled in"

let chacha20_xor_buf ~key:_ ~nonce:_ ~counter:_ ~src:_ ~dst:_ ~len:_ =
  invalid_arg "Nmsimd.chacha20_xor_buf: the v128 arena backend is not compiled in"

(* --- bit-level operations (O(1)) --- *)
let logand a b = { lo = Int64.logand a.lo b.lo; hi = Int64.logand a.hi b.hi }
let logor a b = { lo = Int64.logor a.lo b.lo; hi = Int64.logor a.hi b.hi }
let logxor a b = { lo = Int64.logxor a.lo b.lo; hi = Int64.logxor a.hi b.hi }

let logandnot a b =
  { lo = Int64.logand a.lo (Int64.lognot b.lo);
    hi = Int64.logand a.hi (Int64.lognot b.hi) }

let lognot a = { lo = Int64.lognot a.lo; hi = Int64.lognot a.hi }
let zero = { lo = 0L; hi = 0L }

(* Whole-vector logical shifts, exactly [v_shl]/[v_shr] of NmSimd.v §5:
   bit [i] of the result is bit [i - k] (left) / bit [i + k] (right) of the
   input, zero-filled.  [k <= 127]; the k >= 64 cases move the surviving half
   across the word boundary. *)
let shl a k =
  if k < 0 || k >= 128 then invalid_arg "Nmsimd.Fast.shl: shift out of range";
  if k = 0 then a
  else if k >= 64 then { lo = 0L; hi = Int64.shift_left a.lo (k - 64) }
  else
    { lo = Int64.shift_left a.lo k;
      hi = Int64.logor (Int64.shift_left a.hi k)
             (Int64.shift_right_logical a.lo (64 - k)) }

let shr a k =
  if k < 0 || k >= 128 then invalid_arg "Nmsimd.Fast.shr: shift out of range";
  if k = 0 then a
  else if k >= 64 then { lo = Int64.shift_right_logical a.hi (k - 64); hi = 0L }
  else
    { lo = Int64.logor (Int64.shift_right_logical a.lo k)
             (Int64.shift_left a.hi (64 - k));
      hi = Int64.shift_right_logical a.hi k }

let bitselect c a b =
  { lo = Int64.logor (Int64.logand c.lo a.lo)
           (Int64.logand (Int64.lognot c.lo) b.lo);
    hi = Int64.logor (Int64.logand c.hi a.hi)
           (Int64.logand (Int64.lognot c.hi) b.hi) }

(* --- lane helpers: defined above the word representation, as in v128 --- *)
let splat32 (x : int) : t =
  let x = Int64.logand (Int64.of_int x) 0xFFFF_FFFFL in
  let w = Int64.logor x (Int64.shift_left x 32) in
  { lo = w; hi = w }

let lane32 v i =
  Int64.logand
    (Int64.shift_right_logical (if i < 2 then v.lo else v.hi)
       (if i land 1 = 0 then 0 else 32))
    0xFFFF_FFFFL

let extract32 (v : t) (i : int) : int = Int64.to_int (lane32 v i)

let replace32 (v : t) (i : int) (x : int) : t =
  let x = Int64.logand (Int64.of_int x) 0xFFFF_FFFFL in
  let s = if i land 1 = 0 then 0 else 32 in
  let put w =
    Int64.logor
      (Int64.logand w (Int64.lognot (Int64.shift_left 0xFFFF_FFFFL s)))
      (Int64.shift_left x s)
  in
  if i < 2 then { v with lo = put v.lo } else { v with hi = put v.hi }

let add32 a b =
  let add x y =
    Int64.logand (Int64.add (Int64.logand x 0xFFFF_FFFFL)
                    (Int64.logand y 0xFFFF_FFFFL))
      0xFFFF_FFFFL
  in
  { lo = Int64.logor (add (lane32 a 0) (lane32 b 0))
           (Int64.shift_left (add (lane32 a 1) (lane32 b 1)) 32);
    hi = Int64.logor (add (lane32 a 2) (lane32 b 2))
           (Int64.shift_left (add (lane32 a 3) (lane32 b 3)) 32) }

let sub32 a b =
  let sub x y =
    Int64.logand (Int64.sub (Int64.add (Int64.logand x 0xFFFF_FFFFL) 0x1_0000_0000L)
                     (Int64.logand y 0xFFFF_FFFFL))
      0xFFFF_FFFFL
  in
  { lo = Int64.logor (sub (lane32 a 0) (lane32 b 0))
           (Int64.shift_left (sub (lane32 a 1) (lane32 b 1)) 32);
    hi = Int64.logor (sub (lane32 a 2) (lane32 b 2))
           (Int64.shift_left (sub (lane32 a 3) (lane32 b 3)) 32) }

let cmpeq32 a b =
  let eq x y = if Int64.equal x y then 0xFFFF_FFFFL else 0L in
  { lo = Int64.logor (eq (lane32 a 0) (lane32 b 0))
           (Int64.shift_left (eq (lane32 a 1) (lane32 b 1)) 32);
    hi = Int64.logor (eq (lane32 a 2) (lane32 b 2))
           (Int64.shift_left (eq (lane32 a 3) (lane32 b 3)) 32) }

(* --- byte view, used by Int8x16 and by of_bytes/to_bytes --- *)
let bytes_of (v : t) : int array =
  Array.init 16 (fun i ->
      let w = if i < 8 then v.lo else v.hi in
      Int64.to_int
        (Int64.logand (Int64.shift_right_logical w (8 * (i land 7))) 0xFFL))

let bytes_to (b : int array) : t =
  let mk off =
    let rec go k acc =
      if k < 0 then acc
      else
        go (k - 1)
          (Int64.logor (Int64.shift_left acc 8)
             (Int64.of_int (b.(off + k) land 0xFF)))
    in
    go 7 0L
  in
  { lo = mk 0; hi = mk 8 }

let splat8 (x : int) : t = bytes_to (Array.make 16 (x land 0xFF))
let extract8 (v : t) (i : int) : int = (bytes_of v).(i)

let replace8 (v : t) (i : int) (x : int) : t =
  let b = bytes_of v in
  b.(i) <- x land 0xFF;
  bytes_to b

(* Byte-wise wrapping add, SWAR: the low seven bits of each lane add without an
   inter-byte carry ([0x7f] + [0x7f] = [0xfe] < [0x100]); the high bit is the
   xor of the two operands' high bits, applied with [xorb]. *)
let add8 a b =
  let m7 = 0x7F7F_7F7F_7F7F_7F7FL in
  let m8 = 0x8080_8080_8080_8080L in
  let half x y =
    Int64.logxor
      (Int64.add (Int64.logand x m7) (Int64.logand y m7))
      (Int64.logand (Int64.logxor x y) m8)
  in
  { lo = half a.lo b.lo; hi = half a.hi b.hi }

let shuffle8 (perm : int list) (v : t) : t =
  if List.length perm <> 16 then
    invalid_arg "Nmsimd.Fast.shuffle8: 16 indices expected";
  let b = bytes_of v in
  let out = Array.init 16 (fun i ->
      let p = List.nth perm i in
      if p < 0 || p > 15 then invalid_arg "Nmsimd.Fast.shuffle8: index range";
      b.(p))
  in
  bytes_to out

(* --- neutral bit boundary (used by of_bytes/to_bytes and the selftest) --- *)
let of_bits (l : bool list) : t =
  if List.length l <> 128 then invalid_arg "Nmsimd.Fast.of_bits: 128 bits";
  let arr = Array.of_list l in
  let mk off =
    let acc = ref 0L in
    for i = 63 downto 0 do
      acc := Int64.shift_left !acc 1;
      if arr.(off + i) then acc := Int64.logor !acc 1L
    done;
    !acc
  in
  { lo = mk 0; hi = mk 64 }

let to_bits (v : t) : bool list =
  List.init 128 (fun i ->
      let w = if i < 64 then v.lo else v.hi in
      Int64.logand (Int64.shift_right_logical w (i land 63)) 1L = 1L)

(* --- the 64-bit lane boundary, O(1) here --- *)
let of_u64_pair lo hi = { lo; hi }
let to_u64_pair v = (v.lo, v.hi)

(* --- the 4 x 32-bit word view --- *)
let of_words (ws : int list) : t =
  let a = Array.of_list ws in
  let get i = if i < Array.length a then a.(i) land 0xFFFF_FFFF else 0 in
  { lo = Int64.logor (Int64.of_int (get 0)) (Int64.shift_left (Int64.of_int (get 1)) 32);
    hi = Int64.logor (Int64.of_int (get 2)) (Int64.shift_left (Int64.of_int (get 3)) 32) }

let to_words (v : t) : int list =
  [ extract32 v 0; extract32 v 1; extract32 v 2; extract32 v 3 ]

(* --- 32-bit lane hooks (docs/NMSIMD.md §3) -------------------------------
   [extract32_i32] and the per-lane shifts stay in Int32: on a wasm_of_ocaml
   build an OCaml [int] is a 31-bit i31, so a 32-bit lane cannot round trip
   through [extract32]/[of_words].  Natively this is the same code as before. *)
let extract32_i32 (v : t) (i : int) : int32 = Int32.of_int (extract32 v i)

let shl32 (v : t) (k : int) : t =
  of_words (List.map (fun w -> (w * (1 lsl k)) land 0xFFFF_FFFF) (to_words v))

let shr32 (v : t) (k : int) : t = of_words (List.map (fun w -> w lsr k) (to_words v))
(* 32-bit splat that stays in Int32/Int64: [1 lsl 32] is 1 on a 31-bit int, so
   the old unsigned-int path cannot produce the lane on a wasm build. *)
let splat32_i32 (x : int32) : t =
  let w = Int64.logand (Int64.of_int32 x) 0xFFFF_FFFFL in
  let v = Int64.logor w (Int64.shift_left w 32) in
  { lo = v; hi = v }

(* 32-bit lane write, kept in Int64 and never through [1 lsl 32]. *)
let replace32_i32 (v : t) (i : int) (x : int32) : t =
  replace32 v i (Int64.to_int (Int64.logand (Int64.of_int32 x) 0xFFFF_FFFFL))
