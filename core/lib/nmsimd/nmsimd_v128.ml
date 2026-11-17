(* The v128 backend of `nmsimd`: thin `external` bindings to the hand-written
   WebAssembly module wasi/nmsimd/nmsimd.wat.

   ABI (documented in docs/NMSIMD.md §4): a [v128] never crosses the OCaml
   boundary, because OCaml values are WasmGC structs/arrays and a [v128] is a
   wasm value with no OCaml representation.  Each operation is therefore
   exported from the module as a pair of i64-returning functions, one per
   64-bit half, taking the halves of its operands:

     caml_nmsimd_v128_<op>_lo  hi(operands omitted)  -> lo(result)
     caml_nmsimd_v128_<op>_hi  ...                   -> hi(result)

   The OCaml side reassembles the pair into [t].  That reassembly *is* the
   staging bridge of docs/SIMD.md §2.2, and it is also the second reason this
   backend cannot be the fast path even after upstream fixes the merge: the
   conversion [bool list] <-> (int64 * int64) costs more than the operation.

   This module is selected only when NMSIMD_BACKEND=v128 is set (see ./dune).
   The symbols do not exist in the artifact today: wasm_of_ocaml's merge step
   rejects any user runtime module (docs/SIMD.md §1.3), so a v128 build links
   only after the upstream fix or a patched toolchain the user authorizes. *)

type t = { lo : int64; hi : int64 }

let name = "v128"

(* --- bit-level operations (one export per half) --- *)
external land_lo : int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_land_lo"
external land_hi : int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_land_hi"
external lor_lo : int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_lor_lo"
external lor_hi : int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_lor_hi"
external lxor_lo : int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_lxor_lo"
external lxor_hi : int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_lxor_hi"
external landnot_lo : int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_landnot_lo"
external landnot_hi : int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_landnot_hi"
external lnot_lo : int64 -> int64 -> int64 = "caml_nmsimd_v128_lnot_lo"
external lnot_hi : int64 -> int64 -> int64 = "caml_nmsimd_v128_lnot_hi"

let logand a b = { lo = land_lo a.lo a.hi b.lo b.hi; hi = land_hi a.lo a.hi b.lo b.hi }
let logor a b = { lo = lor_lo a.lo a.hi b.lo b.hi; hi = lor_hi a.lo a.hi b.lo b.hi }
let logxor a b = { lo = lxor_lo a.lo a.hi b.lo b.hi; hi = lxor_hi a.lo a.hi b.lo b.hi }
let logandnot a b =
  { lo = landnot_lo a.lo a.hi b.lo b.hi; hi = landnot_hi a.lo a.hi b.lo b.hi }
let lognot a = { lo = lnot_lo a.lo a.hi; hi = lnot_hi a.lo a.hi }
let zero = { lo = 0L; hi = 0L }

(* The 64-bit lane boundary: an {!Int64x2} value is already the [(lo, hi)]
   pair, so these are the identity. *)
let of_u64_pair lo hi = { lo; hi }
let to_u64_pair v = (v.lo, v.hi)

(* The two remaining v128 ops the module exports but that need no v128
   hardware at all on the OCaml side are implemented here, above the ABI:
   a whole-vector shift and a bit-select over values already in registers. *)
let shl a k =
  if k < 0 || k >= 128 then invalid_arg "Nmsimd.V128.shl: shift out of range";
  if k = 0 then a
  else if k >= 64 then { lo = 0L; hi = Int64.shift_left a.lo (k - 64) }
  else
    { lo = Int64.shift_left a.lo k;
      hi = Int64.logor (Int64.shift_left a.hi k)
             (Int64.shift_right_logical a.lo (64 - k)) }

let shr a k =
  if k < 0 || k >= 128 then invalid_arg "Nmsimd.V128.shr: shift out of range";
  if k = 0 then a
  else if k >= 64 then
    { lo = Int64.shift_right_logical a.hi (k - 64); hi = 0L }
  else
    { lo = Int64.logor (Int64.shift_right_logical a.lo k)
             (Int64.shift_left a.hi (64 - k));
      hi = Int64.shift_right_logical a.hi k }

let bitselect c a b =
  { lo = Int64.logor (Int64.logand c.lo a.lo)
           (Int64.logand (Int64.lognot c.lo) b.lo);
    hi = Int64.logor (Int64.logand c.hi a.hi)
           (Int64.logand (Int64.lognot c.hi) b.hi) }

(* --- lane helpers: implemented here, above the ABI --- *)
let splat32 (x : int) : t =
  let x = Int64.of_int x in
  let w = Int64.logor x (Int64.shift_left x 32) in
  { lo = w; hi = w }

let extract32 (v : t) (i : int) : int =
  let w = if i < 2 then v.lo else v.hi in
  let s = if i logand 1 = 0 then 0 else 32 in
  Int64.to_int (Int64.logand (Int64.shift_right_logical w s) 0xFFFF_FFFFL)

let replace32 (v : t) (i : int) (x : int) : t =
  let x = Int64.logand (Int64.of_int x) 0xFFFF_FFFFL in
  let s = if i logand 1 = 0 then 0 else 32 in
  let put w = Int64.logor
      (Int64.logand w (Int64.lognot (Int64.shift_left 0xFFFF_FFFFL s)))
      (Int64.shift_left x s) in
  if i < 2 then { v with lo = put v.lo } else { v with hi = put v.hi }

let lane32 v i =
  Int64.logand (Int64.shift_right_logical (if i < 2 then v.lo else v.hi)
                  (if i logand 1 = 0 then 0 else 32)) 0xFFFF_FFFFL

let add32 a b =
  let add w x y =
    Int64.logand (Int64.add (Int64.logand x 0xFFFF_FFFFL)
                     (Int64.logand y 0xFFFF_FFFFL)) 0xFFFF_FFFFL in
  { lo = Int64.logor (add 0 (lane32 a 0) (lane32 b 0))
           (Int64.shift_left (add 0 (lane32 a 1) (lane32 b 1)) 32);
    hi = Int64.logor (add 0 (lane32 a 2) (lane32 b 2))
           (Int64.shift_left (add 0 (lane32 a 3) (lane32 b 3)) 32) }

let sub32 a b =
  let sub x y =
    Int64.logand (Int64.sub (Int64.add x 0x1_0000_0000L) y) 0xFFFF_FFFFL in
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

let bytes_of (v : t) : int array = Array.init 16 (fun i ->
  let w = if i < 8 then v.lo else v.hi in
  Int64.to_int (Int64.logand (Int64.shift_right_logical w (8 * (i logand 7)))
                 0xFFL))

let bytes_to (b : int array) : t =
  let mk lo i =
    let rec go k acc =
      if k < 0 then acc
      else go (k - 1) (Int64.logor (Int64.shift_left acc 8)
                         (Int64.of_int b.(i + k))) in
    go lo 0L in
  { lo = mk 0 0; hi = mk 0 8 }

let splat8 (x : int) : t =
  bytes_to (Array.make 16 x)

let extract8 (v : t) (i : int) : int = (bytes_of v).(i)

let replace8 (v : t) (i : int) (x : int) : t =
  let b = bytes_of v in
  b.(i) <- x logand 0xFF;
  bytes_to b

let add8 a b =
  let ba = bytes_of a and bb = bytes_of b in
  bytes_to (Array.init 16 (fun i -> (ba.(i) + bb.(i)) logand 0xFF))

let shuffle8 (perm : int list) (v : t) : t =
  let b = bytes_of v in
  let n = List.length perm in
  if n <> 16 then invalid_arg "Nmsimd.V128.shuffle8: 16 indices expected";
  bytes_to (Array.of_list (List.map (fun i ->
    if i < 0 || i > 15 then invalid_arg "Nmsimd.V128.shuffle8: index range";
    b.(i)) perm))

let of_bits (l : bool list) : t =
  if List.length l <> 128 then invalid_arg "Nmsimd.V128.of_bits: 128 bits";
  let mk off =
    let rec go i acc =
      if i = 64 then acc
      else go (i + 1)
          (if List.nth l (off + i) then Int64.logor acc (Int64.shift_left 1L i)
           else acc) in
    go 0 0L in
  { lo = mk 0; hi = mk 64 }

let to_bits (v : t) : bool list =
  List.init 128 (fun i ->
    let w = if i < 64 then v.lo else v.hi in
    Int64.logand (Int64.shift_right_logical w (i logand 63)) 1L = 1L)

let of_words (ws : int list) : t =
  let a = Array.of_list ws in
  let get i = if i < Array.length a then a.(i) else 0 in
  { lo = Int64.logor (Int64.of_int (get 0))
           (Int64.shift_left (Int64.of_int (get 1)) 32);
    hi = Int64.logor (Int64.of_int (get 2))
           (Int64.shift_left (Int64.of_int (get 3)) 32) }

let to_words (v : t) : int list =
  [ extract32 v 0; extract32 v 1; extract32 v 2; extract32 v 3 ]
