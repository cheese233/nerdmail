(* The v128 backend of `nmsimd`: `external` bindings to the hand-written
   WebAssembly module wasi/nmsimd/nmsimd.wat (P15: no generator).

   ABI (docs/NMSIMD.md §4): a [v128] never crosses the OCaml boundary, because
   OCaml values are WasmGC values and a [v128] is a wasm value with no OCaml
   representation.  The module therefore exports one symbol per 64-bit half for
   the fine-grained operations, and each operand half crosses as a boxed
   [int64]; the module converts with Int64_val / caml_copy_int64.  Every export
   is typed `(ref eq)` on the wasm side — that is what the wasm_of_ocaml
   runtime contract requires, and what makes the module link at all (P13's
   attempts exported raw i64 and were rejected with an exact heap-type
   mismatch; docs/SIMD.md §1.3).

   The bulk entry points do not box anything per operation: they take the raw
   OCaml [string]/[bytes] values, which are `(array (mut i8))` in the wasm
   heap, and read/write them in place.  No staging copy, no linear memory.

   The OCaml/WAT split (P15): everything OCaml can express stays here.  The
   AES-256 key schedule and the bitslicing of the 15 round keys into the
   canonical 8-slice layout are done in Nmcore.Aes_bs (the proved
   NmSimd/Int64 machinery, docs/NMSIMD.md §4.4) and arrive as one 1920-byte
   blob; the counter block (J0) and the length policy are also OCaml's.  The
   wasm module does vector arithmetic only.

   This module is selected only when NMSIMD_BACKEND=v128 is set (see ./dune),
   which scripts/build-wasi.sh does for the shipped artifacts; a native build
   keeps scalar/fast, because a native link has no wasm module to resolve the
   externals against. *)

type t = { lo : int64; hi : int64 }

let name = "v128"

let bulk_available = true

(* --- 128-bit operations, one export per result half ------------------ *)

external land_lo : int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_logand_lo"
external land_hi : int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_logand_hi"
external lor_lo : int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_logor_lo"
external lor_hi : int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_logor_hi"
external lxor_lo : int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_logxor_lo"
external lxor_hi : int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_logxor_hi"
external landnot_lo : int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_logandnot_lo"
external landnot_hi : int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_logandnot_hi"
external lnot_lo : int64 -> int64 -> int64 = "caml_nmsimd_v128_lognot_lo"
external lnot_hi : int64 -> int64 -> int64 = "caml_nmsimd_v128_lognot_hi"
external bsel_lo : int64 -> int64 -> int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_bitselect_lo"
external bsel_hi : int64 -> int64 -> int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_bitselect_hi"
external add32_lo : int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_add32_lo"
external add32_hi : int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_add32_hi"
external sub32_lo : int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_sub32_lo"
external sub32_hi : int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_sub32_hi"
external eq32_lo : int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_cmpeq32_lo"
external eq32_hi : int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_cmpeq32_hi"
external add8_lo : int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_add8_lo"
external add8_hi : int64 -> int64 -> int64 -> int64 -> int64 =
  "caml_nmsimd_v128_add8_hi"
external shuf_lo :
  int64 -> int64 -> int -> int -> int -> int -> int -> int -> int -> int ->
  int -> int -> int -> int -> int -> int -> int -> int -> int64 =
  "caml_nmsimd_v128_shuffle8_lo"
  external shuf_hi :
  int64 -> int64 -> int -> int -> int -> int -> int -> int -> int -> int ->
  int -> int -> int -> int -> int -> int -> int -> int -> int64 =
  "caml_nmsimd_v128_shuffle8_hi"

(* per-lane 32-bit shifts and the int32 lane read: these must not go through an
   OCaml [int], which is a 31-bit i31 under wasm_of_ocaml. *)
external shl32_lo : int64 -> int64 -> int -> int64 =
  "caml_nmsimd_v128_shl32_lo"
external shl32_hi : int64 -> int64 -> int -> int64 =
  "caml_nmsimd_v128_shl32_hi"
external shr32_lo : int64 -> int64 -> int -> int64 =
  "caml_nmsimd_v128_shr32_lo"
external shr32_hi : int64 -> int64 -> int -> int64 =
  "caml_nmsimd_v128_shr32_hi"
external extr32_i32 : int64 -> int64 -> int -> int32 =
  "caml_nmsimd_v128_extract32_i32"

let logand a b =
  { lo = land_lo a.lo a.hi b.lo b.hi; hi = land_hi a.lo a.hi b.lo b.hi }

let logor a b =
  { lo = lor_lo a.lo a.hi b.lo b.hi; hi = lor_hi a.lo a.hi b.lo b.hi }

let logxor a b =
  { lo = lxor_lo a.lo a.hi b.lo b.hi; hi = lxor_hi a.lo a.hi b.lo b.hi }

let logandnot a b =
  { lo = landnot_lo a.lo a.hi b.lo b.hi;
    hi = landnot_hi a.lo a.hi b.lo b.hi }

let lognot a = { lo = lnot_lo a.lo a.hi; hi = lnot_hi a.lo a.hi }
let zero = { lo = 0L; hi = 0L }

let bitselect c a b =
  { lo = bsel_lo c.lo c.hi a.lo a.hi b.lo b.hi;
    hi = bsel_hi c.lo c.hi a.lo a.hi b.lo b.hi }

(* The 64-bit lane boundary: an {!Int64x2} value is already the [(lo, hi)]
   pair, so these are the identity. *)
let of_u64_pair lo hi = { lo; hi }
let to_u64_pair v = (v.lo, v.hi)

(* The whole-vector 128-bit shifts are the two [Int64] words: wasm has no
   128-bit shift instruction, and the pair form is exactly [NmSimd.v] §5. *)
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

(* --- lane helpers ---------------------------------------------------- *)

let splat32 (x : int) : t =
  let x = Int64.of_int x in
  let w = Int64.logor x (Int64.shift_left x 32) in
  { lo = w; hi = w }

let lanew (v : t) (i : int) : int64 =
  Int64.logand
    (Int64.shift_right_logical (if i < 2 then v.lo else v.hi)
       (if i land 1 = 0 then 0 else 32))
    0xFFFF_FFFFL

let extract32 (v : t) (i : int) : int = Int64.to_int (lanew v i)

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
  { lo = add32_lo a.lo a.hi b.lo b.hi; hi = add32_hi a.lo a.hi b.lo b.hi }

let sub32 a b =
  { lo = sub32_lo a.lo a.hi b.lo b.hi; hi = sub32_hi a.lo a.hi b.lo b.hi }

let cmpeq32 a b =
  { lo = eq32_lo a.lo a.hi b.lo b.hi; hi = eq32_hi a.lo a.hi b.lo b.hi }

(* 32-bit lane hooks (docs/NMSIMD.md §3): the value stays in Int32/int64 and a
   per-lane shift is one i32x4 instruction. *)
let extract32_i32 v i = extr32_i32 v.lo v.hi i
let shl32 v k = { lo = shl32_lo v.lo v.hi k; hi = shl32_hi v.lo v.hi k }
let shr32 v k = { lo = shr32_lo v.lo v.hi k; hi = shr32_hi v.lo v.hi k }

let bytes_of (v : t) : int array =
  Array.init 16 (fun i ->
      let w = if i < 8 then v.lo else v.hi in
      Int64.to_int
        (Int64.logand (Int64.shift_right_logical w (8 * (i land 7))) 0xFFL))

let bytes_to (b : int array) : t =
  let mk i =
    let rec go k acc =
      if k < 0 then acc
      else
        go (k - 1)
          (Int64.logor (Int64.shift_left acc 8) (Int64.of_int b.(i + k)))
    in
    go 7 0L
  in
  { lo = mk 0; hi = mk 8 }

let splat8 (x : int) : t = bytes_to (Array.make 16 x)
let extract8 (v : t) (i : int) : int = (bytes_of v).(i)

let replace8 (v : t) (i : int) (x : int) : t =
  let b = bytes_of v in
  b.(i) <- x land 0xFF;
  bytes_to b

let add8 a b =
  { lo = add8_lo a.lo a.hi b.lo b.hi; hi = add8_hi a.lo a.hi b.lo b.hi }

let shuffle8 (perm : int list) (v : t) : t =
  match perm with
  | [ i0; i1; i2; i3; i4; i5; i6; i7;
      i8; i9; i10; i11; i12; i13; i14; i15 ] ->
      { lo = shuf_lo v.lo v.hi i0 i1 i2 i3 i4 i5 i6 i7 i8 i9 i10 i11 i12 i13
               i14 i15;
        hi = shuf_hi v.lo v.hi i0 i1 i2 i3 i4 i5 i6 i7 i8 i9 i10 i11 i12 i13
               i14 i15 }
  | _ -> invalid_arg "Nmsimd.V128.shuffle8: 16 indices expected"

let of_bits (l : bool list) : t =
  if List.length l <> 128 then invalid_arg "Nmsimd.V128.of_bits: 128 bits";
  let arr = Array.of_list l in
  let mk off =
    let acc = ref 0L in
    for i = 0 to 63 do
      if arr.(off + i) then
        acc := Int64.logor !acc (Int64.shift_left 1L i)
    done;
    !acc
  in
  { lo = mk 0; hi = mk 64 }

let to_bits (v : t) : bool list =
  List.init 128 (fun i ->
      let w = if i < 64 then v.lo else v.hi in
      Int64.logand (Int64.shift_right_logical w (i land 63)) 1L = 1L)

let of_words (ws : int list) : t =
  let a = Array.of_list ws in
  let get i = if i < Array.length a then a.(i) else 0 in
  { lo = Int64.logor (Int64.of_int (get 0))
           (Int64.shift_left (Int64.of_int (get 1)) 32);
    hi = Int64.logor (Int64.of_int (get 2))
           (Int64.shift_left (Int64.of_int (get 3)) 32) }

let to_words (v : t) : int list =
  [ extract32 v 0; extract32 v 1; extract32 v 2; extract32 v 3 ]

(* --- bulk entry points ---------------------------------------------- *)

(* 15 rounds x 8 slices x 16 bytes: the blob Nmcore.Aes_bs builds from the
   AES-256 schedule (docs/NMSIMD.md §4.4). *)
let round_keys_size = 15 * 8 * 16

external ctr_xor_stub : bytes -> string -> string -> bytes -> int32 -> int ->
  unit = "caml_nmsimd_ctr_xor"
external ghash_stub : string -> string -> string -> bytes -> unit =
  "caml_nmsimd_ghash"

let ctr_xor ~round_keys ~iv ~src ~dst ~first ~len =
  if Bytes.length round_keys <> round_keys_size then
    invalid_arg (Printf.sprintf
      "Nmsimd.ctr_xor: round_keys must be %d bytes" round_keys_size);
  if String.length iv <> 16 then
    invalid_arg "Nmsimd.ctr_xor: iv must be the 16-byte J0 block";
  if len < 0 || String.length src < len || Bytes.length dst < len then
    invalid_arg "Nmsimd.ctr_xor: buffer shorter than len";
  if len > 0 then ctr_xor_stub round_keys iv src dst first len

let ghash ~h ~aad ~ct ~out = ghash_stub h aad ct out

(* --- arena entry points (P16) --------------------------------------- *)

(* These take absolute linear-memory offsets out of {!Nmbuf.t} handles.  The
   wasm module reads/writes the bytes with v128.load/v128.store, so the
   transposes and the GHASH block reads are vector accesses rather than
   per-byte `array.get_u` calls (docs/NMSIMD.md §4.5). *)
let buf_available = Nmbuf.arena_enabled

external ctr_xor_buf_stub :
  int -> int -> int -> int -> int -> int32 -> int -> unit =
  "caml_nmsimd_ctr_xor_buf"
external ghash_buf_stub : int -> int -> int -> int -> int -> int -> unit =
  "caml_nmsimd_ghash_buf"

let ctr_xor_buf ~rk ~iv ~src ~dst ~first_block ~len =
  if Nmbuf.length rk <> round_keys_size then
    invalid_arg
      (Printf.sprintf "Nmsimd.ctr_xor_buf: rk must be %d bytes"
         round_keys_size);
  if Nmbuf.length iv < 16 then
    invalid_arg "Nmsimd.ctr_xor_buf: iv must be the 16-byte J0 block";
  if len < 0 || len > Nmbuf.length src || len > Nmbuf.length dst then
    invalid_arg "Nmsimd.ctr_xor_buf: buffer shorter than len";
  if len > 0 then
    (* The partial tail block is materialised in a 16-byte arena scratch
       rather than being written past the destination. *)
    Nmbuf.with_buffer 16 (fun scratch ->
        ctr_xor_buf_stub
          (Nmbuf.unsafe_off rk) (Nmbuf.unsafe_off iv) (Nmbuf.unsafe_off src)
          (Nmbuf.unsafe_off dst) (Nmbuf.unsafe_off scratch)
          first_block len)

let ghash_buf ~h ~aad ~ct ~out =
  if Nmbuf.length h <> 16 then
    invalid_arg "Nmsimd.ghash_buf: h must be 16 bytes";
  if Nmbuf.length out <> 16 then
    invalid_arg "Nmsimd.ghash_buf: out must be 16 bytes";
  ghash_buf_stub (Nmbuf.unsafe_off h) (Nmbuf.unsafe_off aad)
    (Nmbuf.length aad) (Nmbuf.unsafe_off ct) (Nmbuf.length ct)
    (Nmbuf.unsafe_off out)
(* 32-bit splat as one [i32x4.splat]-shaped value: w = the lane, both halves. *)
let splat32_i32 (x : int32) : t =
  let w = Int64.logand (Int64.of_int32 x) 0xFFFF_FFFFL in
  let v = Int64.logor w (Int64.shift_left w 32) in
  { lo = v; hi = v }
(* 32-bit lane write that stays in Int32/Int64, for the same reason as
   [splat32_i32]: [1 lsl 32] is 1 on a 31-bit int, so the unsigned-int path
   cannot move a full 32-bit lane on a wasm build. *)
let replace32_i32 (v : t) (i : int) (x : int32) : t =
  let x = Int64.logand (Int64.of_int32 x) 0xFFFF_FFFFL in
  let s = if i land 1 = 0 then 0 else 32 in
  let put w =
    Int64.logor (Int64.logand w (Int64.lognot (Int64.shift_left 0xFFFF_FFFFL s)))
      (Int64.shift_left x s)
  in
  if i < 2 then { v with lo = put v.lo } else { v with hi = put v.hi }
