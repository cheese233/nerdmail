(* nmsimd — the 128-bit SIMD primitive library of NerdMail Crypto Core v3.

   The API mirrors Jane Street's OxCaml [Simd] modules ([Simd.Int32x4],
   [Simd.Int8x16], [Simd.Int64x2]) so that a kernel written against it reads
   the same as the OxCaml original.  What differs is the *compilation*: OxCaml
   emits SIMD instructions natively, while this project's toolchain cannot
   (docs/SIMD.md §1.2).  The same API is therefore served by two backends:

     - [Nmsimd.Scalar] (default) — every operation is the extracted Coq model
       lib/nmverified/theories/NmSimd.v.  Proved, portable, slow.
     - [Nmsimd.Fast] (NMSIMD_BACKEND=fast) — a pure-OCaml [(int64 * int64)]
       backend at native word speed, byte-checked against the model by the
       selftest.  See docs/NMSIMD.md §6 for its measured cost.
     - [Nmsimd.V128] (NMSIMD_BACKEND=v128) — `external` bindings to the
       hand-written wasm module wasi/nmsimd/nmsimd.wat.  Fast in principle,
       unlinkable today (docs/SIMD.md §1.3).

   Representation notes (docs/NMSIMD.md §2):
     - a value is 128 bits; [of_bits]/[to_bits] are the neutral boundary;
     - [of_bytes]/[to_bytes] are 16 bytes, little-endian (byte 0 is the
       least significant byte of lane 0), i.e. a [v128.load];
     - lane values of [Int32x4]/[Int8x16] are unsigned [int]/[char];
       [Int64x2] lanes are [int64].
   The 64-bit lane arithmetic of [Int64x2] ([add], [sub], [shift], [cmp_eq],
   [extract]/[replace]) is OCaml [Int64] rather than the extracted model: Coq's
   [nat] extracts to OCaml's 63-bit [int], so a 64-bit lane cannot cross the
   extraction boundary.  It is marked as such here and in docs/NMSIMD.md §5;
   every 64-bit *boolean* operation is the model's. *)

module B = Nmsimd_backend

type t = B.t

let backend_name = B.name

let available = true

(* The bulk entry points are implemented by the backend: the wasm v128 backend
   carries the real ones, scalar/fast report [false] and never get called
   (aes_gcm branches on [bulk_available]). *)
let bulk_available = B.bulk_available
let ctr_xor = B.ctr_xor
let ghash = B.ghash

(* The four-block aggregated GHASH (P18): the same table-free multiply, four
   chains interleaved.  Opt-in until it is wanted; [Aes_gcm.default_ghash]
   stays [Strict]. *)
let ghash_agg4 = B.ghash_agg4

(* The arena variants.  [Nmbuf] is the linear-memory buffer type; the v128
   backend is the only one whose store is addressable, so the other backends
   report [false] and raise (callers branch on [buf_available]). *)
let buf_available = B.buf_available
let ctr_xor_buf = B.ctr_xor_buf
let ghash_buf = B.ghash_buf

let of_bits = B.of_bits

let to_bits = B.to_bits

(* --- byte boundary: 16 bytes, little-endian --- *)

let bits_of_byte (c : int) : bool list = Nmsimd_ref.bits 8 c

let byte_of_bits (l : bool list) : int = Nmsimd_ref.of_bits l

let of_bytes (s : string) : t =
  if String.length s <> 16 then
    invalid_arg "Nmsimd.of_bytes: expected 16 bytes";
  of_bits
    (List.concat_map
       (fun i -> bits_of_byte (Char.code (String.unsafe_get s i)))
       (List.init 16 Fun.id))

let to_bytes (v : t) : string =
  let bits = to_bits v in
  let byte i =
    byte_of_bits
      (List.filteri (fun k _ -> k >= 8 * i && k < (8 * i) + 8) bits)
  in
  String.init 16 (fun i -> Char.chr (byte i))

(* --- 64-bit helpers (the OCaml-level part of Int64x2) ---
   Delegated to the backend: the [fast]/[v128] backends keep the pair as two
   [Int64] words (O(1)), the [scalar] backend converts through the bit list
   that is the extracted model.  docs/NMSIMD.md §3. *)

let of_uint64_pair = B.of_u64_pair

let to_uint64_pair = B.to_u64_pair

(* --- lane conversions between [int32]/[int64]/[char] and unsigned [int] --- *)

let unsigned_of_int32 (x : int32) : int =
  let n = Int32.to_int x in
  if n < 0 then n + (1 lsl 32) else n


module Int64x2 = struct
  type nonrec t = t

  let zero = B.zero
  let one = of_uint64_pair 1L 1L

  let of_bytes = of_bytes
  let to_bytes = to_bytes
  let of_uint64_pair = of_uint64_pair
  let to_uint64_pair = to_uint64_pair

  let splat (x : int64) : t = of_uint64_pair x x

  let logand = B.logand
  let logor = B.logor
  let logxor = B.logxor
  let xor = B.logxor
  let logandnot = B.logandnot
  let lognot = B.lognot
  let bitselect = B.bitselect

  let map1 (f : int64 -> int64) (v : t) : t =
    let lo, hi = to_uint64_pair v in
    of_uint64_pair (f lo) (f hi)

  let map2 (f : int64 -> int64 -> int64) (a : t) (b : t) : t =
    let al, ah = to_uint64_pair a in
    let bl, bh = to_uint64_pair b in
    of_uint64_pair (f al bl) (f ah bh)

  let add = map2 Int64.add
  let sub = map2 Int64.sub

  let shift_left (v : t) (k : int) : t =
    if k < 0 || k > 63 then invalid_arg "Nmsimd.Int64x2.shift_left";
    map1 (fun x -> Int64.shift_left x k) v

  let shift_right_logical (v : t) (k : int) : t =
    if k < 0 || k > 63 then invalid_arg "Nmsimd.Int64x2.shift_right_logical";
    map1 (fun x -> Int64.shift_right_logical x k) v

  (* the whole-128-bit shifts (proved in NmSimd.v §5); these are the ones the
     GHASH reflected multiplication uses, not the per-lane wasm shifts *)
  let bit_shift_left = B.shl
  let bit_shift_right_logical = B.shr

  let cmp_eq = map2 (fun x y -> if Int64.equal x y then -1L else 0L)

  let extract_lane (v : t) (i : int) : int64 =
    if i < 0 || i > 1 then invalid_arg "Nmsimd.Int64x2.extract_lane";
    let lo, hi = to_uint64_pair v in
    if i = 0 then lo else hi

  let replace_lane (v : t) (i : int) (x : int64) : t =
    if i < 0 || i > 1 then invalid_arg "Nmsimd.Int64x2.replace_lane";
    let lo, hi = to_uint64_pair v in
    if i = 0 then of_uint64_pair x hi else of_uint64_pair lo x
end

module Int32x4 = struct
  type nonrec t = t

  let zero = B.zero
  let one = B.splat32 1

  let of_bytes = of_bytes
  let to_bytes = to_bytes
  let of_words = B.of_words
  let to_words = B.to_words

  let splat (x : int32) : t = B.splat32_i32 x

  let logand = B.logand
  let logor = B.logor
  let logxor = B.logxor
  let xor = B.logxor
  let logandnot = B.logandnot
  let lognot = B.lognot
  let bitselect = B.bitselect

  let add = B.add32
  let sub = B.sub32
  let cmp_eq = B.cmpeq32

  let shift_left (v : t) (k : int) : t =
    if k < 0 || k > 31 then invalid_arg "Nmsimd.Int32x4.shift_left";
    B.shl32 v k

  let shift_right_logical (v : t) (k : int) : t =
    if k < 0 || k > 31 then invalid_arg "Nmsimd.Int32x4.shift_right_logical";
    B.shr32 v k

  (* the whole-128-bit shifts, as in Int64x2 *)
  let bit_shift_left = B.shl
  let bit_shift_right_logical = B.shr

  let extract_lane (v : t) (i : int) : int32 =
    if i < 0 || i > 3 then invalid_arg "Nmsimd.Int32x4.extract_lane";
    B.extract32_i32 v i

  let replace_lane (v : t) (i : int) (x : int32) : t =
    if i < 0 || i > 3 then invalid_arg "Nmsimd.Int32x4.replace_lane";
    B.replace32_i32 v i x
end

module Int8x16 = struct
  type nonrec t = t

  let zero = B.zero
  let one = B.splat8 1

  let of_bytes = of_bytes
  let to_bytes = to_bytes

  let splat (c : char) : t = B.splat8 (Char.code c)

  let logand = B.logand
  let logor = B.logor
  let logxor = B.logxor
  let xor = B.logxor
  let logandnot = B.logandnot
  let lognot = B.lognot
  let bitselect = B.bitselect
  let bit_shift_left = B.shl
  let bit_shift_right_logical = B.shr

  let add = B.add8

  (* 8-bit wrapping subtraction: a - b = a + lognot b + 1 per lane *)
  let sub (a : t) (b : t) : t = B.add8 (B.add8 a (B.lognot b)) (B.splat8 1)

  let extract_lane (v : t) (i : int) : char =
    if i < 0 || i > 15 then invalid_arg "Nmsimd.Int8x16.extract_lane";
    Char.chr (B.extract8 v i)

  let replace_lane (v : t) (i : int) (c : char) : t =
    if i < 0 || i > 15 then invalid_arg "Nmsimd.Int8x16.replace_lane";
    B.replace8 v i (Char.code c)

  let cmp_eq (a : t) (b : t) : t =
    let rec go i acc =
      if i = 16 then acc
      else
        let x = B.extract8 a i and y = B.extract8 b i in
        go (i + 1) (B.replace8 acc i (if x = y then 0xFF else 0))
    in
    go 0 zero

  (* byte [i] of the result is byte [perm.(i)] of [v] (i8x16.shuffle, one
     input vector; see wasi/nmsimd/nmsimd.wat for the ungated two-input form) *)
  let shuffle (perm : int array) (v : t) : t =
    if Array.length perm <> 16 then
      invalid_arg "Nmsimd.Int8x16.shuffle: 16 indices expected";
    Array.iter
      (fun i -> if i < 0 || i > 15 then
          invalid_arg "Nmsimd.Int8x16.shuffle: index out of range")
      perm;
    B.shuffle8 (Array.to_list perm) v
end
