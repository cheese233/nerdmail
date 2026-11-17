(* Selftest for lib/nmsimd — the 128-bit SIMD primitive library.

   Three implementations are compared for every operation:

   1. the library as compiled ([Nmsimd]); by default its backend *is* the
      extracted Coq model, and with NMSIMD_BACKEND=v128 it is the external
      module of wasi/nmsimd/nmsimd.wat (which does not link yet);
   2. an independent direct implementation written here on byte strings and
      [Int64] — the second opinion that catches extraction or API slips;
   3. the extracted Coq model [Nmsimd_ref] itself, reached through
      [Nmsimd.to_bits]/[Nmsimd.of_bits], which pins (1) to the model.

   Coverage: all boolean operations, whole-vector and per-lane shifts, byte and
   32-bit lane arithmetic and comparisons, lane extraction/insertion, byte
   shuffles (including the composition of two shuffles), the edge vectors
   (all-zero, all-ones, alternating, lane boundaries), the AES bitslice
   layout pack/unpack round trip of docs/AEAD.md §6, the GHASH lane pair and
   the 128-bit-entry table path (`Aes_gcm.ghash_table_simd`, both table
   shapes), and the whole AES batch kernel (`Aes_bs.encrypt_blocks_simd`)
   against the direct bitslice. 12 groups. *)

let name = "nmsimd"

(* ---------------------------------------------------------------- *)
(* Helpers                                                          *)
(* ---------------------------------------------------------------- *)

let bytes_of_int64_pair (lo : int64) (hi : int64) : string =
  String.init 16 (fun i ->
      let w = if i < 8 then lo else hi in
      Char.chr
        (Int64.to_int
           (Int64.logand (Int64.shift_right_logical w (8 * (i land 7))) 0xFFL)))

let int64_of_bytes (s : string) (off : int) : int64 =
  let acc = ref 0L in
  for i = 7 downto 0 do
    acc :=
      Int64.logor (Int64.shift_left !acc 8) (Int64.of_int (Char.code s.[off + i]))
  done;
  !acc

let lxor_bytes a b =
  String.init 16 (fun i -> Char.chr (Char.code a.[i] lxor Char.code b.[i]))

let land_bytes a b =
  String.init 16 (fun i -> Char.chr (Char.code a.[i] land Char.code b.[i]))

let lor_bytes a b =
  String.init 16 (fun i -> Char.chr (Char.code a.[i] lor Char.code b.[i]))

let lnot_bytes a =
  String.init 16 (fun i -> Char.chr (lnot (Char.code a.[i]) land 0xFF))

let landnot_bytes a b = land_bytes a (lnot_bytes b)

let shuffle_direct (perm : int array) (s : string) : string =
  String.init 16 (fun i -> s.[perm.(i)])

let bools_of_bytes (s : string) : bool list =
  List.concat_map
    (fun i -> List.init 8 (fun p -> Char.code s.[i] land (1 lsl p) <> 0))
    (List.init 16 Fun.id)

(* Deterministic pseudo-random vectors: an LCG keeps the suite reproducible. *)
let seed = ref 0x1234_5678_9ABC_DEF0L

let next64 () =
  seed := Int64.add (Int64.mul !seed 6364136223846793005L) 1442695040888963407L;
  !seed

let random_bytes () =
  String.init 16 (fun _ -> Char.chr (Int64.to_int (Int64.logand (next64 ()) 0xFFL)))

let edge =
  [ bytes_of_int64_pair 0L 0L;
    bytes_of_int64_pair (-1L) (-1L);
    bytes_of_int64_pair 0xAAAAAAAAAAAAAAAAL 0x5555555555555555L;
    bytes_of_int64_pair 0x0123456789ABCDEFL 0xFEDCBA9876543210L;
    bytes_of_int64_pair 0x00000000FFFFFFFFL 0xFFFFFFFF00000000L ]

let all_vectors = edge @ List.init 8 (fun _ -> random_bytes ())

let check_bytes = Alcotest.(check string)

(* ---------------------------------------------------------------- *)
(* 1. Boolean operations, both against the direct code and the model *)
(* ---------------------------------------------------------------- *)

let test_boolean () =
  List.iter
    (fun a ->
      List.iter
        (fun b ->
          let va = Nmsimd.of_bytes a and vb = Nmsimd.of_bytes b in
          let ba = Nmsimd.to_bits va and bb = Nmsimd.to_bits vb in
          check_bytes "lxor"
            (Nmsimd.to_bytes (Nmsimd.Int64x2.logxor va vb)) (lxor_bytes a b);
          check_bytes "land"
            (Nmsimd.to_bytes (Nmsimd.Int64x2.logand va vb)) (land_bytes a b);
          check_bytes "lor"
            (Nmsimd.to_bytes (Nmsimd.Int64x2.logor va vb)) (lor_bytes a b);
          check_bytes "landnot"
            (Nmsimd.to_bytes (Nmsimd.Int64x2.logandnot va vb)) (landnot_bytes a b);
          check_bytes "lnot"
            (Nmsimd.to_bytes (Nmsimd.Int64x2.lognot va)) (lnot_bytes a);
          Alcotest.(check (list bool)) "ref lxor"
            (Nmsimd.to_bits (Nmsimd.Int64x2.logxor va vb))
            (Nmsimd_ref.v_xor ba bb);
          Alcotest.(check (list bool)) "ref land"
            (Nmsimd.to_bits (Nmsimd.Int64x2.logand va vb))
            (Nmsimd_ref.v_and ba bb);
          Alcotest.(check (list bool)) "ref lor"
            (Nmsimd.to_bits (Nmsimd.Int64x2.logor va vb))
            (Nmsimd_ref.v_or ba bb);
          Alcotest.(check (list bool)) "ref landnot"
            (Nmsimd.to_bits (Nmsimd.Int64x2.logandnot va vb))
            (Nmsimd_ref.v_andnot ba bb);
          Alcotest.(check (list bool)) "ref lnot"
            (Nmsimd.to_bits (Nmsimd.Int64x2.lognot va)) (Nmsimd_ref.v_not ba);
          (* bitselect c a b = (c & a) | (~c & b), the model's identity *)
          Alcotest.(check (list bool)) "ref bitselect"
            (Nmsimd.to_bits (Nmsimd.Int64x2.bitselect va va vb))
            (Nmsimd_ref.v_bitselect ba ba bb))
        all_vectors)
    all_vectors

(* ---------------------------------------------------------------- *)
(* 2. Byte boundary                                                 *)
(* ---------------------------------------------------------------- *)

let test_bytes () =
  List.iter
    (fun s -> check_bytes "of_bytes/to_bytes" (Nmsimd.to_bytes (Nmsimd.of_bytes s)) s)
    all_vectors;
  Alcotest.(check int) "16 bytes" (String.length (Nmsimd.to_bytes Nmsimd.Int64x2.zero)) 16;
  check_bytes "zero" (Nmsimd.to_bytes Nmsimd.Int64x2.zero) (String.make 16 '\000');
  check_bytes "one"
    (Nmsimd.to_bytes Nmsimd.Int64x2.one)
    (bytes_of_int64_pair 1L 1L)

(* ---------------------------------------------------------------- *)
(* 3. 64-bit lanes                                                  *)
(* ---------------------------------------------------------------- *)

let test_lanes64 () =
  List.iter
    (fun s ->
      let lo = int64_of_bytes s 0 and hi = int64_of_bytes s 8 in
      let v = Nmsimd.Int64x2.of_uint64_pair lo hi in
      check_bytes "of_uint64_pair" (Nmsimd.to_bytes v) (bytes_of_int64_pair lo hi);
      Alcotest.(check int64) "extract 0" (Nmsimd.Int64x2.extract_lane v 0) lo;
      Alcotest.(check int64) "extract 1" (Nmsimd.Int64x2.extract_lane v 1) hi;
      let w = Nmsimd.Int64x2.of_uint64_pair hi lo in
      check_bytes "add"
        (Nmsimd.to_bytes (Nmsimd.Int64x2.add v w))
        (bytes_of_int64_pair (Int64.add lo hi) (Int64.add hi lo));
      check_bytes "sub"
        (Nmsimd.to_bytes (Nmsimd.Int64x2.sub v w))
        (bytes_of_int64_pair (Int64.sub lo hi) (Int64.sub hi lo));
      List.iter
        (fun k ->
          check_bytes "shift_left"
            (Nmsimd.to_bytes (Nmsimd.Int64x2.shift_left v k))
            (bytes_of_int64_pair (Int64.shift_left lo k) (Int64.shift_left hi k));
          check_bytes "shift_right_logical"
            (Nmsimd.to_bytes (Nmsimd.Int64x2.shift_right_logical v k))
            (bytes_of_int64_pair
               (Int64.shift_right_logical lo k)
               (Int64.shift_right_logical hi k)))
        [ 0; 1; 31; 63 ];
      let eq = Nmsimd.Int64x2.cmp_eq v v in
      Alcotest.(check int64) "cmp_eq equal lane"
        (Nmsimd.Int64x2.extract_lane eq 0) (-1L);
      let other = Nmsimd.Int64x2.of_uint64_pair (Int64.lognot lo) hi in
      Alcotest.(check int64) "cmp_eq unequal lane"
        (Nmsimd.Int64x2.extract_lane (Nmsimd.Int64x2.cmp_eq v other) 0) 0L;
      let r = Nmsimd.Int64x2.replace_lane v 1 0xDEADBEEFL in
      Alcotest.(check int64) "replace/extract"
        (Nmsimd.Int64x2.extract_lane r 1) 0xDEADBEEFL)
    all_vectors

(* The whole-vector shifts are the proved §5 operations: bit [i] of the result
   is bit [i - k] (left) or bit [i + k] (right) of the input, zero-filled. *)
let test_whole_shifts () =
  List.iter
    (fun s ->
      let bits = bools_of_bytes s in
      let v = Nmsimd.of_bits bits in
      List.iter
        (fun k ->
          let left =
            List.init 128 (fun i ->
                if i < k then false else List.nth bits (i - k))
          in
          let right =
            List.init 128 (fun i ->
                if i + k < 128 then List.nth bits (i + k) else false)
          in
          Alcotest.(check (list bool)) "bit_shift_left"
            (Nmsimd.to_bits (Nmsimd.Int64x2.bit_shift_left v k)) left;
          Alcotest.(check (list bool)) "bit_shift_right_logical"
            (Nmsimd.to_bits (Nmsimd.Int64x2.bit_shift_right_logical v k)) right)
        [ 0; 1; 7; 63; 64; 127 ])
    all_vectors

(* ---------------------------------------------------------------- *)
(* 4. 32-bit lanes                                                  *)
(* ---------------------------------------------------------------- *)

let test_lanes32 () =
  (* Everything here works on int32, not int: wasm_of_ocaml maps an OCaml [int]
     to a 31-bit i31, so a 32-bit lane cannot round trip through
     [of_words]/[to_words] on the v128 backend (the two conversions are the
     only API holes; no shipped kernel uses them, and the byte/lane checks
     below are strictly stronger than the word round trip).  Natively the word
     round trip is still checked. *)
  let lane32 s i =
    let b k = Int32.of_int (Char.code s.[(4 * i) + k]) in
    Int32.logor (b 0)
      (Int32.logor
         (Int32.shift_left (b 1) 8)
         (Int32.logor (Int32.shift_left (b 2) 16) (Int32.shift_left (b 3) 24)))
  in
  List.iter
    (fun s ->
      let a = Nmsimd.of_bytes s in
      let lanes = List.init 4 (fun i -> lane32 s i) in
      Alcotest.(check int) "4 lanes" (List.length (Nmsimd.Int32x4.to_words a)) 4;
      List.iter
        (fun i ->
          Alcotest.(check int32)
            (Printf.sprintf "extract lane %d" i)
            (Nmsimd.Int32x4.extract_lane a i)
            (List.nth lanes i))
        [ 0; 1; 2; 3 ];
      check_bytes "splat -1"
        (Nmsimd.to_bytes (Nmsimd.Int32x4.splat Int32.minus_one))
        (String.make 16 '\xFF');
      let c = Nmsimd.Int32x4.add a a in
      let e = Nmsimd.Int32x4.cmp_eq a a in
      List.iteri
        (fun i w ->
          Alcotest.(check int32)
            (Printf.sprintf "add lane %d" i)
            (Nmsimd.Int32x4.extract_lane c i)
            (Int32.add w w);
          Alcotest.(check int32)
            (Printf.sprintf "cmp_eq lane %d" i)
            (Nmsimd.Int32x4.extract_lane e i)
            Int32.minus_one)
        lanes;
      (* The extracted model's 32-bit lane add, bit for bit.  It cannot run on the
         v128 backend: Coq's [nat] extracts to OCaml's [int], and a wasm_of_ocaml
         [int] is a 31-bit i31, so the model's 32-bit sums (up to 2^33 inside
         [v_add32]) do not fit.  The lane arithmetic above (Int32 per lane, plus
         [extract_lane]) is the byte-exact check there; natively the model check
         still runs. *)
      if Nmsimd.backend_name <> "v128" then
        Alcotest.(check (list bool)) "ref add32"
          (Nmsimd.to_bits (Nmsimd.Int32x4.add a a))
          (Nmsimd_ref.v_add32 (Nmsimd.to_bits a) (Nmsimd.to_bits a));
      List.iter
        (fun k ->
          List.iteri
            (fun i w ->
              Alcotest.(check int32) "shl lane"
                (Nmsimd.Int32x4.extract_lane (Nmsimd.Int32x4.shift_left a k) i)
                (Int32.shift_left w k);
              Alcotest.(check int32) "shr lane"
                (Nmsimd.Int32x4.extract_lane
                   (Nmsimd.Int32x4.shift_right_logical a k)
                   i)
                (Int32.shift_right_logical w k))
            lanes)
        [ 0; 1; 15; 31 ];
      if Nmsimd.backend_name <> "v128" then begin
        let words = Nmsimd.Int32x4.to_words a in
        check_bytes "words roundtrip"
          (Nmsimd.to_bytes (Nmsimd.Int32x4.of_words words))
          s
      end)
    all_vectors

(* ---------------------------------------------------------------- *)
(* 5. 8-bit lanes                                                   *)
(* ---------------------------------------------------------------- *)

let test_lanes8 () =
  List.iter
    (fun a ->
      List.iter
        (fun b ->
          let va = Nmsimd.of_bytes a and vb = Nmsimd.of_bytes b in
          check_bytes "add8"
            (Nmsimd.to_bytes (Nmsimd.Int8x16.add va vb))
            (String.init 16 (fun i ->
                 Char.chr ((Char.code a.[i] + Char.code b.[i]) land 0xFF)));
          check_bytes "sub8"
            (Nmsimd.to_bytes (Nmsimd.Int8x16.sub va vb))
            (String.init 16 (fun i ->
                 Char.chr ((Char.code a.[i] - Char.code b.[i] + 256) land 0xFF)));
          let eq = Nmsimd.Int8x16.cmp_eq va vb in
          let lanes = Nmsimd.Int8x16.to_bytes eq in
          String.iteri
            (fun i c ->
              Alcotest.(check char) (Printf.sprintf "cmp_eq byte %d" i) c
                (if Char.equal a.[i] b.[i] then '\xFF' else '\000'))
            lanes;
          Alcotest.(check (list bool)) "ref add8"
            (Nmsimd.to_bits (Nmsimd.Int8x16.add va vb))
            (Nmsimd_ref.v_add8 (Nmsimd.to_bits va) (Nmsimd.to_bits vb)))
        all_vectors)
    all_vectors;
  (* lane extraction / insertion at the boundaries *)
  let v = Nmsimd.of_bytes "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10" in
  Alcotest.(check char) "extract 0" (Nmsimd.Int8x16.extract_lane v 0) '\x01';
  Alcotest.(check char) "extract 15" (Nmsimd.Int8x16.extract_lane v 15) '\x10';
  Alcotest.(check char) "replace then extract"
    (Nmsimd.Int8x16.extract_lane (Nmsimd.Int8x16.replace_lane v 15 'Z') 15) 'Z'

(* ---------------------------------------------------------------- *)
(* 6. Byte shuffles                                                 *)
(* ---------------------------------------------------------------- *)

let test_shuffle () =
  let perms =
    [ Array.init 16 Fun.id;
      Array.init 16 (fun i -> 15 - i);
      Array.init 16 (fun i -> (i + 1) mod 16);
      Array.init 16 (fun i -> (i * 7) mod 16);
      [| 0; 4; 8; 12; 1; 5; 9; 13; 2; 6; 10; 14; 3; 7; 11; 15 |] ]
  in
  List.iter
    (fun s ->
      let v = Nmsimd.of_bytes s in
      List.iter
        (fun perm ->
          check_bytes "shuffle"
            (Nmsimd.to_bytes (Nmsimd.Int8x16.shuffle perm v))
            (shuffle_direct perm s))
        perms;
      let p1 = List.nth perms 2 and p2 = List.nth perms 3 in
      let composed = Array.init 16 (fun i -> p1.(p2.(i))) in
      check_bytes "shuffle composition"
        (Nmsimd.to_bytes
           (Nmsimd.Int8x16.shuffle p2 (Nmsimd.Int8x16.shuffle p1 v)))
        (Nmsimd.to_bytes (Nmsimd.Int8x16.shuffle composed v));
      (* the extracted model's shuffle, bit for bit *)
      Alcotest.(check (list bool)) "ref shuffle"
        (Nmsimd.to_bits (Nmsimd.Int8x16.shuffle (List.nth perms 3) v))
        (Nmsimd_ref.v_shuffle8 (Array.to_list (List.nth perms 3)) (Nmsimd.to_bits v)))
    all_vectors

(* ---------------------------------------------------------------- *)
(* 7. AES bitslice layout round trip (docs/AEAD.md §6)              *)
(* ---------------------------------------------------------------- *)

(* Bit [p] of byte [4c+r] of block [b] is bit [16c+b] of plane word (r,p);
   the 32 plane words are 4 rows x 8 planes of 64 bits. *)
let pack_batch (blocks : string array) : bool array array =
  Array.init 32 (fun q ->
      let r = q / 8 and p = q mod 8 in
      Array.init 64 (fun k ->
          let c = k / 16 and b = k mod 16 in
          let byte = Char.code blocks.(b).[(4 * c) + r] in
          byte land (1 lsl p) <> 0))

let unpack_batch (planes : bool array array) : string array =
  Array.init 16 (fun b ->
      String.init 16 (fun j ->
          let r = j mod 4 and c = j / 4 in
          let byte = ref 0 in
          for p = 0 to 7 do
            if planes.((8 * r) + p).((16 * c) + b) then
              byte := !byte lor (1 lsl p)
          done;
          Char.chr !byte))

let test_layout () =
  let blocks =
    Array.init 16 (fun b ->
        String.init 16 (fun j -> Char.chr ((b * 16 + j) land 0xFF)))
  in
  let planes = pack_batch blocks in
  Alcotest.(check int) "32 plane words" (Array.length planes) 32;
  Array.iter (fun pl -> Alcotest.(check int) "64-bit planes" (Array.length pl) 64) planes;
  let back = unpack_batch planes in
  Array.iteri (fun b s -> check_bytes (Printf.sprintf "block %d" b) s blocks.(b)) back;
  (* the same batch, carried as 16 Int64x2 values through the library *)
  let mk_word q =
    let w = ref 0L in
    for k = 0 to 63 do
      if planes.(q).(k) then w := Int64.logor !w (Int64.shift_left 1L k)
    done;
    !w
  in
  Array.iteri
    (fun q _ ->
      let v =
        Nmsimd.Int64x2.of_uint64_pair (mk_word (2 * q)) (mk_word ((2 * q) + 1))
      in
      Alcotest.(check int64) (Printf.sprintf "plane %d lo" (2 * q))
        (Nmsimd.Int64x2.extract_lane v 0) (mk_word (2 * q));
      Alcotest.(check int64) (Printf.sprintf "plane %d hi" (2 * q))
        (Nmsimd.Int64x2.extract_lane v 1) (mk_word ((2 * q) + 1)))
    (Array.make 16 ())

(* ---------------------------------------------------------------- *)
(* 8. GHASH lane pair over Int64x2 (lib/nmcore/aes_gcm.ml)          *)
(* ---------------------------------------------------------------- *)

(* Nmcore.Aes_gcm.gmul_nmsimd must be the same multiplication as the direct one; the
   test lives here because it is a property of the SIMD expression of the lane
   pair, not of the AEAD construction. *)
let gmul_direct (xh, xl) (yh, yl) =
  let r_hi = 0xE100000000000000L in
  let zh = ref 0L and zl = ref 0L in
  let vh = ref yh and vl = ref yl in
  for k = 0 to 127 do
    let bit =
      if k < 64 then Int64.shift_right_logical xh (63 - k)
      else Int64.shift_right_logical xl (127 - k)
    in
    let m = Int64.neg (Int64.logand bit 1L) in
    zh := Int64.logxor !zh (Int64.logand !vh m);
    zl := Int64.logxor !zl (Int64.logand !vl m);
    let lsb = Int64.neg (Int64.logand !vl 1L) in
    let nh = Int64.shift_right_logical !vh 1 in
    let nl =
      Int64.logor (Int64.shift_right_logical !vl 1) (Int64.shift_left !vh 63)
    in
    vh := Int64.logxor nh (Int64.logand r_hi lsb);
    vl := nl
  done;
  (!zh, !zl)

let test_ghash_lane_pair () =
  let pair s = (int64_of_bytes s 0, int64_of_bytes s 8) in
  let h = pair "\x66\xe9\x4b\xd4\xef\x8a\x2c\x3b\x88\x4c\xfa\x59\xca\x34\x2b\x2e" in
  let xs =
    List.map pair
      (edge
      @ [ "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01";
          "\xf0\x00\x00\x00\x00\x00\x00\x00\x0f\xff\xff\xff\xff\xff\xff\xff" ])
  in
  List.iter
    (fun x ->
      let lo, hi = Nmcore.Aes_gcm.gmul_nmsimd h x in
      let dlo, dhi = gmul_direct h x in
      Alcotest.(check int64) "gmul_nmsimd lo" lo dlo;
      Alcotest.(check int64) "gmul_nmsimd hi" hi dhi)
    xs


(* ---------------------------------------------------------------- *)
(* 9. AES batch over Int64x2 (lib/nmcore/aes_bs.ml)                 *)
(* ---------------------------------------------------------------- *)

(* The backend-agnostic AES kernel must produce exactly the bytes of the
   direct Int64 bitslice.  Every batch length is exercised (full batches,
   a padded tail, and the single-block path). *)
let check_aes_batch blocks key =
  let c = Nmcore.Aes_bs.init ~key in
  let src = String.init (blocks * 16) (fun i ->
      Char.chr (((i * 13) + (blocks * 7) + 5) land 0xFF))
  in
  let direct = Bytes.create (blocks * 16) in
  let simd = Bytes.create (blocks * 16) in
  Nmcore.Aes_bs.encrypt_blocks c ~blocks ~src ~src_off:0
    ~dst:direct ~dst_off:0;
  Nmcore.Aes_bs.encrypt_blocks_simd c ~blocks ~src ~src_off:0
    ~dst:simd ~dst_off:0;
  Alcotest.(check string) "aes simd == direct" (Bytes.to_string direct)
    (Bytes.to_string simd)

let test_aes_batch () =
  let keys =
    [ String.init 32 (fun i -> Char.chr (i * 7 + 3));
      String.init 32 (fun i -> Char.chr ((i * 29 + 11) land 0xFF));
      String.init 32 (fun _ -> '\x00');
      String.init 32 (fun _ -> '\xFF') ]
  in
  List.iter
    (fun key ->
      List.iter
        (fun n -> check_aes_batch n key)
        [ 1; 3; 16; 17; 32; 33 ])
    keys

(* ---------------------------------------------------------------- *)
(* 11. Table GHASH over Int64x2 (lib/nmcore/aes_gcm.ml, Table_simd)  *)
(* ---------------------------------------------------------------- *)

(* The 128-bit table entries expressed as one Nmsimd.Int64x2 value each.  Both
   table shapes (the 16-entry nibble tables and the 256-entry byte tables) must
   reproduce the direct path byte for byte: the mask-select build, the
   multiply-by-x chain and the accumulation are all new code here; only the
   block schedule and the nibble/byte index arithmetic are shared.  Message
   lengths cover the empty input, sub-block AAD, a partial tail block and
   several whole blocks. *)
let test_table_simd () =
  let h = "\x66\xe9\x4b\xd4\xef\x8a\x2c\x3b\x88\x4c\xfa\x59\xca\x34\x2b\x2e" in
  let mk n f = String.init n (fun i -> Char.chr (f i land 0xFF)) in
  let cases =
    [ ("", "");
      ("", "\x00");
      (mk 13 (fun i -> (i * 11) + 1), mk 16 (fun i -> (i * 7) + 2));
      (mk 16 (fun i -> i * 5), mk 33 (fun i -> (i * 3) + 9));
      (mk 64 Fun.id, mk 200 (fun i -> (i * 37) + 11)) ]
  in
  List.iter
    (fun (aad, ct) ->
      let direct =
        Nmcore.Aes_gcm.ghash_bytes ~ghash:Nmcore.Aes_gcm.Table ~h ~aad ~ct ()
      in
      List.iter
        (fun byte_tables ->
          Alcotest.(check string)
            (Printf.sprintf "table simd (%d+%d B, byte_tables=%b)"
               (String.length aad) (String.length ct) byte_tables)
            (Nmcore.Aes_gcm.ghash_table_simd ~h ~aad ~ct ~byte_tables)
            direct)
        [ false; true ])
    cases

(* ---------------------------------------------------------------- *)
(* 13. Bulk entry points (wasm v128 backend only)                   *)
(* ---------------------------------------------------------------- *)

(* The two bulk exports take whole buffers, so they cannot be compared
   operation by operation; the oracle is the code that does not touch the wasm
   module: the direct OCaml bitslice for CTR (counter blocks + encrypt_blocks +
   XOR) and the independent Table GHASH for GHASH.  The group is a no-op when
   the v128 backend is not compiled in, so a native run is unchanged. *)
let test_bulk () =
  if not Nmsimd.bulk_available then ()
  else begin
    let key = String.init 32 (fun i -> Char.chr (((i * 37) + 11) land 0xFF)) in
    let nonce = String.init 12 (fun i -> Char.chr (((i * 7) + 3) land 0xFF)) in
    let src n = String.init n (fun i -> Char.chr (((i * 13) + 5) land 0xFF)) in
    let ctr_ref n =
      let data = src n in
      let out = Bytes.create n in
      let pad = Bytes.make 256 '\000' in
      for b = 0 to 15 do
        Bytes.blit_string nonce 0 pad (16 * b) 12
      done;
      let c = Nmcore.Aes_bs.init ~key in
      let ctr = ref 1l in
      let i = ref 0 in
      while !i < n do
        for b = 0 to 15 do
          ctr := Int32.add !ctr 1l;
          Bytes.set_int32_be pad ((16 * b) + 12) !ctr
        done;
        let ks = Bytes.create 256 in
        Nmcore.Aes_bs.encrypt_blocks c ~blocks:16
          ~src:(Bytes.unsafe_to_string pad) ~src_off:0 ~dst:ks ~dst_off:0;
        let take = min 256 (n - !i) in
        for k = 0 to take - 1 do
          Bytes.set out (!i + k)
            (Char.chr (Char.code data.[!i + k] lxor Char.code (Bytes.get ks k)))
        done;
        i := !i + take
      done;
      Bytes.to_string out
    in
    let ctr_bulk n =
      let data = src n in
      let full = n / 16 in
      let rem = n - (full * 16) in
      let out = Bytes.create n in
      let next =
        if full > 0 then
          Nmsimd.ctr_xor ~key ~nonce ~src:data ~dst:out ~first:2l ~nblocks:full
        else 2l
      in
      if rem > 0 then begin
        let tail = Bytes.create 16 in
        ignore
          (Nmsimd.ctr_xor ~key ~nonce ~src:(String.make 16 '\000') ~dst:tail
             ~first:next ~nblocks:1);
        for k = 0 to rem - 1 do
          let p = (full * 16) + k in
          Bytes.set out p
            (Char.chr (Char.code data.[p] lxor Char.code (Bytes.get tail k)))
        done
      end;
      Bytes.to_string out
    in
    List.iter
      (fun n -> check_bytes (Printf.sprintf "bulk ctr %d B" n) (ctr_bulk n) (ctr_ref n))
      [ 1; 16; 17; 60; 256; 1000; 4113 ];
    let h = "\x66\xe9\x4b\xd4\xef\x8a\x2c\x3b\x88\x4c\xfa\x59\xca\x34\x2b\x2e" in
    let mk n f = String.init n (fun i -> Char.chr (f i land 0xFF)) in
    List.iter
      (fun (aad, ct) ->
        let out = Bytes.create 16 in
        Nmsimd.ghash ~h ~aad ~ct ~out;
        check_bytes
          (Printf.sprintf "bulk ghash %d+%d B" (String.length aad)
             (String.length ct))
          (Bytes.to_string out)
          (Nmcore.Aes_gcm.ghash_bytes ~ghash:Nmcore.Aes_gcm.Table ~h ~aad ~ct ()))
      [ ("", ""); ("", mk 1 Fun.id); (mk 13 Fun.id, mk 16 (fun i -> i + 1));
        (mk 64 (fun i -> i * 3), mk 200 (fun i -> (i * 37) + 11)) ]
  end

(* alcotest's runner creates its log directory with Unix.mkdir/Unix.symlink, and
   WASI preview1 does not provide those, so on the v128 backend (the wasm build)
   the very same test functions are driven directly: identical comparisons,
   identical labels, just no log files. *)
let cases =
  [ ("boolean", test_boolean); ("bytes", test_bytes);
    ("lanes64", test_lanes64); ("shifts", test_whole_shifts);
    ("lanes32", test_lanes32); ("lanes8", test_lanes8);
    ("shuffle", test_shuffle); ("layout", test_layout);
    ("ghash", test_ghash_lane_pair); ("aes", test_aes_batch);
    ("table", test_table_simd); ("bulk", test_bulk) ]

let run_plain () =
  let failed = ref 0 in
  List.iter
    (fun (n, f) ->
      try
        f ();
        Printf.printf "PASS %s\n%!" n
      with e ->
        incr failed;
        Printf.printf "FAIL %s: %s\n%!" n (Printexc.to_string e))
    cases;
  Printf.printf "%s\n%!" (if !failed = 0 then "SELFTEST-OK" else "SELFTEST-FAILED");
  if !failed <> 0 then exit 1

let () =
  if Nmsimd.backend_name = "v128" then run_plain ()
  else
    Alcotest.run name
      [ ("boolean", [ Alcotest.test_case "all vectors" `Quick test_boolean ]);
        ("bytes", [ Alcotest.test_case "boundary" `Quick test_bytes ]);
        ("lanes64", [ Alcotest.test_case "lanes" `Quick test_lanes64 ]);
        ("shifts", [ Alcotest.test_case "whole vector" `Quick test_whole_shifts ]);
        ("lanes32", [ Alcotest.test_case "lanes" `Quick test_lanes32 ]);
        ("lanes8", [ Alcotest.test_case "lanes" `Quick test_lanes8 ]);
        ("shuffle", [ Alcotest.test_case "permutations" `Quick test_shuffle ]);
        ("layout", [ Alcotest.test_case "bitslice round trip" `Quick test_layout ]);
        ("ghash", [ Alcotest.test_case "lane pair" `Quick test_ghash_lane_pair ]);
        ("aes", [ Alcotest.test_case "batch == direct" `Quick test_aes_batch ]);
        ("table", [ Alcotest.test_case "table simd == direct" `Quick test_table_simd ]);
        ("bulk", [ Alcotest.test_case "wasm bulk" `Quick test_bulk ]);
        ("backend", [ Alcotest.test_case "name" `Quick (fun () ->
            Alcotest.(check bool) "backend name is scalar, fast or v128" true
              (Nmsimd.backend_name = "scalar" || Nmsimd.backend_name = "fast"
               || Nmsimd.backend_name = "v128")) ]) ]