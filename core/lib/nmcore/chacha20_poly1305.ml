(* RFC 8439 ChaCha20-Poly1305 AEAD (docs/CRYPTO-CORE.md §3.1, suite 0x0002).

   Pure OCaml, no tables, no secret-dependent branches:
   - ChaCha20 uses 16 x int32 state words (native i32 in wasm_of_ocaml).
   - Poly1305 uses 5 x 26-bit limbs in int64 (native i64 in wasm_of_ocaml;
     max intermediate product sum is < 2^57, well below Int64.max_int = 2^63-1).
   - Tag comparison uses Bytes_util.equal_ct. *)

let key_size = 32
let nonce_size = 12
let tag_size = 16

(* ------------------------------------------------------------------ *)
(* Little-endian helpers                                               *)
(* ------------------------------------------------------------------ *)

let[@inline] get_le32 (s : string) (off : int) : int32 =
  let b0 = Char.code (String.unsafe_get s off) in
  let b1 = Char.code (String.unsafe_get s (off + 1)) in
  let b2 = Char.code (String.unsafe_get s (off + 2)) in
  let b3 = Char.code (String.unsafe_get s (off + 3)) in
  Int32.logor
    (Int32.of_int (b0 lor (b1 lsl 8) lor (b2 lsl 16)))
    (Int32.shift_left (Int32.of_int b3) 24)

let[@inline] get_le32_u64 (s : string) (off : int) : int64 =
  let b0 = Char.code (String.unsafe_get s off) in
  let b1 = Char.code (String.unsafe_get s (off + 1)) in
  let b2 = Char.code (String.unsafe_get s (off + 2)) in
  let b3 = Char.code (String.unsafe_get s (off + 3)) in
  Int64.logor
    (Int64.of_int (b0 lor (b1 lsl 8) lor (b2 lsl 16)))
    (Int64.shift_left (Int64.of_int b3) 24)

let[@inline] put_le32 (b : bytes) (off : int) (v : int32) : unit =
  Bytes.unsafe_set b off (Char.chr (Int32.to_int (Int32.logand v 0xffl)));
  Bytes.unsafe_set b (off + 1)
    (Char.chr (Int32.to_int (Int32.logand (Int32.shift_right_logical v 8) 0xffl)));
  Bytes.unsafe_set b (off + 2)
    (Char.chr (Int32.to_int (Int32.logand (Int32.shift_right_logical v 16) 0xffl)));
  Bytes.unsafe_set b (off + 3)
    (Char.chr (Int32.to_int (Int32.logand (Int32.shift_right_logical v 24) 0xffl)))

let[@inline] put_le64 (b : bytes) (off : int) (v : int64) : unit =
  for i = 0 to 7 do
    Bytes.unsafe_set b (off + i)
      (Char.chr (Int64.to_int (Int64.logand (Int64.shift_right_logical v (i * 8)) 0xffL)))
  done

let[@inline] rotl32 (x : int32) (n : int) : int32 =
  Int32.logor (Int32.shift_left x n) (Int32.shift_right_logical x (32 - n))

(* ------------------------------------------------------------------ *)
(* ChaCha20 (RFC 8439 §2.3–§2.4)                                       *)
(* ------------------------------------------------------------------ *)

let[@inline] qr (st : int32 array) (a : int) (b : int) (c : int) (d : int) : unit =
  let sa = ref st.(a) in
  let sb = ref st.(b) in
  let sc = ref st.(c) in
  let sd = ref st.(d) in
  sa := Int32.add !sa !sb;
  sd := rotl32 (Int32.logxor !sd !sa) 16;
  sc := Int32.add !sc !sd;
  sb := rotl32 (Int32.logxor !sb !sc) 12;
  sa := Int32.add !sa !sb;
  sd := rotl32 (Int32.logxor !sd !sa) 8;
  sc := Int32.add !sc !sd;
  sb := rotl32 (Int32.logxor !sb !sc) 7;
  st.(a) <- !sa;
  st.(b) <- !sb;
  st.(c) <- !sc;
  st.(d) <- !sd

let chacha20_block_into (init : int32 array) (work : int32 array) (out : bytes) : unit =
  Array.blit init 0 work 0 16;
  for _ = 1 to 10 do
    qr work 0 4 8 12;
    qr work 1 5 9 13;
    qr work 2 6 10 14;
    qr work 3 7 11 15;
    qr work 0 5 10 15;
    qr work 1 6 11 12;
    qr work 2 7 8 13;
    qr work 3 4 9 14
  done;
  for i = 0 to 15 do
    put_le32 out (i * 4) (Int32.add work.(i) init.(i))
  done

let make_state ~key ~counter ~nonce : int32 array =
  if String.length key <> key_size then
    invalid_arg "Chacha20_poly1305: key must be 32 bytes";
  if String.length nonce <> nonce_size then
    invalid_arg "Chacha20_poly1305: nonce must be 12 bytes";
  [|
    0x61707865l;
    0x3320646el;
    0x79622d32l;
    0x6b206574l;
    get_le32 key 0;
    get_le32 key 4;
    get_le32 key 8;
    get_le32 key 12;
    get_le32 key 16;
    get_le32 key 20;
    get_le32 key 24;
    get_le32 key 28;
    counter;
    get_le32 nonce 0;
    get_le32 nonce 4;
    get_le32 nonce 8;
  |]

let chacha20_block ~key ~counter ~nonce : string =
  let init = make_state ~key ~counter ~nonce in
  let work = Array.make 16 0l in
  let out = Bytes.create 64 in
  chacha20_block_into init work out;
  Bytes.unsafe_to_string out

let chacha20_xor_scalar ~key ~counter ~nonce (data : string) : string =
  let init = make_state ~key ~counter ~nonce in
  let work = Array.make 16 0l in
  let block = Bytes.create 64 in
  let len = String.length data in
  let out = Bytes.create len in
  let off = ref 0 in
  while !off < len do
    chacha20_block_into init work block;
    init.(12) <- Int32.add init.(12) 1l;
    let take = min 64 (len - !off) in
    for i = 0 to take - 1 do
      let b = Char.code (String.unsafe_get data (!off + i)) in
      let k = Char.code (Bytes.unsafe_get block i) in
      Bytes.unsafe_set out (!off + i) (Char.chr (b lxor k))
    done;
    off := !off + take
  done;
  Bytes.fill block 0 64 '\000';
  Bytes.unsafe_to_string out

let chacha20_xor ~key ~counter ~nonce (data : string) : string =
  if String.length key <> key_size then
    invalid_arg "Chacha20_poly1305: key must be 32 bytes";
  if String.length nonce <> nonce_size then
    invalid_arg "Chacha20_poly1305: nonce must be 12 bytes";
  let len = String.length data in
  if len = 0 then ""
  else if Nmsimd.bulk_available then (
    let dst = Bytes.create len in
    Nmsimd.chacha20_xor ~key ~nonce ~counter ~src:data ~dst ~len;
    Bytes.unsafe_to_string dst)
  else chacha20_xor_scalar ~key ~counter ~nonce data

(* ------------------------------------------------------------------ *)
(* Poly1305 (RFC 8439 §2.5)                                            *)
(* ------------------------------------------------------------------ *)

type poly_state = {
  r0 : int64;
  r1 : int64;
  r2 : int64;
  r3 : int64;
  r4 : int64;
  s1 : int64;
  s2 : int64;
  s3 : int64;
  s4 : int64;
  pad0 : int64;
  pad1 : int64;
  pad2 : int64;
  pad3 : int64;
  mutable h0 : int64;
  mutable h1 : int64;
  mutable h2 : int64;
  mutable h3 : int64;
  mutable h4 : int64;
}

let poly_init (key : string) : poly_state =
  if String.length key <> 32 then
    invalid_arg "Chacha20_poly1305.poly1305: key must be 32 bytes";
  let t0 = get_le32_u64 key 0 in
  let t1 = get_le32_u64 key 3 in
  let t2 = get_le32_u64 key 6 in
  let t3 = get_le32_u64 key 9 in
  let t4 = get_le32_u64 key 12 in
  let r0 = Int64.logand t0 0x3ffffffL in
  let r1 = Int64.logand (Int64.shift_right_logical t1 2) 0x3ffff03L in
  let r2 = Int64.logand (Int64.shift_right_logical t2 4) 0x3ffc0ffL in
  let r3 = Int64.logand (Int64.shift_right_logical t3 6) 0x3f03fffL in
  let r4 = Int64.logand (Int64.shift_right_logical t4 8) 0x00fffffL in
  let ( * ) = Int64.mul in
  {
    r0;
    r1;
    r2;
    r3;
    r4;
    s1 = r1 * 5L;
    s2 = r2 * 5L;
    s3 = r3 * 5L;
    s4 = r4 * 5L;
    pad0 = get_le32_u64 key 16;
    pad1 = get_le32_u64 key 20;
    pad2 = get_le32_u64 key 24;
    pad3 = get_le32_u64 key 28;
    h0 = 0L;
    h1 = 0L;
    h2 = 0L;
    h3 = 0L;
    h4 = 0L;
  }

let poly_block (st : poly_state) (blk : string) (off : int) (hibit : int64) : unit =
  let t0 = get_le32_u64 blk off in
  let t1 = get_le32_u64 blk (off + 3) in
  let t2 = get_le32_u64 blk (off + 6) in
  let t3 = get_le32_u64 blk (off + 9) in
  let t4 = get_le32_u64 blk (off + 12) in
  let ( + ) = Int64.add in
  let ( * ) = Int64.mul in
  let h0 = st.h0 + Int64.logand t0 0x3ffffffL in
  let h1 = st.h1 + Int64.logand (Int64.shift_right_logical t1 2) 0x3ffffffL in
  let h2 = st.h2 + Int64.logand (Int64.shift_right_logical t2 4) 0x3ffffffL in
  let h3 = st.h3 + Int64.logand (Int64.shift_right_logical t3 6) 0x3ffffffL in
  let h4 = st.h4 + Int64.logor (Int64.shift_right_logical t4 8) hibit in
  let d0 = (h0 * st.r0) + (h1 * st.s4) + (h2 * st.s3) + (h3 * st.s2) + (h4 * st.s1) in
  let d1 = (h0 * st.r1) + (h1 * st.r0) + (h2 * st.s4) + (h3 * st.s3) + (h4 * st.s2) in
  let d2 = (h0 * st.r2) + (h1 * st.r1) + (h2 * st.r0) + (h3 * st.s4) + (h4 * st.s3) in
  let d3 = (h0 * st.r3) + (h1 * st.r2) + (h2 * st.r1) + (h3 * st.r0) + (h4 * st.s4) in
  let d4 = (h0 * st.r4) + (h1 * st.r3) + (h2 * st.r2) + (h3 * st.r1) + (h4 * st.r0) in
  let c = Int64.shift_right_logical d0 26 in
  let h0 = Int64.logand d0 0x3ffffffL in
  let d1 = d1 + c in
  let c = Int64.shift_right_logical d1 26 in
  let h1 = Int64.logand d1 0x3ffffffL in
  let d2 = d2 + c in
  let c = Int64.shift_right_logical d2 26 in
  let h2 = Int64.logand d2 0x3ffffffL in
  let d3 = d3 + c in
  let c = Int64.shift_right_logical d3 26 in
  let h3 = Int64.logand d3 0x3ffffffL in
  let d4 = d4 + c in
  let c = Int64.shift_right_logical d4 26 in
  let h4 = Int64.logand d4 0x3ffffffL in
  let h0 = h0 + (c * 5L) in
  let c = Int64.shift_right_logical h0 26 in
  let h0 = Int64.logand h0 0x3ffffffL in
  let h1 = h1 + c in
  st.h0 <- h0;
  st.h1 <- h1;
  st.h2 <- h2;
  st.h3 <- h3;
  st.h4 <- h4

let poly_update (st : poly_state) (data : string) : unit =
  let len = String.length data in
  let full = len - (len mod 16) in
  let off = ref 0 in
  while !off < full do
    poly_block st data !off (Int64.shift_left 1L 24);
    off := !off + 16
  done;
  let rem = len - full in
  if rem > 0 then (
    let tail = Bytes.make 16 '\000' in
    Bytes.blit_string data full tail 0 rem;
    Bytes.unsafe_set tail rem '\001';
    poly_block st (Bytes.unsafe_to_string tail) 0 0L)

let poly_update_padded16 (st : poly_state) (data : string) : unit =
  let len = String.length data in
  let full = len - (len mod 16) in
  let off = ref 0 in
  while !off < full do
    poly_block st data !off (Int64.shift_left 1L 24);
    off := !off + 16
  done;
  let rem = len - full in
  if rem > 0 then (
    let tail = Bytes.make 16 '\000' in
    Bytes.blit_string data full tail 0 rem;
    poly_block st (Bytes.unsafe_to_string tail) 0 (Int64.shift_left 1L 24))

let poly_finish (st : poly_state) : string =
  let ( + ) = Int64.add in
  let ( * ) = Int64.mul in
  let h0 = st.h0 in
  let h1 = st.h1 in
  let h2 = st.h2 in
  let h3 = st.h3 in
  let h4 = st.h4 in
  let c = Int64.shift_right_logical h1 26 in
  let h1 = Int64.logand h1 0x3ffffffL in
  let h2 = h2 + c in
  let c = Int64.shift_right_logical h2 26 in
  let h2 = Int64.logand h2 0x3ffffffL in
  let h3 = h3 + c in
  let c = Int64.shift_right_logical h3 26 in
  let h3 = Int64.logand h3 0x3ffffffL in
  let h4 = h4 + c in
  let c = Int64.shift_right_logical h4 26 in
  let h4 = Int64.logand h4 0x3ffffffL in
  let h0 = h0 + (c * 5L) in
  let c = Int64.shift_right_logical h0 26 in
  let h0 = Int64.logand h0 0x3ffffffL in
  let h1 = h1 + c in
  (* Compute h + 5 - 2^130 *)
  let g0 = h0 + 5L in
  let c = Int64.shift_right_logical g0 26 in
  let g0 = Int64.logand g0 0x3ffffffL in
  let g1 = h1 + c in
  let c = Int64.shift_right_logical g1 26 in
  let g1 = Int64.logand g1 0x3ffffffL in
  let g2 = h2 + c in
  let c = Int64.shift_right_logical g2 26 in
  let g2 = Int64.logand g2 0x3ffffffL in
  let g3 = h3 + c in
  let c = Int64.shift_right_logical g3 26 in
  let g3 = Int64.logand g3 0x3ffffffL in
  let g4 = Int64.sub (h4 + c) (Int64.shift_left 1L 26) in
  (* mask = all 1s if h < p (g4 < 0), 0 if h >= p (g4 >= 0) *)
  let mask = Int64.shift_right g4 63 in
  let nmask = Int64.lognot mask in
  let h0 = Int64.logor (Int64.logand h0 mask) (Int64.logand g0 nmask) in
  let h1 = Int64.logor (Int64.logand h1 mask) (Int64.logand g1 nmask) in
  let h2 = Int64.logor (Int64.logand h2 mask) (Int64.logand g2 nmask) in
  let h3 = Int64.logor (Int64.logand h3 mask) (Int64.logand g3 nmask) in
  let h4 = Int64.logor (Int64.logand h4 mask) (Int64.logand g4 nmask) in
  (* Pack 5 x 26-bit limbs into 4 x 32-bit words, then add s (pad0..pad3) *)
  let w0 =
    Int64.logand
      (Int64.logor h0 (Int64.shift_left h1 26))
      0xffffffffL
  in
  let w1 =
    Int64.logand
      (Int64.logor (Int64.shift_right_logical h1 6) (Int64.shift_left h2 20))
      0xffffffffL
  in
  let w2 =
    Int64.logand
      (Int64.logor (Int64.shift_right_logical h2 12) (Int64.shift_left h3 14))
      0xffffffffL
  in
  let w3 =
    Int64.logand
      (Int64.logor (Int64.shift_right_logical h3 18) (Int64.shift_left h4 8))
      0xffffffffL
  in
  let f0 = w0 + st.pad0 in
  let f1 = w1 + st.pad1 + Int64.shift_right_logical f0 32 in
  let f2 = w2 + st.pad2 + Int64.shift_right_logical f1 32 in
  let f3 = w3 + st.pad3 + Int64.shift_right_logical f2 32 in
  let out = Bytes.create 16 in
  put_le32 out 0 (Int64.to_int32 f0);
  put_le32 out 4 (Int64.to_int32 f1);
  put_le32 out 8 (Int64.to_int32 f2);
  put_le32 out 12 (Int64.to_int32 f3);
  Bytes.unsafe_to_string out

let poly1305 ~key msg : string =
  let st = poly_init key in
  poly_update st msg;
  poly_finish st

(* ------------------------------------------------------------------ *)
(* AEAD_CHACHA20_POLY1305 (RFC 8439 §2.8)                              *)
(* ------------------------------------------------------------------ *)

let aead_tag ~otk ~aad ~ct : string =
  let st = poly_init otk in
  poly_update_padded16 st aad;
  poly_update_padded16 st ct;
  let lens = Bytes.create 16 in
  put_le64 lens 0 (Int64.of_int (String.length aad));
  put_le64 lens 8 (Int64.of_int (String.length ct));
  poly_block st (Bytes.unsafe_to_string lens) 0 (Int64.shift_left 1L 24);
  poly_finish st

let seal ~key ~nonce ~aad pt : string =
  let otk = String.sub (chacha20_block ~key ~counter:0l ~nonce) 0 32 in
  let ct = chacha20_xor ~key ~counter:1l ~nonce pt in
  let tag = aead_tag ~otk ~aad ~ct in
  ct ^ tag

let open_ ~key ~nonce ~aad ct_and_tag : (string, [> `Auth ]) result =
  if String.length key <> key_size then
    invalid_arg "Chacha20_poly1305.open_: key must be 32 bytes";
  if String.length nonce <> nonce_size then
    invalid_arg "Chacha20_poly1305.open_: nonce must be 12 bytes";
  let n = String.length ct_and_tag in
  if n < tag_size then Error `Auth
  else
    let ct_len = n - tag_size in
    let ct = String.sub ct_and_tag 0 ct_len in
    let tag = String.sub ct_and_tag ct_len tag_size in
    let otk = String.sub (chacha20_block ~key ~counter:0l ~nonce) 0 32 in
    let expected = aead_tag ~otk ~aad ~ct in
    if Bytes_util.equal_ct tag expected then
      Ok (chacha20_xor ~key ~counter:1l ~nonce ct)
    else Error `Auth
