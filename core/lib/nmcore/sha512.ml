(* SHA-512 (FIPS 180-4, §6.4) — pure OCaml, Int64 arithmetic.

   Same incremental shape as `Sha256`: 128-byte blocks, 80 rounds, a 128-bit
   big-endian length field written as two 64-bit words (a byte string cannot
   reach 2^64 bits, but the encoding is still the standard one). *)

let block_size = 128
let digest_size = 64

(* First 64 bits of the fractional parts of the cube roots of the first 80
   primes (FIPS 180-4 §4.2.3). *)
let k =
  [|
    0x428a2f98d728ae22L; 0x7137449123ef65cdL; 0xb5c0fbcfec4d3b2fL; 0xe9b5dba58189dbbcL;
    0x3956c25bf348b538L; 0x59f111f1b605d019L; 0x923f82a4af194f9bL; 0xab1c5ed5da6d8118L;
    0xd807aa98a3030242L; 0x12835b0145706fbeL; 0x243185be4ee4b28cL; 0x550c7dc3d5ffb4e2L;
    0x72be5d74f27b896fL; 0x80deb1fe3b1696b1L; 0x9bdc06a725c71235L; 0xc19bf174cf692694L;
    0xe49b69c19ef14ad2L; 0xefbe4786384f25e3L; 0x0fc19dc68b8cd5b5L; 0x240ca1cc77ac9c65L;
    0x2de92c6f592b0275L; 0x4a7484aa6ea6e483L; 0x5cb0a9dcbd41fbd4L; 0x76f988da831153b5L;
    0x983e5152ee66dfabL; 0xa831c66d2db43210L; 0xb00327c898fb213fL; 0xbf597fc7beef0ee4L;
    0xc6e00bf33da88fc2L; 0xd5a79147930aa725L; 0x06ca6351e003826fL; 0x142929670a0e6e70L;
    0x27b70a8546d22ffcL; 0x2e1b21385c26c926L; 0x4d2c6dfc5ac42aedL; 0x53380d139d95b3dfL;
    0x650a73548baf63deL; 0x766a0abb3c77b2a8L; 0x81c2c92e47edaee6L; 0x92722c851482353bL;
    0xa2bfe8a14cf10364L; 0xa81a664bbc423001L; 0xc24b8b70d0f89791L; 0xc76c51a30654be30L;
    0xd192e819d6ef5218L; 0xd69906245565a910L; 0xf40e35855771202aL; 0x106aa07032bbd1b8L;
    0x19a4c116b8d2d0c8L; 0x1e376c085141ab53L; 0x2748774cdf8eeb99L; 0x34b0bcb5e19b48a8L;
    0x391c0cb3c5c95a63L; 0x4ed8aa4ae3418acbL; 0x5b9cca4f7763e373L; 0x682e6ff3d6b2b8a3L;
    0x748f82ee5defb2fcL; 0x78a5636f43172f60L; 0x84c87814a1f0ab72L; 0x8cc702081a6439ecL;
    0x90befffa23631e28L; 0xa4506cebde82bde9L; 0xbef9a3f7b2c67915L; 0xc67178f2e372532bL;
    0xca273eceea26619cL; 0xd186b8c721c0c207L; 0xeada7dd6cde0eb1eL; 0xf57d4f7fee6ed178L;
    0x06f067aa72176fbaL; 0x0a637dc5a2c898a6L; 0x113f9804bef90daeL; 0x1b710b35131c471bL;
    0x28db77f523047d84L; 0x32caab7b40c72493L; 0x3c9ebe0a15c9bebcL; 0x431d67c49c100d4cL;
    0x4cc5d4becb3e42b6L; 0x597f299cfc657e2aL; 0x5fcb6fab3ad6faecL; 0x6c44198c4a475817L;
  |]

let init_h =
  [| 0x6a09e667f3bcc908L; 0xbb67ae8584caa73bL; 0x3c6ef372fe94f82bL;
     0xa54ff53a5f1d36f1L; 0x510e527fade682d1L; 0x9b05688c2b3e6c1fL;
     0x1f83d9abfb41bd6bL; 0x5be0cd19137e2179L |]

type ctx = {
  mutable h : int64 array;
  buf : Bytes.t;
  mutable buf_len : int;
  mutable total : int64;
}

let init () =
  { h = Array.copy init_h; buf = Bytes.create block_size; buf_len = 0; total = 0L }

let rotr64 x n =
  if n = 0 then x
  else
    Int64.logor (Int64.shift_right_logical x n) (Int64.shift_left x (64 - n))

let compress ctx (blk : Bytes.t) =
  let w = Array.make 80 0L in
  for i = 0 to 15 do
    let j = i * 8 in
    let byte k = Int64.of_int (Char.code (Bytes.unsafe_get blk (j + k))) in
    let acc = ref 0L in
    for k = 0 to 7 do
      acc := Int64.logor (Int64.shift_left !acc 8) (byte k)
    done;
    w.(i) <- !acc
  done;
  for i = 16 to 79 do
    let x = w.(i - 15) in
    let y = w.(i - 2) in
    let s0 =
      Int64.logxor (Int64.logxor (rotr64 x 1) (rotr64 x 8)) (Int64.shift_right_logical x 7)
    in
    let s1 =
      Int64.logxor (Int64.logxor (rotr64 y 19) (rotr64 y 61)) (Int64.shift_right_logical y 6)
    in
    w.(i) <- Int64.add (Int64.add w.(i - 16) s0) (Int64.add w.(i - 7) s1)
  done;
  let a = ref ctx.h.(0) and b = ref ctx.h.(1) and c = ref ctx.h.(2) and d = ref ctx.h.(3) in
  let e = ref ctx.h.(4) and f = ref ctx.h.(5) and g = ref ctx.h.(6) and h = ref ctx.h.(7) in
  for i = 0 to 79 do
    let big_s1 =
      Int64.logxor (Int64.logxor (rotr64 !e 14) (rotr64 !e 18)) (rotr64 !e 41)
    in
    let ch = Int64.logxor (Int64.logand !e !f) (Int64.logand (Int64.lognot !e) !g) in
    let t1 = Int64.add (Int64.add (Int64.add !h big_s1) (Int64.add ch k.(i))) w.(i) in
    let big_s0 =
      Int64.logxor (Int64.logxor (rotr64 !a 28) (rotr64 !a 34)) (rotr64 !a 39)
    in
    let maj =
      Int64.logxor (Int64.logxor (Int64.logand !a !b) (Int64.logand !a !c)) (Int64.logand !b !c)
    in
    let t2 = Int64.add big_s0 maj in
    h := !g;
    g := !f;
    f := !e;
    e := Int64.add !d t1;
    d := !c;
    c := !b;
    b := !a;
    a := Int64.add t1 t2
  done;
  ctx.h.(0) <- Int64.add ctx.h.(0) !a;
  ctx.h.(1) <- Int64.add ctx.h.(1) !b;
  ctx.h.(2) <- Int64.add ctx.h.(2) !c;
  ctx.h.(3) <- Int64.add ctx.h.(3) !d;
  ctx.h.(4) <- Int64.add ctx.h.(4) !e;
  ctx.h.(5) <- Int64.add ctx.h.(5) !f;
  ctx.h.(6) <- Int64.add ctx.h.(6) !g;
  ctx.h.(7) <- Int64.add ctx.h.(7) !h

let update ctx s =
  let len = String.length s in
  ctx.total <- Int64.add ctx.total (Int64.of_int len);
  let i = ref 0 in
  while !i < len do
    let space = block_size - ctx.buf_len in
    let take = if space < len - !i then space else len - !i in
    Bytes.blit_string s !i ctx.buf ctx.buf_len take;
    ctx.buf_len <- ctx.buf_len + take;
    i := !i + take;
    if ctx.buf_len = block_size then begin
      compress ctx ctx.buf;
      ctx.buf_len <- 0
    end
  done

let u64be v =
  String.init 8 (fun i ->
      Char.chr
        (Int64.to_int (Int64.logand (Int64.shift_right_logical v ((7 - i) * 8)) 0xFFL)))

let final ctx =
  let total = ctx.total in
  (* 0x80, then zeros until 112 mod 128, then the 128-bit big-endian bit
     count (RFC 6234 §4.2 / FIPS 180-4 §5.1.2). *)
  let rem = Int64.to_int (Int64.rem (Int64.add total 1L) 128L) in
  let zeros = (112 - rem + 128) mod 128 in
  let bits_hi = Int64.shift_right_logical total 61 in
  let bits_lo = Int64.shift_left total 3 in
  let pad = Buffer.create 144 in
  Buffer.add_char pad '\x80';
  Buffer.add_string pad (String.make zeros '\000');
  Buffer.add_string pad (u64be bits_hi);
  Buffer.add_string pad (u64be bits_lo);
  update ctx (Buffer.contents pad);
  let out = Bytes.create digest_size in
  for i = 0 to 7 do
    Bytes.blit_string (u64be ctx.h.(i)) 0 out (i * 8) 8
  done;
  Bytes.unsafe_to_string out

let ctx_len ctx = Int64.to_int ctx.total

let digest msg =
  let ctx = init () in
  update ctx msg;
  final ctx