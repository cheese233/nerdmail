(* SHA-256 (FIPS 180-4, §6.2) — pure OCaml, Int32 arithmetic.

   No Bigarray and no C stubs: the compression function keeps its working
   state in an `Int32.t array`, so the same code runs natively and on
   wasm32-wasi.  The message schedule is a plain 64-word array.

   The context is incremental (`init` / `update` / `final`); `final` consumes
   the context and must be called exactly once.  `ctx_len` reports how many
   bytes have been absorbed so far (allocation/telemetry only, never used in
   the digest).

   One-shot `digest msg = final (init (), update msg)` is provided because
   the domain-separation layer (§3.2) hashes short CBOR strings. *)

let block_size = 64
let digest_size = 32

(* First 32 bits of the fractional parts of the cube roots of the first 64
   primes (FIPS 180-4 §4.2.2). *)
let k =
  [|
    0x428a2f98l; 0x71374491l; 0xb5c0fbcfl; 0xe9b5dba5l; 0x3956c25bl; 0x59f111f1l;
    0x923f82a4l; 0xab1c5ed5l; 0xd807aa98l; 0x12835b01l; 0x243185bel; 0x550c7dc3l;
    0x72be5d74l; 0x80deb1fel; 0x9bdc06a7l; 0xc19bf174l; 0xe49b69c1l; 0xefbe4786l;
    0x0fc19dc6l; 0x240ca1ccl; 0x2de92c6fl; 0x4a7484aal; 0x5cb0a9dcl; 0x76f988dal;
    0x983e5152l; 0xa831c66dl; 0xb00327c8l; 0xbf597fc7l; 0xc6e00bf3l; 0xd5a79147l;
    0x06ca6351l; 0x14292967l; 0x27b70a85l; 0x2e1b2138l; 0x4d2c6dfcl; 0x53380d13l;
    0x650a7354l; 0x766a0abbl; 0x81c2c92el; 0x92722c85l; 0xa2bfe8a1l; 0xa81a664bl;
    0xc24b8b70l; 0xc76c51a3l; 0xd192e819l; 0xd6990624l; 0xf40e3585l; 0x106aa070l;
    0x19a4c116l; 0x1e376c08l; 0x2748774cl; 0x34b0bcb5l; 0x391c0cb3l; 0x4ed8aa4al;
    0x5b9cca4fl; 0x682e6ff3l; 0x748f82eel; 0x78a5636fl; 0x84c87814l; 0x8cc70208l;
    0x90befffal; 0xa4506cebl; 0xbef9a3f7l; 0xc67178f2l;
  |]

let init_h =
  [| 0x6a09e667l; 0xbb67ae85l; 0x3c6ef372l; 0xa54ff53al; 0x510e527fl;
     0x9b05688cl; 0x1f83d9abl; 0x5be0cd19l |]

type ctx = {
  mutable h : int32 array;
  buf : Bytes.t;
  mutable buf_len : int;
  mutable total : int64;
}

let init () =
  { h = Array.copy init_h; buf = Bytes.create block_size; buf_len = 0; total = 0L }

(* Rotate right; OCaml's shift counts must stay in 0..31, so n = 0 is special
   cased. *)
let rotr32 x n =
  if n = 0 then x
  else
    Int32.logor (Int32.shift_right_logical x n) (Int32.shift_left x (32 - n))

let compress ctx (blk : Bytes.t) =
  let w = Array.make 64 0l in
  for i = 0 to 15 do
    let j = i * 4 in
    let byte k = Int32.of_int (Char.code (Bytes.unsafe_get blk (j + k))) in
    w.(i) <-
      Int32.logor
        (Int32.shift_left (byte 0) 24)
        (Int32.logor
           (Int32.shift_left (byte 1) 16)
           (Int32.logor (Int32.shift_left (byte 2) 8) (byte 3)))
  done;
  for i = 16 to 63 do
    let x = w.(i - 15) in
    let y = w.(i - 2) in
    let s0 =
      Int32.logxor (Int32.logxor (rotr32 x 7) (rotr32 x 18)) (Int32.shift_right_logical x 3)
    in
    let s1 =
      Int32.logxor (Int32.logxor (rotr32 y 17) (rotr32 y 19)) (Int32.shift_right_logical y 10)
    in
    w.(i) <-
      Int32.add (Int32.add w.(i - 16) s0) (Int32.add w.(i - 7) s1)
  done;
  let a = ref ctx.h.(0) and b = ref ctx.h.(1) and c = ref ctx.h.(2) and d = ref ctx.h.(3) in
  let e = ref ctx.h.(4) and f = ref ctx.h.(5) and g = ref ctx.h.(6) and h = ref ctx.h.(7) in
  for i = 0 to 63 do
    let big_s1 =
      Int32.logxor (Int32.logxor (rotr32 !e 6) (rotr32 !e 11)) (rotr32 !e 25)
    in
    let ch = Int32.logxor (Int32.logand !e !f) (Int32.logand (Int32.lognot !e) !g) in
    let t1 = Int32.add (Int32.add (Int32.add !h big_s1) (Int32.add ch k.(i))) w.(i) in
    let big_s0 =
      Int32.logxor (Int32.logxor (rotr32 !a 2) (rotr32 !a 13)) (rotr32 !a 22)
    in
    let maj = Int32.logxor (Int32.logxor (Int32.logand !a !b) (Int32.logand !a !c)) (Int32.logand !b !c) in
    let t2 = Int32.add big_s0 maj in
    h := !g;
    g := !f;
    f := !e;
    e := Int32.add !d t1;
    d := !c;
    c := !b;
    b := !a;
    a := Int32.add t1 t2
  done;
  ctx.h.(0) <- Int32.add ctx.h.(0) !a;
  ctx.h.(1) <- Int32.add ctx.h.(1) !b;
  ctx.h.(2) <- Int32.add ctx.h.(2) !c;
  ctx.h.(3) <- Int32.add ctx.h.(3) !d;
  ctx.h.(4) <- Int32.add ctx.h.(4) !e;
  ctx.h.(5) <- Int32.add ctx.h.(5) !f;
  ctx.h.(6) <- Int32.add ctx.h.(6) !g;
  ctx.h.(7) <- Int32.add ctx.h.(7) !h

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

let u32be v =
  String.init 4 (fun i ->
      Char.chr
        (Int32.to_int (Int32.logand (Int32.shift_right_logical v ((3 - i) * 8)) 0xFFl)))

let final ctx =
  let total = ctx.total in
  (* 0x80, then zeros until 56 mod 64, then the 64-bit big-endian bit count. *)
  let rem = Int64.to_int (Int64.rem (Int64.add total 1L) 64L) in
  let zeros = (56 - rem + 64) mod 64 in
  let bits = Int64.mul total 8L in
  let pad = Buffer.create 72 in
  Buffer.add_char pad '\x80';
  Buffer.add_string pad (String.make zeros '\000');
  for i = 7 downto 0 do
    Buffer.add_char pad
      (Char.chr (Int64.to_int (Int64.logand (Int64.shift_right_logical bits (i * 8)) 0xFFL)))
  done;
  update ctx (Buffer.contents pad);
  let out = Bytes.create digest_size in
  for i = 0 to 7 do
    Bytes.blit_string (u32be ctx.h.(i)) 0 out (i * 4) 4
  done;
  Bytes.unsafe_to_string out

let ctx_len ctx = Int64.to_int ctx.total

let digest msg =
  let ctx = init () in
  update ctx msg;
  final ctx