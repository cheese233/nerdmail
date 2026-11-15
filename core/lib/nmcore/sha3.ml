(* SHA-3 and SHAKE (FIPS 202) — pure OCaml, Keccak-f[1600] on Int64 lanes.

   No tables indexed by secret data and no Bigarray: the 1600-bit state is a
   25-lane `Int64.t array` and the five steps are the textbook ones
   (FIPS 202 §3.2: theta, rho, pi, chi, iota; 24 rounds).

   Contexts are incremental.  A context is created for one sponge rate and one
   domain-separation byte (`0x06` for SHA-3, `0x1F` for SHAKE); `squeeze` does
   the pad10*1 padding on first use and can then be called repeatedly to
   continue the output stream (SHAKE).  `digest` / `sha3_256` / `shake256`
   are one-shot wrappers. *)

let rate_sha3_224 = 144
let rate_sha3_256 = 136
let rate_sha3_384 = 104
let rate_sha3_512 = 72
let rate_shake128 = 168
let rate_shake256 = 136
let domain_sha3 = '\x06'
let domain_shake = '\x1f'

(* FIPS 202 Table 2 (rho offsets), indexed by x + 5*y. *)
let rho = [| 0; 1; 62; 28; 27; 36; 44; 6; 55; 20; 3; 10; 43; 25; 39; 41; 45; 15; 21; 8; 18; 2; 61; 56; 14 |]

(* FIPS 202 Algorithm 5 (iota) round constants. *)
let round_constants =
  [|
    0x0000000000000001L; 0x0000000000008082L; 0x800000000000808aL; 0x8000000080008000L;
    0x000000000000808bL; 0x0000000080000001L; 0x8000000080008081L; 0x8000000000008009L;
    0x000000000000008aL; 0x0000000000000088L; 0x0000000080008009L; 0x000000008000000aL;
    0x000000008000808bL; 0x800000000000008bL; 0x8000000000008089L; 0x8000000000008003L;
    0x8000000000008002L; 0x8000000000000080L; 0x000000000000800aL; 0x800000008000000aL;
    0x8000000080008081L; 0x8000000000008080L; 0x0000000080000001L; 0x8000000080008008L;
  |]

let rotl64 x n =
  if n = 0 then x
  else Int64.logor (Int64.shift_left x n) (Int64.shift_right_logical x (64 - n))

let keccak_f (st : int64 array) =
  let c = Array.make 5 0L in
  let b = Array.make 25 0L in
  for round = 0 to 23 do
    (* theta *)
    for x = 0 to 4 do
      c.(x) <-
        Int64.logxor
          (Int64.logxor
             (Int64.logxor (Int64.logxor st.(x) st.(x + 5)) st.(x + 10))
             st.(x + 15))
          st.(x + 20)
    done;
    for x = 0 to 4 do
      let d =
        Int64.logxor c.((x + 4) mod 5) (rotl64 c.((x + 1) mod 5) 1)
      in
      for y = 0 to 4 do
        st.(x + (5 * y)) <- Int64.logxor st.(x + (5 * y)) d
      done
    done;
    (* rho and pi: B[y, 2x+3y] = rot(A[x, y], r[x, y]) *)
    for x = 0 to 4 do
      for y = 0 to 4 do
        let idx = x + (5 * y) in
        b.(y + (5 * (((2 * x) + (3 * y)) mod 5))) <- rotl64 st.(idx) rho.(idx)
      done
    done;
    (* chi *)
    for y = 0 to 4 do
      for x = 0 to 4 do
        let i = x + (5 * y) in
        let i1 = ((x + 1) mod 5) + (5 * y) in
        let i2 = ((x + 2) mod 5) + (5 * y) in
        st.(i) <- Int64.logxor b.(i) (Int64.logand (Int64.lognot b.(i1)) b.(i2))
      done
    done;
    (* iota *)
    st.(0) <- Int64.logxor st.(0) round_constants.(round)
  done

type ctx = {
  rate : int;
  domain : char;
  st : int64 array;
  buf : Bytes.t;
  mutable buf_len : int;
  mutable squeezing : bool;
  mutable squeeze_pos : int;
}

let init ~rate ~domain () =
  {
    rate;
    domain;
    st = Array.make 25 0L;
    buf = Bytes.create rate;
    buf_len = 0;
    squeezing = false;
    squeeze_pos = 0;
  }

let absorb_block ctx (blk : Bytes.t) offset =
  for i = 0 to ctx.rate - 1 do
    let byte = Char.code (Bytes.unsafe_get blk (offset + i)) in
    let lane = i / 8 in
    let shift = (i mod 8) * 8 in
    ctx.st.(lane) <-
      Int64.logxor ctx.st.(lane) (Int64.shift_left (Int64.of_int byte) shift)
  done;
  keccak_f ctx.st

let update ctx s =
  if ctx.squeezing then invalid_arg "Sha3.update: context already squeezed";
  let len = String.length s in
  let i = ref 0 in
  while !i < len do
    let space = ctx.rate - ctx.buf_len in
    let take = if space < len - !i then space else len - !i in
    Bytes.blit_string s !i ctx.buf ctx.buf_len take;
    ctx.buf_len <- ctx.buf_len + take;
    i := !i + take;
    if ctx.buf_len = ctx.rate then begin
      absorb_block ctx ctx.buf 0;
      ctx.buf_len <- 0
    end
  done

(* pad10*1 with the domain byte: XOR the domain byte in at the current
   position and 0x80 into the last byte of the block (they coincide when the
   message fills all but one byte). *)
let pad ctx =
  let blk = Bytes.make ctx.rate '\000' in
  Bytes.blit ctx.buf 0 blk 0 ctx.buf_len;
  let at = Char.code (Bytes.get blk ctx.buf_len) in
  Bytes.set blk ctx.buf_len (Char.chr (at lxor Char.code ctx.domain));
  let last = Char.code (Bytes.get blk (ctx.rate - 1)) in
  Bytes.set blk (ctx.rate - 1) (Char.chr (last lxor 0x80));
  absorb_block ctx blk 0;
  ctx.squeezing <- true;
  ctx.squeeze_pos <- 0

let squeeze ctx out_len =
  if out_len < 0 then invalid_arg "Sha3.squeeze: negative output length";
  if not ctx.squeezing then pad ctx;
  let out = Bytes.create out_len in
  let produced = ref 0 in
  while !produced < out_len do
    if ctx.squeeze_pos = ctx.rate then begin
      keccak_f ctx.st;
      ctx.squeeze_pos <- 0
    end;
    let space = ctx.rate - ctx.squeeze_pos in
    let take = if space < out_len - !produced then space else out_len - !produced in
    for i = 0 to take - 1 do
      let idx = ctx.squeeze_pos + i in
      let lane = ctx.st.(idx / 8) in
      let byte =
        Int64.to_int
          (Int64.logand (Int64.shift_right_logical lane ((idx mod 8) * 8)) 0xFFL)
      in
      Bytes.set out (!produced + i) (Char.chr byte)
    done;
    ctx.squeeze_pos <- ctx.squeeze_pos + take;
    produced := !produced + take
  done;
  Bytes.unsafe_to_string out

let final = squeeze

let oneshot ~rate ~domain msg out_len =
  let ctx = init ~rate ~domain () in
  update ctx msg;
  squeeze ctx out_len

let sha3_224 msg = oneshot ~rate:rate_sha3_224 ~domain:domain_sha3 msg 28
let sha3_256 msg = oneshot ~rate:rate_sha3_256 ~domain:domain_sha3 msg 32
let sha3_384 msg = oneshot ~rate:rate_sha3_384 ~domain:domain_sha3 msg 48
let sha3_512 msg = oneshot ~rate:rate_sha3_512 ~domain:domain_sha3 msg 64
let shake128 ?(out_len = 32) msg = oneshot ~rate:rate_shake128 ~domain:domain_shake msg out_len
let shake256 ?(out_len = 32) msg = oneshot ~rate:rate_shake256 ~domain:domain_shake msg out_len