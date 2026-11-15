(* AES-256-GCM (NIST SP 800-38D) with a 96-bit nonce and a 128-bit tag,
   implemented on top of the table-free AES-256 of `Aes`.

   -----------------------------------------------------------------------
   Construction (SP 800-38D §7.1, the §8.2 NMC layout)
   -----------------------------------------------------------------------
   Only 96-bit nonces are accepted (NMC3 makes every nonce 7-byte prefix ||
   u32 counter || last flag, §8.2; a non-12-byte nonce is a framing bug, not
   a wire condition).  Then

     H  = AES_K(0^16)
     J0 = nonce || 0x00000001
     C  = GCTR_K(inc32(J0), P)
     S  = GHASH_H(A || pad || C || pad || [len(A)]64 || [len(C)]64)
     T  = AES_K(J0) xor S
     seal returns C || T.

   `open_` recomputes T over the *received* ciphertext, compares it with the
   received tag using `Bytes_util.equal_ct` (accumulating XOR, no early
   exit), and only after that comparison succeeds decrypts.  A failure is
   `Error `Auth`; no partial plaintext is ever returned or built, because
   GCTR is not even called.

   -----------------------------------------------------------------------
   GHASH: table-free GF(2^128) multiplication
   -----------------------------------------------------------------------
   A block is two `Int64` limbs (big-endian byte order).  Multiplication is
   the textbook bit-serial algorithm of SP 800-38D §6.3:

     Z = 0; V = Y
     for i = 0 .. 127:
       Z = Z xor (V & mask(bit_i(X)))
       V = (V >> 1) xor (0xE1 || 0^120 & mask(lsb(V)))

   with `mask(b) = -(b)` so both selections are arithmetic.  The reduction
   polynomial is x^128 + x^7 + x^2 + x + 1, so the R constant is
   0xE1 << 120.  There is no table of any kind here: the 128 iterations are
   fixed, and the two secrets that steer them (H through V, and the GHASH
   accumulator through X) reach only masks, never an array index or a branch.

   -----------------------------------------------------------------------
   Limits
   -----------------------------------------------------------------------
   `inc32` increments the low 32 bits of the counter block and rejects the
   case it would overflow.  SP 800-38D therefore caps a single message at
   2^32 - 2 blocks, i.e. `max_plaintext_len = (2^32 - 2) * 16` bytes =
   68 719 476 704 bytes (64 GiB - 32 B); this module enforces exactly that
   bound before doing any work.  In practice the OCaml string length is the
   tighter limit: 2^31 - 1 bytes natively and less on wasm32, so real
   messages are far below the GCM bound.  Note that the bound is on the
   *payload*; AAD length is only bounded by the string representation and by
   the 64-bit bit-length field.

   Length policy: wrong key (≠ 32 B) or nonce (≠ 12 B) lengths are
   programmer errors and raise `Invalid_argument`, exactly as in `Aes`; the
   wire layer that builds nonces (nmproto, §8.2) fixes the length.  Nothing
   else raises. *)

let key_size = 32
let nonce_size = 12
let tag_size = 16
let zero_block = String.make 16 '\000'

(* SP 800-38D §8.3 / §6.3: at most 2^32 - 2 counter blocks (Int64 so the
   bound is also representable under wasm32's 31-bit `int`). *)
let max_blocks = 0xFFFF_FFFEL
let max_plaintext_len = Int64.mul max_blocks 16L

let check_key key =
  if String.length key <> key_size then
    invalid_arg "Aes_gcm: key must be 32 bytes"

let check_nonce nonce =
  if String.length nonce <> nonce_size then
    invalid_arg "Aes_gcm: nonce must be 12 bytes (NMC3 §8.2 layout)"

let check_len n =
  if Int64.compare (Int64.of_int n) max_plaintext_len > 0 then
    invalid_arg "Aes_gcm: message longer than (2^32 - 2) blocks"

(* ------------------------------------------------------------------ *)
(* GF(2^128) bit-serial multiplication                                 *)
(* ------------------------------------------------------------------ *)

let r_hi = 0xE100000000000000L

let gmul (xh, xl) (yh, yl) =
  let zh = ref 0L and zl = ref 0L in
  let vh = ref yh and vl = ref yl in
  for i = 0 to 63 do
    let m =
      Int64.of_int
        (- (Int64.to_int (Int64.logand (Int64.shift_right_logical xh (63 - i)) 1L)))
    in
    zh := Int64.logxor !zh (Int64.logand !vh m);
    zl := Int64.logxor !zl (Int64.logand !vl m);
    let lsb = Int64.neg (Int64.logand !vl 1L) in
    let nvh = Int64.shift_right_logical !vh 1 in
    let nvl = Int64.logor (Int64.shift_right_logical !vl 1) (Int64.shift_left !vh 63) in
    vh := Int64.logxor nvh (Int64.logand r_hi lsb);
    vl := nvl
  done;
  for i = 0 to 63 do
    let m =
      Int64.of_int
        (- (Int64.to_int (Int64.logand (Int64.shift_right_logical xl (63 - i)) 1L)))
    in
    zh := Int64.logxor !zh (Int64.logand !vh m);
    zl := Int64.logxor !zl (Int64.logand !vl m);
    let lsb = Int64.neg (Int64.logand !vl 1L) in
    let nvh = Int64.shift_right_logical !vh 1 in
    let nvl = Int64.logor (Int64.shift_right_logical !vl 1) (Int64.shift_left !vh 63) in
    vh := Int64.logxor nvh (Int64.logand r_hi lsb);
    vl := nvl
  done;
  (!zh, !zl)

let u64_be = Bytes_util.u64_be

let pack (h, l) = u64_be h ^ u64_be l

(* Big-endian 8-byte load with zero padding beyond `n`. *)
let load64 s n off =
  let acc = ref 0L in
  for i = 0 to 7 do
    let p = off + i in
    let b = if p < n then Char.code (String.unsafe_get s p) else 0 in
    acc := Int64.logor (Int64.shift_left !acc 8) (Int64.of_int b)
  done;
  !acc

(** GHASH_H(AAD || pad || ciphertext || pad || lengths). *)
let ghash h aad ct =
  let hi = ref 0L and lo = ref 0L in
  let feed s =
    let n = String.length s in
    let pos = ref 0 in
    while !pos < n do
      hi := Int64.logxor !hi (load64 s n !pos);
      lo := Int64.logxor !lo (load64 s n (!pos + 8));
      let zh, zl = gmul (!hi, !lo) h in
      hi := zh;
      lo := zl;
      pos := !pos + 16
    done
  in
  feed aad;
  feed ct;
  let la = Int64.mul (Int64.of_int (String.length aad)) 8L in
  let lc = Int64.mul (Int64.of_int (String.length ct)) 8L in
  let zh, zl = gmul (Int64.logxor !hi la, Int64.logxor !lo lc) h in
  (zh, zl)

(* ------------------------------------------------------------------ *)
(* GCTR                                                        *)
(* ------------------------------------------------------------------ *)

let u32_be32 (v : int32) =
  Bytes.init 4 (fun i ->
      Char.chr
        (Int32.to_int
           (Int32.logand (Int32.shift_right_logical v ((3 - i) * 8)) 0xFFl)))
  |> Bytes.unsafe_to_string

let inc32 (v : int32) =
  if Int32.equal v (-1l) then
    invalid_arg "Aes_gcm: 32-bit counter overflow (message too long)"
  else Int32.add v 1l

(** GCTR starting at inc32(J0) = 2, i.e. the payload keystream. *)
let gctr sched nonce data =
  let n = String.length data in
  let out = Bytes.create n in
  let ctr = ref 1l in
  let i = ref 0 in
  while !i < n do
    ctr := inc32 !ctr;
    let ks = Aes.encrypt_scheduled sched (nonce ^ u32_be32 !ctr) in
    let take = if n - !i < 16 then n - !i else 16 in
    for k = 0 to take - 1 do
      Bytes.unsafe_set out (!i + k)
        (Char.chr
           (Char.code (String.unsafe_get data (!i + k))
           lxor Char.code (String.unsafe_get ks k)))
    done;
    i := !i + take
  done;
  Bytes.unsafe_to_string out

let xor_bytes a b =
  let n = String.length a in
  if String.length b <> n then invalid_arg "Aes_gcm: xor length mismatch";
  Bytes.init n (fun i ->
      Char.chr
        (Char.code (String.unsafe_get a i) lxor Char.code (String.unsafe_get b i)))
  |> Bytes.unsafe_to_string

(** `seal ~key ~nonce ~aad pt` = ciphertext || 16-byte tag. *)
let seal ~key ~nonce ~aad pt =
  check_key key;
  check_nonce nonce;
  check_len (String.length pt);
  let sched = Aes.schedule_of_key key in
  let h = let b = Aes.encrypt_scheduled sched zero_block in
    (load64 b 16 0, load64 b 16 8)
  in
  let j0 = nonce ^ "\000\000\000\001" in
  let ct = gctr sched nonce pt in
  let tag = xor_bytes (Aes.encrypt_scheduled sched j0) (pack (ghash h aad ct)) in
  ct ^ tag

(** Authenticated decryption.  `Ok pt` only when the tag verifies; otherwise
    `Error `Auth` and no plaintext. *)
let open_ ~key ~nonce ~aad ct =
  check_key key;
  check_nonce nonce;
  let n = String.length ct in
  if n < tag_size then Error `Auth
  else begin
    let body = String.sub ct 0 (n - tag_size) in
    let tag = String.sub ct (n - tag_size) tag_size in
    check_len (String.length body);
    let sched = Aes.schedule_of_key key in
    let h = let b = Aes.encrypt_scheduled sched zero_block in
      (load64 b 16 0, load64 b 16 8)
    in
    let j0 = nonce ^ "\000\000\000\001" in
    let expect =
      xor_bytes (Aes.encrypt_scheduled sched j0) (pack (ghash h aad body))
    in
    if Bytes_util.equal_ct expect tag then Ok (gctr sched nonce body)
    else Error `Auth
  end