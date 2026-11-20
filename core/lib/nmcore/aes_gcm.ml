(* AES-256-GCM (NIST SP 800-38D) with a 96-bit nonce and a 128-bit tag, on top
   of the bitsliced AES-256 of `Aes_bs`.

   -----------------------------------------------------------------------
   Construction (unchanged, SP 800-38D §7.1, the §8.2 NMC layout)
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
   received tag using `Bytes_util.equal_ct` (accumulating XOR, no early exit),
   and only after that comparison succeeds decrypts.  A failure is
   `Error `Auth`; no partial plaintext is ever returned or built.

   `H` and `AES_K(J0)` are obtained from a single bitsliced batch: block 0 is
   `0^16`, block 1 is `J0`, the other 14 positions are zero and discarded.

   -----------------------------------------------------------------------
   GHASH: two implementations, both covered by the tests
   -----------------------------------------------------------------------
   GHASH multiplies in GF(2^128) with the reflected representation of
   SP 800-38D §6.3 (a 128-bit block is two big-endian `Int64` words, the
   "shift right and reduce with 0xE1<<120" convention).

   (1) [Strict] (default) — table-free bit-serial multiplication, 128 fixed
       mask iterations per block over two 64-bit words, with four-block
       aggregation (`Z' = Z*H^4 ^ X1*H^4 ^ X2*H^3 ^ X3*H^2 ^ X4*H`, H^2..H^4
       precomputed once) so four independent multiplies share one loop body
       and the serial dependency chain is amortised.  No array is ever indexed
       by a value that depends on H, so this is the only path that satisfies
       the constant-time discipline end to end.
   (2) [Table] (opt-in) — GHASH with 4-bit tables, one per nibble position, so
       the per-block loop is 32 XOR accumulations of 128-bit table entries with
       no shift and no reduction.  It is ~4x faster than [Strict].

       **It is not constant time, and the earlier note in this file claiming
       otherwise was wrong.**  GHASH chains as `Y_i = (Y_{i-1} ^ C_i) * H`, so
       the operand whose nibbles select a table entry is `Y_{i-1} ^ C_i`;
       `C_i` is public but `Y_{i-1}` is the *secret* GHASH state.  A cache
       observer therefore learns secret-derived nibbles and can attack `H`
       itself.  What the positional tables remove is only the *second* secret
       index (the textbook form needs a per-nibble x^4 reduction indexed by the
       accumulator); they do not remove this one.  Efficient table GHASH in
       the wild (`Htable` in nettle/OpenSSL/BoringSSL) has the same property,
       which is exactly why those libraries use it only on platforms where the
       timing model allows it.

       Therefore [Table] is opt-in only: acceptable on the seal-only Worker
       path, where spec §L3 already concedes that the platform can see Worker
       memory (and the seal path's H belongs to a message the platform just
       received in plaintext), and **never** on a client `open_` path, where
       the same code runs under `nmkem.wasm` with a key the platform must not
       learn.  docs/AEAD.md §4 and docs/BUDGET.md carry the decision and the
       measured cost of it.

   [Strict] is selected per call with the optional `?ghash` argument; both
   produce byte-identical ciphertexts and tags (the tests check that).

   -----------------------------------------------------------------------
   Limits
   -----------------------------------------------------------------------
   `inc32` increments the low 32 bits of the counter block and rejects the
   case it would overflow.  SP 800-38D therefore caps a single message at
   2^32 - 2 blocks, i.e. `max_plaintext_len = (2^32 - 2) * 16` bytes =
   68 719 476 704 bytes (64 GiB - 32 B); this module enforces exactly that
   bound before doing any work.  In practice the OCaml string length is the
   tighter limit: 2^31 - 1 bytes natively and less on wasm32.

   Length policy: wrong key (≠ 32 B) or nonce (≠ 12 B) lengths are programmer
   errors and raise `Invalid_argument`, exactly as before. *)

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
(* GF(2^128) helpers                                                   *)
(* ------------------------------------------------------------------ *)

let r_hi = 0xE100000000000000L
let logxor = Int64.logxor

(** Multiply by x in the reflected representation: shift right one bit and
    fold the dropped coefficient back with the reduction polynomial
    x^128 + x^7 + x^2 + x + 1. *)
let mulx (h, l) =
  let lsb = Int64.logand l 1L in
  let l' =
    Int64.logor (Int64.shift_right_logical l 1) (Int64.shift_left h 63)
  in
  let h' =
    logxor (Int64.shift_right_logical h 1) (Int64.logand r_hi (Int64.neg lsb))
  in
  (h', l')

(* ------------------------------------------------------------------ *)
(* GHASH tables                                                        *)
(* ------------------------------------------------------------------ *)

(** Per-nibble-position tables: for each coefficient group `q` (0..31) and
    each 4-bit value `n`, `tab_hi.(q*16+n) || tab_lo.(q*16+n)` is n*H*x^(4q).

    Why this shape: the textbook 4-bit GHASH table needs, after every nibble,
    a multiply by x^4 whose reduction depends on the four dropped bits of the
    *accumulator* -- that is secret, so the usual 16-entry reduction table
    would add a second secret-derived memory index.  Pre-computing one table
    per nibble position removes the shift and the reduction from the per-block
    loop: the per-block work is then pure XOR accumulation of table entries.
    The operand is still `Y_{i-1} ^ C_i`, which is secret-derived, so this path
    is **not** constant time (see the header warning); [Table] is opt-in only.

    Setup is 128 constant-time `mulx` steps plus 512 masked XORs (2 KB of
    tables), which is why the table path pays off only for larger inputs. *)
let make_tab_pos (h, l) =
  let thi = Array.make (32 * 16) 0L and tlo = Array.make (32 * 16) 0L in
  (* No refs in this build loop: every value below is an immutable local, so
     wasmtime keeps it unboxed.  The ref-based version was measurably slower in
     the artifact and showed up as extra setup on small messages. *)
  let rec build q (cur : Int64.t) (curl : Int64.t) =
    if q < 32 then begin
      let p0h = cur and p0l = curl in
      let p1h, p1l = mulx (p0h, p0l) in
      let p2h, p2l = mulx (p1h, p1l) in
      let p3h, p3l = mulx (p2h, p2l) in
      for m = 0 to 15 do
        let b0 = m land 1 in
        let b1 = (m lsr 1) land 1 in
        let b2 = (m lsr 2) land 1 in
        let b3 = (m lsr 3) land 1 in
        let m0 = Int64.neg (Int64.of_int b0) in
        let m1 = Int64.neg (Int64.of_int b1) in
        let m2 = Int64.neg (Int64.of_int b2) in
        let m3 = Int64.neg (Int64.of_int b3) in
        (* bit 3-j of m selects P_j *)
        thi.((q * 16) + m) <-
          logxor (Int64.logand p0h m3)
            (logxor (Int64.logand p1h m2)
               (logxor (Int64.logand p2h m1) (Int64.logand p3h m0)));
        tlo.((q * 16) + m) <-
          logxor (Int64.logand p0l m3)
            (logxor (Int64.logand p1l m2)
               (logxor (Int64.logand p2l m1) (Int64.logand p3l m0)))
      done;
      let p4h, p4l = mulx (p3h, p3l) in
      build (q + 1) p4h p4l
    end
  in
  build 0 h l;
  (thi, tlo)

(** Multiply by H with the per-nibble-position tables: 32 XOR accumulations,
    no shift and no reduction.  The index is a nibble of the operand, and the
    operand carries the secret GHASH accumulator -- see the header warning. *)
let gmul_pos (thi, tlo) (xh, xl) =
  let rh = ref 0L and rl = ref 0L in
  for i = 0 to 15 do
    let n = Int64.to_int (Int64.logand (Int64.shift_right_logical xl (4 * i)) 0xFL) in
    let o = ((31 - i) * 16) + n in
    rh := logxor !rh thi.(o);
    rl := logxor !rl tlo.(o)
  done;
  for i = 0 to 15 do
    let n = Int64.to_int (Int64.logand (Int64.shift_right_logical xh (4 * i)) 0xFL) in
    let o = ((15 - i) * 16) + n in
    rh := logxor !rh thi.(o);
    rl := logxor !rl tlo.(o)
  done;
  (!rh, !rl)

(** Byte-position tables: 16 tables of 256 entries, built by folding two
    adjacent 4-bit position tables.  They halve the number of lookups per
    block (16 instead of 32) at the cost of a larger setup, so they are used
    only for messages long enough to amortise it.  The index is a *byte* of
    the ciphertext/AAD, still public. *)
let make_tab_bytes (h, l) =
  let thi4, tlo4 = make_tab_pos (h, l) in
  let thi = Array.make (16 * 256) 0L and tlo = Array.make (16 * 256) 0L in
  for j = 0 to 15 do
    let q_lo = if j < 8 then 31 - (2 * j) else 15 - (2 * (j - 8)) in
    let q_hi = if j < 8 then 30 - (2 * j) else 14 - (2 * (j - 8)) in
    for b = 0 to 255 do
      let a = (q_lo * 16) + (b land 15) in
      let c = (q_hi * 16) + (b lsr 4) in
      thi.((j * 256) + b) <- logxor thi4.(a) thi4.(c);
      tlo.((j * 256) + b) <- logxor tlo4.(a) tlo4.(c)
    done
  done;
  (thi, tlo)

(** Multiply by H with the byte-position tables: 16 XOR accumulations. *)
let gmul_bytes (thi, tlo) (xh, xl) =
  let rh = ref 0L and rl = ref 0L in
  for i = 0 to 7 do
    let b = Int64.to_int (Int64.logand (Int64.shift_right_logical xl (8 * i)) 0xFFL) in
    let o = (i * 256) + b in
    rh := logxor !rh thi.(o);
    rl := logxor !rl tlo.(o)
  done;
  for i = 0 to 7 do
    let b = Int64.to_int (Int64.logand (Int64.shift_right_logical xh (8 * i)) 0xFFL) in
    let o = ((8 + i) * 256) + b in
    rh := logxor !rh thi.(o);
    rl := logxor !rl tlo.(o)
  done;
  (!rh, !rl)

(** The [Table] path with every 128-bit entry carried as one
    {!Nmsimd.Int64x2} value instead of an [(hi, lo)] [int64] pair.

    The direct table code above repeats itself once per 64-bit word, in the two
    places the SIMD shape removes:

    - the mask-select build ([make_tab_pos]): four [Int64.logand] pairs and
      three [Int64.logxor] pairs per entry, because the four [p_j] words and
      the four masks are stored as separate halves.  Here each [p_j] is one
      vector, each mask is [N.splat] of the same word (so it selects both
      lanes at once), and an entry is four [logand]s and three [logxor]s.
    - the accumulation ([gmul_pos], [gmul_bytes]): one [logxor] pair per
      lookup, i.e. two [Int64.logxor]s; here one [N.logxor].

    The multiply-by-x chain that builds the tables is the same whole-vector
    [bit_shift_right_logical] as [gmul_nmsimd] (NmSimd.v §5), with the
    reduction polynomial folded into the high lane by an [Int8x16.shuffle] of
    the lane-0 probe -- no scalar unpacking.

    This is a reference expression, not a shipped path: the only backends this
    toolchain can build are the proved scalar model (a bit list) and the native
    [Fast] pair, and both pay more for one immutable vector per operation than
    the direct path pays for its extra [logxor] (docs/NMSIMD.md §6 measures
    it).  The selftest checks it byte for byte against the direct table path,
    for both the nibble and the byte tables. *)
module Table_simd = struct
  module N = Nmsimd.Int64x2
  module I = Nmsimd.Int8x16

  let swap_perm = [| 8; 9; 10; 11; 12; 13; 14; 15; 0; 1; 2; 3; 4; 5; 6; 7 |]
  let swap v = I.shuffle swap_perm v
  let one_lo = N.of_uint64_pair 1L 0L
  let lo_mask = N.of_uint64_pair (-1L) 0L
  let rmask = N.of_uint64_pair 0L r_hi

  (* lane 0 only: [cmp_eq] is per lane, so mask the lane-1 verdict away *)
  let lane0_eq x y = N.logand (N.cmp_eq x y) lo_mask

  (** one reflected multiply by x, whole-vector: shift right one bit, fold the
      dropped bit into the high lane *)
  let mulx_v v =
    let c = lane0_eq (N.logand v one_lo) one_lo in
    let odd = N.logor c (swap c) in
    N.logxor (N.bit_shift_right_logical v 1) (N.logand odd rmask)

  let mask_of_bit b = N.splat (Int64.neg (Int64.of_int b))

  (** nibble-position tables: [tab.(q*16 + m)] is the 128-bit value
      [m * H * x^(4q)] (lane 0 = the low word, lane 1 = the high word) *)
  let make_tab_pos (h, l) =
    let tab = Array.make (32 * 16) N.zero in
    let rec build q (cur : N.t) =
      if q < 32 then begin
        let p0 = cur in
        let p1 = mulx_v p0 in
        let p2 = mulx_v p1 in
        let p3 = mulx_v p2 in
        for m = 0 to 15 do
          let m0 = mask_of_bit (m land 1) in
          let m1 = mask_of_bit ((m lsr 1) land 1) in
          let m2 = mask_of_bit ((m lsr 2) land 1) in
          let m3 = mask_of_bit (m lsr 3) in
          tab.((q * 16) + m) <-
            N.logxor (N.logand p0 m3)
              (N.logxor (N.logand p1 m2)
                 (N.logxor (N.logand p2 m1) (N.logand p3 m0)))
        done;
        build (q + 1) (mulx_v p3)
      end
    in
    build 0 (N.of_uint64_pair l h);
    tab

  (** byte-position tables, folded from two adjacent nibble positions *)
  let make_tab_bytes (h, l) =
    let pos = make_tab_pos (h, l) in
    let tab = Array.make (16 * 256) N.zero in
    for j = 0 to 15 do
      let q_lo = if j < 8 then 31 - (2 * j) else 15 - (2 * (j - 8)) in
      let q_hi = if j < 8 then 30 - (2 * j) else 14 - (2 * (j - 8)) in
      for b = 0 to 255 do
        tab.((j * 256) + b) <-
          N.logxor pos.((q_lo * 16) + (b land 15)) pos.((q_hi * 16) + (b lsr 4))
      done
    done;
    tab

  (** [gmul_pos] with vector entries: the same 32 lookups and nibble index
      arithmetic, but one [N.logxor] instead of a [logxor] pair per lookup *)
  let mul_pos tab (xh, xl) =
    let r = ref N.zero in
    for i = 0 to 15 do
      let n =
        Int64.to_int (Int64.logand (Int64.shift_right_logical xl (4 * i)) 0xFL)
      in
      r := N.logxor !r tab.(((31 - i) * 16) + n)
    done;
    for i = 0 to 15 do
      let n =
        Int64.to_int (Int64.logand (Int64.shift_right_logical xh (4 * i)) 0xFL)
      in
      r := N.logxor !r tab.(((15 - i) * 16) + n)
    done;
    let lo, hi = N.to_uint64_pair !r in
    (hi, lo)

  (** [gmul_bytes] with vector entries: 16 lookups, one [N.logxor] each *)
  let mul_bytes tab (xh, xl) =
    let r = ref N.zero in
    for i = 0 to 7 do
      let b =
        Int64.to_int (Int64.logand (Int64.shift_right_logical xl (8 * i)) 0xFFL)
      in
      r := N.logxor !r tab.((i * 256) + b)
    done;
    for i = 0 to 7 do
      let b =
        Int64.to_int (Int64.logand (Int64.shift_right_logical xh (8 * i)) 0xFFL)
      in
      r := N.logxor !r tab.(((8 + i) * 256) + b)
    done;
    let lo, hi = N.to_uint64_pair !r in
    (hi, lo)
end
(* ------------------------------------------------------------------ *)(* GHASH: strict, table-free path                                      *)
(* ------------------------------------------------------------------ *)

(** One table-free bit-serial multiplication: 128 fixed mask iterations,
    split into two 64-bit halves so each iteration is one mask selection, one
    AND pair, one XOR pair and one shift/merge pair.  The masks are `-bit`;
    neither operand ever selects a memory address or a branch. *)
let gmul (xh, xl) (yh, yl) =
  let zh = ref 0L and zl = ref 0L in
  let vh = ref yh and vl = ref yl in
  for i = 63 downto 0 do
    let m = Int64.neg (Int64.logand (Int64.shift_right_logical xh i) 1L) in
    zh := logxor !zh (Int64.logand !vh m);
    zl := logxor !zl (Int64.logand !vl m);
    let lsb = Int64.neg (Int64.logand !vl 1L) in
    let nh = Int64.shift_right_logical !vh 1 in
    let nl =
      Int64.logor (Int64.shift_right_logical !vl 1) (Int64.shift_left !vh 63)
    in
    vh := logxor nh (Int64.logand r_hi lsb);
    vl := nl
  done;
  for i = 63 downto 0 do
    let m = Int64.neg (Int64.logand (Int64.shift_right_logical xl i) 1L) in
    zh := logxor !zh (Int64.logand !vh m);
    zl := logxor !zl (Int64.logand !vl m);
    let lsb = Int64.neg (Int64.logand !vl 1L) in
    let nh = Int64.shift_right_logical !vh 1 in
    let nl =
      Int64.logor (Int64.shift_right_logical !vl 1) (Int64.shift_left !vh 63)
    in
    vh := logxor nh (Int64.logand r_hi lsb);
    vl := nl
  done;
  (!zh, !zl)

(** [gmul_nmsimd] is the same multiplication expressed over [Nmsimd.Int64x2],
    with lane 0 = the low 64 bits and lane 1 = the high 64 bits of the GHASH
    state.  The reflected multiply-by-x step is a *whole-vector* logical shift
    by one bit (the operation NmSimd.v §5 proves), which is why the abstraction
    fits this kernel: the two shift/merge pairs of [gmul] collapse into one
    [Nmsimd.Int64x2.bit_shift_right_logical] and the reduction mask becomes one
    [logand]/[logxor] pair.

    The lane swap is a byte shuffle of the same value ([Int8x16.shuffle] with
    the 8+8 rotation), which is why the reduction mask can be moved into the
    high lane without any scalar unpacking.

    This function is *not* the default path: with the only backend this
    toolchain can build being the proved scalar reference (a bit list), it is
    far slower than the direct [Int64] version (docs/NMSIMD.md §6 measures it).
    It exists so the GHASH lane pair is expressed in the SIMD API, and the
    selftest checks it byte for byte against [gmul]; the v128 backend that
    would make it the fast path cannot be linked yet (docs/SIMD.md §1.3). *)
let gmul_nmsimd (xh, xl) (yh, yl) =
  let module N = Nmsimd.Int64x2 in
  let module I = Nmsimd.Int8x16 in
  let swap_perm = [| 8; 9; 10; 11; 12; 13; 14; 15; 0; 1; 2; 3; 4; 5; 6; 7 |] in
  let swap v = I.shuffle swap_perm v in
  let one_lo = N.of_uint64_pair 1L 0L in
  let lo_mask = N.of_uint64_pair (-1L) 0L in
  (* [cmp_eq] is per lane, so a probe lives in lane 0 and lane 1 would compare
     0 with 0 and always match: mask the result down to lane 0 first. *)
  let lane0_eq x y = N.logand (N.cmp_eq x y) lo_mask in
  let rmask = N.of_uint64_pair 0L r_hi in
  let xv = N.of_uint64_pair xl xh in
  (* [bitmask j] is all-ones in both lanes iff bit [j] (of the 128-bit vector,
     j < 128) is set: the probe lands in lane 0, then the byte shuffle copies it
     into lane 1. *)
  let bitmask j =
    let c = lane0_eq (N.logand (N.bit_shift_right_logical xv j) one_lo) one_lo in
    N.logor c (swap c)
  in
  let z = ref N.zero and v = ref (N.of_uint64_pair yl yh) in
  for k = 0 to 127 do
    (* the multiplier's bits, most significant first: xh bit 63 down to 0, then
       xl bit 63 down to 0, i.e. bit (127 - k) of the 128-bit vector *)
    let m = bitmask (127 - k) in
    z := N.logxor !z (N.logand !v m);
    (* v := v * x: one whole-vector logical shift right, plus the folded bit *)
    let c = lane0_eq (N.logand !v one_lo) one_lo in
    let odd = N.logor c (swap c) in
    v := N.logxor (N.bit_shift_right_logical !v 1) (N.logand odd rmask)
  done;
  let lo, hi = N.to_uint64_pair !z in
  (hi, lo)
(** Four independent bit-serial multiplies in one 128-bit loop: the four
    accumulators and four V chains are interleaved, so the loop body exposes
    four independent dependency chains instead of one.  This is the
    four-block aggregation; `h1..h4` are H, H^2, H^3, H^4 supplied by the
    caller. *)
let gmul4v (x1h, x1l) (x2h, x2l) (x3h, x3l) (x4h, x4l)
    (y1h, y1l) (y2h, y2l) (y3h, y3l) (y4h, y4l) =
  let z1h = ref 0L and z1l = ref 0L and v1h = ref y1h and v1l = ref y1l in
  let z2h = ref 0L and z2l = ref 0L and v2h = ref y2h and v2l = ref y2l in
  let z3h = ref 0L and z3l = ref 0L and v3h = ref y3h and v3l = ref y3l in
  let z4h = ref 0L and z4l = ref 0L and v4h = ref y4h and v4l = ref y4l in
  for i = 63 downto 0 do
    let m1 = Int64.neg (Int64.logand (Int64.shift_right_logical x1h i) 1L) in
    let m2 = Int64.neg (Int64.logand (Int64.shift_right_logical x2h i) 1L) in
    let m3 = Int64.neg (Int64.logand (Int64.shift_right_logical x3h i) 1L) in
    let m4 = Int64.neg (Int64.logand (Int64.shift_right_logical x4h i) 1L) in
    z1h := logxor !z1h (Int64.logand !v1h m1);
    z1l := logxor !z1l (Int64.logand !v1l m1);
    z2h := logxor !z2h (Int64.logand !v2h m2);
    z2l := logxor !z2l (Int64.logand !v2l m2);
    z3h := logxor !z3h (Int64.logand !v3h m3);
    z3l := logxor !z3l (Int64.logand !v3l m3);
    z4h := logxor !z4h (Int64.logand !v4h m4);
    z4l := logxor !z4l (Int64.logand !v4l m4);
    let l1 = Int64.neg (Int64.logand !v1l 1L) in
    let l2 = Int64.neg (Int64.logand !v2l 1L) in
    let l3 = Int64.neg (Int64.logand !v3l 1L) in
    let l4 = Int64.neg (Int64.logand !v4l 1L) in
    let n1h = Int64.shift_right_logical !v1h 1 in
    let n2h = Int64.shift_right_logical !v2h 1 in
    let n3h = Int64.shift_right_logical !v3h 1 in
    let n4h = Int64.shift_right_logical !v4h 1 in
    v1l := Int64.logor (Int64.shift_right_logical !v1l 1) (Int64.shift_left !v1h 63);
    v2l := Int64.logor (Int64.shift_right_logical !v2l 1) (Int64.shift_left !v2h 63);
    v3l := Int64.logor (Int64.shift_right_logical !v3l 1) (Int64.shift_left !v3h 63);
    v4l := Int64.logor (Int64.shift_right_logical !v4l 1) (Int64.shift_left !v4h 63);
    v1h := logxor n1h (Int64.logand r_hi l1);
    v2h := logxor n2h (Int64.logand r_hi l2);
    v3h := logxor n3h (Int64.logand r_hi l3);
    v4h := logxor n4h (Int64.logand r_hi l4)
  done;
  for i = 63 downto 0 do
    let m1 = Int64.neg (Int64.logand (Int64.shift_right_logical x1l i) 1L) in
    let m2 = Int64.neg (Int64.logand (Int64.shift_right_logical x2l i) 1L) in
    let m3 = Int64.neg (Int64.logand (Int64.shift_right_logical x3l i) 1L) in
    let m4 = Int64.neg (Int64.logand (Int64.shift_right_logical x4l i) 1L) in
    z1h := logxor !z1h (Int64.logand !v1h m1);
    z1l := logxor !z1l (Int64.logand !v1l m1);
    z2h := logxor !z2h (Int64.logand !v2h m2);
    z2l := logxor !z2l (Int64.logand !v2l m2);
    z3h := logxor !z3h (Int64.logand !v3h m3);
    z3l := logxor !z3l (Int64.logand !v3l m3);
    z4h := logxor !z4h (Int64.logand !v4h m4);
    z4l := logxor !z4l (Int64.logand !v4l m4);
    let l1 = Int64.neg (Int64.logand !v1l 1L) in
    let l2 = Int64.neg (Int64.logand !v2l 1L) in
    let l3 = Int64.neg (Int64.logand !v3l 1L) in
    let l4 = Int64.neg (Int64.logand !v4l 1L) in
    let n1h = Int64.shift_right_logical !v1h 1 in
    let n2h = Int64.shift_right_logical !v2h 1 in
    let n3h = Int64.shift_right_logical !v3h 1 in
    let n4h = Int64.shift_right_logical !v4h 1 in
    v1l := Int64.logor (Int64.shift_right_logical !v1l 1) (Int64.shift_left !v1h 63);
    v2l := Int64.logor (Int64.shift_right_logical !v2l 1) (Int64.shift_left !v2h 63);
    v3l := Int64.logor (Int64.shift_right_logical !v3l 1) (Int64.shift_left !v3h 63);
    v4l := Int64.logor (Int64.shift_right_logical !v4l 1) (Int64.shift_left !v4h 63);
    v1h := logxor n1h (Int64.logand r_hi l1);
    v2h := logxor n2h (Int64.logand r_hi l2);
    v3h := logxor n3h (Int64.logand r_hi l3);
    v4h := logxor n4h (Int64.logand r_hi l4)
  done;
  ((!z1h, !z1l), (!z2h, !z2l), (!z3h, !z3l), (!z4h, !z4l))

(* ------------------------------------------------------------------ *)
(* Block input for GHASH                                               *)
(* ------------------------------------------------------------------ *)

(** One 16-byte big-endian block at [off], zero-padded past [n]. *)
let load_block s n off =
  let h = ref 0L and l = ref 0L in
  for i = 0 to 7 do
    let p = off + i in
    let b = if p < n then Char.code (String.unsafe_get s p) else 0 in
    h := Int64.logor (Int64.shift_left !h 8) (Int64.of_int b)
  done;
  for i = 0 to 7 do
    let p = off + 8 + i in
    let b = if p < n then Char.code (String.unsafe_get s p) else 0 in
    l := Int64.logor (Int64.shift_left !l 8) (Int64.of_int b)
  done;
  (!h, !l)

(* ------------------------------------------------------------------ *)
(* GHASH                                                               *)
(* ------------------------------------------------------------------ *)

(** The whole [Table] GHASH with the 128-bit entries carried as
    {!Table_simd} vectors: [ghash_table]'s block schedule and index arithmetic,
    one vector XOR per lookup instead of an [Int64] XOR pair. *)
let ghash_table_simd_pair ~byte_tab (h, l) aad ct =
  let na = String.length aad and nc = String.length ct in
  let tab =
    if byte_tab then Table_simd.make_tab_bytes (h, l)
    else Table_simd.make_tab_pos (h, l)
  in
  let mul =
    if byte_tab then Table_simd.mul_bytes tab else Table_simd.mul_pos tab
  in
  let zh = ref 0L and zl = ref 0L in
  let na_blocks = (na + 15) / 16 in
  for k = 0 to na_blocks - 1 do
    let bh, bl = load_block aad na (k * 16) in
    let rh, rl = mul (logxor !zh bh, logxor !zl bl) in
    zh := rh;
    zl := rl
  done;
  let nc_blocks = (nc + 15) / 16 in
  for k = 0 to nc_blocks - 1 do
    let bh, bl = load_block ct nc (k * 16) in
    let rh, rl = mul (logxor !zh bh, logxor !zl bl) in
    zh := rh;
    zl := rl
  done;
  let la = Int64.mul (Int64.of_int na) 8L in
  let lc = Int64.mul (Int64.of_int nc) 8L in
  mul (logxor !zh la, logxor !zl lc)

type ghash = Table | Strict


(** The GHASH of `A || pad || C || pad || lengths` with hash key `(h, l)`. *)
let ghash_table (h, l) aad ct =
  let na = String.length aad and nc = String.length ct in
  let nblocks = ((na + 15) / 16) + ((nc + 15) / 16) + 1 in
  (* The 256-entry byte tables cost ~2 ms to build in the artifact and save
     ~220 ns per block, so they only pay from ~64 KiB of input. *)
  let byte_tab = nblocks >= 4096 in
  let tab = if byte_tab then make_tab_bytes (h, l) else make_tab_pos (h, l) in
  let mul = if byte_tab then gmul_bytes else gmul_pos in
  let zh = ref 0L and zl = ref 0L in
  let na_blocks = (na + 15) / 16 in
  for k = 0 to na_blocks - 1 do
    let bh, bl = load_block aad na (k * 16) in
    let rh, rl = mul tab (logxor !zh bh, logxor !zl bl) in
    zh := rh;
    zl := rl
  done;
  let nc_blocks = (nc + 15) / 16 in
  for k = 0 to nc_blocks - 1 do
    let bh, bl = load_block ct nc (k * 16) in
    let rh, rl = mul tab (logxor !zh bh, logxor !zl bl) in
    zh := rh;
    zl := rl
  done;
  let la = Int64.mul (Int64.of_int na) 8L in
  let lc = Int64.mul (Int64.of_int nc) 8L in
  let rh, rl = mul tab (logxor !zh la, logxor !zl lc) in
  (rh, rl)

(** Table-free GHASH, four-block aggregated, on the `$bytes` kernel.  When the
    wasm v128 backend is compiled in this is one call into
    wasi/nmsimd/nmsimd.wat, whose whole-vector bit-serial multiply is the same
    128 fixed mask iterations; otherwise the direct OCaml code below runs.
    Both are byte-identical (selftest). *)
let ghash_strict_bytes (h, l) aad ct =
  if Nmsimd.bulk_available then begin
    let out = Bytes.create 16 in
    Nmsimd.ghash ~h:(Bytes_util.u64_be h ^ Bytes_util.u64_be l) ~aad ~ct ~out;
    let s = Bytes.unsafe_to_string out in
    (Bytes_util.u64_be_at s 0, Bytes_util.u64_be_at s 8)
  end
  else begin
  let h2 = gmul (h, l) (h, l) in
  let h3 = gmul h2 (h, l) in
  let h4 = gmul h3 (h, l) in
  let zh = ref 0L and zl = ref 0L in
  let g1 = ref 0L and g2 = ref 0L and g3 = ref 0L and g4 = ref 0L in
  let gh2 = ref 0L and gh3 = ref 0L and gh4 = ref 0L and gh1 = ref 0L in
  let n = ref 0 in
  let flush () =
    if !n >= 4 then begin
      let (a1h, a1l), (a2h, a2l), (a3h, a3l), (a4h, a4l) =
        gmul4v
          (logxor !zh !g1, logxor !zl !gh1)
          (!g2, !gh2) (!g3, !gh3) (!g4, !gh4)
          (fst h4, snd h4) (fst h3, snd h3) (fst h2, snd h2) (h, l)
      in
      zh := logxor (logxor (logxor a1h a2h) (logxor a3h a4h)) 0L;
      zl := logxor (logxor (logxor a1l a2l) (logxor a3l a4l)) 0L;
      n := 0
    end
  in
  let feed s =
    let len = String.length s in
    let blocks = (len + 15) / 16 in
    for k = 0 to blocks - 1 do
      let bh, bl = load_block s len (k * 16) in
      (match !n with
      | 0 -> g1 := bh; gh1 := bl
      | 1 -> g2 := bh; gh2 := bl
      | 2 -> g3 := bh; gh3 := bl
      | _ -> g4 := bh; gh4 := bl);
      incr n;
      flush ()
    done
  in
  feed aad;
  feed ct;
  (* remaining 0..3 blocks, then the length block *)
  if !n > 0 then begin
    for k = 0 to !n - 1 do
      let bh = match k with 0 -> !g1 | 1 -> !g2 | 2 -> !g3 | _ -> !g4 in
      let bl = match k with 0 -> !gh1 | 1 -> !gh2 | 2 -> !gh3 | _ -> !gh4 in
      let rh, rl = gmul (logxor !zh bh, logxor !zl bl) (h, l) in
      zh := rh;
      zl := rl
    done;
    n := 0
  end;
  let la = Int64.mul (Int64.of_int (String.length aad)) 8L in
  let lc = Int64.mul (Int64.of_int (String.length ct)) 8L in
  let rh, rl = gmul (logxor !zh la, logxor !zl lc) (h, l) in
  (rh, rl)
  end

(** GHASH according to the selected mode. *)

(* ------------------------------------------------------------------ *)
(* P16: the arena path                                                  *)
(* ------------------------------------------------------------------ *)

(** How a call decides between the `$bytes` kernels and the arena kernels. *)
type arena_mode = Auto | Force | Never

(** True only in a build whose [Nmbuf] is the linear-memory arena *and* whose
    [nmsimd] backend exposes the arena entry points (the shipped wasm
    artifacts).  Native builds stay on the `$bytes`/direct code. *)
let arena_available = Nmsimd.buf_available && Nmbuf.arena_enabled

(** P18: the threshold is zero - the whole-message arena path is always taken
    when the arena is available.

    P16 set 4096 because the `$bytes` kernels below it read the GC arrays in
    place while the arena path paid a copy in and out (0.94x at 1 KiB, 1.11x
    at 4 KiB on the same host; docs/NMBUF.md §7).  That comparison no longer
    exists: the SIMD kernels are C now (wasi/nmsimd/kernel.c) and C cannot
    read a GC array, so `Nmsimd.ctr_xor` and `Nmsimd.ghash` stage through the
    arena themselves - the 1920-byte round-key blob once per kernel call.
    The "legacy" path ([Never]) therefore stages the round keys twice and the
    message twice, while the whole-message path ([Force]) stages everything
    once and wins at *every* size.  Measured in the artifact by
    test/unit/test_nmsimd_v128.ml (docs/KERNEL.md §7), seal Never/Force:
    1.03x at 9 B, 1.04x at 1 KiB, 1.05x at 4 KiB, 1.06x at 64 KiB, 1.07x at
    1 MiB. *)
let arena_threshold = 0

let want_arena mode n =
  match mode with
  | Never -> false
  | Force -> arena_available
  | Auto -> arena_available && n >= arena_threshold

(** The arena GHASH: one [blit_in] per input and one [blit_out] for the tag,
    then the whole block loop runs in the C kernel on linear memory. *)
let ghash_strict_arena (h, l) aad ct =
  let la = String.length aad and lc = String.length ct in
  Nmbuf.with_buffers [ 16; la; lc; 16 ] (fun bufs ->
      match bufs with
      | [ hb; ab; cb; ob ] ->
          Nmbuf.blit_in hb ~dst_off:0
            ~src:(Bytes.of_string (Bytes_util.u64_be h ^ Bytes_util.u64_be l))
            ~src_off:0 ~len:16;
          if la > 0 then
            Nmbuf.blit_in ab ~dst_off:0 ~src:(Bytes.unsafe_of_string aad)
              ~src_off:0 ~len:la;
          if lc > 0 then
            Nmbuf.blit_in cb ~dst_off:0 ~src:(Bytes.unsafe_of_string ct)
              ~src_off:0 ~len:lc;
          Nmsimd.ghash_buf ~h:hb ~aad:ab ~ct:cb ~out:ob;
          let s = Bytes.unsafe_to_string (Nmbuf.to_bytes ob) in
          (Bytes_util.u64_be_at s 0, Bytes_util.u64_be_at s 8)
      | _ -> assert false)

let ghash_strict ~arena (h, l) aad ct =
  if arena then ghash_strict_arena (h, l) aad ct
  else ghash_strict_bytes (h, l) aad ct

let ghash_of ~arena mode h aad ct =
  match mode with
  | Table -> ghash_table h aad ct
  | Strict -> ghash_strict ~arena h aad ct

let default_ghash = Strict

(* ------------------------------------------------------------------ *)
(* GCTR                                                                *)
(* ------------------------------------------------------------------ *)

let pack (h, l) = Bytes_util.u64_be h ^ Bytes_util.u64_be l

let xor_bytes a b =
  let n = String.length a in
  if String.length b <> n then invalid_arg "Aes_gcm: xor length mismatch";
  Bytes.init n (fun i ->
      Char.chr
        (Char.code (String.unsafe_get a i) lxor Char.code (String.unsafe_get b i)))
  |> Bytes.unsafe_to_string

let inc32 (v : int32) =
  if Int32.equal v (-1l) then
    invalid_arg "Aes_gcm: 32-bit counter overflow (message too long)"
  else Int32.add v 1l

(** GCTR over [data] starting at counter 2: the payload keystream.
    The 12-byte nonce prefix is written once into the J0 counter block and only
    the four counter bytes move per block (constant work).

    When the wasm v128 backend is compiled in ([Nmsimd.bulk_available]) the
    whole stream - tail block included - is **one** call into the C kernel
    (wasi/nmsimd/kernel.c): the round keys travel as the 1920-byte bitsliced
    blob of {!Aes_bs.v128_round_keys}, the counter blocks are built inside the
    kernel, and it reads/writes the arena the caller staged into.  There is no
    per-batch boundary crossing and no second call for the tail.
    Otherwise this is the direct OCaml bitslice below — the two produce
    byte-identical output and both are exercised by the selftest
    (docs/NMSIMD.md §4.4, §6). *)
let gctr_bytes (c : Aes_bs.ctx) nonce data =
  let n = String.length data in
  if n = 0 then ""
  else if Nmsimd.bulk_available then begin
    let out = Bytes.create n in
    let iv = nonce ^ "\000\000\000\001" in
    Nmsimd.ctr_xor ~round_keys:(Aes_bs.v128_round_keys c) ~iv ~src:data
      ~dst:out ~first:2l ~len:n;
    Bytes.unsafe_to_string out
  end
  else begin
    let out = Bytes.create n in
    let pad = Bytes.make (16 * Aes_bs.blocks_per_batch) '\000' in
    let batch = Aes_bs.blocks_per_batch in
    for b = 0 to batch - 1 do
      Bytes.blit_string nonce 0 pad (16 * b) 12
    done;
    let scratch = Bytes.create (16 * batch) in
    let ctr = ref 1l in
    let i = ref 0 in
    while !i < n do
      for b = 0 to batch - 1 do
        ctr := inc32 !ctr;
        Bytes.set_int32_be pad ((16 * b) + 12) !ctr
      done;
      let remain = n - !i in
      let full = remain >= 16 * batch in
      if full then begin
        Aes_bs.encrypt_blocks c ~blocks:batch
          ~src:(Bytes.unsafe_to_string pad) ~src_off:0 ~dst:out ~dst_off:!i;
        for k = 0 to (16 * batch) - 1 do
          let p = !i + k in
          Bytes.unsafe_set out p
            (Char.unsafe_chr
               (Char.code (Bytes.unsafe_get out p)
               lxor Char.code (String.unsafe_get data p)))
        done;
        i := !i + (16 * batch)
      end
      else begin
        Aes_bs.encrypt_blocks c ~blocks:batch
          ~src:(Bytes.unsafe_to_string pad) ~src_off:0 ~dst:scratch ~dst_off:0;
        for k = 0 to remain - 1 do
          let p = !i + k in
          Bytes.unsafe_set out p
            (Char.unsafe_chr
               (Char.code (String.unsafe_get data p)
               lxor Char.code (Bytes.unsafe_get scratch k)))
        done;
        i := n
      end
    done;
    Bytes.unsafe_to_string out
  end

(** The same GCTR over the arena: the round keys, J0 and the message are
    staged once, the whole stream (tail included) runs in wasm on linear
    memory, and the result is blitted out once. *)
let gctr_arena (c : Aes_bs.ctx) nonce data =
  let n = String.length data in
  if n = 0 then ""
  else
    Nmbuf.with_buffers [ 1920; 16; n ] (fun bufs ->
        match bufs with
        | [ rkb; ivb; mb ] ->
            Nmbuf.blit_in rkb ~dst_off:0 ~src:(Aes_bs.v128_round_keys c)
              ~src_off:0 ~len:1920;
            Nmbuf.blit_in ivb ~dst_off:0
              ~src:(Bytes.of_string (nonce ^ "\000\000\000\001"))
              ~src_off:0 ~len:16;
            Nmbuf.blit_in mb ~dst_off:0 ~src:(Bytes.unsafe_of_string data)
              ~src_off:0 ~len:n;
            Nmsimd.ctr_xor_buf ~rk:rkb ~iv:ivb ~src:mb ~dst:mb ~first_block:2l
              ~len:n;
            let out = Bytes.create n in
            Nmbuf.blit_out mb ~src_off:0 ~dst:out ~dst_off:0 ~len:n;
            Bytes.unsafe_to_string out
        | _ -> assert false)

let gctr ?(arena = Auto) (c : Aes_bs.ctx) nonce data =
  if want_arena arena (String.length data) then gctr_arena c nonce data
  else gctr_bytes c nonce data

(* ------------------------------------------------------------------ *)
(* Measurement / cross-check helpers                                   *)
(* ------------------------------------------------------------------ *)

(** Raw GCTR over the payload counter schedule.  This is the CTR stream that
    [seal]/[open_] use; it is exposed so the throughput harness can report it
    separately from GHASH (docs/AEAD.md §6).  Same length policy as [seal]. *)
let ctr_xor ?(arena = Never) ~key ~nonce data =
  check_key key;
  check_nonce nonce;
  check_len (String.length data);
  gctr ~arena (Aes_bs.init ~key) nonce data

(** GHASH over `aad || pad || ct || pad || lengths` with an explicit 16-byte
    hash key [h].  Exposed for the benchmark and for cross-checking the two
    implementations; [seal]/[open_] never take this path directly.  The
    default is the `$bytes` kernel so this raw-kernel measurement stays
    comparable across phases; `~arena:Force` measures the arena variant,
    which is what [seal]/[open_] use above {!arena_threshold}. *)
let ghash_bytes ?(ghash = default_ghash) ?(arena = Never) ~h ~aad ~ct () =
  if String.length h <> 16 then invalid_arg "Aes_gcm.ghash_bytes: h must be 16 bytes";
  let hi = Bytes_util.u64_be_at h 0 and lo = Bytes_util.u64_be_at h 8 in
  pack
    (ghash_of ~arena:(want_arena arena (String.length aad + String.length ct))
       ghash (hi, lo) aad ct)

(** The same GHASH with the [Table] path expressed over {!Table_simd}: the
    128-bit entries are one [Nmsimd.Int64x2] each and the per-lookup XOR is one
    [Int64x2.logxor].  [byte_tables] picks the 256-entry byte tables (what
    [ghash_table] uses from 4096 blocks up) instead of the 16-entry nibble
    tables.  Produces byte-identical output to
    [`ghash_bytes ~ghash:Table`]; the selftest checks both table shapes.  A
    reference expression, not a shipped path: docs/NMSIMD.md §6 measures it. *)
let ghash_table_simd ~h ~aad ~ct ~byte_tables =
  if String.length h <> 16 then
    invalid_arg "Aes_gcm.ghash_table_simd: h must be 16 bytes";
  let hi = Bytes_util.u64_be_at h 0 and lo = Bytes_util.u64_be_at h 8 in
  pack (ghash_table_simd_pair ~byte_tab:byte_tables (hi, lo) aad ct)

(* ------------------------------------------------------------------ *)
(* Seal / open                                                         *)
(* ------------------------------------------------------------------ *)

(** One batch gives both H = AES_K(0^16) and AES_K(J0); returns the pair and
    the J0 mask. *)
let prep_j0 (c : Aes_bs.ctx) (j0 : string) =
  let prep = Bytes.make (16 * Aes_bs.blocks_per_batch) '\000' in
  Bytes.blit_string j0 0 prep 16 16;
  let pout = Bytes.create (16 * Aes_bs.blocks_per_batch) in
  Aes_bs.encrypt_blocks c ~blocks:Aes_bs.blocks_per_batch
    ~src:(Bytes.unsafe_to_string prep) ~src_off:0 ~dst:pout ~dst_off:0;
  let pout_s = Bytes.unsafe_to_string pout in
  ( (Bytes_util.u64_be_at pout_s 0, Bytes_util.u64_be_at pout_s 8),
    String.sub pout_s 16 16 )

(** The whole seal on the arena.  One message-sized [blit_in] (the plaintext)
    and one message-sized [blit_out] (ciphertext || tag); the round keys, J0,
    H and AAD are staged once as small constants.  The message is hashed and
    encrypted in the *same* arena buffer, so a 1 MiB object is copied once in
    and once out, never per chunk. *)
let seal_arena (c : Aes_bs.ctx) ~j0 ~h ~j0_mask aad pt =
  let n = String.length pt and la = String.length aad in
  Nmbuf.with_buffers [ 1920; 16; 16; la; n + 16 ] (fun bufs ->
      match bufs with
      | [ rkb; ivb; hb; ab; msg ] ->
          Nmbuf.blit_in rkb ~dst_off:0 ~src:(Aes_bs.v128_round_keys c)
            ~src_off:0 ~len:1920;
          Nmbuf.blit_in ivb ~dst_off:0 ~src:(Bytes.of_string j0) ~src_off:0
            ~len:16;
          Nmbuf.blit_in hb ~dst_off:0
            ~src:(Bytes.of_string (Bytes_util.u64_be (fst h) ^ Bytes_util.u64_be (snd h)))
            ~src_off:0 ~len:16;
          if la > 0 then
            Nmbuf.blit_in ab ~dst_off:0 ~src:(Bytes.unsafe_of_string aad)
              ~src_off:0 ~len:la;
          if n > 0 then
            Nmbuf.blit_in msg ~dst_off:0 ~src:(Bytes.unsafe_of_string pt)
              ~src_off:0 ~len:n;
          let ct = Nmbuf.sub msg ~off:0 ~len:n in
          let tag = Nmbuf.sub msg ~off:n ~len:16 in
          Nmsimd.ctr_xor_buf ~rk:rkb ~iv:ivb ~src:ct ~dst:ct ~first_block:2l
            ~len:n;
          Nmsimd.ghash_buf ~h:hb ~aad:ab ~ct ~out:tag;
          let out = Bytes.create (n + 16) in
          Nmbuf.blit_out msg ~src_off:0 ~dst:out ~dst_off:0 ~len:(n + 16);
          for i = 0 to 15 do
            Bytes.unsafe_set out (n + i)
              (Char.unsafe_chr
                 (Char.code (Bytes.unsafe_get out (n + i))
                 lxor Char.code (String.unsafe_get j0_mask i)))
          done;
          Bytes.unsafe_to_string out
      | _ -> assert false)

(** Authenticated decryption on the arena: verify the tag first (the arena
    body is not decrypted until it does), then GCTR in place and one
    [blit_out].  One message-sized transfer each way. *)
let open_arena (c : Aes_bs.ctx) ~j0 ~h ~j0_mask aad body tag =
  let n = String.length body and la = String.length aad in
  Nmbuf.with_buffers [ 1920; 16; 16; la; n; 16 ] (fun bufs ->
      match bufs with
      | [ rkb; ivb; hb; ab; mb; tb ] ->
          Nmbuf.blit_in rkb ~dst_off:0 ~src:(Aes_bs.v128_round_keys c)
            ~src_off:0 ~len:1920;
          Nmbuf.blit_in ivb ~dst_off:0 ~src:(Bytes.of_string j0) ~src_off:0
            ~len:16;
          Nmbuf.blit_in hb ~dst_off:0
            ~src:
              (Bytes.of_string
                 (Bytes_util.u64_be (fst h) ^ Bytes_util.u64_be (snd h)))
            ~src_off:0 ~len:16;
          if la > 0 then
            Nmbuf.blit_in ab ~dst_off:0 ~src:(Bytes.unsafe_of_string aad)
              ~src_off:0 ~len:la;
          if n > 0 then
            Nmbuf.blit_in mb ~dst_off:0 ~src:(Bytes.unsafe_of_string body)
              ~src_off:0 ~len:n;
          Nmsimd.ghash_buf ~h:hb ~aad:ab ~ct:mb ~out:tb;
          let got = Bytes.unsafe_to_string (Nmbuf.to_bytes tb) in
          let expect = Bytes.create 16 in
          for i = 0 to 15 do
            Bytes.unsafe_set expect i
              (Char.unsafe_chr
                 (Char.code (String.unsafe_get got i)
                 lxor Char.code (String.unsafe_get j0_mask i)))
          done;
          if Bytes_util.equal_ct (Bytes.unsafe_to_string expect) tag then begin
            if n > 0 then
              Nmsimd.ctr_xor_buf ~rk:rkb ~iv:ivb ~src:mb ~dst:mb
                ~first_block:2l ~len:n;
            let plain = Bytes.create n in
            if n > 0 then
              Nmbuf.blit_out mb ~src_off:0 ~dst:plain ~dst_off:0 ~len:n;
            Ok (Bytes.unsafe_to_string plain)
          end
          else Error `Auth
      | _ -> assert false)

(** [seal ~key ~nonce ~aad pt] = ciphertext || 16-byte tag.
    [?ghash] selects the GHASH implementation ([Strict] by default); [?arena]
    selects the buffer representation ([Auto] by default: the arena whenever
    it is available, i.e. always in the shipped artifacts - {!arena_threshold}
    is 0).  [Table] has no arena variant and always takes the direct path. *)
let seal ?(ghash = default_ghash) ?(arena = Auto) ~key ~nonce ~aad pt =
  check_key key;
  check_nonce nonce;
  check_len (String.length pt);
  let c = Aes_bs.init ~key in
  let j0 = nonce ^ "\000\000\000\001" in
  let h, j0_mask = prep_j0 c j0 in
  if want_arena arena (String.length pt) && ghash = Strict then
    seal_arena c ~j0 ~h ~j0_mask aad pt
  else begin
    let ct = gctr_bytes c nonce pt in
    let tag = xor_bytes j0_mask (pack (ghash_of ~arena:false ghash h aad ct)) in
    ct ^ tag
  end

(** Authenticated decryption.  `Ok pt` only when the tag verifies; otherwise
    `Error `Auth` and no plaintext. *)
let open_ ?(ghash = default_ghash) ?(arena = Auto) ~key ~nonce ~aad ct =
  check_key key;
  check_nonce nonce;
  let n = String.length ct in
  if n < tag_size then Error `Auth
  else begin
    let body = String.sub ct 0 (n - tag_size) in
    let tag = String.sub ct (n - tag_size) tag_size in
    check_len (String.length body);
    let c = Aes_bs.init ~key in
    let j0 = nonce ^ "\000\000\000\001" in
    let h, j0_mask = prep_j0 c j0 in
    if want_arena arena (String.length body) && ghash = Strict then
      open_arena c ~j0 ~h ~j0_mask aad body tag
    else
      let expect =
        xor_bytes j0_mask (pack (ghash_of ~arena:false ghash h aad body))
      in
      if Bytes_util.equal_ct expect tag then Ok (gctr_bytes c nonce body)
      else Error `Auth
  end
