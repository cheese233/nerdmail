(* AES-256 (FIPS 197) — constant-time **bitsliced** implementation.

   This module is the fast, portable-SIMD substitute for the byte-at-a-time
   table-free AES in `aes.ml`.  The §3.4 rule ("AES 使用无查表的常量时间软件
   实现") is unchanged: there is no S-box table, no GHASH-style table indexed by
   a secret, and no branch on key or plaintext.  What changes is only *how* the
   computation is arranged.

   -----------------------------------------------------------------------
   Why bitslicing is the portable SIMD substitute
   -----------------------------------------------------------------------
   wasm_of_ocaml 6.5.0 cannot emit `v128` and its `wasm-merge` invocation does
   not pass `--enable-simd` (see docs/SIMD.md and scripts/probes/02-simd-link.sh),
   so a true SIMD kernel is not available to this build.  Bitslicing gets the
   same effect in the portable subset of the language: one 64-bit `Int64` word
   carries one *bit* of many independent AES states, so every boolean gate of
   the S-box operates on 64 state bits at once.  Measured with
   scripts/probes/03..06, Int64 register arithmetic is ~0.2-0.8 ns/op both
   natively and under wasmtime — the same order as an `int` — so 64-way bit
   parallelism is real on this toolchain.

   -----------------------------------------------------------------------
   Layout
   -----------------------------------------------------------------------
   A batch is **16 blocks** (256 bytes).  The state is 4 rows x 8 bit-planes
   of 64-bit words (32 words).  For a word `W[r][p]`, bit `16*c + b` is bit `p`
   of the state byte at (row r, column c) of block `b`:

     * 2 bits index the row of the byte (r = 0..3, AES state byte 4c+r),
     * 2 bits index its column (c = 0..3),
     * 4 bits index one block (b = 0..15),
     * 6 bits are the word index (r*8 + p).

   With this layout:

   * `SubBytes` is the Boyar–Peralta / Käsper–Schwabe 115-gate boolean network
     applied to the 8 planes of one row.  It is applied once per row, so the
     source contains one copy of the network in the round loop; the other rows
     are copied through the same eight "working" refs (16 ref assignments per
     row per round — measurably cheaper than four copies of the circuit, and
     almost free next to the 115 gates themselves).
   * `ShiftRows` is a pure rotation of the 64-bit word: byte (r,c) moves to
     (r, c-r mod 4), and a column is a 16-bit lane, so row r is
     `ror16r`.  Row 0 is the identity, row 1 is `ror 16`, row 2 `ror 32`,
     row 3 `rol 16`.
   * `MixColumns` mixes the four rows at the same lane.  `t = a0^a1^a2^a3`
     is shared by all four outputs, and `xtime` is a *bit-plane* operation:
     `v0 = u7; v1 = u0^u7; v2 = u1; v3 = u2^u7; v4 = u3^u7; v5 = u4;
     v6 = u5; v7 = u6` (three XORs, no per-byte carry), so a whole column
     rotation costs a handful of XORs.
   * `AddRoundKey` XORs a precomputed bitsliced round key: 15 round keys x 32
     words, built once per `ctx` from the algebraic FIPS 197 schedule of
     `aes.ml`.  The key schedule still uses the computed S-box (it runs 60
     times per key, not per block) and is unchanged.

   Layout choice: this is the same 64-way bit parallelism as the standard
   Käsper–Schwabe bitslice (one 128-bit slice per state bit, held as two
   `Int64`, for 8 blocks); only the grouping differs.  Here one 64-bit word is
   a whole (plane, row) slice — four columns x sixteen blocks — so ShiftRows
   costs a single 64-bit rotate, MixColumns a handful of XORs on the four row
   words, and the S-box network still runs on 64 state bits per gate.  Batching
   16 blocks also halves the number of S-box applications per byte compared
   with 8 blocks split over two `Int64` (four row applications for 256 bytes
   instead of eight for 256 bytes).

   The load/store transposition is a 16x8 bit transpose per (row, column) —
   two `transpose8` applications (the classic Hacker's Delight 8x8 bit-matrix
   transpose, an involution) plus 16-bit lane assembly.  `transpose8` is
   exposed for the test that checks it against a bit-by-bit definition.

   -----------------------------------------------------------------------
   Constant time
   -----------------------------------------------------------------------
   1. No table is indexed by anything except the compile-time control flow.
      The only arrays are the *publicly indexed* round-key array of `ctx` and
      the caller's buffers; the round byte positions 0..15 are public.
   2. The data path is a fixed boolean circuit: 115 gates per S-box, 14
      rounds, four row applications — the same operations for every key and
      every plaintext.  There is no `if` on key/plaintext/state, and no loop
      whose bound is derived from a secret value.
   3. Every round key is bitsliced with arithmetic masking
      (`0xffff * ((b lsr p) land 1)`) instead of a test on a key bit.
   4. `encrypt_blocks` loop bounds depend only on `blocks`, which is public
      message length (NMC3 chunk sizes are public metadata).
   5. Tail padding uses a zero-filled scratch buffer, so the number and the
      addresses of the memory operations do not depend on the data.

   The module is deliberately NOT a full cipher suite on its own: there is no
   decryption here (GCM only needs forward AES; `aes.ml` keeps the audited
   InvCipher for the block-cipher tests), and lengths are checked by the
   caller. *)

let block_size = 16
let key_size = 32
let rounds = 14

(** Blocks processed by one bitsliced batch. *)
let blocks_per_batch = 16

(* ------------------------------------------------------------------ *)
(* Word helpers                                                        *)
(* ------------------------------------------------------------------ *)

let ( ^^ ) = Int64.logxor
let ( &&& ) = Int64.logand

let ror x n =
  Int64.logor (Int64.shift_right_logical x n) (Int64.shift_left x (64 - n))

(** Classic 8x8 bit-matrix transpose on a 64-bit word whose bytes are the
    rows.  It is an involution: `transpose8 (transpose8 x) = x`, and
    `bit (byte i of x) j = bit (byte j of transpose8 x) i`. *)
let transpose8 x =
  let t = (x ^^ Int64.shift_right_logical x 7) &&& 0x00AA00AA00AA00AAL in
  let x = x ^^ t ^^ Int64.shift_left t 7 in
  let t = (x ^^ Int64.shift_right_logical x 14) &&& 0x0000CCCC0000CCCCL in
  let x = x ^^ t ^^ Int64.shift_left t 14 in
  let t = (x ^^ Int64.shift_right_logical x 28) &&& 0x00000000F0F0F0F0L in
  x ^^ t ^^ Int64.shift_left t 28

(* ------------------------------------------------------------------ *)
(* Context: bitsliced round keys                                       *)
(* ------------------------------------------------------------------ *)

(** `rk` holds 15 round keys x 32 words, laid out exactly like the state.
    `v128_rk` is the same schedule in the canonical 8-slice layout the wasm
    kernel consumes (15 x 8 x 16 bytes, docs/NMSIMD.md §4.4); it is empty in a
    build without the v128 backend, so native code pays nothing for it. *)
type ctx = { rk : Int64.t array; v128_rk : bytes }

let ctx_size = (rounds + 1) * 32

(** Bytes in the round-key blob the v128 kernel reads: 15 rounds x 8 slices x
    16 bytes. *)
let v128_round_keys_size = (rounds + 1) * 8 * 16

let bitslice_round_key (rk_bytes : string) (out : Int64.t array) base =
  for r = 0 to 3 do
    for p = 0 to 7 do
      (* For each of the four columns, the bit p of round-key byte 4c+r,
         replicated to all 16 blocks of that column's 16-bit lane. *)
      let w = ref 0L in
      for c = 0 to 3 do
        let byte = Char.code (String.unsafe_get rk_bytes ((4 * c) + r)) in
        let lane = 0xFFFF * ((byte lsr p) land 1) in
        w := Int64.logor !w (Int64.shift_left (Int64.of_int lane) (16 * c))
      done;
      out.(base + (8 * r) + p) <- !w
    done
  done

(** [bitslice_round_key_v128 rk_bytes out base] writes one round key into
    [out] in the canonical Käsper-Schwabe slice layout the wasm kernel uses
    (docs/NMSIMD.md §4.4): slice b (0 = least significant bit) holds bit b of
    all 16 round-key bytes, each as a whole byte 0x00/0xFF because all 8 blocks
    of a batch share the key.  [base + 16*b + k] is slice b, byte k.

    The packing is Int64 work (one lane per slice, then little-endian bytes);
    it is *pinned* by test/unit/test_nmsimd_v128.ml, which runs the FIPS 197 and
    SP 800-38A vectors through the wasm kernel and the S-box sweep through the
    same gate network, so a layout slip cannot pass. *)
let write_u64_le (out : Bytes.t) off (w : Int64.t) =
  for i = 0 to 7 do
    Bytes.unsafe_set out (off + i)
      (Char.unsafe_chr
         (Int64.to_int
            (Int64.logand (Int64.shift_right_logical w (8 * i)) 0xFFL)))
  done

let bitslice_round_key_v128 (rk_bytes : string) (out : Bytes.t) base =
  for b = 0 to 7 do
    let lane = ref 0L in
    for k = 0 to 7 do
      let byte = Char.code (String.unsafe_get rk_bytes k) in
      let v = Int64.mul 0xFFL (Int64.of_int ((byte lsr b) land 1)) in
      lane := Int64.logor !lane (Int64.shift_left v (8 * k))
    done;
    write_u64_le out (base + (16 * b)) !lane;
    let lane = ref 0L in
    for k = 0 to 7 do
      let byte = Char.code (String.unsafe_get rk_bytes (8 + k)) in
      let v = Int64.mul 0xFFL (Int64.of_int ((byte lsr b) land 1)) in
      lane := Int64.logor !lane (Int64.shift_left v (8 * k))
    done;
    write_u64_le out (base + (16 * b) + 8) !lane
  done

(** Build the bitsliced context for an AES-256 key.

    The 240-byte schedule is still produced by the audited algebraic key
    schedule of {!Aes} (no table, constant time).  Everything else in the
    block path is this module's bitsliced circuit.

    @raise Invalid_argument if the key is not 32 bytes. *)
let init ~key =
  if String.length key <> key_size then
    invalid_arg "Aes_bs.init: key must be 32 bytes";
  let sched = Aes.schedule_of_key key in
  let rk = Array.make ctx_size 0L in
  for round = 0 to rounds do
    bitslice_round_key (Aes.round_key sched round) rk (round * 32)
  done;
  (* The canonical-slice blob is only needed by the v128 bulk kernel; with the
     scalar/fast backends [Nmsimd.bulk_available] is false and this stays
     empty, so a native build is byte-for-byte unchanged. *)
  let v128_rk =
    if Nmsimd.bulk_available then begin
      let blob = Bytes.make v128_round_keys_size '\000' in
      for round = 0 to rounds do
        bitslice_round_key_v128 (Aes.round_key sched round) blob
          (round * 8 * 16)
      done;
      blob
    end
    else Bytes.empty
  in
  { rk; v128_rk }

(** The canonical-slice round-key blob, for {!Nmsimd.ctr_xor}.  Empty unless
    the v128 backend is compiled in. *)
let v128_round_keys (c : ctx) : bytes = c.v128_rk

(* ------------------------------------------------------------------ *)
(* Transposition: bytes <-> bitsliced planes                           *)
(* ------------------------------------------------------------------ *)

(** Load 16 consecutive blocks from [s] at [off] into the 32-word state.
    Byte j = 4c+r of block b contributes bit p of word r*8+p at bit position
    16c+b.  Two 8-byte gathers and one `transpose8` per (row, column). *)
let load16 s off (w : Int64.t array) =
  for r = 0 to 3 do
    for c = 0 to 3 do
      let j = (4 * c) + r in
      let x_lo = ref 0L and x_hi = ref 0L in
      for b = 0 to 7 do
        let byte =
          Char.code (String.unsafe_get s (off + (16 * b) + j))
        in
        x_lo := Int64.logor !x_lo (Int64.shift_left (Int64.of_int byte) (8 * b));
        let byte =
          Char.code (String.unsafe_get s (off + (16 * (b + 8)) + j))
        in
        x_hi := Int64.logor !x_hi (Int64.shift_left (Int64.of_int byte) (8 * b))
      done;
      let t_lo = transpose8 !x_lo and t_hi = transpose8 !x_hi in
      let sh = 16 * c in
      for p = 0 to 7 do
        let b_lo =
          Int64.to_int (Int64.logand (Int64.shift_right_logical t_lo (8 * p)) 0xFFL)
        in
        let b_hi =
          Int64.to_int (Int64.logand (Int64.shift_right_logical t_hi (8 * p)) 0xFFL)
        in
        let lane = Int64.of_int (b_lo lor (b_hi lsl 8)) in
        let k = (8 * r) + p in
        w.(k) <- Int64.logor w.(k) (Int64.shift_left lane sh)
      done
    done
  done

(** Store the 32-word state as 16 consecutive blocks at [off] of [dst]. *)
let store16 (w : Int64.t array) dst off =
  for r = 0 to 3 do
    for c = 0 to 3 do
      let z_lo = ref 0L and z_hi = ref 0L in
      for p = 0 to 7 do
        let v = w.((8 * r) + p) in
        let b_lo = Int64.to_int (Int64.logand (Int64.shift_right_logical v (16 * c)) 0xFFL) in
        let b_hi =
          Int64.to_int
            (Int64.logand (Int64.shift_right_logical v ((16 * c) + 8)) 0xFFL)
        in
        z_lo := Int64.logor !z_lo (Int64.shift_left (Int64.of_int b_lo) (8 * p));
        z_hi := Int64.logor !z_hi (Int64.shift_left (Int64.of_int b_hi) (8 * p))
      done;
      let y_lo = transpose8 !z_lo and y_hi = transpose8 !z_hi in
      let j = (4 * c) + r in
      for b = 0 to 7 do
        let byte =
          Int64.to_int (Int64.logand (Int64.shift_right_logical y_lo (8 * b)) 0xFFL)
        in
        Bytes.unsafe_set dst (off + (16 * b) + j) (Char.unsafe_chr byte);
        let byte =
          Int64.to_int (Int64.logand (Int64.shift_right_logical y_hi (8 * b)) 0xFFL)
        in
        Bytes.unsafe_set dst (off + (16 * (b + 8)) + j) (Char.unsafe_chr byte)
      done
    done
  done

(* ------------------------------------------------------------------ *)
(* Rounds                                                              *)
(* ------------------------------------------------------------------ *)

(* The 115-gate Boyar-Peralta AES S-box circuit is written out inline at each of the four row call sites below.  It is NOT a function: under wasmtime a helper that takes the eight plane refs as arguments cannot be inlined by the JIT, so every gate boxes its Int64 result - measured 3.4x slower than the same circuit inline (docs/AEAD.md §6).  scripts/probes/07-sbox-bit-order.sh checks this exact gate list against the FIPS 197 S-box for all 256 inputs. *)
(** Encrypt one batch of 16 blocks in place on the 32-word plane state.

    The state lives in *local refs*: `wasmtime`'s JIT keeps them in Wasm
    locals (measured: scripts/probes/05/06 — a per-row function taking the refs
    as arguments is 40x slower because the refs then box, so the circuit is
    inlined and the four rows are rotated through the same eight working refs). *)
let encrypt_batch (c : ctx) (w : Int64.t array) =
  let q00 = ref (Array.unsafe_get w 0)
  and q01 = ref (Array.unsafe_get w 1)
  and q02 = ref (Array.unsafe_get w 2)
  and q03 = ref (Array.unsafe_get w 3)
  and q04 = ref (Array.unsafe_get w 4)
  and q05 = ref (Array.unsafe_get w 5)
  and q06 = ref (Array.unsafe_get w 6)
  and q07 = ref (Array.unsafe_get w 7)
  and q10 = ref (Array.unsafe_get w 8)
  and q11 = ref (Array.unsafe_get w 9)
  and q12 = ref (Array.unsafe_get w 10)
  and q13 = ref (Array.unsafe_get w 11)
  and q14 = ref (Array.unsafe_get w 12)
  and q15 = ref (Array.unsafe_get w 13)
  and q16 = ref (Array.unsafe_get w 14)
  and q17 = ref (Array.unsafe_get w 15)
  and q20 = ref (Array.unsafe_get w 16)
  and q21 = ref (Array.unsafe_get w 17)
  and q22 = ref (Array.unsafe_get w 18)
  and q23 = ref (Array.unsafe_get w 19)
  and q24 = ref (Array.unsafe_get w 20)
  and q25 = ref (Array.unsafe_get w 21)
  and q26 = ref (Array.unsafe_get w 22)
  and q27 = ref (Array.unsafe_get w 23)
  and q30 = ref (Array.unsafe_get w 24)
  and q31 = ref (Array.unsafe_get w 25)
  and q32 = ref (Array.unsafe_get w 26)
  and q33 = ref (Array.unsafe_get w 27)
  and q34 = ref (Array.unsafe_get w 28)
  and q35 = ref (Array.unsafe_get w 29)
  and q36 = ref (Array.unsafe_get w 30)
  and q37 = ref (Array.unsafe_get w 31) in
  let a0 = ref 0L and a1 = ref 0L and a2 = ref 0L and a3 = ref 0L in
  let a4 = ref 0L and a5 = ref 0L and a6 = ref 0L and a7 = ref 0L in
  let b0 = ref 0L and b1 = ref 0L and b2 = ref 0L and b3 = ref 0L in
  let b4 = ref 0L and b5 = ref 0L and b6 = ref 0L and b7 = ref 0L in
  let t0 = ref 0L and t1 = ref 0L and t2 = ref 0L and t3 = ref 0L in
  let t4 = ref 0L and t5 = ref 0L and t6 = ref 0L and t7 = ref 0L in
  (* `s0..s7` keep the pre-MixColumns row 0: row 3's `u = a3 ^ a0` still needs
     the *original* row 0 after row 0 has been overwritten. *)
  let s0 = ref 0L and s1 = ref 0L and s2 = ref 0L and s3 = ref 0L in
  let s4 = ref 0L and s5 = ref 0L and s6 = ref 0L and s7 = ref 0L in
  let rk = c.rk in
  (* round 0 key addition *)
  q00 := Int64.logxor !q00 (Array.unsafe_get rk 0);
  q01 := Int64.logxor !q01 (Array.unsafe_get rk 1);
  q02 := Int64.logxor !q02 (Array.unsafe_get rk 2);
  q03 := Int64.logxor !q03 (Array.unsafe_get rk 3);
  q04 := Int64.logxor !q04 (Array.unsafe_get rk 4);
  q05 := Int64.logxor !q05 (Array.unsafe_get rk 5);
  q06 := Int64.logxor !q06 (Array.unsafe_get rk 6);
  q07 := Int64.logxor !q07 (Array.unsafe_get rk 7);
  q10 := Int64.logxor !q10 (Array.unsafe_get rk 8);
  q11 := Int64.logxor !q11 (Array.unsafe_get rk 9);
  q12 := Int64.logxor !q12 (Array.unsafe_get rk 10);
  q13 := Int64.logxor !q13 (Array.unsafe_get rk 11);
  q14 := Int64.logxor !q14 (Array.unsafe_get rk 12);
  q15 := Int64.logxor !q15 (Array.unsafe_get rk 13);
  q16 := Int64.logxor !q16 (Array.unsafe_get rk 14);
  q17 := Int64.logxor !q17 (Array.unsafe_get rk 15);
  q20 := Int64.logxor !q20 (Array.unsafe_get rk 16);
  q21 := Int64.logxor !q21 (Array.unsafe_get rk 17);
  q22 := Int64.logxor !q22 (Array.unsafe_get rk 18);
  q23 := Int64.logxor !q23 (Array.unsafe_get rk 19);
  q24 := Int64.logxor !q24 (Array.unsafe_get rk 20);
  q25 := Int64.logxor !q25 (Array.unsafe_get rk 21);
  q26 := Int64.logxor !q26 (Array.unsafe_get rk 22);
  q27 := Int64.logxor !q27 (Array.unsafe_get rk 23);
  q30 := Int64.logxor !q30 (Array.unsafe_get rk 24);
  q31 := Int64.logxor !q31 (Array.unsafe_get rk 25);
  q32 := Int64.logxor !q32 (Array.unsafe_get rk 26);
  q33 := Int64.logxor !q33 (Array.unsafe_get rk 27);
  q34 := Int64.logxor !q34 (Array.unsafe_get rk 28);
  q35 := Int64.logxor !q35 (Array.unsafe_get rk 29);
  q36 := Int64.logxor !q36 (Array.unsafe_get rk 30);
  q37 := Int64.logxor !q37 (Array.unsafe_get rk 31);
  for round = 1 to rounds do
    (* ---- SubBytes: four rows through the same inlined circuit ---- *)
    a0 := !q00; a1 := !q01; a2 := !q02; a3 := !q03;
    a4 := !q04; a5 := !q05; a6 := !q06; a7 := !q07;
      begin let x0 = !a7 and x1 = !a6 and x2 = !a5 and x3 = !a4 in
  let x4 = !a3 and x5 = !a2 and x6 = !a1 and x7 = !a0 in
  (* top linear transformation *)
  let y14 = x3 ^^ x5 in
  let y13 = x0 ^^ x6 in
  let y9 = x0 ^^ x3 in
  let y8 = x0 ^^ x5 in
  let t0 = x1 ^^ x2 in
  let y1 = t0 ^^ x7 in
  let y4 = y1 ^^ x3 in
  let y12 = y13 ^^ y14 in
  let y2 = y1 ^^ x0 in
  let y5 = y1 ^^ x6 in
  let y3 = y5 ^^ y8 in
  let t1 = x4 ^^ y12 in
  let y15 = t1 ^^ x5 in
  let y20 = t1 ^^ x1 in
  let y6 = y15 ^^ x7 in
  let y10 = y15 ^^ t0 in
  let y11 = y20 ^^ y9 in
  let y7 = x7 ^^ y11 in
  let y17 = y10 ^^ y11 in
  let y19 = y10 ^^ y8 in
  let y16 = t0 ^^ y11 in
  let y21 = y13 ^^ y16 in
  let y18 = x0 ^^ y16 in
  (* non-linear section *)
  let t2 = y12 &&& y15 in
  let t3 = y3 &&& y6 in
  let t4 = t3 ^^ t2 in
  let t5 = y4 &&& x7 in
  let t6 = t5 ^^ t2 in
  let t7 = y13 &&& y16 in
  let t8 = y5 &&& y1 in
  let t9 = t8 ^^ t7 in
  let t10 = y2 &&& y7 in
  let t11 = t10 ^^ t7 in
  let t12 = y9 &&& y11 in
  let t13 = y14 &&& y17 in
  let t14 = t13 ^^ t12 in
  let t15 = y8 &&& y10 in
  let t16 = t15 ^^ t12 in
  let t17 = t4 ^^ t14 in
  let t18 = t6 ^^ t16 in
  let t19 = t9 ^^ t14 in
  let t20 = t11 ^^ t16 in
  let t21 = t17 ^^ y20 in
  let t22 = t18 ^^ y19 in
  let t23 = t19 ^^ y21 in
  let t24 = t20 ^^ y18 in
  let t25 = t21 ^^ t22 in
  let t26 = t21 &&& t23 in
  let t27 = t24 ^^ t26 in
  let t28 = t25 &&& t27 in
  let t29 = t28 ^^ t22 in
  let t30 = t23 ^^ t24 in
  let t31 = t22 ^^ t26 in
  let t32 = t31 &&& t30 in
  let t33 = t32 ^^ t24 in
  let t34 = t23 ^^ t33 in
  let t35 = t27 ^^ t33 in
  let t36 = t24 &&& t35 in
  let t37 = t36 ^^ t34 in
  let t38 = t27 ^^ t36 in
  let t39 = t29 &&& t38 in
  let t40 = t25 ^^ t39 in
  let t41 = t40 ^^ t37 in
  let t42 = t29 ^^ t33 in
  let t43 = t29 ^^ t40 in
  let t44 = t33 ^^ t37 in
  let t45 = t42 ^^ t41 in
  let z0 = t44 &&& y15 in
  let z1 = t37 &&& y6 in
  let z2 = t33 &&& x7 in
  let z3 = t43 &&& y16 in
  let z4 = t40 &&& y1 in
  let z5 = t29 &&& y7 in
  let z6 = t42 &&& y11 in
  let z7 = t45 &&& y17 in
  let z8 = t41 &&& y10 in
  let z9 = t44 &&& y12 in
  let z10 = t37 &&& y3 in
  let z11 = t33 &&& y4 in
  let z12 = t43 &&& y13 in
  let z13 = t40 &&& y5 in
  let z14 = t29 &&& y2 in
  let z15 = t42 &&& y9 in
  let z16 = t45 &&& y14 in
  let z17 = t41 &&& y8 in
  (* bottom linear transformation *)
  let t46 = z15 ^^ z16 in
  let t47 = z10 ^^ z11 in
  let t48 = z5 ^^ z13 in
  let t49 = z9 ^^ z10 in
  let t50 = z2 ^^ z12 in
  let t51 = z2 ^^ z5 in
  let t52 = z7 ^^ z8 in
  let t53 = z0 ^^ z3 in
  let t54 = z6 ^^ z7 in
  let t55 = z16 ^^ z17 in
  let t56 = z12 ^^ t48 in
  let t57 = t50 ^^ t53 in
  let t58 = z4 ^^ t46 in
  let t59 = z3 ^^ t54 in
  let t60 = t46 ^^ t57 in
  let t61 = z14 ^^ t57 in
  let t62 = t52 ^^ t58 in
  let t63 = t49 ^^ t58 in
  let t64 = z4 ^^ t59 in
  let t65 = t61 ^^ t62 in
  let t66 = z1 ^^ t63 in
  let s0 = t59 ^^ t63 in
  let s6 = t56 ^^ Int64.lognot t62 in
  let s7 = t48 ^^ Int64.lognot t60 in
  let t67 = t64 ^^ t65 in
  let s3 = t53 ^^ t66 in
  let s4 = t51 ^^ t66 in
  let s5 = t47 ^^ t65 in
  let s1 = t64 ^^ Int64.lognot s3 in
  let s2 = t55 ^^ Int64.lognot t67 in
  a7 := s0;
  a6 := s1;
  a5 := s2;
  a4 := s3;
  a3 := s4;
  a2 := s5;
  a1 := s6;
  a0 := s7 end;
    q00 := !a0; q01 := !a1; q02 := !a2; q03 := !a3;
    q04 := !a4; q05 := !a5; q06 := !a6; q07 := !a7;
    a0 := !q10; a1 := !q11; a2 := !q12; a3 := !q13;
    a4 := !q14; a5 := !q15; a6 := !q16; a7 := !q17;
      begin let x0 = !a7 and x1 = !a6 and x2 = !a5 and x3 = !a4 in
  let x4 = !a3 and x5 = !a2 and x6 = !a1 and x7 = !a0 in
  (* top linear transformation *)
  let y14 = x3 ^^ x5 in
  let y13 = x0 ^^ x6 in
  let y9 = x0 ^^ x3 in
  let y8 = x0 ^^ x5 in
  let t0 = x1 ^^ x2 in
  let y1 = t0 ^^ x7 in
  let y4 = y1 ^^ x3 in
  let y12 = y13 ^^ y14 in
  let y2 = y1 ^^ x0 in
  let y5 = y1 ^^ x6 in
  let y3 = y5 ^^ y8 in
  let t1 = x4 ^^ y12 in
  let y15 = t1 ^^ x5 in
  let y20 = t1 ^^ x1 in
  let y6 = y15 ^^ x7 in
  let y10 = y15 ^^ t0 in
  let y11 = y20 ^^ y9 in
  let y7 = x7 ^^ y11 in
  let y17 = y10 ^^ y11 in
  let y19 = y10 ^^ y8 in
  let y16 = t0 ^^ y11 in
  let y21 = y13 ^^ y16 in
  let y18 = x0 ^^ y16 in
  (* non-linear section *)
  let t2 = y12 &&& y15 in
  let t3 = y3 &&& y6 in
  let t4 = t3 ^^ t2 in
  let t5 = y4 &&& x7 in
  let t6 = t5 ^^ t2 in
  let t7 = y13 &&& y16 in
  let t8 = y5 &&& y1 in
  let t9 = t8 ^^ t7 in
  let t10 = y2 &&& y7 in
  let t11 = t10 ^^ t7 in
  let t12 = y9 &&& y11 in
  let t13 = y14 &&& y17 in
  let t14 = t13 ^^ t12 in
  let t15 = y8 &&& y10 in
  let t16 = t15 ^^ t12 in
  let t17 = t4 ^^ t14 in
  let t18 = t6 ^^ t16 in
  let t19 = t9 ^^ t14 in
  let t20 = t11 ^^ t16 in
  let t21 = t17 ^^ y20 in
  let t22 = t18 ^^ y19 in
  let t23 = t19 ^^ y21 in
  let t24 = t20 ^^ y18 in
  let t25 = t21 ^^ t22 in
  let t26 = t21 &&& t23 in
  let t27 = t24 ^^ t26 in
  let t28 = t25 &&& t27 in
  let t29 = t28 ^^ t22 in
  let t30 = t23 ^^ t24 in
  let t31 = t22 ^^ t26 in
  let t32 = t31 &&& t30 in
  let t33 = t32 ^^ t24 in
  let t34 = t23 ^^ t33 in
  let t35 = t27 ^^ t33 in
  let t36 = t24 &&& t35 in
  let t37 = t36 ^^ t34 in
  let t38 = t27 ^^ t36 in
  let t39 = t29 &&& t38 in
  let t40 = t25 ^^ t39 in
  let t41 = t40 ^^ t37 in
  let t42 = t29 ^^ t33 in
  let t43 = t29 ^^ t40 in
  let t44 = t33 ^^ t37 in
  let t45 = t42 ^^ t41 in
  let z0 = t44 &&& y15 in
  let z1 = t37 &&& y6 in
  let z2 = t33 &&& x7 in
  let z3 = t43 &&& y16 in
  let z4 = t40 &&& y1 in
  let z5 = t29 &&& y7 in
  let z6 = t42 &&& y11 in
  let z7 = t45 &&& y17 in
  let z8 = t41 &&& y10 in
  let z9 = t44 &&& y12 in
  let z10 = t37 &&& y3 in
  let z11 = t33 &&& y4 in
  let z12 = t43 &&& y13 in
  let z13 = t40 &&& y5 in
  let z14 = t29 &&& y2 in
  let z15 = t42 &&& y9 in
  let z16 = t45 &&& y14 in
  let z17 = t41 &&& y8 in
  (* bottom linear transformation *)
  let t46 = z15 ^^ z16 in
  let t47 = z10 ^^ z11 in
  let t48 = z5 ^^ z13 in
  let t49 = z9 ^^ z10 in
  let t50 = z2 ^^ z12 in
  let t51 = z2 ^^ z5 in
  let t52 = z7 ^^ z8 in
  let t53 = z0 ^^ z3 in
  let t54 = z6 ^^ z7 in
  let t55 = z16 ^^ z17 in
  let t56 = z12 ^^ t48 in
  let t57 = t50 ^^ t53 in
  let t58 = z4 ^^ t46 in
  let t59 = z3 ^^ t54 in
  let t60 = t46 ^^ t57 in
  let t61 = z14 ^^ t57 in
  let t62 = t52 ^^ t58 in
  let t63 = t49 ^^ t58 in
  let t64 = z4 ^^ t59 in
  let t65 = t61 ^^ t62 in
  let t66 = z1 ^^ t63 in
  let s0 = t59 ^^ t63 in
  let s6 = t56 ^^ Int64.lognot t62 in
  let s7 = t48 ^^ Int64.lognot t60 in
  let t67 = t64 ^^ t65 in
  let s3 = t53 ^^ t66 in
  let s4 = t51 ^^ t66 in
  let s5 = t47 ^^ t65 in
  let s1 = t64 ^^ Int64.lognot s3 in
  let s2 = t55 ^^ Int64.lognot t67 in
  a7 := s0;
  a6 := s1;
  a5 := s2;
  a4 := s3;
  a3 := s4;
  a2 := s5;
  a1 := s6;
  a0 := s7 end;
    q10 := !a0; q11 := !a1; q12 := !a2; q13 := !a3;
    q14 := !a4; q15 := !a5; q16 := !a6; q17 := !a7;
    a0 := !q20; a1 := !q21; a2 := !q22; a3 := !q23;
    a4 := !q24; a5 := !q25; a6 := !q26; a7 := !q27;
      begin let x0 = !a7 and x1 = !a6 and x2 = !a5 and x3 = !a4 in
  let x4 = !a3 and x5 = !a2 and x6 = !a1 and x7 = !a0 in
  (* top linear transformation *)
  let y14 = x3 ^^ x5 in
  let y13 = x0 ^^ x6 in
  let y9 = x0 ^^ x3 in
  let y8 = x0 ^^ x5 in
  let t0 = x1 ^^ x2 in
  let y1 = t0 ^^ x7 in
  let y4 = y1 ^^ x3 in
  let y12 = y13 ^^ y14 in
  let y2 = y1 ^^ x0 in
  let y5 = y1 ^^ x6 in
  let y3 = y5 ^^ y8 in
  let t1 = x4 ^^ y12 in
  let y15 = t1 ^^ x5 in
  let y20 = t1 ^^ x1 in
  let y6 = y15 ^^ x7 in
  let y10 = y15 ^^ t0 in
  let y11 = y20 ^^ y9 in
  let y7 = x7 ^^ y11 in
  let y17 = y10 ^^ y11 in
  let y19 = y10 ^^ y8 in
  let y16 = t0 ^^ y11 in
  let y21 = y13 ^^ y16 in
  let y18 = x0 ^^ y16 in
  (* non-linear section *)
  let t2 = y12 &&& y15 in
  let t3 = y3 &&& y6 in
  let t4 = t3 ^^ t2 in
  let t5 = y4 &&& x7 in
  let t6 = t5 ^^ t2 in
  let t7 = y13 &&& y16 in
  let t8 = y5 &&& y1 in
  let t9 = t8 ^^ t7 in
  let t10 = y2 &&& y7 in
  let t11 = t10 ^^ t7 in
  let t12 = y9 &&& y11 in
  let t13 = y14 &&& y17 in
  let t14 = t13 ^^ t12 in
  let t15 = y8 &&& y10 in
  let t16 = t15 ^^ t12 in
  let t17 = t4 ^^ t14 in
  let t18 = t6 ^^ t16 in
  let t19 = t9 ^^ t14 in
  let t20 = t11 ^^ t16 in
  let t21 = t17 ^^ y20 in
  let t22 = t18 ^^ y19 in
  let t23 = t19 ^^ y21 in
  let t24 = t20 ^^ y18 in
  let t25 = t21 ^^ t22 in
  let t26 = t21 &&& t23 in
  let t27 = t24 ^^ t26 in
  let t28 = t25 &&& t27 in
  let t29 = t28 ^^ t22 in
  let t30 = t23 ^^ t24 in
  let t31 = t22 ^^ t26 in
  let t32 = t31 &&& t30 in
  let t33 = t32 ^^ t24 in
  let t34 = t23 ^^ t33 in
  let t35 = t27 ^^ t33 in
  let t36 = t24 &&& t35 in
  let t37 = t36 ^^ t34 in
  let t38 = t27 ^^ t36 in
  let t39 = t29 &&& t38 in
  let t40 = t25 ^^ t39 in
  let t41 = t40 ^^ t37 in
  let t42 = t29 ^^ t33 in
  let t43 = t29 ^^ t40 in
  let t44 = t33 ^^ t37 in
  let t45 = t42 ^^ t41 in
  let z0 = t44 &&& y15 in
  let z1 = t37 &&& y6 in
  let z2 = t33 &&& x7 in
  let z3 = t43 &&& y16 in
  let z4 = t40 &&& y1 in
  let z5 = t29 &&& y7 in
  let z6 = t42 &&& y11 in
  let z7 = t45 &&& y17 in
  let z8 = t41 &&& y10 in
  let z9 = t44 &&& y12 in
  let z10 = t37 &&& y3 in
  let z11 = t33 &&& y4 in
  let z12 = t43 &&& y13 in
  let z13 = t40 &&& y5 in
  let z14 = t29 &&& y2 in
  let z15 = t42 &&& y9 in
  let z16 = t45 &&& y14 in
  let z17 = t41 &&& y8 in
  (* bottom linear transformation *)
  let t46 = z15 ^^ z16 in
  let t47 = z10 ^^ z11 in
  let t48 = z5 ^^ z13 in
  let t49 = z9 ^^ z10 in
  let t50 = z2 ^^ z12 in
  let t51 = z2 ^^ z5 in
  let t52 = z7 ^^ z8 in
  let t53 = z0 ^^ z3 in
  let t54 = z6 ^^ z7 in
  let t55 = z16 ^^ z17 in
  let t56 = z12 ^^ t48 in
  let t57 = t50 ^^ t53 in
  let t58 = z4 ^^ t46 in
  let t59 = z3 ^^ t54 in
  let t60 = t46 ^^ t57 in
  let t61 = z14 ^^ t57 in
  let t62 = t52 ^^ t58 in
  let t63 = t49 ^^ t58 in
  let t64 = z4 ^^ t59 in
  let t65 = t61 ^^ t62 in
  let t66 = z1 ^^ t63 in
  let s0 = t59 ^^ t63 in
  let s6 = t56 ^^ Int64.lognot t62 in
  let s7 = t48 ^^ Int64.lognot t60 in
  let t67 = t64 ^^ t65 in
  let s3 = t53 ^^ t66 in
  let s4 = t51 ^^ t66 in
  let s5 = t47 ^^ t65 in
  let s1 = t64 ^^ Int64.lognot s3 in
  let s2 = t55 ^^ Int64.lognot t67 in
  a7 := s0;
  a6 := s1;
  a5 := s2;
  a4 := s3;
  a3 := s4;
  a2 := s5;
  a1 := s6;
  a0 := s7 end;
    q20 := !a0; q21 := !a1; q22 := !a2; q23 := !a3;
    q24 := !a4; q25 := !a5; q26 := !a6; q27 := !a7;
    a0 := !q30; a1 := !q31; a2 := !q32; a3 := !q33;
    a4 := !q34; a5 := !q35; a6 := !q36; a7 := !q37;
      begin let x0 = !a7 and x1 = !a6 and x2 = !a5 and x3 = !a4 in
  let x4 = !a3 and x5 = !a2 and x6 = !a1 and x7 = !a0 in
  (* top linear transformation *)
  let y14 = x3 ^^ x5 in
  let y13 = x0 ^^ x6 in
  let y9 = x0 ^^ x3 in
  let y8 = x0 ^^ x5 in
  let t0 = x1 ^^ x2 in
  let y1 = t0 ^^ x7 in
  let y4 = y1 ^^ x3 in
  let y12 = y13 ^^ y14 in
  let y2 = y1 ^^ x0 in
  let y5 = y1 ^^ x6 in
  let y3 = y5 ^^ y8 in
  let t1 = x4 ^^ y12 in
  let y15 = t1 ^^ x5 in
  let y20 = t1 ^^ x1 in
  let y6 = y15 ^^ x7 in
  let y10 = y15 ^^ t0 in
  let y11 = y20 ^^ y9 in
  let y7 = x7 ^^ y11 in
  let y17 = y10 ^^ y11 in
  let y19 = y10 ^^ y8 in
  let y16 = t0 ^^ y11 in
  let y21 = y13 ^^ y16 in
  let y18 = x0 ^^ y16 in
  (* non-linear section *)
  let t2 = y12 &&& y15 in
  let t3 = y3 &&& y6 in
  let t4 = t3 ^^ t2 in
  let t5 = y4 &&& x7 in
  let t6 = t5 ^^ t2 in
  let t7 = y13 &&& y16 in
  let t8 = y5 &&& y1 in
  let t9 = t8 ^^ t7 in
  let t10 = y2 &&& y7 in
  let t11 = t10 ^^ t7 in
  let t12 = y9 &&& y11 in
  let t13 = y14 &&& y17 in
  let t14 = t13 ^^ t12 in
  let t15 = y8 &&& y10 in
  let t16 = t15 ^^ t12 in
  let t17 = t4 ^^ t14 in
  let t18 = t6 ^^ t16 in
  let t19 = t9 ^^ t14 in
  let t20 = t11 ^^ t16 in
  let t21 = t17 ^^ y20 in
  let t22 = t18 ^^ y19 in
  let t23 = t19 ^^ y21 in
  let t24 = t20 ^^ y18 in
  let t25 = t21 ^^ t22 in
  let t26 = t21 &&& t23 in
  let t27 = t24 ^^ t26 in
  let t28 = t25 &&& t27 in
  let t29 = t28 ^^ t22 in
  let t30 = t23 ^^ t24 in
  let t31 = t22 ^^ t26 in
  let t32 = t31 &&& t30 in
  let t33 = t32 ^^ t24 in
  let t34 = t23 ^^ t33 in
  let t35 = t27 ^^ t33 in
  let t36 = t24 &&& t35 in
  let t37 = t36 ^^ t34 in
  let t38 = t27 ^^ t36 in
  let t39 = t29 &&& t38 in
  let t40 = t25 ^^ t39 in
  let t41 = t40 ^^ t37 in
  let t42 = t29 ^^ t33 in
  let t43 = t29 ^^ t40 in
  let t44 = t33 ^^ t37 in
  let t45 = t42 ^^ t41 in
  let z0 = t44 &&& y15 in
  let z1 = t37 &&& y6 in
  let z2 = t33 &&& x7 in
  let z3 = t43 &&& y16 in
  let z4 = t40 &&& y1 in
  let z5 = t29 &&& y7 in
  let z6 = t42 &&& y11 in
  let z7 = t45 &&& y17 in
  let z8 = t41 &&& y10 in
  let z9 = t44 &&& y12 in
  let z10 = t37 &&& y3 in
  let z11 = t33 &&& y4 in
  let z12 = t43 &&& y13 in
  let z13 = t40 &&& y5 in
  let z14 = t29 &&& y2 in
  let z15 = t42 &&& y9 in
  let z16 = t45 &&& y14 in
  let z17 = t41 &&& y8 in
  (* bottom linear transformation *)
  let t46 = z15 ^^ z16 in
  let t47 = z10 ^^ z11 in
  let t48 = z5 ^^ z13 in
  let t49 = z9 ^^ z10 in
  let t50 = z2 ^^ z12 in
  let t51 = z2 ^^ z5 in
  let t52 = z7 ^^ z8 in
  let t53 = z0 ^^ z3 in
  let t54 = z6 ^^ z7 in
  let t55 = z16 ^^ z17 in
  let t56 = z12 ^^ t48 in
  let t57 = t50 ^^ t53 in
  let t58 = z4 ^^ t46 in
  let t59 = z3 ^^ t54 in
  let t60 = t46 ^^ t57 in
  let t61 = z14 ^^ t57 in
  let t62 = t52 ^^ t58 in
  let t63 = t49 ^^ t58 in
  let t64 = z4 ^^ t59 in
  let t65 = t61 ^^ t62 in
  let t66 = z1 ^^ t63 in
  let s0 = t59 ^^ t63 in
  let s6 = t56 ^^ Int64.lognot t62 in
  let s7 = t48 ^^ Int64.lognot t60 in
  let t67 = t64 ^^ t65 in
  let s3 = t53 ^^ t66 in
  let s4 = t51 ^^ t66 in
  let s5 = t47 ^^ t65 in
  let s1 = t64 ^^ Int64.lognot s3 in
  let s2 = t55 ^^ Int64.lognot t67 in
  a7 := s0;
  a6 := s1;
  a5 := s2;
  a4 := s3;
  a3 := s4;
  a2 := s5;
  a1 := s6;
  a0 := s7 end;
    q30 := !a0; q31 := !a1; q32 := !a2; q33 := !a3;
    q34 := !a4; q35 := !a5; q36 := !a6; q37 := !a7;
    (* ---- ShiftRows: row r is ror (16*r) ---- *)
    q10 := ror !q10 16;
    q11 := ror !q11 16;
    q12 := ror !q12 16;
    q13 := ror !q13 16;
    q14 := ror !q14 16;
    q15 := ror !q15 16;
    q16 := ror !q16 16;
    q17 := ror !q17 16;
    q20 := ror !q20 32;
    q21 := ror !q21 32;
    q22 := ror !q22 32;
    q23 := ror !q23 32;
    q24 := ror !q24 32;
    q25 := ror !q25 32;
    q26 := ror !q26 32;
    q27 := ror !q27 32;
    q30 := ror !q30 48;
    q31 := ror !q31 48;
    q32 := ror !q32 48;
    q33 := ror !q33 48;
    q34 := ror !q34 48;
    q35 := ror !q35 48;
    q36 := ror !q36 48;
    q37 := ror !q37 48;
    if round < rounds then begin
      (* ---- MixColumns ---- *)
      t0 := !q00 ^^ !q10 ^^ !q20 ^^ !q30;
      t1 := !q01 ^^ !q11 ^^ !q21 ^^ !q31;
      t2 := !q02 ^^ !q12 ^^ !q22 ^^ !q32;
      t3 := !q03 ^^ !q13 ^^ !q23 ^^ !q33;
      t4 := !q04 ^^ !q14 ^^ !q24 ^^ !q34;
      t5 := !q05 ^^ !q15 ^^ !q25 ^^ !q35;
      t6 := !q06 ^^ !q16 ^^ !q26 ^^ !q36;
      t7 := !q07 ^^ !q17 ^^ !q27 ^^ !q37;
      (* preserve the original row 0 for row 3 below *)
      s0 := !q00;
      s1 := !q01;
      s2 := !q02;
      s3 := !q03;
      s4 := !q04;
      s5 := !q05;
      s6 := !q06;
      s7 := !q07;
      (* row 0: u = a0 ^ a1 *)
      b0 := !q00 ^^ !q10;
      b1 := !q01 ^^ !q11;
      b2 := !q02 ^^ !q12;
      b3 := !q03 ^^ !q13;
      b4 := !q04 ^^ !q14;
      b5 := !q05 ^^ !q15;
      b6 := !q06 ^^ !q16;
      b7 := !q07 ^^ !q17;
      a0 := !b7;
      a1 := !b0 ^^ !b7;
      a2 := !b1;
      a3 := !b2 ^^ !b7;
      a4 := !b3 ^^ !b7;
      a5 := !b4;
      a6 := !b5;
      a7 := !b6;
      q00 := !q00 ^^ !t0 ^^ !a0;
      q01 := !q01 ^^ !t1 ^^ !a1;
      q02 := !q02 ^^ !t2 ^^ !a2;
      q03 := !q03 ^^ !t3 ^^ !a3;
      q04 := !q04 ^^ !t4 ^^ !a4;
      q05 := !q05 ^^ !t5 ^^ !a5;
      q06 := !q06 ^^ !t6 ^^ !a6;
      q07 := !q07 ^^ !t7 ^^ !a7;
      (* row 1: u = a1 ^ a2 *)
      b0 := !q10 ^^ !q20;
      b1 := !q11 ^^ !q21;
      b2 := !q12 ^^ !q22;
      b3 := !q13 ^^ !q23;
      b4 := !q14 ^^ !q24;
      b5 := !q15 ^^ !q25;
      b6 := !q16 ^^ !q26;
      b7 := !q17 ^^ !q27;
      a0 := !b7;
      a1 := !b0 ^^ !b7;
      a2 := !b1;
      a3 := !b2 ^^ !b7;
      a4 := !b3 ^^ !b7;
      a5 := !b4;
      a6 := !b5;
      a7 := !b6;
      q10 := !q10 ^^ !t0 ^^ !a0;
      q11 := !q11 ^^ !t1 ^^ !a1;
      q12 := !q12 ^^ !t2 ^^ !a2;
      q13 := !q13 ^^ !t3 ^^ !a3;
      q14 := !q14 ^^ !t4 ^^ !a4;
      q15 := !q15 ^^ !t5 ^^ !a5;
      q16 := !q16 ^^ !t6 ^^ !a6;
      q17 := !q17 ^^ !t7 ^^ !a7;
      (* row 2: u = a2 ^ a3 *)
      b0 := !q20 ^^ !q30;
      b1 := !q21 ^^ !q31;
      b2 := !q22 ^^ !q32;
      b3 := !q23 ^^ !q33;
      b4 := !q24 ^^ !q34;
      b5 := !q25 ^^ !q35;
      b6 := !q26 ^^ !q36;
      b7 := !q27 ^^ !q37;
      a0 := !b7;
      a1 := !b0 ^^ !b7;
      a2 := !b1;
      a3 := !b2 ^^ !b7;
      a4 := !b3 ^^ !b7;
      a5 := !b4;
      a6 := !b5;
      a7 := !b6;
      q20 := !q20 ^^ !t0 ^^ !a0;
      q21 := !q21 ^^ !t1 ^^ !a1;
      q22 := !q22 ^^ !t2 ^^ !a2;
      q23 := !q23 ^^ !t3 ^^ !a3;
      q24 := !q24 ^^ !t4 ^^ !a4;
      q25 := !q25 ^^ !t5 ^^ !a5;
      q26 := !q26 ^^ !t6 ^^ !a6;
      q27 := !q27 ^^ !t7 ^^ !a7;
      (* row 3: u = a3 ^ a0 (original row 0, kept in s0..s7) *)
      b0 := !q30 ^^ !s0;
      b1 := !q31 ^^ !s1;
      b2 := !q32 ^^ !s2;
      b3 := !q33 ^^ !s3;
      b4 := !q34 ^^ !s4;
      b5 := !q35 ^^ !s5;
      b6 := !q36 ^^ !s6;
      b7 := !q37 ^^ !s7;
      a0 := !b7;
      a1 := !b0 ^^ !b7;
      a2 := !b1;
      a3 := !b2 ^^ !b7;
      a4 := !b3 ^^ !b7;
      a5 := !b4;
      a6 := !b5;
      a7 := !b6;
      q30 := !q30 ^^ !t0 ^^ !a0;
      q31 := !q31 ^^ !t1 ^^ !a1;
      q32 := !q32 ^^ !t2 ^^ !a2;
      q33 := !q33 ^^ !t3 ^^ !a3;
      q34 := !q34 ^^ !t4 ^^ !a4;
      q35 := !q35 ^^ !t5 ^^ !a5;
      q36 := !q36 ^^ !t6 ^^ !a6;
      q37 := !q37 ^^ !t7 ^^ !a7
    end;
    (* ---- AddRoundKey ---- *)
    let o = round * 32 in
    q00 := Int64.logxor !q00 (Array.unsafe_get rk o);
    q01 := Int64.logxor !q01 (Array.unsafe_get rk (o + 1));
    q02 := Int64.logxor !q02 (Array.unsafe_get rk (o + 2));
    q03 := Int64.logxor !q03 (Array.unsafe_get rk (o + 3));
    q04 := Int64.logxor !q04 (Array.unsafe_get rk (o + 4));
    q05 := Int64.logxor !q05 (Array.unsafe_get rk (o + 5));
    q06 := Int64.logxor !q06 (Array.unsafe_get rk (o + 6));
    q07 := Int64.logxor !q07 (Array.unsafe_get rk (o + 7));
    q10 := Int64.logxor !q10 (Array.unsafe_get rk (o + 8));
    q11 := Int64.logxor !q11 (Array.unsafe_get rk (o + 9));
    q12 := Int64.logxor !q12 (Array.unsafe_get rk (o + 10));
    q13 := Int64.logxor !q13 (Array.unsafe_get rk (o + 11));
    q14 := Int64.logxor !q14 (Array.unsafe_get rk (o + 12));
    q15 := Int64.logxor !q15 (Array.unsafe_get rk (o + 13));
    q16 := Int64.logxor !q16 (Array.unsafe_get rk (o + 14));
    q17 := Int64.logxor !q17 (Array.unsafe_get rk (o + 15));
    q20 := Int64.logxor !q20 (Array.unsafe_get rk (o + 16));
    q21 := Int64.logxor !q21 (Array.unsafe_get rk (o + 17));
    q22 := Int64.logxor !q22 (Array.unsafe_get rk (o + 18));
    q23 := Int64.logxor !q23 (Array.unsafe_get rk (o + 19));
    q24 := Int64.logxor !q24 (Array.unsafe_get rk (o + 20));
    q25 := Int64.logxor !q25 (Array.unsafe_get rk (o + 21));
    q26 := Int64.logxor !q26 (Array.unsafe_get rk (o + 22));
    q27 := Int64.logxor !q27 (Array.unsafe_get rk (o + 23));
    q30 := Int64.logxor !q30 (Array.unsafe_get rk (o + 24));
    q31 := Int64.logxor !q31 (Array.unsafe_get rk (o + 25));
    q32 := Int64.logxor !q32 (Array.unsafe_get rk (o + 26));
    q33 := Int64.logxor !q33 (Array.unsafe_get rk (o + 27));
    q34 := Int64.logxor !q34 (Array.unsafe_get rk (o + 28));
    q35 := Int64.logxor !q35 (Array.unsafe_get rk (o + 29));
    q36 := Int64.logxor !q36 (Array.unsafe_get rk (o + 30));
    q37 := Int64.logxor !q37 (Array.unsafe_get rk (o + 31))
  done;
  Array.unsafe_set w 0 !q00;
  Array.unsafe_set w 1 !q01;
  Array.unsafe_set w 2 !q02;
  Array.unsafe_set w 3 !q03;
  Array.unsafe_set w 4 !q04;
  Array.unsafe_set w 5 !q05;
  Array.unsafe_set w 6 !q06;
  Array.unsafe_set w 7 !q07;
  Array.unsafe_set w 8 !q10;
  Array.unsafe_set w 9 !q11;
  Array.unsafe_set w 10 !q12;
  Array.unsafe_set w 11 !q13;
  Array.unsafe_set w 12 !q14;
  Array.unsafe_set w 13 !q15;
  Array.unsafe_set w 14 !q16;
  Array.unsafe_set w 15 !q17;
  Array.unsafe_set w 16 !q20;
  Array.unsafe_set w 17 !q21;
  Array.unsafe_set w 18 !q22;
  Array.unsafe_set w 19 !q23;
  Array.unsafe_set w 20 !q24;
  Array.unsafe_set w 21 !q25;
  Array.unsafe_set w 22 !q26;
  Array.unsafe_set w 23 !q27;
  Array.unsafe_set w 24 !q30;
  Array.unsafe_set w 25 !q31;
  Array.unsafe_set w 26 !q32;
  Array.unsafe_set w 27 !q33;
  Array.unsafe_set w 28 !q34;
  Array.unsafe_set w 29 !q35;
  Array.unsafe_set w 30 !q36;
  Array.unsafe_set w 31 !q37


(* ------------------------------------------------------------------ *)
(* The same kernel over the nmsimd API (P13)                          *)
(* ------------------------------------------------------------------ *)

(** [sbox_planes a0 .. a7] is the 115-gate Boyar-Peralta AES S-box applied
    to the eight bit-planes of one row.  It is the scalar circuit of
    {!encrypt_batch} transcribed once over {!Nmsimd.Int64x2}: the two lanes
    are two rows of the batch, so one application serves two rows, and every
    gate is one [v128] op under the v128 backend (docs/NMSIMD.md Â§6).

    This is the backend-agnostic form of SubBytes.  The default path keeps
    the direct [Int64] circuit below, because with the only backend this
    toolchain can link (the extracted Coq model) the abstraction is orders of
    magnitude slower (docs/NMSIMD.md Â§6); the two are proved byte-identical by
    test/unit/test_nmsimd.ml. *)
let sbox_planes
    (a0 : Nmsimd.Int64x2.t) (a1 : Nmsimd.Int64x2.t) (a2 : Nmsimd.Int64x2.t)
    (a3 : Nmsimd.Int64x2.t) (a4 : Nmsimd.Int64x2.t) (a5 : Nmsimd.Int64x2.t)
    (a6 : Nmsimd.Int64x2.t) (a7 : Nmsimd.Int64x2.t) =
  let ( ^^ ) = Nmsimd.Int64x2.logxor in
  let ( &&& ) = Nmsimd.Int64x2.logand in
let x0 = a7 and x1 = a6 and x2 = a5 and x3 = a4 in
let x4 = a3 and x5 = a2 and x6 = a1 and x7 = a0 in
(* top linear transformation *)
let y14 = x3 ^^ x5 in
let y13 = x0 ^^ x6 in
let y9 = x0 ^^ x3 in
let y8 = x0 ^^ x5 in
let t0 = x1 ^^ x2 in
let y1 = t0 ^^ x7 in
let y4 = y1 ^^ x3 in
let y12 = y13 ^^ y14 in
let y2 = y1 ^^ x0 in
let y5 = y1 ^^ x6 in
let y3 = y5 ^^ y8 in
let t1 = x4 ^^ y12 in
let y15 = t1 ^^ x5 in
let y20 = t1 ^^ x1 in
let y6 = y15 ^^ x7 in
let y10 = y15 ^^ t0 in
let y11 = y20 ^^ y9 in
let y7 = x7 ^^ y11 in
let y17 = y10 ^^ y11 in
let y19 = y10 ^^ y8 in
let y16 = t0 ^^ y11 in
let y21 = y13 ^^ y16 in
let y18 = x0 ^^ y16 in
(* non-linear section *)
let t2 = y12 &&& y15 in
let t3 = y3 &&& y6 in
let t4 = t3 ^^ t2 in
let t5 = y4 &&& x7 in
let t6 = t5 ^^ t2 in
let t7 = y13 &&& y16 in
let t8 = y5 &&& y1 in
let t9 = t8 ^^ t7 in
let t10 = y2 &&& y7 in
let t11 = t10 ^^ t7 in
let t12 = y9 &&& y11 in
let t13 = y14 &&& y17 in
let t14 = t13 ^^ t12 in
let t15 = y8 &&& y10 in
let t16 = t15 ^^ t12 in
let t17 = t4 ^^ t14 in
let t18 = t6 ^^ t16 in
let t19 = t9 ^^ t14 in
let t20 = t11 ^^ t16 in
let t21 = t17 ^^ y20 in
let t22 = t18 ^^ y19 in
let t23 = t19 ^^ y21 in
let t24 = t20 ^^ y18 in
let t25 = t21 ^^ t22 in
let t26 = t21 &&& t23 in
let t27 = t24 ^^ t26 in
let t28 = t25 &&& t27 in
let t29 = t28 ^^ t22 in
let t30 = t23 ^^ t24 in
let t31 = t22 ^^ t26 in
let t32 = t31 &&& t30 in
let t33 = t32 ^^ t24 in
let t34 = t23 ^^ t33 in
let t35 = t27 ^^ t33 in
let t36 = t24 &&& t35 in
let t37 = t36 ^^ t34 in
let t38 = t27 ^^ t36 in
let t39 = t29 &&& t38 in
let t40 = t25 ^^ t39 in
let t41 = t40 ^^ t37 in
let t42 = t29 ^^ t33 in
let t43 = t29 ^^ t40 in
let t44 = t33 ^^ t37 in
let t45 = t42 ^^ t41 in
let z0 = t44 &&& y15 in
let z1 = t37 &&& y6 in
let z2 = t33 &&& x7 in
let z3 = t43 &&& y16 in
let z4 = t40 &&& y1 in
let z5 = t29 &&& y7 in
let z6 = t42 &&& y11 in
let z7 = t45 &&& y17 in
let z8 = t41 &&& y10 in
let z9 = t44 &&& y12 in
let z10 = t37 &&& y3 in
let z11 = t33 &&& y4 in
let z12 = t43 &&& y13 in
let z13 = t40 &&& y5 in
let z14 = t29 &&& y2 in
let z15 = t42 &&& y9 in
let z16 = t45 &&& y14 in
let z17 = t41 &&& y8 in
(* bottom linear transformation *)
let t46 = z15 ^^ z16 in
let t47 = z10 ^^ z11 in
let t48 = z5 ^^ z13 in
let t49 = z9 ^^ z10 in
let t50 = z2 ^^ z12 in
let t51 = z2 ^^ z5 in
let t52 = z7 ^^ z8 in
let t53 = z0 ^^ z3 in
let t54 = z6 ^^ z7 in
let t55 = z16 ^^ z17 in
let t56 = z12 ^^ t48 in
let t57 = t50 ^^ t53 in
let t58 = z4 ^^ t46 in
let t59 = z3 ^^ t54 in
let t60 = t46 ^^ t57 in
let t61 = z14 ^^ t57 in
let t62 = t52 ^^ t58 in
let t63 = t49 ^^ t58 in
let t64 = z4 ^^ t59 in
let t65 = t61 ^^ t62 in
let t66 = z1 ^^ t63 in
let s0 = t59 ^^ t63 in
let s6 = t56 ^^ Nmsimd.Int64x2.lognot t62 in
let s7 = t48 ^^ Nmsimd.Int64x2.lognot t60 in
let t67 = t64 ^^ t65 in
let s3 = t53 ^^ t66 in
let s4 = t51 ^^ t66 in
let s5 = t47 ^^ t65 in
let s1 = t64 ^^ Nmsimd.Int64x2.lognot s3 in
let s2 = t55 ^^ Nmsimd.Int64x2.lognot t67 in
  (s7, s6, s5, s4, s3, s2, s1, s0)

(** ShiftRows as a byte permutation of the 16 bytes of the vector: lane 0 is
    row [2r], lane 1 row [2r+1]; row [r] is "rotate right by [16r] bits",
    which is a rotation of that row's eight bytes by [2r].  WebAssembly's
    [i8x16.shuffle] is exactly the primitive for this. *)
let shuffle01 = [| 0; 1; 2; 3; 4; 5; 6; 7; 10; 11; 12; 13; 14; 15; 8; 9 |]
let shuffle23 = [| 4; 5; 6; 7; 0; 1; 2; 3; 14; 15; 8; 9; 10; 11; 12; 13 |]

(** Exchange the two 64-bit lanes (one [i8x16.shuffle]). *)
let swap_lanes = [| 8; 9; 10; 11; 12; 13; 14; 15; 0; 1; 2; 3; 4; 5; 6; 7 |]

(** Pack the 32-word plane state into 16 vectors: vector [k] ([k < 8]) holds
    plane [k] of rows 0 and 1 in its two lanes; vector [8 + k] holds plane
    [k] of rows 2 and 3. *)
let vectors_of_words (w : Int64.t array) : Nmsimd.Int64x2.t array =
  Array.init 16 (fun k ->
      if k < 8 then Nmsimd.Int64x2.of_uint64_pair w.(k) w.(8 + k)
      else Nmsimd.Int64x2.of_uint64_pair w.(8 + k) w.(16 + k))

(** Inverse of {!vectors_of_words}: write the 32 plane words back. *)
let words_of_vectors (v : Nmsimd.Int64x2.t array) (w : Int64.t array) : unit =
  for k = 0 to 7 do
    let lo, hi = Nmsimd.Int64x2.to_uint64_pair v.(k) in
    w.(k) <- lo;
    w.(8 + k) <- hi
  done;
  for k = 8 to 15 do
    let lo, hi = Nmsimd.Int64x2.to_uint64_pair v.(k) in
    w.(8 + k) <- lo;
    w.(16 + k) <- hi
  done

(** Encrypt one batch of 16 blocks on the {!Nmsimd.Int64x2} state.

    SubBytes is applied to two rows at a time (the 115-gate network run twice
    instead of four times), ShiftRows is an [Int8x16.shuffle] of each vector,
    MixColumns is the bit-plane [xtime] network with the lane swap done by a
    second shuffle, and AddRoundKey is a vector [logxor] against the
    precomputed bitsliced round key.  Every operation is one call of the
    [nmsimd] API, so the same source is the kernel under any backend. *)
let encrypt_batch_simd (c : ctx) (v : Nmsimd.Int64x2.t array) : unit =
  let module X2 = Nmsimd.Int64x2 in
  let module X8 = Nmsimd.Int8x16 in
  let rk = c.rk in
  let key i o =
    if i < 8 then X2.of_uint64_pair rk.(o + i) rk.(o + 8 + i)
    else X2.of_uint64_pair rk.(o + 8 + i) rk.(o + 16 + i)
  in
  let xor = X2.logxor in
  let swap x = X8.shuffle swap_lanes x in
  let dup_lane0 x = X2.replace_lane x 1 (X2.extract_lane x 0) in
  let xtime (u : Nmsimd.Int64x2.t array) : Nmsimd.Int64x2.t array =
    [| u.(7); xor u.(0) u.(7); u.(1); xor u.(2) u.(7);
       xor u.(3) u.(7); u.(4); u.(5); u.(6) |]
  in
  let blend a b = X2.replace_lane a 1 (X2.extract_lane b 0) in
  let add_round_key o =
    for i = 0 to 15 do
      v.(i) <- xor v.(i) (key i o)
    done
  in
  add_round_key 0;
  for round = 1 to rounds do
    (* SubBytes: rows 0/1 then rows 2/3, one network application each. *)
    let s0, s1, s2, s3, s4, s5, s6, s7 =
      sbox_planes v.(0) v.(1) v.(2) v.(3) v.(4) v.(5) v.(6) v.(7)
    in
    v.(0) <- s0; v.(1) <- s1; v.(2) <- s2; v.(3) <- s3;
    v.(4) <- s4; v.(5) <- s5; v.(6) <- s6; v.(7) <- s7;
    let s0, s1, s2, s3, s4, s5, s6, s7 =
      sbox_planes v.(8) v.(9) v.(10) v.(11) v.(12) v.(13) v.(14) v.(15)
    in
    v.(8) <- s0; v.(9) <- s1; v.(10) <- s2; v.(11) <- s3;
    v.(12) <- s4; v.(13) <- s5; v.(14) <- s6; v.(15) <- s7;
    (* ShiftRows *)
    for i = 0 to 7 do v.(i) <- X8.shuffle shuffle01 v.(i) done;
    for i = 8 to 15 do v.(i) <- X8.shuffle shuffle23 v.(i) done;
    if round < rounds then begin
      (* MixColumns: t = a0^a1^a2^a3, per-plane [xtime] of a_r ^ a_{r+1}. *)
      let sa = Array.init 8 (fun p -> xor v.(p) (swap v.(p))) in
      let sb = Array.init 8 (fun p -> xor v.(8 + p) (swap v.(8 + p))) in
      let d = Array.init 8 (fun p -> xor (swap v.(p)) v.(8 + p)) in
      let e = Array.init 8 (fun p -> xor (swap v.(8 + p)) v.(p)) in
      let u1 = Array.map dup_lane0 d in
      let u3 = Array.map dup_lane0 e in
      let w0 = xtime sa and w1 = xtime u1 in
      let w2 = xtime sb and w3 = xtime u3 in
      for p = 0 to 7 do
        let tt = xor sa.(p) sb.(p) in
        v.(p) <- xor (xor v.(p) tt) (blend w0.(p) w1.(p));
        v.(8 + p) <- xor (xor v.(8 + p) tt) (blend w2.(p) w3.(p))
      done
    end;
    add_round_key (round * 32)
  done

(** [encrypt_blocks_simd] is {!encrypt_blocks} with the {!Nmsimd} kernel.  It
    is byte-for-byte identical (test/unit/test_nmsimd.ml, group ["aes"]) and
    is the reference for the backend-agnostic expression; it is not the
    default path because the only backend this toolchain can link today is
    the extracted Coq model (docs/NMSIMD.md Â§6). *)
let encrypt_blocks_simd (c : ctx) ~(blocks : int) ~(src : string)
    ~(src_off : int) ~(dst : Bytes.t) ~(dst_off : int) : unit =
  if blocks < 1 then
    invalid_arg "Aes_bs.encrypt_blocks_simd: blocks must be >= 1";
  if src_off < 0 || dst_off < 0 then
    invalid_arg "Aes_bs.encrypt_blocks_simd: negative offset";
  let need = blocks * block_size in
  if src_off + need > String.length src then
    invalid_arg "Aes_bs.encrypt_blocks_simd: source too short";
  if dst_off + need > Bytes.length dst then
    invalid_arg "Aes_bs.encrypt_blocks_simd: destination too short";
  let w = Array.make 32 0L in
  let full = blocks / blocks_per_batch in
  for g = 0 to full - 1 do
    let off = src_off + (g * blocks_per_batch * block_size) in
    for i = 0 to 31 do w.(i) <- 0L done;
    load16 src off w;
    let v = vectors_of_words w in
    encrypt_batch_simd c v;
    words_of_vectors v w;
    store16 w dst (dst_off + (g * blocks_per_batch * block_size))
  done;
  let tail = blocks - (full * blocks_per_batch) in
  if tail > 0 then begin
    let pad = Bytes.make (blocks_per_batch * block_size) '\000' in
    let tail_off = src_off + (full * blocks_per_batch * block_size) in
    Bytes.blit_string src tail_off pad 0 (tail * block_size);
    for i = 0 to 31 do w.(i) <- 0L done;
    load16 (Bytes.unsafe_to_string pad) 0 w;
    let v = vectors_of_words w in
    encrypt_batch_simd c v;
    words_of_vectors v w;
    let out = Bytes.make (blocks_per_batch * block_size) '\000' in
    store16 w out 0;
    Bytes.blit out 0 dst (dst_off + (full * blocks_per_batch * block_size))
      (tail * block_size)
  end

(* ------------------------------------------------------------------ *)
(* Public block API                                                    *)
(* ------------------------------------------------------------------ *)

(** [encrypt_blocks ctx ~blocks ~src ~src_off ~dst ~dst_off] encrypts
    [blocks] (>= 1) 16-byte blocks from [src] and writes them to [dst].

    A final group with fewer than 16 blocks is zero-padded to a full batch;
    the padding blocks are computed (constant work, independent of the tail
    length) and discarded.

    @raise Invalid_argument if [blocks < 1], a buffer is too short, or an
    offset is negative. *)
let encrypt_blocks (c : ctx) ~(blocks : int) ~(src : string) ~(src_off : int)
    ~(dst : Bytes.t) ~(dst_off : int) : unit =
  if blocks < 1 then invalid_arg "Aes_bs.encrypt_blocks: blocks must be >= 1";
  if src_off < 0 || dst_off < 0 then
    invalid_arg "Aes_bs.encrypt_blocks: negative offset";
  let need = blocks * block_size in
  if src_off + need > String.length src then
    invalid_arg "Aes_bs.encrypt_blocks: source too short";
  if dst_off + need > Bytes.length dst then
    invalid_arg "Aes_bs.encrypt_blocks: destination too short";
  let w = Array.make 32 0L in
  let full = blocks / blocks_per_batch in
  for g = 0 to full - 1 do
    let off = src_off + (g * blocks_per_batch * block_size) in
    for i = 0 to 31 do
      w.(i) <- 0L
    done;
    load16 src off w;
    encrypt_batch c w;
    store16 w dst (dst_off + (g * blocks_per_batch * block_size))
  done;
  let tail = blocks - (full * blocks_per_batch) in
  if tail > 0 then begin
    let pad = Bytes.make (blocks_per_batch * block_size) '\000' in
    let tail_off = src_off + (full * blocks_per_batch * block_size) in
    Bytes.blit_string src tail_off pad 0 (tail * block_size);
    for i = 0 to 31 do
      w.(i) <- 0L
    done;
    load16 (Bytes.unsafe_to_string pad) 0 w;
    encrypt_batch c w;
    let out = Bytes.make (blocks_per_batch * block_size) '\000' in
    store16 w out 0;
    Bytes.blit out 0 dst (dst_off + (full * blocks_per_batch * block_size))
      (tail * block_size)
  end

(** [encrypt_block ctx block] is the encryption of one 16-byte block.

    @raise Invalid_argument if the block is not 16 bytes. *)
let encrypt_block (c : ctx) (block : string) : string =
  if String.length block <> block_size then
    invalid_arg "Aes_bs.encrypt_block: block must be 16 bytes";
  let out = Bytes.create block_size in
  encrypt_blocks c ~blocks:1 ~src:block ~src_off:0 ~dst:out ~dst_off:0;
  Bytes.unsafe_to_string out