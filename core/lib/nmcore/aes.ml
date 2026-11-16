(* AES-256 block cipher (FIPS 197) — table-free, branch-free on secret data.

   The specification (§3.4 of docs/CRYPTO-CORE.md) requires "AES 使用无查表的
   常量时间软件实现": no lookup table may be indexed by secret data.  This
   module therefore contains **no S-box table at all**; both the forward and
   the inverse S-box are computed algebraically, and every conditional
   operation is a mask (`0` or `-1`) rather than a branch.

   -----------------------------------------------------------------------
   GF(2^8) arithmetic (FIPS 197 §4.2, polynomial x^8+x^4+x^3+x+1 = 0x11b)
   -----------------------------------------------------------------------
   `gf_mul` is the 8-step Russian-peasant product: a fixed loop count, no
   branch, and the only conditional step is `p ^= a & mask(bit of b)` where
   the mask is `- (b land 1)`.  `square` is not a multiplication at all:
   squaring is linear in characteristic 2, so `(sum a_i x^i)^2` is the XOR of
   the eight public constants `x^(2i) mod 0x11b`, each selected by a mask on
   one bit of the input.  `gf_inv x = x^254` is a fixed addition chain
   (x^2, x^3, x^6, x^7, x^14, x^15, x^30, x^31, x^62, x^63, x^126, x^127,
   x^254 = 7 squarings + 6 multiplications), so it always performs the same
   operations; `inv 0 = 0`, which is exactly what the S-box needs (S(0x00) =
   0x63).

   Affine transforms (FIPS 197 §5.1.1 and §5.3.2).  With byte bit 0 the most
   significant bit, `s = inv ^ rotl1(inv) ^ rotl2(inv) ^ rotl3(inv) ^
   rotl4(inv) ^ 0x63`; the inverse map omits the identity term:
   `inv_affine s = rotl1(s) ^ rotl3(s) ^ rotl6(s) ^ 0x05`.

   -----------------------------------------------------------------------
   Batch inversion — why SubBytes is not 16 independent exponentiations
   -----------------------------------------------------------------------
   A naive SubBytes would run `gf_inv` sixteen times per round (16 x 13 =
   208 GF multiplications).  Instead `invert16` uses the classic batch
   (Montgomery's trick / "prefix products"):

     pre_0 = 1,  pre_{i+1} = pre_i * x_i        (15 multiplications)
     acc = inv(pre_16)                          (13 multiplications)
     out_i = acc * pre_i,  acc = acc * x_i      (31 multiplications)

   for 59 multiplications, an ~3.5x saving.  Zero inputs would make the
   product non-invertible, so each `x_i` is mapped to `x_i | (1 - nz_i)`
   where `nz_i = (x_i + 0xff) lsr 8` is 1 exactly when `x_i <> 0`; the result
   of a zero input is masked back to zero with `land (- nz_i)`.  The whole
   sequence is fixed: no branch, no data-dependent loop bound, and no memory
   access whose *index* depends on secret data (the sixteen array indices are
   the public round-byte positions).  A zero byte costs exactly as much as
   any other byte, so the usual "S-box(0) is free in software" timing signal
   does not exist here.

   -----------------------------------------------------------------------
   Length policy
   -----------------------------------------------------------------------
   `block_size = 16`, `key_size = 32` (AES-256, Nk = 8, Nr = 14).  A wrong
   key or block length is a *programmer* error, not a wire condition: the
   callers in this tree (AES-GCM, the ABI layer) validate lengths before the
   call, so `Invalid_argument` is raised rather than returning a result.
   Nothing else in this module raises, and valid-length operation is total.

   `schedule_of_key` expands the key once (the SubWord calls in the schedule
   also use the algebraic S-box); the convenience `encrypt_block` /
   `decrypt_block` expand it per call, while `encrypt_scheduled` /
   `decrypt_scheduled` let AES-GCM reuse one schedule for a whole message. *)

let block_size = 16
let key_size = 32
let rounds = 14

(* ------------------------------------------------------------------ *)
(* GF(2^8)                                                             *)
(* ------------------------------------------------------------------ *)

(** Multiplication by x, i.e. `xtime` (FIPS 197 §4.2.1).  Branch-free:
    `hi` is `0` or `-1` and only masks the reduction constant. *)
let xtime a =
  let hi = - (a lsr 7) in
  ((a lsl 1) lxor (0x1b land hi)) land 0xff

(** 8-step Russian-peasant multiplication; fixed trip count, mask-selected
    adds.  Both arguments are reduced to a byte first. *)
let gf_mul a b =
  let rec go a b p n =
    if n = 0 then p land 0xff
    else
      let m = - (b land 1) in
      go (xtime a) (b lsr 1) (p lxor (a land m)) (n - 1)
  in
  go (a land 0xff) (b land 0xff) 0 8

(** Squaring as a linear map: the eight constants `x^0, x^2, ..., x^14`
    reduced modulo 0x11b, selected by masks on the input bits.  No table
    lookup and no multiplication. *)
let square a =
  let bit k = - ((a lsr k) land 1) in
  (0x01 land bit 0)
  lxor (0x04 land bit 1)
  lxor (0x10 land bit 2)
  lxor (0x40 land bit 3)
  lxor (0x1b land bit 4)
  lxor (0x6c land bit 5)
  lxor (0xab land bit 6)
  lxor (0x9a land bit 7)

(** `x^254` by a fixed addition chain (7 squarings, 6 multiplications). *)
let gf_inv x =
  let x2 = square x in (* x^2 *)
  let x3 = gf_mul x2 x in
  let x6 = square x3 in
  let x7 = gf_mul x6 x in
  let x14 = square x7 in
  let x15 = gf_mul x14 x in
  let x30 = square x15 in
  let x31 = gf_mul x30 x in
  let x62 = square x31 in
  let x63 = gf_mul x62 x in
  let x126 = square x63 in
  let x127 = gf_mul x126 x in
  square x127

let rotl8 x n = ((x lsl n) lor (x lsr (8 - n))) land 0xff

let affine x =
  (x lxor rotl8 x 1 lxor rotl8 x 2 lxor rotl8 x 3 lxor rotl8 x 4) lxor 0x63

let inv_affine x = (rotl8 x 1 lxor rotl8 x 3 lxor rotl8 x 6) lxor 0x05

(** FIPS 197 §5.1.1 S-box, computed (never looked up). *)
let sbox x = affine (gf_inv (x land 0xff))

(** FIPS 197 §5.3.2 inverse S-box, computed. *)
let inv_sbox x = gf_inv (inv_affine (x land 0xff))

(** Batch inversion of sixteen bytes; returns the inverses with zeros kept
    zero.  See the module comment for the construction and its constant-time
    argument. *)
let invert16 v =
  let pre = Array.make 17 0 in
  pre.(0) <- 1;
  for i = 0 to 15 do
    let x = v.(i) land 0xff in
    let nz = (x + 0xff) lsr 8 in
    pre.(i + 1) <- gf_mul pre.(i) (x lor (1 - nz))
  done;
  let acc = ref (gf_inv pre.(16)) in
  let out = Array.make 16 0 in
  for i = 15 downto 0 do
    let x = v.(i) land 0xff in
    let nz = (x + 0xff) lsr 8 in
    out.(i) <- (gf_mul !acc pre.(i)) land (- nz);
    acc := gf_mul !acc (x lor (1 - nz))
  done;
  out

(* ------------------------------------------------------------------ *)
(* Round transforms                                                    *)
(* ------------------------------------------------------------------ *)

(* The state is column-major: index 4*c + r is row r, column c, which is the
   order the 16 input bytes arrive in (FIPS 197 §3.4). *)

let sub_bytes st =
  let v = Array.copy st in
  let invs = invert16 v in
  for i = 0 to 15 do
    st.(i) <- affine invs.(i)
  done

let inv_sub_bytes st =
  let t = Array.make 16 0 in
  for i = 0 to 15 do
    t.(i) <- inv_affine st.(i)
  done;
  let invs = invert16 t in
  Array.blit invs 0 st 0 16

let shift_rows st =
  let t = Array.copy st in
  for r = 0 to 3 do
    for c = 0 to 3 do
      st.((4 * c) + r) <- t.((4 * ((c + r) land 3)) + r)
    done
  done

let inv_shift_rows st =
  let t = Array.copy st in
  for r = 0 to 3 do
    for c = 0 to 3 do
      st.((4 * c) + r) <- t.((4 * ((c - r + 4) land 3)) + r)
    done
  done

let mix_columns st =
  for c = 0 to 3 do
    let i = 4 * c in
    let a0 = st.(i) and a1 = st.(i + 1) and a2 = st.(i + 2) and a3 = st.(i + 3) in
    let t = a0 lxor a1 lxor a2 lxor a3 in
    st.(i) <- a0 lxor t lxor xtime (a0 lxor a1);
    st.(i + 1) <- a1 lxor t lxor xtime (a1 lxor a2);
    st.(i + 2) <- a2 lxor t lxor xtime (a2 lxor a3);
    st.(i + 3) <- a3 lxor t lxor xtime (a3 lxor a0)
  done

let mul4 a = xtime (xtime a)
let mul8 a = xtime (mul4 a)

(* The inverse MixColumns matrix [0e 0b 0d 09; 09 0e 0b 0d; 0d 09 0e 0b;
   0b 0d 09 0e] built from xtime only (0e = 8^4^2, 0b = 8^2^1,
   0d = 8^4^1, 09 = 8^1). *)
let inv_mix_columns st =
  for c = 0 to 3 do
    let i = 4 * c in
    let a0 = st.(i) and a1 = st.(i + 1) and a2 = st.(i + 2) and a3 = st.(i + 3) in
    let m8 x = mul8 x and m4 x = mul4 x and m2 x = xtime x in
    let e x = m8 x lxor m4 x lxor m2 x in
    let b x = m8 x lxor m2 x lxor x in
    let d x = m8 x lxor m4 x lxor x in
    let n x = m8 x lxor x in
    st.(i) <- e a0 lxor b a1 lxor d a2 lxor n a3;
    st.(i + 1) <- n a0 lxor e a1 lxor b a2 lxor d a3;
    st.(i + 2) <- d a0 lxor n a1 lxor e a2 lxor b a3;
    st.(i + 3) <- b a0 lxor d a1 lxor n a2 lxor e a3
  done

let add_round_key st rk off =
  for i = 0 to 15 do
    st.(i) <- st.(i) lxor rk.(off + i)
  done

(* ------------------------------------------------------------------ *)
(* Key schedule (FIPS 197 §5.2, Nk = 8, Nr = 14)                       *)
(* ------------------------------------------------------------------ *)

(** Expanded key: 60 words = 240 bytes, word i at bytes 4i..4i+3. *)
type schedule = int array

let schedule_of_key key =
  if String.length key <> key_size then
    invalid_arg "Aes.schedule_of_key: key must be 32 bytes";
  let w = Array.make (4 * (rounds + 1) * 4) 0 in
  Array.blit
    (Array.init key_size (fun i -> Char.code (String.unsafe_get key i)))
    0 w 0 key_size;
  let nk = 8 in
  let total = 4 * (rounds + 1) in
  let rcon = ref 1 in
  for i = nk to total - 1 do
    let p = (i - 1) * 4 in
    let t0 = w.(p) and t1 = w.(p + 1) and t2 = w.(p + 2) and t3 = w.(p + 3) in
    let t0, t1, t2, t3 =
      if i land 7 = 0 then
        (* SubWord(RotWord(t)) ^ Rcon *)
        (sbox t1 lxor !rcon, sbox t2, sbox t3, sbox t0)
      else if i land 7 = 4 then (sbox t0, sbox t1, sbox t2, sbox t3)
      else (t0, t1, t2, t3)
    in
    let q = (i - nk) * 4 in
    w.(i * 4) <- w.(q) lxor t0;
    w.((i * 4) + 1) <- w.(q + 1) lxor t1;
    w.((i * 4) + 2) <- w.(q + 2) lxor t2;
    w.((i * 4) + 3) <- w.(q + 3) lxor t3;
    if i land 7 = 0 then rcon := xtime !rcon
  done;
  w

(* ------------------------------------------------------------------ *)
(* Block encryption / decryption                                       *)
(* ------------------------------------------------------------------ *)

let of_block block =
  if String.length block <> block_size then
    invalid_arg "Aes: block must be 16 bytes";
  Array.init 16 (fun i -> Char.code (String.unsafe_get block i))

let to_block st =
  Bytes.init block_size (fun i -> Char.chr (st.(i) land 0xff))
  |> Bytes.unsafe_to_string

(** Encrypt one 16-byte block with an expanded key. *)
let encrypt_scheduled sched block =
  let st = of_block block in
  add_round_key st sched 0;
  for r = 1 to rounds - 1 do
    sub_bytes st;
    shift_rows st;
    mix_columns st;
    add_round_key st sched (16 * r)
  done;
  sub_bytes st;
  shift_rows st;
  add_round_key st sched (16 * rounds);
  to_block st

(** Decrypt one 16-byte block with an expanded key (straight InvCipher;
    round keys are used in reverse order, no equivalent-inverse transform). *)
let decrypt_scheduled sched block =
  let st = of_block block in
  add_round_key st sched (16 * rounds);
  for r = rounds - 1 downto 1 do
    inv_shift_rows st;
    inv_sub_bytes st;
    add_round_key st sched (16 * r);
    inv_mix_columns st
  done;
  inv_shift_rows st;
  inv_sub_bytes st;
  add_round_key st sched 0;
  to_block st

(** Convenience forms; each call expands the key.  Use `schedule_of_key` +
    `encrypt_scheduled` for bulk work (AES-GCM does). *)
let encrypt_block ~key block =
  if String.length key <> key_size then
    invalid_arg "Aes.encrypt_block: key must be 32 bytes";
  encrypt_scheduled (schedule_of_key key) block

(** One 16-byte round key of an expanded schedule (round r = 0..14).  Used by
    the bitsliced `Aes_bs`, which needs each round key as bytes to bitslice it
    once per key; the byte order is the FIPS 197 state order (byte 4c+r).
    @raise Invalid_argument for a round outside 0..14. *)
let round_key sched r =
  if r < 0 || r > rounds then invalid_arg "Aes.round_key: round out of range";
  String.init block_size (fun i -> Char.chr (sched.((16 * r) + i) land 0xff))

let decrypt_block ~key block =
  if String.length key <> key_size then
    invalid_arg "Aes.decrypt_block: key must be 32 bytes";
  decrypt_scheduled (schedule_of_key key) block