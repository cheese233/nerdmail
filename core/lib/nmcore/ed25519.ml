(* Ed25519 (RFC 8032) signing and *strict* verification, in pure OCaml on top
   of `Field25519` and `Scalar25519`.

   **Group.**  edwards25519 in extended twisted-Edwards coordinates
   (X : Y : Z : T), with affine x = X/Z, y = Y/Z and x*y = T/Z, on

     -x^2 + y^2 = 1 + d x^2 y^2,   d = -121665/121666 mod p.

   The neutral element is (0, 1, 1, 0).  `point_add` is the complete
   "add-2008-hwcd-3" formula and `point_double` is "dbl-2008-hwcd", both as
   printed in RFC 8032 §5.1.4 (the RFC's C = T1*2d*T2, D = Z1*2*Z2 form).
   `point_equal` compares X1*Z2 = X2*Z1 and Y1*Z2 = Y2*Z1 projectively.

   **Encoding.**  A point is 32 little-endian bytes: the canonical y with bit
   255 replaced by the least significant bit of the canonical x.  Decoding
   (RFC 8032 §5.1.3) rejects y >= p, rejects a non-square x^2 ratio, rejects
   x = 0 with the sign bit set, and selects the root with the requested
   parity.  The square root is

     x = u v^3 (u v^7)^((p-5)/8),

   with a multiplication by sqrt(-1) = 2^((p-1)/4) when v x^2 = -u, and a
   final verification that v x^2 = u.  Both fixed exponents are public and
   are fed to `Field25519.pow` (which consumes a documented-public exponent).

   **Signing** (RFC 8032 §5.1.6): a = clamp(SHA-512(seed)[0..31]), prefix =
   SHA-512(seed)[32..63], r = reduce512(SHA-512(prefix || M)), R = [r]B,
   h = reduce512(SHA-512(R || A || M)), S = a*h + r mod L.  The clamped `a`
   is *not* reduced modulo L: it is below 2^255 and `Scalar25519.mul_wide`
   handles it directly, which is one fewer place to get the encoding wrong.

   **Verification** is the strict variant required by spec §3.3:

     - pub is 32 bytes and the signature is 64 bytes;
     - R and A decode, with canonical y (y < p) and a square x;
     - R and A are not small-order (8*P != identity);
     - S is a 256-bit little-endian integer with S < L (compared as a
       256-bit value, not modulo L);
     - h = reduce512(SHA-512(R || A || M));
     - [S]B = R + [h]A, with *no* cofactor multiplication.

   Every failure is `Error `Invalid`; nothing in that path raises.

   **Constant-time signing.**  `scalarmult` runs exactly 256 iterations of
   double-then-add, always computes both candidates, and selects with
   `Field25519.cswap`; the scalar bit is never used as a branch condition or
   as an array index.  The scalar reduction's conditional subtraction is also
   mask-based (see `Scalar25519.cond_sub_order`).  Signing computes one
   `scalarmult`; the group operations are the same for every seed.  As with
   X25519 there is no dudect measurement yet (docs/CURVES.md §known gap).

   **Constants.**  The y and x coordinates of B are the RFC 8032 §5.1 values,
   written as little-endian bytes; d is recomputed from -121665/121666 and
   sqrt(-1) from 2^((p-1)/4) instead of being pasted, so a transcription error
   in those two is impossible (tests still pin the base point and all RFC
   vectors). *)

module F = Field25519
module S = Scalar25519

type point = { x : F.t; y : F.t; z : F.t; t : F.t }

let seed_len = 32
let point_len = 32
let signature_len = 64

(* ------------------------------------------------------------------ *)
(* Curve constants                                                     *)
(* ------------------------------------------------------------------ *)

let little_endian (n : int) : string =
  let b = Bytes.make 32 '\000' in
  let v = ref n in
  for i = 0 to 3 do
    Bytes.set b i (Char.chr (!v land 0xFF));
    v := !v lsr 8
  done;
  Bytes.to_string b

(* d = -121665 / 121666.  Both values are small and public. *)
let d =
  let a = F.of_bytes (little_endian 121665) in
  let b = F.of_bytes (little_endian 121666) in
  F.sub F.zero (F.mul a (F.invert b))

let d2 = F.add d d

(* sqrt(-1) = 2^((p-1)/4), a square root of -1 because 2 is a quadratic
   non-residue modulo p = 5 (mod 8).  The exponent (p-1)/4 = 2^253 - 5 is the
   all-ones 253-bit value minus 4, i.e. little-endian fb ff .. ff 1f. *)
let sqrt_m1 =
  let e = Bytes.make 32 '\xff' in
  Bytes.set e 0 '\xfb';
  Bytes.set e 31 '\x1f';
  F.pow (F.of_bytes (little_endian 2)) (Bytes.to_string e)

(* (p-5)/8 = 2^252 - 3, little-endian fd ff .. ff 0f. *)
let sqrt_exponent =
  let e = Bytes.make 32 '\xff' in
  Bytes.set e 0 '\xfd';
  Bytes.set e 31 '\x0f';
  Bytes.to_string e

(* B from RFC 8032 §5.1, little-endian.
   X = 15112221349535400772501151409588531511454012693041857206046113283949847762202
   Y = 46316835694926478169428394003475163141307993866256225615783033603165251855960 *)
let base_x_bytes =
  "\x1a\xd5\x25\x8f\x60\x2d\x56\xc9" ^
  "\xb2\xa7\x25\x95\x60\xc7\x2c\x69" ^
  "\x5c\xdc\xd6\xfd\x31\xe2\xa4\xc0" ^
  "\xfe\x53\x6e\xcd\xd3\x36\x69\x21"

let base_y_bytes =
  "\x58\x66\x66\x66\x66\x66\x66\x66" ^
  "\x66\x66\x66\x66\x66\x66\x66\x66" ^
  "\x66\x66\x66\x66\x66\x66\x66\x66" ^
  "\x66\x66\x66\x66\x66\x66\x66\x66"

(* ------------------------------------------------------------------ *)
(* Point arithmetic                                                    *)
(* ------------------------------------------------------------------ *)

let identity = { x = F.zero; y = F.one; z = F.one; t = F.zero }

let base_point =
  let x = F.of_bytes_unmasked base_x_bytes in
  let y = F.of_bytes_unmasked base_y_bytes in
  { x; y; z = F.one; t = F.mul x y }

let point_add (p : point) (q : point) : point =
  let a = F.mul (F.sub p.y p.x) (F.sub q.y q.x) in
  let b = F.mul (F.add p.y p.x) (F.add q.y q.x) in
  let c = F.mul (F.mul p.t d2) q.t in
  let dd = F.mul_small 2 (F.mul p.z q.z) in
  let e = F.sub b a in
  let f = F.sub dd c in
  let g = F.add dd c in
  let h = F.add b a in
  { x = F.mul e f; y = F.mul g h; t = F.mul e h; z = F.mul f g }

let point_double (p : point) : point =
  let a = F.sq p.x in
  let b = F.sq p.y in
  let c = F.mul_small 2 (F.sq p.z) in
  let h = F.add a b in
  let e = F.sub h (F.sq (F.add p.x p.y)) in
  let g = F.sub a b in
  let f = F.add c g in
  { x = F.mul e f; y = F.mul g h; t = F.mul e h; z = F.mul f g }

let point_equal (p : point) (q : point) : bool =
  F.equal (F.mul p.x q.z) (F.mul q.x p.z)
  && F.equal (F.mul p.y q.z) (F.mul q.y p.z)

let is_identity (p : point) : bool = F.is_zero p.x && F.equal p.y p.z

let is_small_order (p : point) : bool =
  let p2 = point_double p in
  let p4 = point_double p2 in
  is_identity (point_double p4)

(** Select `p` when [b] is true and `q` otherwise, without branching: each
    coordinate goes through `Field25519.cswap` (XOR mask). *)
let point_select (b : bool) (p : point) (q : point) : point =
  let x, _ = F.cswap b q.x p.x in
  let y, _ = F.cswap b q.y p.y in
  let z, _ = F.cswap b q.z p.z in
  let t, _ = F.cswap b q.t p.t in
  { x; y; z; t }

(** [scalarmult k p] = [k]P for a 256-bit scalar.  Fixed 256 iterations; the
    bit only reaches `point_select`.  Ed25519 uses this with the clamped
    signing scalar (< 2^255), with reduced scalars from verification, and with
    L itself in the base-point order test. *)
let scalarmult (k : S.t) (p : point) : point =
  let r = ref identity in
  for i = 255 downto 0 do
    r := point_double !r;
    let sum = point_add !r p in
    r := point_select (S.bit k i = 1) sum !r
  done;
  !r

let point_mul_base (k : S.t) : point = scalarmult k base_point

(* ------------------------------------------------------------------ *)
(* Encoding                                                            *)
(* ------------------------------------------------------------------ *)

let point_encode (p : point) : string =
  let zi = F.invert p.z in
  let x = F.mul p.x zi in
  let y = F.mul p.y zi in
  let out = Bytes.of_string (F.to_bytes y) in
  let sign = Char.code (F.to_bytes x).[0] land 1 in
  if sign = 1 then
    Bytes.set out 31 (Char.chr (Char.code (Bytes.get out 31) lor 0x80));
  Bytes.to_string out

(** RFC 8032 §5.1.3 decoding.  Returns `None` for a non-canonical y, a
    non-square x, the x = 0 with sign-bit case, or any length other than 32. *)
let point_decode (s : string) : point option =
  if String.length s <> point_len then None
  else begin
    let sign = (Char.code (String.unsafe_get s 31) lsr 7) land 1 in
    let yb = Bytes.of_string s in
    Bytes.set yb 31 (Char.chr (Char.code (Bytes.get yb 31) land 0x7f));
    let yb = Bytes.to_string yb in
    let y = F.of_bytes_unmasked yb in
    (* Canonicality: `to_bytes` reduces, so equality is exactly y < p. *)
    if not (String.equal (F.to_bytes y) yb) then None
    else
      let y2 = F.sq y in
      let u = F.sub y2 F.one in
      let v = F.add (F.mul d y2) F.one in
      let v2 = F.sq v in
      let v3 = F.mul v2 v in
      let v7 = F.mul (F.sq v2) v3 in
      let x = F.mul (F.mul u v3) (F.pow (F.mul u v7) sqrt_exponent) in
      let vx2 = F.mul v (F.sq x) in
      let x =
        if F.equal vx2 u then Some x
        else if F.equal vx2 (F.sub F.zero u) then Some (F.mul x sqrt_m1)
        else None
      in
      match x with
      | None -> None
      | Some x ->
        if F.is_zero x then
          if sign = 1 then None
          else Some { x; y; z = F.one; t = F.mul x y }
        else
          let x =
            if (Char.code (F.to_bytes x).[0] land 1) <> sign then
              F.sub F.zero x
            else x
          in
          Some { x; y; z = F.one; t = F.mul x y }
  end

(* ------------------------------------------------------------------ *)
(* Keys, signing, verification                                         *)
(* ------------------------------------------------------------------ *)

let clamp (h : string) : string =
  let b = Bytes.of_string (String.sub h 0 seed_len) in
  Bytes.set b 0 (Char.chr (Char.code (Bytes.get b 0) land 248));
  Bytes.set b 31
    (Char.chr ((Char.code (Bytes.get b 31) land 127) lor 64));
  Bytes.to_string b

let public_of_seed (seed : string) : string =
  if String.length seed <> seed_len then
    invalid_arg "Ed25519.public_of_seed: seed must be 32 bytes";
  let h = Sha512.digest seed in
  point_encode (point_mul_base (S.of_bytes_le (clamp h)))

(** [sign ~seed ~msg] is the 64-byte RFC 8032 signature.  Raises
    [Invalid_argument] only for a seed that is not 32 bytes. *)
let sign ~(seed : string) ~(msg : string) : string =
  if String.length seed <> seed_len then
    invalid_arg "Ed25519.sign: seed must be 32 bytes";
  let h = Sha512.digest seed in
  let a = S.of_bytes_le (clamp h) in
  let prefix = String.sub h seed_len seed_len in
  let public = point_encode (point_mul_base a) in
  let r = S.reduce512 (Sha512.digest (prefix ^ msg)) in
  let r_enc = point_encode (point_mul_base r) in
  let k = S.reduce512 (Sha512.digest (r_enc ^ public ^ msg)) in
  let s = S.muladd a k r in
  r_enc ^ S.to_bytes_le s

let verify ~(pub : string) ~(msg : string) ~(signature : string) :
    (unit, [> `Invalid ]) result =
  if String.length pub <> point_len then Error `Invalid
  else if String.length signature <> signature_len then Error `Invalid
  else
    let r_enc = String.sub signature 0 point_len in
    let s_enc = String.sub signature point_len point_len in
    match point_decode pub with
    | None -> Error `Invalid
    | Some a ->
      (match point_decode r_enc with
      | None -> Error `Invalid
      | Some r ->
        if is_small_order a || is_small_order r then Error `Invalid
        else
          let s = S.of_bytes_le s_enc in
          (* Strict rule of spec §3.3 / RFC 8032 §5.1.7: S is a 256-bit
             integer and must be below L, not merely congruent modulo L. *)
          if S.compare s S.order >= 0 then Error `Invalid
          else
            let k = S.reduce512 (Sha512.digest (r_enc ^ pub ^ msg)) in
            let lhs = point_mul_base s in
            let rhs = point_add r (scalarmult k a) in
            if point_equal lhs rhs then Ok () else Error `Invalid)

let verify_bool ~(pub : string) ~(msg : string) ~(signature : string) : bool =
  match verify ~pub ~msg ~signature with
  | Ok () -> true
  | Error `Invalid -> false

(** Health checks used by the unit suite: the base point must decode to the
    hardcoded point, have order L, and not be small order. *)
let selftest () =
  let b_enc = point_encode base_point in
  [ ("base point encodes to RFC 8032 §5.1", String.equal b_enc
       "\x58\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66\x66");
    ( "base point decodes",
      match point_decode b_enc with
      | Some p -> point_equal p base_point
      | None -> false );
    ("order L kills B", is_identity (scalarmult S.order base_point));
    ("B is not small order", not (is_small_order base_point)) ]