(* RFC 7748 X25519 over field25519.

   The ladder is the RFC 7748 §5 Montgomery ladder, with the constants of
   curve25519 (A = 486662, a24 = 121665).  It is written to be independent of
   the *value* of the scalar:

   - the loop runs exactly 255 times (bits 254 down to 0), because a clamped
     scalar always has bit 254 set, bit 255 clear and the low three bits
     clear;
   - the only use of a scalar bit is as the argument of `Field25519.cswap`,
     which turns it into an all-ones / all-zero mask (see that module);
   - no lookup table and no array index depends on a secret bit;
   - inversion uses a fixed addition chain, not a secret-key-dependent
     exponentiation.

   The final conditional swap is the one after the loop (the `swap` value
   left by the last iteration), exactly as in the RFC's procedure.

   The public API is deliberately total where the RFC gives no error channel:
   `scalarmult` and `public` accept any byte strings, truncating or
   zero-padding them to 32 bytes (documented below), so a malformed caller
   cannot trigger an exception.  `shared` is the checked entry point: it
   rejects a scalar or peer that is not exactly 32 bytes and rejects the
   all-zero output mandated by §3.7.2 / §6.1.

   Wire-level details taken verbatim from RFC 7748:

   - u-coordinates are 32 little-endian bytes; the unused top bit MUST be
     masked (§5) and non-canonical values (p .. 2^255-1) MUST be accepted and
     reduced, not rejected (§5).  `Field25519.of_bytes` masks the bit and the
     field arithmetic reduces modulo p, so both rules hold by construction;
   - clamping is `k[0] &= 248; k[31] &= 127; k[31] |= 64` (§5);
   - the base u-coordinate is 9 (§5.2/§6.1). *)

module F = Field25519

let length = 32

let base_u = "\x09" ^ String.make 31 '\x00'

let clamp (k : string) : string =
  if String.length k <> length then
    invalid_arg "X25519.clamp: scalar must be exactly 32 bytes";
  let b = Bytes.of_string k in
  Bytes.unsafe_set b 0
    (Char.unsafe_chr (Char.code (Bytes.unsafe_get b 0) land 248));
  Bytes.unsafe_set b 31
    (Char.unsafe_chr
       ((Char.code (Bytes.unsafe_get b 31) land 127) lor 64));
  Bytes.unsafe_to_string b

(* Total variant used by the exception-free entry points: a scalar that is
   not 32 bytes is truncated or zero-padded on the right before clamping, so
   `scalarmult`/`public` never raise.  `shared` rejects such a scalar with
   `Error `Bad_scalar` instead of silently padding it. *)
let clamp_total (k : string) = clamp (Bytes_util.pad_right length k)

let u_coordinate (u : string) = Bytes_util.pad_right length u

let all_zero (s : string) =
  let acc = ref 0 in
  for i = 0 to String.length s - 1 do
    acc := !acc lor Char.code (String.unsafe_get s i)
  done;
  !acc = 0

let scalarmult ~(scalar : string) ~(u : string) : string =
  let k = clamp_total scalar in
  let x1 = F.of_bytes (u_coordinate u) in
  let x2 = ref F.one and z2 = ref F.zero in
  let x3 = ref x1 and z3 = ref F.one in
  let swap = ref 0 in
  for t = 254 downto 0 do
    let bit = (Char.code (String.unsafe_get k (t lsr 3)) lsr (t land 7)) land 1 in
    swap := !swap lxor bit;
    let b = !swap = 1 in
    let x2s, x3s = F.cswap b !x2 !x3 in
    let z2s, z3s = F.cswap b !z2 !z3 in
    swap := bit;
    let a = F.add x2s z2s in
    let aa = F.sq a in
    let bmin = F.sub x2s z2s in
    let bb = F.sq bmin in
    let e = F.sub aa bb in
    let c = F.add x3s z3s in
    let d = F.sub x3s z3s in
    let da = F.mul d a in
    let cb = F.mul c bmin in
    x3 := F.sq (F.add da cb);
    z3 := F.mul x1 (F.sq (F.sub da cb));
    x2 := F.mul aa bb;
    z2 := F.mul e (F.add aa (F.mul_small 121665 e))
  done;
  let b = !swap = 1 in
  let x2f, _x3f = F.cswap b !x2 !x3 in
  let z2f, _z3f = F.cswap b !z2 !z3 in
  F.to_bytes (F.mul x2f (F.invert z2f))

let public ~(scalar : string) : string = scalarmult ~scalar ~u:base_u

let shared ~(scalar : string) ~(peer : string) =
  if String.length scalar <> length then Error `Bad_scalar
  else if String.length peer <> length then Error `Bad_peer
  else
    let out = scalarmult ~scalar ~u:peer in
    if all_zero out then Error `Low_order else Ok out

let selftest () =
  let base = scalarmult ~scalar:base_u ~u:base_u in
  [ ("base scalar multiplies base point", String.length base = 32);
    ( "clamp is idempotent",
      clamp (clamp (String.make 32 '\xff')) = clamp (String.make 32 '\xff') );
    ("all-zero is rejected", shared ~scalar:base_u ~peer:(String.make 32 '\000') = Error `Low_order) ]