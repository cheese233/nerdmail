(* RFC 7748 X25519 and GF(2^255-19) tests.

   Vector provenance: https://www.rfc-editor.org/rfc/rfc7748.txt, fetched
   2026-11-15 and copied verbatim.

   - §5.2 X25519 vectors 1 and 2 (scalar, u-coordinate, output).
   - §5.2 iterated ladder: k = u = the base u-coordinate 9; after one
     iteration 422c8e7a..., after 1,000 iterations 684cf59b...  The 1,000,000
     iteration answer is 7c3911e0ab2586fd864497297e575e6f3bc601c0883c30df5f4dd2d24f665424
     (exact RFC value) but the case is disabled here: at the measured cost of
     one scalar multiplication it would add many minutes to every gate run.
     It can be reproduced by iterating the same step one million times.
   - §6.1 Diffie-Hellman: Alice/Bob private and public keys and the shared
     secret.  These are also the values pinned in the phase brief; they match
     the RFC byte for byte.
   - §5 rules that are easy to get wrong: the top bit of the u-coordinate is
     masked, and non-canonical u-coordinates (p .. 2^255-1) are accepted and
     reduced instead of rejected.

   Property tests use a fixed `Random.State` seed, so a failure is
   reproducible.  Every expected byte string below was cross-checked against
   the RFC text, not against this implementation. *)

module F = Nmcore.Field25519
module X = Nmcore.X25519
module Bytes_util = Nmcore.Bytes_util

let of_hex s =
  match Bytes_util.hex_decode s with
  | Ok v -> v
  | Error `Hex -> Alcotest.fail "bad test hex"

let to_hex = Bytes_util.hex_encode

let check_hex name expected got =
  Alcotest.(check string) name expected (to_hex got)

let check_field name expected got =
  Alcotest.(check string) name (F.to_bytes expected) (F.to_bytes got)

let expect_ok name r =
  match r with
  | Ok v -> v
  | Error _ -> Alcotest.fail (name ^ ": expected Ok, got Error")

let random = Random.State.make [| 0x4E4D; 0x5034; 0x5832; 0x3535 |]

let rand_bytes n =
  String.init n (fun _ -> Char.unsafe_chr (Random.State.int random 256))

let zeros32 = String.make 32 '\x00'

(* ------------------------------------------------------------------ *)
(* RFC 7748 §5.2                                                       *)
(* ------------------------------------------------------------------ *)

let rfc_7748_5_2 () =
  let k1 = of_hex "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4" in
  let u1 = of_hex "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c" in
  check_hex "vector 1"
    "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
    (X.scalarmult ~scalar:k1 ~u:u1);
  let k2 = of_hex "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d" in
  let u2 = of_hex "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493" in
  check_hex "vector 2"
    "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"
    (X.scalarmult ~scalar:k2 ~u:u2)

let rfc_7748_iterated () =
  let step ~k ~u =
    (* "set k to the result of calling the function and u to the old k" *)
    let k' = X.scalarmult ~scalar:k ~u in
    (k', k)
  in
  let k, u = step ~k:X.base_u ~u:X.base_u in
  check_hex "after 1 iteration"
    "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079" k;
  let k = ref k and u = ref u in
  for _ = 2 to 1000 do
    let k', u' = step ~k:!k ~u:!u in
    k := k';
    u := u'
  done;
  check_hex "after 1000 iterations"
    "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51" !k

(* ------------------------------------------------------------------ *)
(* RFC 7748 §6.1                                                       *)
(* ------------------------------------------------------------------ *)

let alice_priv = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
let alice_pub = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
let bob_priv = "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"
let bob_pub = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
let dh_shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"

let rfc_7748_6_1 () =
  check_hex "Alice public" alice_pub (X.public ~scalar:(of_hex alice_priv));
  check_hex "Bob public" bob_pub (X.public ~scalar:(of_hex bob_priv));
  let a = of_hex alice_priv and b = of_hex bob_priv in
  let ka = X.public ~scalar:a and kb = X.public ~scalar:b in
  check_hex "Alice -> Bob" dh_shared (expect_ok "shared a kb" (X.shared ~scalar:a ~peer:kb));
  check_hex "Bob -> Alice" dh_shared (expect_ok "shared b ka" (X.shared ~scalar:b ~peer:ka));
  check_hex "scalarmult agrees"
    dh_shared
    (X.scalarmult ~scalar:a ~u:kb)

(* ------------------------------------------------------------------ *)
(* Clamping (§5)                                                       *)
(* ------------------------------------------------------------------ *)

let clamping () =
  let check_one k =
    let c = X.clamp k in
    Alcotest.(check int) "length" 32 (String.length c);
    Alcotest.(check int) "low three bits cleared" 0 (Char.code c.[0] land 7);
    Alcotest.(check int) "bit 255 cleared" 0 (Char.code c.[31] land 0x80);
    Alcotest.(check int) "bit 254 set" 0x40 (Char.code c.[31] land 0x40);
    Alcotest.(check string) "idempotent" (to_hex c) (to_hex (X.clamp c))
  in
  for _ = 1 to 32 do
    check_one (rand_bytes 32)
  done;
  let all_ff = String.make 32 '\xff' in
  Alcotest.(check string) "0xff scalar"
    (to_hex (String.init 32 (fun i -> if i = 0 then '\xf8' else if i = 31 then '\x7f' else '\xff')))
    (to_hex (X.clamp all_ff));
  (match X.clamp (String.make 31 '\x00') with
  | _ -> Alcotest.fail "clamp accepted 31 bytes"
  | exception Invalid_argument _ -> ())

(* ------------------------------------------------------------------ *)
(* Field arithmetic base                                               *)
(* ------------------------------------------------------------------ *)

let one_bytes = "\x01" ^ String.make 31 '\x00'
let zeros_bytes = String.make 32 '\x00'

let field_arithmetic () =
  (* p = 2^255 - 19 encodes to ed ff .. ff 7f and is 0 in the field. *)
  let p_bytes =
    "\xed" ^ String.make 30 '\xff' ^ "\x7f"
  in
  Alcotest.(check string) "p reduces to 0" zeros_bytes
    (F.to_bytes (F.of_bytes p_bytes));
  Alcotest.(check bool) "p is zero" true (F.is_zero (F.of_bytes p_bytes));
  (* p - 1 is -1. *)
  let minus_one = F.sub F.zero F.one in
  Alcotest.(check string) "-1 encoding"
    ("\xec" ^ String.make 30 '\xff' ^ "\x7f")
    (F.to_bytes minus_one);
  check_hex "-1 + 1 = 0" (to_hex zeros_bytes) (F.to_bytes (F.add minus_one F.one));
  (* Top-bit masking is inside of_bytes. *)
  let masked = F.of_bytes ("\x01" ^ String.make 30 '\x00' ^ "\x7f") in
  let with_top = F.of_bytes ("\x01" ^ String.make 30 '\x00' ^ "\xff") in
  check_field "top bit masked" masked with_top;
  (* Squaring equals multiplication. *)
  for _ = 1 to 8 do
    let x = F.of_bytes (rand_bytes 32) in
    check_field "sq = mul" (F.mul x x) (F.sq x);
  done;
  (* Inversion round trip on non-zero elements. *)
  let tested = ref 0 in
  for _ = 1 to 8 do
    let x = F.of_bytes (rand_bytes 32) in
    if not (F.is_zero x) then begin
      incr tested;
      check_field "x * x^-1 = 1" (F.mul x (F.invert x)) F.one;
    end
  done;
  Alcotest.(check bool) "some inversions tested" true (!tested > 0);
  Alcotest.(check string) "invert 0 = 0" zeros_bytes
    (F.to_bytes (F.invert F.zero));
  (* mul_small and pow. *)
  let nineteen = F.of_bytes ("\x13" ^ String.make 31 '\x00') in
  let x = F.of_bytes (rand_bytes 32) in
  check_field "mul_small 19" (F.mul x nineteen) (F.mul_small 19 x);
  check_field "pow x 1" x (F.pow x "\x01");
  check_field "pow x 0" F.one (F.pow x "");
  (* cswap is a swap in both directions. *)
  let x = F.of_bytes (rand_bytes 32) and y = F.of_bytes (rand_bytes 32) in
  let a, b = F.cswap true x y in
  check_field "cswap true x" y a;
  check_field "cswap true y" x b;
  let a, b = F.cswap false x y in
  check_field "cswap false x" x a;
  check_field "cswap false y" y b

(* ------------------------------------------------------------------ *)
(* Properties (fixed seed)                                             *)
(* ------------------------------------------------------------------ *)

let property_commutativity () =
  for i = 1 to 64 do
    let a = rand_bytes 32 and b = rand_bytes 32 in
    let ka = X.public ~scalar:a and kb = X.public ~scalar:b in
    Alcotest.(check int) "public length" 32 (String.length ka);
    Alcotest.(check int) "public length" 32 (String.length kb);
    let sab = expect_ok "shared a kb" (X.shared ~scalar:a ~peer:kb) in
    let sba = expect_ok "shared b ka" (X.shared ~scalar:b ~peer:ka) in
    if sab <> sba then
      Alcotest.failf "commutativity failed at pair %d" i;
    Alcotest.(check int) "shared length" 32 (String.length sab);
    (* `shared` must agree with the raw ladder on canonical inputs. *)
    check_hex "shared = scalarmult" (to_hex sab) (X.scalarmult ~scalar:a ~u:kb)
  done

let property_clamp_inside () =
  for _ = 1 to 8 do
    let k = rand_bytes 32 in
    let u = rand_bytes 32 in
    Alcotest.(check string) "scalarmult clamps"
      (to_hex (X.scalarmult ~scalar:k ~u))
      (to_hex (X.scalarmult ~scalar:(X.clamp k) ~u))
  done

(* ------------------------------------------------------------------ *)
(* Negative / edge cases                                               *)
(* ------------------------------------------------------------------ *)

let negative () =
  let k = rand_bytes 32 in
  (match X.shared ~scalar:k ~peer:zeros32 with
  | Error `Low_order -> ()
  | Error _ -> Alcotest.fail "all-zero peer got the wrong error"
  | Ok v -> Alcotest.failf "all-zero peer accepted (%s)" (to_hex v));
  (* u = 1 is a small-order point: a clamped scalar (multiple of 8) gives 0. *)
  (match X.shared ~scalar:k ~peer:("\x01" ^ String.make 31 '\x00') with
  | Error `Low_order -> ()
  | Error _ -> Alcotest.fail "u=1 got the wrong error"
  | Ok v -> Alcotest.failf "u=1 accepted (%s)" (to_hex v));
  (* The top bit of the peer is masked. *)
  let peer = rand_bytes 32 in
  let with_top = Bytes.of_string peer in
  Bytes.unsafe_set with_top 31
    (Char.unsafe_chr (Char.code (Bytes.unsafe_get with_top 31) lor 0x80));
  let with_top = Bytes.unsafe_to_string with_top in
  Alcotest.(check string) "top bit masked"
    (to_hex (expect_ok "peer masked" (X.shared ~scalar:k ~peer:peer)))
    (to_hex (expect_ok "peer with top bit" (X.shared ~scalar:k ~peer:with_top)));
  (* Wrong scalar length: `shared` rejects without raising. *)
  (match X.shared ~scalar:(String.make 31 '\x00') ~peer:peer with
  | Error `Bad_scalar -> ()
  | Ok _ -> Alcotest.fail "31-byte scalar accepted by shared"
  | Error _ -> Alcotest.fail "31-byte scalar got the wrong error");
  (match X.shared ~scalar:(String.make 33 '\x00') ~peer:peer with
  | Error `Bad_scalar -> ()
  | Ok _ -> Alcotest.fail "33-byte scalar accepted by shared"
  | Error _ -> Alcotest.fail "33-byte scalar got the wrong error");
  (* Wrong peer length: rejected, not raised. *)
  (match X.shared ~scalar:k ~peer:(String.make 31 '\x00') with
  | Error `Bad_peer -> ()
  | Ok _ -> Alcotest.fail "31-byte peer accepted by shared"
  | Error _ -> Alcotest.fail "31-byte peer got the wrong error");
  (* The raw ladder is total: it pads a short scalar with zeros (documented
     policy) instead of raising. *)
  let short = String.make 31 '\x00' in
  Alcotest.(check string) "scalarmult pads short scalars"
    (to_hex (X.scalarmult ~scalar:(short ^ "\x00") ~u:X.base_u))
    (to_hex (X.scalarmult ~scalar:short ~u:X.base_u));
  (* Non-canonical peer p+2 must reduce to u=2, per RFC 7748 §5. *)
  let p2 = "\xef" ^ String.make 30 '\xff' ^ "\x7f" in
  let two = "\x02" ^ String.make 31 '\x00' in
  Alcotest.(check string) "non-canonical p+2 = 2"
    (to_hex (expect_ok "u=2" (X.shared ~scalar:k ~peer:two)))
    (to_hex (expect_ok "u=p+2" (X.shared ~scalar:k ~peer:p2)))

let () =
  Alcotest.run "nmcore x25519"
    [
      ( "rfc7748",
        [
          Alcotest.test_case "§5.2 vectors" `Quick rfc_7748_5_2;
          Alcotest.test_case "§5.2 iterated ladder (1 and 1000)" `Slow rfc_7748_iterated;
          Alcotest.test_case "§6.1 Diffie-Hellman" `Quick rfc_7748_6_1;
        ] );
      ("clamping", [ Alcotest.test_case "§5 clamp rules" `Quick clamping ]);
      ("field25519", [ Alcotest.test_case "arithmetic base" `Quick field_arithmetic ]);
      ( "properties",
        [
          Alcotest.test_case "DH commutativity (fixed seed)" `Quick property_commutativity;
          Alcotest.test_case "scalarmult clamps internally" `Quick property_clamp_inside;
        ] );
      ("negative", [ Alcotest.test_case "low order / lengths / non-canonical" `Quick negative ]);
    ]