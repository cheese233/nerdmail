(* Ed25519 (RFC 8032) and the modulo-L scalar layer.

   Vector provenance:
   - RFC 8032 §7.1 TEST 1/2/3/1024 and SHA(abc): fetched from
     https://www.rfc-editor.org/rfc/rfc8032.txt on 2026-11-15 and copied by
     `scripts` into `ed25519_vectors.ml`; the hex is never retyped by hand.
   - Wycheproof `ed25519_test.json` (C2SP, main branch, fetched 2026-11-15,
     Apache-2.0): the vendored subset under `test/vectors/wycheproof/` holds
     the 64 cases with `"result": "invalid"`, every one of which must be
     rejected by a correct verifier (cofactored or strict).
   - The eight small-order encodings are the `SmallOrderPublicKey` group of
     that same Wycheproof file; the list is spelled out and documented below.
   - Reduction/`muladd` checks use an independent in-test reference written
     with plain OCaml `int` arrays (16-bit limbs), not the implementation.

   Fixed `Random.State` seeds make every property failure reproducible. *)

module E = Nmcore.Ed25519
module S = Nmcore.Scalar25519
module B = Nmcore.Bytes_util

let of_hex s =
  match B.hex_decode s with
  | Ok v -> v
  | Error `Hex -> Alcotest.failf "bad test hex (%d chars)" (String.length s)

let to_hex = B.hex_encode

let check_hex name expected got =
  Alcotest.(check string) name expected (to_hex got)

let ok name = function
  | Ok () -> ()
  | Error `Invalid -> Alcotest.fail (name ^ ": expected a valid signature")

let invalid name = function
  | Error `Invalid -> ()
  | Ok () -> Alcotest.fail (name ^ ": invalid signature accepted")

let le32 n =
  let b = Bytes.make 32 '\000' in
  let n = ref n in
  for i = 0 to 3 do
    Bytes.set b i (Char.chr (!n land 0xFF));
    n := !n lsr 8
  done;
  Bytes.to_string b

let rand = Random.State.make [| 0x4532; 0x4432; 0x3535; 0x3139 |]

let rand_bytes n =
  String.init n (fun _ -> Char.unsafe_chr (Random.State.int rand 256))

let zeros n = String.make n '\000'

let b_hex = "5866666666666666666666666666666666666666666666666666666666666666"
let p_hex = "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
let p1_hex = "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"

(* ------------------------------------------------------------------ *)
(* RFC 8032 §7.1                                                       *)
(* ------------------------------------------------------------------ *)

let rfc8032 () =
  List.iter
    (fun (v : Ed25519_vectors.vector) ->
      let seed = of_hex v.seed in
      let msg = of_hex v.msg in
      Alcotest.(check int) (v.name ^ " message length") v.msg_len
        (String.length msg);
      check_hex (v.name ^ " public key") v.pub (E.public_of_seed seed);
      check_hex (v.name ^ " signature") v.signature (E.sign ~seed ~msg);
      ok (v.name ^ " verify")
        (E.verify ~pub:(of_hex v.pub) ~msg ~signature:(of_hex v.signature));
      Alcotest.(check bool)
        (v.name ^ " verify_bool") true
        (E.verify_bool ~pub:(of_hex v.pub) ~msg ~signature:(of_hex v.signature)))
    Ed25519_vectors.all

(* ------------------------------------------------------------------ *)
(* Base point and group laws                                           *)
(* ------------------------------------------------------------------ *)

let base_tests () =
  check_hex "B encoding matches RFC 8032 §5.1" b_hex (E.point_encode E.base_point);
  (match E.point_decode (of_hex b_hex) with
  | None -> Alcotest.fail "B does not decode"
  | Some p ->
    Alcotest.(check bool) "decode B = B" true (E.point_equal p E.base_point);
    Alcotest.(check bool) "B is not the identity" false (E.is_identity p);
    Alcotest.(check bool) "8*B != identity" false (E.is_small_order p);
    Alcotest.(check bool) "L*B = identity" true
      (E.is_identity (E.scalarmult S.order p));
    Alcotest.(check bool) "[0]B = identity" true
      (E.is_identity (E.scalarmult S.zero p));
    Alcotest.(check bool) "[1]B = B" true
      (E.point_equal (E.scalarmult S.one p) p);
    let two = S.of_bytes_le (le32 2) in
    let three = S.of_bytes_le (le32 3) in
    Alcotest.(check bool) "[2]B = double B" true
      (E.point_equal (E.scalarmult two p) (E.point_double p));
    Alcotest.(check bool) "[3]B = 2B + B" true
      (E.point_equal (E.scalarmult three p) (E.point_add (E.point_double p) p));
    Alcotest.(check bool) "[3]B = B + 2B" true
      (E.point_equal
         (E.scalarmult three p)
         (E.point_add p (E.point_double p)));
    (* Group order: [L]B is the identity, so [L + k]B = [k]B. *)
    let l_plus_five = S.add_mod S.order (S.of_bytes_le (le32 5)) in
    Alcotest.(check bool) "[L+5]B = [5]B" true
      (E.point_equal (E.scalarmult l_plus_five p) (E.scalarmult (S.of_bytes_le (le32 5)) p)));
  check_hex "identity encodes to 01 00 .." ("01" ^ String.make 62 '0')
    (E.point_encode E.identity);
  (* Round-trip of random multiples. *)
  for _ = 1 to 16 do
    let k = S.of_bytes_le (rand_bytes 32) in
    let q = E.point_mul_base k in
    match E.point_decode (E.point_encode q) with
    | None -> Alcotest.fail "random multiple failed to decode"
    | Some q' ->
      Alcotest.(check bool) "encode/decode round trip" true (E.point_equal q q')
  done

(* ------------------------------------------------------------------ *)
(* Small-order encodings                                               *)
(* ------------------------------------------------------------------ *)

(* The eight points P with 8*P = identity, as canonical Ed25519 encodings.
   Source: Wycheproof's `SmallOrderPublicKey` group (tcId 152..159) and
   RFC 8032 §5.1.3 for the encoding rules.  They are: the identity, two
   order-4 points (x = +-sqrt(-1), y = 0), the order-2 point (y = -1), and
   the two order-8 orbits (each with both sign bits). *)
let small_order_encodings =
  [
    "0100000000000000000000000000000000000000000000000000000000000000";
    "0000000000000000000000000000000000000000000000000000000000000000";
    "0000000000000000000000000000000000000000000000000000000000000080";
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f";
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a";
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa";
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05";
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85";
  ]

let small_order_tests () =
  Alcotest.(check int) "eight encodings" 8 (List.length small_order_encodings);
  List.iteri
    (fun i h ->
      let enc = of_hex h in
      match E.point_decode enc with
      | None -> Alcotest.failf "small-order point %d does not decode" i
      | Some p ->
        Alcotest.(check bool)
          (Printf.sprintf "encoding %d is small order" i)
          true (E.is_small_order p);
        Alcotest.(check bool)
          (Printf.sprintf "encoding %d: [8]P = identity" i)
          true
          (E.is_identity (E.scalarmult (S.of_bytes_le (le32 8)) p)))
    small_order_encodings

(* ------------------------------------------------------------------ *)
(* Round trip and bit flips                                            *)
(* ------------------------------------------------------------------ *)

let flip_bit s pos =
  let b = Bytes.of_string s in
  let byte = pos / 8 and bit = pos mod 8 in
  Bytes.set b byte
    (Char.unsafe_chr (Char.code (Bytes.get b byte) lxor (1 lsl bit)));
  Bytes.to_string b

let roundtrip () =
  for len = 0 to 300 do
    let seed = rand_bytes 32 in
    let msg = rand_bytes len in
    let pub = E.public_of_seed seed in
    let signature = E.sign ~seed ~msg in
    Alcotest.(check int) "signature length" 64 (String.length signature);
    Alcotest.(check int) "public key length" 32 (String.length pub);
    ok (Printf.sprintf "length %d round trip" len)
      (E.verify ~pub ~msg ~signature:signature)
  done;
  (* One-bit flips in R, S, A and the message must all fail. *)
  let seed = rand_bytes 32 in
  let msg = rand_bytes 60 in
  let pub = E.public_of_seed seed in
  let signature = E.sign ~seed ~msg in
  let positions n = [ 0; 1; 7; 8; 31; 63; 127; 200; n - 1 ] in
  List.iter
    (fun pos ->
      let r = flip_bit (String.sub signature 0 32) pos in
      let s = String.sub signature 32 32 in
      invalid (Printf.sprintf "R bit %d" pos)
        (E.verify ~pub ~msg ~signature:(r ^ s)))
    (positions 256);
  List.iter
    (fun pos ->
      let r = String.sub signature 0 32 in
      let s = flip_bit (String.sub signature 32 32) pos in
      invalid (Printf.sprintf "S bit %d" pos)
        (E.verify ~pub ~msg ~signature:(r ^ s)))
    (positions 256);
  List.iter
    (fun pos ->
      let a = flip_bit pub pos in
      invalid (Printf.sprintf "A bit %d" pos)
        (E.verify ~pub:a ~msg ~signature:signature))
    (positions 256);
  List.iter
    (fun pos ->
      let m = flip_bit msg pos in
      invalid (Printf.sprintf "message bit %d" pos)
        (E.verify ~pub ~msg:m ~signature:signature))
    (positions 480)

(* ------------------------------------------------------------------ *)
(* Strictness negatives                                                *)
(* ------------------------------------------------------------------ *)

let strictness () =
  let seed = of_hex
      "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60" in
  let msg = "strictness rules of CRYPTO-CORE §3.3" in
  let pub = E.public_of_seed seed in
  let signature = E.sign ~seed ~msg in
  let r = String.sub signature 0 32 in
  let s = String.sub signature 32 32 in
  (* S < L.  L and L+1 are constructed by the scalar layer, not pasted. *)
  let l_bytes = S.to_bytes_le S.order in
  invalid "S = L" (E.verify ~pub ~msg ~signature:(r ^ l_bytes));
  invalid "S = L+1"
    (E.verify ~pub ~msg ~signature:(r ^ S.to_bytes_le (S.add_mod S.order S.one)));
  invalid "S = 2^255"
    (E.verify ~pub ~msg ~signature:(r ^ (zeros 31 ^ "\x80")));
  invalid "S = 2^256-1"
    (E.verify ~pub ~msg ~signature:(r ^ String.make 32 '\xff'));
  invalid "S = L-1 (valid S flipped to the bound)"
    (E.verify ~pub ~msg
       ~signature:(r ^ S.to_bytes_le (S.sub_mod S.order S.one)));
  (* Non-canonical A and R (y = p and y = p + 1). *)
  List.iter
    (fun (name, enc) ->
      invalid (name ^ " as A") (E.verify ~pub:enc ~msg ~signature:signature);
      invalid (name ^ " as R")
        (E.verify ~pub ~msg ~signature:(enc ^ s)))
    [ ("y = p", of_hex p_hex); ("y = p+1", of_hex p1_hex) ];
  (* Small-order A and R. *)
  List.iteri
    (fun i enc_hex ->
      let enc = of_hex enc_hex in
      invalid (Printf.sprintf "small-order A %d" i)
        (E.verify ~pub:enc ~msg ~signature:signature);
      invalid (Printf.sprintf "small-order R %d" i)
        (E.verify ~pub ~msg ~signature:(enc ^ s)))
    small_order_encodings;
  (* Wrong lengths (never raise). *)
  invalid "pub 31" (E.verify ~pub:(String.sub pub 0 31) ~msg ~signature:signature);
  invalid "pub 33"
    (E.verify ~pub:(pub ^ "\x00") ~msg ~signature:signature);
  invalid "signature 63" (E.verify ~pub ~msg ~signature:(String.sub signature 0 63));
  invalid "signature 65" (E.verify ~pub ~msg ~signature:(signature ^ "\x00"));
  invalid "signature 31" (E.verify ~pub ~msg ~signature:(String.sub signature 0 31));
  invalid "empty signature" (E.verify ~pub ~msg ~signature:"");
  (* Wrong message and wrong key. *)
  invalid "wrong message" (E.verify ~pub ~msg:(msg ^ "!") ~signature:signature);
  let other_pub = E.public_of_seed (rand_bytes 32) in
  invalid "wrong public key" (E.verify ~pub:other_pub ~msg ~signature:signature);
  (* The API contract for bad seed lengths is Invalid_argument, not a crash
     somewhere inside the point arithmetic. *)
  (match E.public_of_seed (zeros 31) with
  | _ -> Alcotest.fail "public_of_seed accepted a 31-byte seed"
  | exception Invalid_argument _ -> ());
  (match E.sign ~seed:(zeros 33) ~msg:"" with
  | _ -> Alcotest.fail "sign accepted a 33-byte seed"
  | exception Invalid_argument _ -> ())

(* ------------------------------------------------------------------ *)
(* Wycheproof invalid subset                                           *)
(* ------------------------------------------------------------------ *)

let wycheproof () =
  (* Dune runs the test binary from its build directory under `runtest`, but
     from the workspace root under `dune exec`; accept both. *)
  let candidates =
    [
      "../vectors/wycheproof/ed25519_invalid.txt";
      "test/vectors/wycheproof/ed25519_invalid.txt";
    ]
  in
  let rec open_vectors = function
    | [] -> Alcotest.fail "Wycheproof subset file not found"
    | path :: rest -> (
      match open_in_bin path with
      | ic -> ic
      | exception Sys_error _ -> open_vectors rest)
  in
  let ic = open_vectors candidates in
  let cases = ref 0 in
  let lines = ref 0 in
  (try
     while true do
       let line = input_line ic in
       incr lines;
       if String.length line > 0 && line.[0] <> '#' then begin
         incr cases;
         match String.split_on_char '\t' line with
         | [ tc; flags; pk; m; sg; _comment ] ->
           let result =
             E.verify ~pub:(of_hex pk) ~msg:(of_hex m) ~signature:(of_hex sg)
           in
           (match result with
           | Error `Invalid -> ()
           | Ok () ->
             Alcotest.failf "Wycheproof tcId %s accepted (flags %s)" tc flags)
         | _ -> Alcotest.failf "malformed vector line %d" !lines
       end
     done
   with End_of_file -> close_in ic);
  Alcotest.(check int) "64 invalid Wycheproof cases ran" 64 !cases

(* ------------------------------------------------------------------ *)
(* Scalar layer                                                        *)
(* ------------------------------------------------------------------ *)

(* Independent 512-bit reduction: plain OCaml `int` limbs, no Int64, written
   directly from the invariant described in scalar25519.ml.  This is the
   cross-check the phase brief asks for (never an external crypto library). *)
let ref_reduce512 (s : string) =
  let l =
    [|
      0xD3ED; 0x5CF5; 0x631A; 0x5812; 0x9CD6; 0xA2F7; 0xF9DE; 0x14DE;
      0x0000; 0x0000; 0x0000; 0x0000; 0x0000; 0x0000; 0x0000; 0x1000;
    |]
  in
  let acc = Array.make 16 0 in
  for i = 511 downto 0 do
    let bit = (Char.code (String.unsafe_get s (i / 8)) lsr (i mod 8)) land 1 in
    let carry = ref bit in
    for j = 0 to 15 do
      let x = (2 * acc.(j)) + !carry in
      acc.(j) <- x land 0xFFFF;
      carry := x lsr 16
    done;
    (* acc < L < 2^253, so the doubling above cannot carry out of limb 15. *)
    let diff = Array.make 16 0 in
    let borrow = ref 0 in
    for j = 0 to 15 do
      let x = acc.(j) - l.(j) - !borrow in
      diff.(j) <- x land 0xFFFF;
      borrow := if x < 0 then 1 else 0
    done;
    if !borrow = 0 then Array.blit diff 0 acc 0 16
  done;
  let out = Bytes.create 32 in
  for i = 0 to 15 do
    Bytes.set out (2 * i) (Char.chr (acc.(i) land 0xFF));
    Bytes.set out ((2 * i) + 1) (Char.chr ((acc.(i) lsr 8) land 0xFF))
  done;
  Bytes.unsafe_to_string out

let scalar_layer () =
  let r64 = S.reduce512 (zeros 64) in
  check_hex "reduce512(0) = 0" (to_hex (zeros 32)) (S.to_bytes_le r64);
  check_hex "reduce(L) = 0" (to_hex (zeros 32))
    (S.to_bytes_le (S.reduce512 (S.to_bytes_le S.order ^ zeros 32)));
  check_hex "reduce(L+1) = 1" (to_hex (S.to_bytes_le S.one))
    (S.to_bytes_le
       (S.reduce512
          (S.to_bytes_le (S.add_mod S.order S.one) ^ zeros 32)));
  (* 2^k mod L by repeated doubling, independent of the reduction routine. *)
  let double k =
    let x = ref S.one in
    for _ = 1 to k do
      x := S.add_mod !x !x
    done;
    !x
  in
  let two256 = zeros 32 ^ "\x01" ^ zeros 31 in
  check_hex "2^256 mod L (doubling vs reduce512)" (to_hex (S.to_bytes_le (double 256)))
    (S.to_bytes_le (S.reduce512 two256));
  let all_ff = String.make 64 '\xff' in
  (* (2^512 - 1) mod L = (2^512 mod L) - 1 mod L. *)
  check_hex "2^512-1 mod L (doubling vs reduce512)"
    (to_hex (S.to_bytes_le (S.sub_mod (double 512) S.one)))
    (S.to_bytes_le (S.reduce512 all_ff));
  check_hex "2^512-1 mod L (independent int reference)"
    (to_hex (ref_reduce512 all_ff)) (S.to_bytes_le (S.reduce512 all_ff));
  for _ = 1 to 16 do
    let s = rand_bytes 64 in
    check_hex "512-bit reduction vs int reference" (to_hex (ref_reduce512 s))
      (S.to_bytes_le (S.reduce512 s))
  done;
  (* mulmod / muladd identities *)
  let l_minus_one = S.sub_mod S.order S.one in
  check_hex "(L-1)^2 = 1" (to_hex (S.to_bytes_le S.one))
    (S.to_bytes_le (S.mulmod l_minus_one l_minus_one));
  let as_small n = S.of_bytes_le (le32 n) in
  for a = 0 to 5 do
    for b = 0 to 5 do
      for c = 0 to 5 do
        let expected = ref (as_small c) in
        for _ = 1 to b do
          expected := S.add_mod !expected (as_small a)
        done;
        check_hex
          (Printf.sprintf "muladd %d*%d+%d vs repeated addition" a b c)
          (to_hex (S.to_bytes_le !expected))
          (S.to_bytes_le (S.muladd (as_small a) (as_small b) (as_small c)))
      done
    done
  done;
  Alcotest.(check int) "compare 0 1" (-1) (S.compare S.zero S.one);
  Alcotest.(check int) "compare 1 0" 1 (S.compare S.one S.zero);
  Alcotest.(check int) "compare L L" 0 (S.compare S.order S.order);
  Alcotest.(check bool) "(L-1) + 1 = 0" true
    (S.is_zero (S.add_mod l_minus_one S.one));
  Alcotest.(check bool) "0 - 1 = L-1" true
    (S.compare (S.sub_mod S.zero S.one) l_minus_one = 0);
  Alcotest.(check bool) "1 * 1 = 1" true
    (S.compare (S.mulmod S.one S.one) S.one = 0);
  Alcotest.(check int) "bit 0 of 1" 1 (S.bit S.one 0);
  Alcotest.(check int) "bit 1 of 1" 0 (S.bit S.one 1);
  Alcotest.(check int) "bit 252 of L" 1 (S.bit S.order 252);
  Alcotest.(check int) "bit 255 of L" 0 (S.bit S.order 255);
  check_hex "round-trip of L bytes" (to_hex (S.to_bytes_le S.order))
    (S.to_bytes_le (S.of_bytes_le (S.to_bytes_le S.order)));
  List.iter (fun (n, b) -> Alcotest.(check bool) n true b) (S.selftest ());
  List.iter (fun (n, b) -> Alcotest.(check bool) n true b) (E.selftest ())

(* ------------------------------------------------------------------ *)
(* Performance                                                         *)
(* ------------------------------------------------------------------ *)

let performance () =
  let seed = of_hex
      "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb" in
  let msg = String.make 256 'x' in
  let pub = E.public_of_seed seed in
  for _ = 1 to 10 do
    ignore (E.sign ~seed ~msg)
  done;
  let iterations = 1000 in
  let t0 = Sys.time () in
  let signature = ref "" in
  for _ = 1 to iterations do
    signature := E.sign ~seed ~msg
  done;
  let t1 = Sys.time () in
  for _ = 1 to iterations do
    if not (E.verify_bool ~pub ~msg ~signature:!signature) then
      Alcotest.fail "performance loop signature failed to verify"
  done;
  let t2 = Sys.time () in
  let sign_ms = (t1 -. t0) *. 1000. /. float_of_int iterations in
  let verify_ms = (t2 -. t1) *. 1000. /. float_of_int iterations in
  Printf.printf
    "P5 perf: sign %.3f ms/op (%d iters), verify %.3f ms/op (%d iters)\n%!"
    sign_ms iterations verify_ms iterations;
  Alcotest.(check bool)
    "verify under 100 ms" true (verify_ms < 100.0)

let () =
  Alcotest.run "nmcore ed25519"
    [
      ("rfc8032", [ Alcotest.test_case "§7.1 vectors" `Quick rfc8032 ]);
      ("group", [ Alcotest.test_case "base point and laws" `Quick base_tests ]);
      ("small-order", [ Alcotest.test_case "eight torsion points" `Quick small_order_tests ]);
      ("roundtrip", [ Alcotest.test_case "0..300 bytes and bit flips" `Slow roundtrip ]);
      ("strict", [ Alcotest.test_case "§3.3 strictness negatives" `Quick strictness ]);
      ("wycheproof", [ Alcotest.test_case "invalid subset" `Slow wycheproof ]);
      ("scalar", [ Alcotest.test_case "modulo-L layer" `Quick scalar_layer ]);
      ("performance", [ Alcotest.test_case "1000 sign+verify" `Slow performance ]);
    ]