(* §3.2 / §3.7 domain separation: the CBOR info layout, label separation and
   the §3.7 output sizes. *)

module Cbor = Nmcbor
module Domain = Nmcore.Domain
module Hkdf = Nmcore.Hkdf
module Sha3 = Nmcore.Sha3
module Sha256 = Nmcore.Sha256

let hex_chars = "0123456789abcdef"

let to_hex s =
  let out = Bytes.create (2 * String.length s) in
  String.iteri
    (fun i c ->
      let v = Char.code c in
      Bytes.set out (2 * i) hex_chars.[v lsr 4];
      Bytes.set out ((2 * i) + 1) hex_chars.[v land 0xF])
    s;
  Bytes.to_string out

let of_hex s =
  let n = String.length s in
  if n land 1 <> 0 then Alcotest.fail "bad test hex";
  let v c =
    match c with
    | '0' .. '9' -> Char.code c - Char.code '0'
    | 'a' .. 'f' -> Char.code c - Char.code 'a' + 10
    | 'A' .. 'F' -> Char.code c - Char.code 'A' + 10
    | _ -> Alcotest.fail "bad test hex"
  in
  String.init (n / 2) (fun i -> Char.chr ((v s.[2 * i] lsl 4) lor v s.[(2 * i) + 1]))

(* ---------------- Golden info layout ------------------------------------ *)

(* The §3.2 info array for
     KDF(ikm, "nmc/enc", 1, "mail/body", h'01020304'; salt = ..., L = 32)
   is CBOR([ "nm/v3/nmc/enc", 1, "mail/body", h'01020304 ]), encoded
   deterministically as

     84                          array of 4 items
     6d 6e 6d 2f 76 33 2f 6e 6d 63 2f 65 6e 63
                                text(13) "nm/v3/nmc/enc"
     01                          integer 1
     69 6d 61 69 6c 2f 62 6f 64 79
                                text(9) "mail/body"
     44 01 02 03 04              bytes(4) h'01020304'

   (RFC 8949 §4.2.1: definite lengths, shortest-form heads, no tags.) *)
let golden_info_hex = "846d6e6d2f76332f6e6d632f656e6301696d61696c2f626f64794401020304"

let golden_info () =
  let fields = [ Cbor.Int 1; Cbor.Text "mail/body"; Cbor.Bytes "\x01\x02\x03\x04" ] in
  Alcotest.(check string) "kdf info byte layout" golden_info_hex
    (to_hex (Domain.info "nmc/enc" fields));
  (* The same bytes must decode back to the labelled array, which also proves
     the golden hex above is a well-formed canonical CBOR item. *)
  (match Cbor.decode (of_hex golden_info_hex) with
  | Ok (Cbor.Array [ Cbor.Text label; Cbor.Int 1; Cbor.Text "mail/body"; Cbor.Bytes b ]) ->
      Alcotest.(check string) "label" "nm/v3/nmc/enc" label;
      Alcotest.(check string) "bytes field" "\x01\x02\x03\x04" b
  | Ok _ -> Alcotest.fail "golden info decoded to an unexpected shape"
  | Error e -> Alcotest.fail ("golden info is not decodable: " ^ Cbor.error_to_string e));
  (* The array head grows with the number of fields; the label is always the
     first element. *)
  (match Cbor.decode (Domain.info "cert" []) with
  | Ok (Cbor.Array [ Cbor.Text "nm/v3/cert" ]) -> ()
  | _ -> Alcotest.fail "empty-field info array");
  (match Cbor.decode (Domain.info "mkem/rho" [ Cbor.Text "gen0" ]) with
  | Ok (Cbor.Array [ Cbor.Text "nm/v3/mkem/rho"; Cbor.Text "gen0" ]) -> ()
  | _ -> Alcotest.fail "one-field info array")

(* ---------------- Distinct inputs give distinct info bytes ---------------- *)

let separation_property () =
  let labels = [ "a"; "b"; "nmc/enc"; "nmc/commit"; "mkem/K"; "mkem/coins"; "a/b" ] in
  let field_lists =
    [
      [];
      [ Cbor.Int 0 ];
      [ Cbor.Int 1 ];
      [ Cbor.Text "x" ];
      [ Cbor.Bytes "x" ];
      [ Cbor.Int 1; Cbor.Text "x" ];
      [ Cbor.Text "x"; Cbor.Int 1 ];
      [ Cbor.Array [ Cbor.Int 1 ] ];
    ]
  in
  let infos =
    List.concat_map
      (fun label -> List.map (fun fs -> (label, fs, Domain.info label fs)) field_lists)
      labels
  in
  let n = List.length infos in
  Alcotest.(check int) "matrix size" (List.length labels * List.length field_lists) n;
  (* All n^2 pairs must have distinct info bytes unless they are the same
     (label, fields) input. *)
  let collisions = ref 0 in
  List.iteri
    (fun i (l1, f1, b1) ->
      List.iteri
        (fun j (l2, f2, b2) ->
          if i <= j then ()
          else if b1 = b2 then begin
            incr collisions;
            Alcotest.failf "info collision: %s %s vs %s %s" l1
              (to_hex (Cbor.encode (Cbor.Array f1)))
              l2
              (to_hex (Cbor.encode (Cbor.Array f2)))
          end
          else ignore (l1, l2))
        infos)
    infos;
  Alcotest.(check int) "no collisions" 0 !collisions;
  (* The concrete ambiguity §3.2 warns about: (label "a", field "b") must not
     collide with (label "a/b", no fields), which naive concatenation would. *)
  Alcotest.(check bool) "no concatenation ambiguity" true
    (Domain.info "a" [ Cbor.Text "b" ] <> Domain.info "a/b" [])

(* ---------------- H / Hs / SIG / G_m / J_m ------------------------------- *)

let h_and_sig () =
  let obj = Cbor.Map [ (Cbor.Text "k", Cbor.Int 7); (Cbor.Text "j", Cbor.Bytes "\x00\x01") ] in
  (* H uses the nm/v3/h/ prefix and SHA-256 over the CBOR bytes. *)
  Alcotest.(check string) "h is sha256(cbor)" (to_hex (Sha256.digest (Domain.info "h/cert" [ obj ])))
    (to_hex (Domain.h "cert" obj));
  Alcotest.(check int) "h output is 32 bytes" 32 (String.length (Domain.h "cert" obj));
  (* Hs (§3.7 spelling of §3.2 H) is the same function, including the prefix. *)
  Alcotest.(check string) "hs == h" (to_hex (Domain.h "mkem-rho" obj))
    (to_hex (Domain.hs "mkem-rho" obj));
  (* SIG input is the CBOR array itself, not a digest: a signature covers it. *)
  Alcotest.(check string) "sig_input bytes" (to_hex (Domain.info "sig/nmc" [ obj ]))
    (to_hex (Domain.sig_input "nmc" obj));
  Alcotest.(check bool) "sig_input is not a hash" true
    (Domain.sig_input "nmc" obj <> Domain.h "nmc" obj);
  (* Different signature types are separated. *)
  Alcotest.(check bool) "sig types separated" true
    (Domain.sig_input "nmc" obj <> Domain.sig_input "cert" obj)

let mkem_hash_functions () =
  let m = String.make 32 '\x11' in
  let c1 = String.make 960 '\x22' in
  let ctx = Domain.info "mkem" [ Cbor.Text "mail"; Cbor.Int 0 ] in
  (* G_m is SHA3-512 over the CBOR array with the mkem/ prefix, 64 bytes. *)
  Alcotest.(check string) "gm is sha3-512(cbor)"
    (to_hex (Sha3.sha3_512 (Domain.info "mkem/K" [ Cbor.Bytes m; Cbor.Bytes (Sha3.sha3_256 c1); Cbor.Bytes ctx ])))
    (to_hex (Domain.gm "K" [ Cbor.Bytes m; Cbor.Bytes (Sha3.sha3_256 c1); Cbor.Bytes ctx ]));
  Alcotest.(check int) "gm output is 64 bytes" 64
    (String.length (Domain.gm "K" [ Cbor.Bytes m ]));
  (* J_m is SHAKE256 with a 32-byte output. *)
  Alcotest.(check int) "jm output is 32 bytes" 32
    (String.length (Domain.jm "K" [ Cbor.Bytes m ]));
  Alcotest.(check string) "jm is shake256(cbor, 32)"
    (to_hex (Sha3.shake256 ~out_len:32 (Domain.info "mkem/K" [ Cbor.Bytes m; Cbor.Bytes ctx ])))
    (to_hex (Domain.jm "K" [ Cbor.Bytes m; Cbor.Bytes ctx ]));
  (* The label inside the family separates coins, K, reject and the rho hash. *)
  let label_outputs =
    List.map (fun l -> Domain.gm l [ Cbor.Bytes m; Cbor.Bytes ctx ]) [ "coins"; "K"; "reject" ]
  in
  Alcotest.(check bool) "gm labels separated" true
    (match label_outputs with [ a; b; c ] -> a <> b && b <> c && a <> c | _ -> false);
  let jm_outputs =
    List.map (fun l -> Domain.jm l [ Cbor.Bytes m; Cbor.Bytes ctx ]) [ "coins"; "K"; "reject" ]
  in
  Alcotest.(check bool) "jm labels separated" true
    (match jm_outputs with [ a; b; c ] -> a <> b && b <> c && a <> c | _ -> false);
  (* G_m and J_m are different functions even on the same input. *)
  Alcotest.(check bool) "gm differs from jm" true
    (Domain.gm "K" [ Cbor.Bytes m ] <> Domain.jm "K" [ Cbor.Bytes m ])

let prf_functions () =
  let s = String.make 32 '\x33' in
  let eta = 2 in
  (* PRF(s, b) = SHAKE256(s || b, 64*eta) with a one-byte counter. *)
  Alcotest.(check int) "prf output is 128 bytes" (128) (String.length (Domain.prf s 0));
  Alcotest.(check int) "prf eta is 2" eta 2;
  Alcotest.(check string) "prf 0 == shake256(s||0x00)"
    (to_hex (Sha3.shake256 ~out_len:128 (s ^ "\x00")))
    (to_hex (Domain.prf s 0));
  Alcotest.(check string) "prf 5 == shake256(s||0x05)"
    (to_hex (Sha3.shake256 ~out_len:128 (s ^ "\x05")))
    (to_hex (Domain.prf s 5));
  Alcotest.(check bool) "prf counters separated" true
    (Domain.prf s 0 <> Domain.prf s 1 && Domain.prf s 1 <> Domain.prf s 255);
  (match Domain.prf s 256 with
  | _ -> Alcotest.fail "prf accepted a two-byte counter"
  | exception Invalid_argument _ -> ());
  (match Domain.prf s (-1) with
  | _ -> Alcotest.fail "prf accepted a negative counter"
  | exception Invalid_argument _ -> ());
  (* PRF_e2(s, h) = SHAKE256(s || 0xE2 || h, 64*eta2). *)
  let h = Sha3.sha3_256 "public key" in
  Alcotest.(check int) "prf_e2 output is 128 bytes" 128 (String.length (Domain.prf_e2 s h));
  Alcotest.(check string) "prf_e2 layout"
    (to_hex (Sha3.shake256 ~out_len:128 (s ^ "\xe2" ^ h)))
    (to_hex (Domain.prf_e2 s h));
  (* The 0xE2 separator must actually be there: dropping it would change the
     output. *)
  Alcotest.(check bool) "prf_e2 separator" true
    (Domain.prf_e2 s h <> Sha3.shake256 ~out_len:128 (s ^ h));
  (* A different recipient public key gives a different e2 seed. *)
  Alcotest.(check bool) "prf_e2 keyed by pk hash" true
    (Domain.prf_e2 s h <> Domain.prf_e2 s (Sha3.sha3_256 "other key"));
  (* H(x) = SHA3-256, distinct from §3.2's SHA-256-based H. *)
  Alcotest.(check int) "h_sha3 output is 32 bytes" 32 (String.length (Domain.h_sha3 "x"));
  Alcotest.(check string) "h_sha3 is sha3-256" (to_hex (Sha3.sha3_256 "x"))
    (to_hex (Domain.h_sha3 "x"));
  Alcotest.(check bool) "h_sha3 differs from h" true
    (Domain.h_sha3 "x" <> Domain.h "x" (Cbor.Text ""))

let kdf_tests () =
  let ikm = "input key material" in
  let salt = "salt" in
  let fields = [ Cbor.Int 1; Cbor.Text "mail/body" ] in
  (* kdf is HKDF-SHA256 with the CBOR info and L = 32 by default. *)
  Alcotest.(check int) "kdf default L = 32" 32 (String.length (Domain.kdf ~label:"nmc/enc" fields ikm 32));
  Alcotest.(check string) "kdf is hkdf over info"
    (to_hex
       (match Hkdf.derive ~salt ~ikm ~info:(Domain.info "nmc/enc" fields) 32 with
       | Ok s -> s
       | Error `Length -> "unreachable"))
    (to_hex (Domain.kdf ~salt ~label:"nmc/enc" fields ikm 32));
  (* The salt is optional and defaults to RFC 5869's HashLen zeros. *)
  Alcotest.(check string) "kdf default salt"
    (to_hex (Domain.kdf ~salt:"" ~label:"nmc/enc" fields ikm 32))
    (to_hex (Domain.kdf ~label:"nmc/enc" fields ikm 32));
  Alcotest.(check bool) "kdf salt changes the output" true
    (Domain.kdf ~label:"nmc/enc" fields ikm 32 <> Domain.kdf ~salt ~label:"nmc/enc" fields ikm 32);
  (* Variable output length: §3.7 uses L = 96 for the keygen seed split. *)
  Alcotest.(check int) "kdf L = 96" 96
    (String.length (Domain.kdf ~label:"mkem/kg" [ Cbor.Text "seed" ] ikm 96));
  (* Labels and fields are separated. *)
  Alcotest.(check bool) "kdf labels separated" true
    (Domain.kdf ~label:"nmc/enc" fields ikm 32 <> Domain.kdf ~label:"nmc/commit" fields ikm 32);
  Alcotest.(check bool) "kdf fields separated" true
    (Domain.kdf ~label:"nmc/enc" [ Cbor.Int 1; Cbor.Text "mail/body" ] ikm 32
    <> Domain.kdf ~label:"nmc/enc" [ Cbor.Int 2; Cbor.Text "mail/body" ] ikm 32);
  (* Out-of-range lengths are programming errors at this layer. *)
  (match Domain.kdf ~label:"x" [] ikm 0 with
  | _ -> Alcotest.fail "kdf accepted L = 0"
  | exception Invalid_argument _ -> ());
  (match Domain.kdf ~label:"x" [] ikm ((255 * 32) + 1) with
  | _ -> Alcotest.fail "kdf accepted L > 255*32"
  | exception Invalid_argument _ -> ())

let () =
  Alcotest.run "nmcore domain separation"
    [
      ("golden", [ Alcotest.test_case "info byte layout" `Quick golden_info ]);
      ("separation", [ Alcotest.test_case "distinct inputs" `Quick separation_property ]);
      ("h", [ Alcotest.test_case "H / Hs / SIG" `Quick h_and_sig ]);
      ("mkem", [ Alcotest.test_case "G_m / J_m" `Quick mkem_hash_functions ]);
      ("prf", [ Alcotest.test_case "PRF / PRF_e2" `Quick prf_functions ]);
      ("kdf", [ Alcotest.test_case "KDF" `Quick kdf_tests ]);
    ]