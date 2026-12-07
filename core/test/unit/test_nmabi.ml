(* NMCA v3 ABI conformance (lib/nmabi, docs/CRYPTO-CORE.md §3.3/§3.4).

   The suite pins:
     - the two profile info records and their operation sets (§3.4's seal set
       exactly, and no decryption operation in it);
     - the §3.3 error taxonomy and its integer/text encodings;
     - the handle table: kind and usage gating, exact-usage pin, monotone
       never-reused ids and [drop] invalidation;
     - known-answer values for SHA-256, HMAC, HKDF, AEAD seal/open and strict
       Ed25519;
     - the KEM composition across profiles: [seal.mkem_encap] -> CBOR header
       -> [full.mkem_decap] yields the same shared secrets;
     - the legacy group's documented [ERR_UNSUPPORTED] deferral.

   Every secret here is a fixed test constant; the entropy source and the RHO
   table are instance state, so each case starts from a clean instance. *)

open Nmabi

let failf fmt = Printf.ksprintf (fun m -> Alcotest.fail m) fmt

let hex_of = Nmcore.Bytes_util.hex_encode

let unhex h =
  match Nmcore.Bytes_util.hex_decode h with
  | Ok s -> s
  | Error `Hex -> failf "bad hex"

let ok = function
  | Stdlib.Ok v -> v
  | Stdlib.Error e -> failf "unexpected %s" (Types.error_to_string e)

let expect_error expected = function
  | Stdlib.Error e when e = expected -> ()
  | Stdlib.Error e ->
      failf "expected %s, got %s" (Types.error_to_string expected)
        (Types.error_to_string e)
  | Stdlib.Ok _ -> failf "expected %s, got Ok" (Types.error_to_string expected)

let fresh () =
  Seal.clear_handles ();
  Runtime.clear_rho ();
  Runtime.set_entropy (fun _ -> Stdlib.Error Types.Err_internal)

let sha256_abc =
  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

let hmac_case2 =
  ("Jefe", "what do ya want for nothing?",
   "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")

let hkdf_case1 =
  ( String.concat "" (List.init 22 (fun _ -> "0b")),
    "000102030405060708090a0b0c",
    "f0f1f2f3f4f5f6f7f8f9",
    "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
    ^ "34007208d5b887185865" )

let ed_seed =
  unhex "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"

let ed_pub =
  unhex "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"

let ed_sig =
  unhex
    ("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
    ^ "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")

(* ------------------------------------------------------------------ *)
(* Profiles                                                            *)
(* ------------------------------------------------------------------ *)

let test_profiles () =
  let s = Seal.info () in
  Alcotest.(check string) "seal impl" "nmcore-wasm" s.Types.impl;
  Alcotest.(check int) "seal abi" 3 s.Types.abi;
  Alcotest.(check string) "seal profile" "seal" s.Types.profile;
  Alcotest.(check (list string))
    "seal ops are exactly the §3.4 list"
    [
      "aead_import"; "aead_seal"; "ed_generate"; "ed_sign"; "ed_verify";
      "hkdf_expand"; "hkdf_extract"; "hmac"; "hmac_import"; "mkem_encap";
      "random"; "sha256";
    ]
    (List.sort compare s.Types.ops);
  List.iter
    (fun forbidden ->
      Alcotest.(check bool)
        (forbidden ^ " is not a seal op") false
        (List.mem forbidden s.Types.ops))
    [
      "aead_open"; "mkem_decap"; "kem_from_seed"; "kem_generate";
      "ed_from_seed"; "rsa_generate"; "ecdsa_verify";
    ];
  let f = Full.info () in
  Alcotest.(check string) "full profile" "full" f.Types.profile;
  Alcotest.(check int) "full abi" 3 f.Types.abi;
  List.iter
    (fun required ->
      Alcotest.(check bool)
        ("full has " ^ required) true
        (List.mem required f.Types.ops))
    [
      "aead_open"; "mkem_decap"; "kem_from_seed"; "kem_generate";
      "ed_from_seed"; "rsa_generate"; "ecdsa_verify";
    ];
  Alcotest.(check bool) "seal ops are a subset of full" true
    (List.for_all (fun op -> List.mem op f.Types.ops) s.Types.ops);
  Alcotest.(check int) "full has nine more ops" 9
    (List.length f.Types.ops - List.length s.Types.ops);
  (* The stable rendering is what [version] prints. *)
  let lines = Types.info_to_lines s in
  Alcotest.(check string) "first line" "impl nmcore-wasm" (List.nth lines 0);
  Alcotest.(check string) "second line" "abi 3" (List.nth lines 1);
  Alcotest.(check string) "third line" "profile seal" (List.nth lines 2);
  Alcotest.(check string) "fourth line" "ops 12" (List.nth lines 3);
  Alcotest.(check int) "12 op lines" 12 (List.length lines - 4)

let test_errors () =
  let cases =
    [
      (Types.Ok, "OK", 0);
      (Types.Err_auth, "ERR_AUTH", 1);
      (Types.Err_input, "ERR_INPUT", 2);
      (Types.Err_usage, "ERR_USAGE", 3);
      (Types.Err_unsupported, "ERR_UNSUPPORTED", 4);
      (Types.Err_internal, "ERR_INTERNAL", 5);
    ]
  in
  List.iter
    (fun (e, text, n) ->
      Alcotest.(check string) text (Types.error_to_string e) text;
      Alcotest.(check int) text n (Types.error_to_int e);
      Alcotest.(check bool) (text ^ " round trip") true
        (Types.error_of_int n = Some e))
    cases;
  List.iter
    (fun k ->
      let s = Types.kind_to_string k in
      Alcotest.(check bool) ("kind " ^ s) true
        (Types.kind_of_string s = Some k);
      Alcotest.(check bool) ("kind int " ^ s) true
        (Types.kind_of_int (Types.kind_to_int k) = Some k))
    Types.kind_all;
  List.iter
    (fun u ->
      let s = Types.usage_to_string u in
      Alcotest.(check bool) ("usage " ^ s) true
        (Types.usage_of_string s = Some u);
      Alcotest.(check bool) ("usage int " ^ s) true
        (Types.usage_of_int (Types.usage_to_int u) = Some u))
    Types.usage_all

(* ------------------------------------------------------------------ *)
(* Handle table                                                        *)
(* ------------------------------------------------------------------ *)

let key32 = String.init 32 (fun i -> Char.chr ((i * 3 + 1) land 0xff))

let test_handles () =
  fresh ();
  (* Kind mismatch: an HMAC handle cannot seal. *)
  let hh = ok (Seal.hmac_import ~key:"k" ~usage:Types.Nmc) in
  expect_error Types.Err_usage (Seal.aead_seal ~handle:hh ~nonce:(String.make 12 '\000') ~aad:"" "pt");
  (* Usage mismatch: a Cert AEAD key is not an NMC payload key. *)
  let ha = ok (Seal.aead_import ~suite:0x0001 ~key:key32 ~usage:Types.Cert) in
  expect_error Types.Err_usage (Seal.aead_seal ~handle:ha ~nonce:(String.make 12 '\000') ~aad:"" "pt");
  (* The exact-usage pin accepts only the recorded usage. *)
  let hn = ok (Seal.aead_import ~suite:0x0001 ~key:key32 ~usage:Types.Nmc) in
  (match Seal.check_usage ~handle:hn ~usage:Types.Nmc with
  | Stdlib.Ok () -> ()
  | Stdlib.Error e -> failf "check_usage Nmc: %s" (Types.error_to_string e));
  expect_error Types.Err_usage (Seal.check_usage ~handle:hn ~usage:Types.Vault);
  (* Seal works, and drop invalidates the handle. *)
  let ct = ok (Seal.aead_seal ~handle:hn ~nonce:(String.make 12 '\000') ~aad:"" "pt") in
  Alcotest.(check int) "ct || tag" (2 + 16) (String.length ct);
  Seal.drop hn;
  expect_error Types.Err_usage (Seal.aead_seal ~handle:hn ~nonce:(String.make 12 '\000') ~aad:"" "pt");
  (* Ids are monotone and never reused. *)
  let h1 = ok (Seal.hmac_import ~key:"a" ~usage:Types.Nmc) in
  let h2 = ok (Seal.hmac_import ~key:"b" ~usage:Types.Nmc) in
  Alcotest.(check bool) "h2 > h1" true (h2 > h1);
  Seal.drop h1;
  let h3 = ok (Seal.hmac_import ~key:"c" ~usage:Types.Nmc) in
  Alcotest.(check bool) "dropped id not reused" true (h3 > h2);
  (* HMAC bytes form and handle form agree. *)
  Alcotest.(check string) "hmac bytes = raw"
    (hex_of (Nmcore.Hmac.hmac_sha256 ~key:"k" "data"))
    (hex_of (ok (Seal.hmac ~handle:hh "data")))

(* ------------------------------------------------------------------ *)
(* Known answers                                                       *)
(* ------------------------------------------------------------------ *)

let test_kat () =
  fresh ();
  Alcotest.(check string) "sha256(abc)" sha256_abc
    (hex_of (ok (Seal.sha256 "abc")));
  let key, msg, want = hmac_case2 in
  Alcotest.(check string) "RFC 4231 case 2" want
    (hex_of (ok (Seal.hmac_bytes ~key msg)));
  let ikm, salt, info, want_prk, want_okm = hkdf_case1 in
  let ikm = unhex ikm and salt = unhex salt and info = unhex info in
  let prk = ok (Seal.hkdf_extract ~salt ~ikm) in
  Alcotest.(check string) "RFC 5869 case 1 extract" want_prk (hex_of prk);
  Alcotest.(check string) "RFC 5869 case 1 expand" want_okm
    (hex_of (ok (Seal.hkdf_expand ~prk ~info ~len:42)));
  expect_error Types.Err_input (Seal.hkdf_expand ~prk ~info ~len:0)

let test_aead () =
  fresh ();
  let nonce = String.init 12 (fun i -> Char.chr i) in
  let aad = "aad-bytes" in
  let pt = "the plaintext of one NMC3 chunk" in
  let h = ok (Seal.aead_import ~suite:0x0001 ~key:key32 ~usage:Types.Nmc) in
  let ct = ok (Seal.aead_seal ~handle:h ~nonce ~aad pt) in
  Alcotest.(check string) "seal is the primitive's output"
    (hex_of (Nmcore.Aes_gcm.seal ~key:key32 ~nonce ~aad pt))
    (hex_of ct);
  let hf = ok (Full.aead_import ~suite:0x0001 ~key:key32 ~usage:Types.Nmc) in
  Alcotest.(check string) "full open recovers the plaintext" pt
    (ok (Full.aead_open ~handle:hf ~nonce ~aad ct));
  let tampered = String.init (String.length ct) (fun i -> if i = 0 then '\255' else ct.[i]) in
  expect_error Types.Err_auth (Full.aead_open ~handle:hf ~nonce ~aad tampered);
  expect_error Types.Err_auth
    (Full.aead_open ~handle:hf ~nonce ~aad:(aad ^ "!") ct);
  (* Nonce length and suite gating. *)
  expect_error Types.Err_input (Seal.aead_seal ~handle:h ~nonce:"short" ~aad pt);
  expect_error Types.Err_unsupported
    (Seal.aead_import ~suite:0x0003 ~key:key32 ~usage:Types.Nmc);
  let h2 = ok (Seal.aead_import ~suite:0x0002 ~key:key32 ~usage:Types.Nmc) in
  let ct2 = ok (Seal.aead_seal ~handle:h2 ~nonce ~aad pt) in
  let hf2 = ok (Full.aead_import ~suite:0x0002 ~key:key32 ~usage:Types.Nmc) in
  Alcotest.(check string) "full open recovers ChaCha20 plaintext" pt
    (ok (Full.aead_open ~handle:hf2 ~nonce ~aad ct2));
  let tampered2 = String.init (String.length ct2) (fun i -> if i = 0 then '\255' else ct2.[i]) in
  expect_error Types.Err_auth (Full.aead_open ~handle:hf2 ~nonce ~aad tampered2)

let test_ed () =
  fresh ();
  let msg = "" in
  let h = ok (Full.ed_from_seed ~seed:ed_seed ~usage:Types.Cert) in
  let _, pub = h in
  Alcotest.(check string) "ed_from_seed public key" (hex_of ed_pub) (hex_of pub);
  let sig64 = ok (Seal.ed_sign ~handle:(fst h) msg) in
  Alcotest.(check string) "RFC 8032 TEST 1 signature" (hex_of ed_sig) (hex_of sig64);
  Alcotest.(check bool) "strict verify accepts" true
    (Seal.ed_verify ~pub ~msg ~signature:sig64);
  Alcotest.(check bool) "wrong message rejected" false
    (Seal.ed_verify ~pub ~msg:"x" ~signature:sig64);
  Alcotest.(check bool) "31-byte pub rejected" false
    (Seal.ed_verify ~pub:(String.sub pub 0 31) ~msg ~signature:sig64);
  (* ed_generate uses the installed entropy source. *)
  Runtime.set_entropy (Runtime.deterministic_entropy (String.make 32 '\007'));
  let hg, pubb = ok (Seal.ed_generate ~usage:Types.Log) in
  let s = ok (Seal.ed_sign ~handle:hg "log entry") in
  Alcotest.(check bool) "generated key verifies" true
    (Seal.ed_verify ~pub:pubb ~msg:"log entry" ~signature:s);
  Alcotest.(check bool) "generated key round trip" true
    (Nmcore.Ed25519.verify_bool ~pub:pubb ~msg:"log entry" ~signature:s);
  (* Legacy group. *)
  expect_error Types.Err_unsupported
    (Full.rsa_generate ~bits:2048 ~usage:Types.Dkim);
  expect_error Types.Err_unsupported
    (Full.rsa_sign_pkcs1_sha256 ~handle:0 "m");
  expect_error Types.Err_unsupported
    (Full.rsa_verify_pkcs1_sha256 ~spki:"" ~msg:"" ~signature:"");
  expect_error Types.Err_unsupported
    (Full.ecdsa_verify ~curve:"P-256" ~spki:"" ~msg:"" ~signature:"")

let test_kem () =
  fresh ();
  let rho, rho_id =
    Nmcore.Mkem.derive_rho ~root_seed:(String.make 32 '\011') ~gen:0
  in
  Alcotest.(check int) "rho id" 8 (String.length rho_id);
  Runtime.register_rho ~rho_id ~rho;
  Runtime.set_entropy (Runtime.deterministic_entropy (String.make 32 '\001'));
  (* Two KEM keys, one per profile entry point. *)
  let seed_a = String.init 32 (fun i -> Char.chr ((i + 1) land 0xff)) in
  let ha, pk_a = ok (Full.kem_from_seed ~seed:seed_a ~rho_id) in
  let hb, pk_b = ok (Full.kem_generate ~rho_id) in
  ignore hb;
  Alcotest.(check int) "pk 1186" 1186 (String.length pk_a);
  Alcotest.(check int) "pk_b 1186" 1186 (String.length pk_b);
  (* Seal profile encapsulates; full profile decapsulates through the header
     CBOR exactly as the two artifacts exchange it. *)
  let ctx = Nmcbor.Array [ Nmcbor.Text "nm/v3/mkem"; Nmcbor.Bytes (String.make 16 '\002'); Nmcbor.Int 0; Nmcbor.Int 1_700_000_000 ] in
  let res = ok (Seal.mkem_encap ~pks:[ pk_a; pk_b ] ~ctx ~rho_id) in
  Alcotest.(check int) "two shares" 2 (List.length res.shares);
  Alcotest.(check int) "grp id" 16 (String.length res.grp_id);
  let ss_a = List.assoc (Nmcore.Mkem.derive_kid ~rho_id ~pk:pk_a) res.shares in
  let decapped = ok (Full.mkem_decap ~handle:ha ~header_cbor:res.header) in
  Alcotest.(check int) "one matching entry" 1 (List.length decapped);
  Alcotest.(check string) "ss agrees" (hex_of ss_a) (hex_of (List.hd decapped));
  (* Wrong RHO id is an explicit error. *)
  expect_error Types.Err_input
    (Seal.mkem_encap ~pks:[ pk_a ] ~ctx ~rho_id:(String.make 8 '\099'))

let test_entropy_seam () =
  fresh ();
  expect_error Types.Err_internal (Seal.random 32);
  Runtime.set_entropy (Runtime.deterministic_entropy "seed");
  let a = ok (Seal.random 32) in
  Runtime.set_entropy (Runtime.deterministic_entropy "seed");
  let b = ok (Seal.random 32) in
  Alcotest.(check string) "deterministic source" (hex_of a) (hex_of b);
  Alcotest.(check int) "length" 32 (String.length a);
  expect_error Types.Err_input (Seal.random (-1))

let () =
  let open Alcotest in
  run "nmabi"
    [
      ("§3.3 surface", [ test_case "profiles and op sets" `Quick test_profiles; test_case "error taxonomy" `Quick test_errors ]);
      ("handles", [ test_case "kind/usage gating, drop, monotone ids" `Quick test_handles ]);
      ("known answers", [ test_case "hash/hmac/hkdf" `Quick test_kat; test_case "AEAD" `Quick test_aead; test_case "Ed25519 and legacy" `Quick test_ed ]);
      ("profiles compose", [ test_case "seal encap -> full decap" `Quick test_kem; test_case "entropy seam" `Quick test_entropy_seam ]);
    ]