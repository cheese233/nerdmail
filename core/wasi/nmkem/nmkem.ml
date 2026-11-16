(* nmkem: the full-profile client KEM command (§3.5), built to nmkem.wasm.

   It is the same construction as the Worker module plus the decryption and
   key-generation surface: [kem_from_seed], [kem_generate], [mkem_decap],
   [aead_open] and [ed_from_seed].  The seal-only audit requires its artifact
   to contain the "NMSEAL_CANARY_*" literals that nmcore.wasm must not. *)

open Nmabi

let sha256_abc =
  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

let hmac_key = "Jefe"
let hmac_msg = "what do ya want for nothing?"

let hmac_want =
  "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"

let hkdf_ikm = String.concat "" (List.init 22 (fun _ -> "0b"))
let hkdf_salt = "000102030405060708090a0b0c"
let hkdf_info = "f0f1f2f3f4f5f6f7f8f9"

let hkdf_prk =
  "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"

let hkdf_okm =
  "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
  ^ "34007208d5b887185865"

let gcm_key = String.make 32 '\000'
let gcm_nonce = String.make 12 '\000'
let gcm_pt = String.make 16 '\000'

let gcm_ct_tag =
  "cea7403d4d606b6e074ec5d3baf39d18" ^ "d0d1c8a799996bf0265b98b5d48ab919"

let ed_pub_hex =
  "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"

let ed_sig_hex =
  "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
  ^ "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"

let ed_seed_hex =
  "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"

let unhex h =
  match Nmcore.Bytes_util.hex_decode h with Ok s -> s | Error `Hex -> ""

let hex_of = Nmcore.Bytes_util.hex_encode
let ok_or v = function Ok x -> x | Error _ -> v

(* The fixed KEM material of the selftest/kat report. *)
let rho = String.init 32 (fun i -> Char.chr ((i * 7 + 1) land 0xff))
let rho_id = Nmcore.Mkem.derive_rho_id rho
let kem_seed = String.init 32 (fun i -> Char.chr ((i * 11 + 5) land 0xff))

let mk_ctx () =
  Nmcbor.Array
    [
      Nmcbor.Text "nm/v3/mkem";
      Nmcbor.Bytes (String.make 16 '\002');
      Nmcbor.Int 0;
      Nmcbor.Int 15_608_491;
    ]

let kem_roundtrip () =
  Runtime.set_entropy (Runtime.deterministic_entropy "nmkem-selftest");
  Full.register_rho ~rho_id ~rho;
  match Full.kem_from_seed ~seed:kem_seed ~rho_id with
  | Error _ -> false
  | Ok (h, pk) ->
      let encap = Full.mkem_encap ~pks:[ pk ] ~ctx:(mk_ctx ()) ~rho_id in
      let decap =
        match encap with
        | Error _ -> None
        | Ok res -> (
            match Full.mkem_decap ~handle:h ~header_cbor:res.header with
            | Ok [ ss ] -> (
                match res.shares with
                | (_, expected) :: _ -> Some (ss, expected)
                | [] -> None)
            | _ -> None)
      in
      Full.drop h;
      (match decap with Some (a, b) -> a = b | None -> false)

let sha256_check () = hex_of (ok_or "" (Full.sha256 "abc")) = sha256_abc

let hmac_check () =
  hex_of (ok_or "" (Full.hmac_bytes ~key:hmac_key hmac_msg)) = hmac_want

let hkdf_check () =
  let prk = ok_or "" (Full.hkdf_extract ~salt:(unhex hkdf_salt) ~ikm:(unhex hkdf_ikm)) in
  hex_of prk = hkdf_prk
  && hex_of (ok_or "" (Full.hkdf_expand ~prk ~info:(unhex hkdf_info) ~len:42)) = hkdf_okm

let aead_check () =
  match Full.aead_import ~suite:0x0001 ~key:gcm_key ~usage:Types.Nmc with
  | Error _ -> false
  | Ok h ->
      let ct = ok_or "" (Full.aead_seal ~handle:h ~nonce:gcm_nonce ~aad:"" gcm_pt) in
      let pt = ok_or "" (Full.aead_open ~handle:h ~nonce:gcm_nonce ~aad:"" ct) in
      Full.drop h;
      hex_of ct = gcm_ct_tag && pt = gcm_pt

let ed25519_check () =
  let pub = unhex ed_pub_hex and sig64 = unhex ed_sig_hex in
  let base =
    Full.ed_verify ~pub ~msg:"" ~signature:sig64
    && not (Full.ed_verify ~pub ~msg:"x" ~signature:sig64)
  in
  let from_seed =
    match Full.ed_from_seed ~seed:(unhex ed_seed_hex) ~usage:Types.Cert with
    | Error _ -> None
    | Ok (h, pub) ->
        let s = Full.ed_sign ~handle:h "" in
        Full.drop h;
        Some (pub, s)
  in
  base
  &&
  match from_seed with
  | Some (pub, Ok s) ->
      Full.ed_verify ~pub ~msg:"" ~signature:s
      && hex_of pub = ed_pub_hex && hex_of s = ed_sig_hex
  | _ -> false

let selftest () =
  let checks =
    [
      ("sha256", sha256_check);
      ("hkdf", hkdf_check);
      ("aead", aead_check);
      ("ed25519", ed25519_check);
      ("kem", kem_roundtrip);
    ]
  in
  List.for_all (fun (_, f) -> f ()) checks

let kat () =
  Runtime.set_entropy (Runtime.deterministic_entropy "nmkem-kat");
  let line k v = Printf.printf "%s %s\n" k v in
  line "rho_id" (hex_of rho_id);
  Full.register_rho ~rho_id ~rho;
  (match Full.kem_from_seed ~seed:kem_seed ~rho_id with
  | Error e -> line "kem-from-seed" (Types.error_to_string e)
  | Ok (h, pk) ->
      line "kem-pk-sha256" (hex_of (Nmcore.Sha256.digest pk));
      line "kem-kid" (hex_of (Nmcore.Mkem.derive_kid ~rho_id ~pk));
      (match Full.mkem_encap ~pks:[ pk ] ~ctx:(mk_ctx ()) ~rho_id with
      | Error e -> line "mkem-encap" (Types.error_to_string e)
      | Ok res ->
          line "mkem-grp" (hex_of res.grp_id);
          line "mkem-ss-sha256"
            (hex_of
               (Nmcore.Sha256.digest
                  (match List.hd res.shares with _, s -> s)));
          (match Full.mkem_decap ~handle:h ~header_cbor:res.header with
          | Ok [ ss ] -> line "mkem-decap-ss-sha256" (hex_of (Nmcore.Sha256.digest ss))
          | Ok _ -> line "mkem-decap" "unexpected-share-count"
          | Error e -> line "mkem-decap" (Types.error_to_string e)));
      Full.drop h);
  line "aead-ct" gcm_ct_tag

(* ------------------------------------------------------------------ *)
(* invoke                                                              *)
(* ------------------------------------------------------------------ *)

let bad _ = Error Types.Err_input

let usage_arg name = function
  | [ usage ] -> (
      match Types.usage_of_string usage with
      | Some u -> Ok u
      | None -> bad name)
  | _ -> bad name

let suite_arg s =
  match Nmwasi_driver.int_arg "suite" s with
  | Error _ -> Error Types.Err_input
  | Ok suite -> Ok suite

let ed_handle seed usage =
  match Full.ed_from_seed ~seed ~usage with
  | Error e -> Error e
  | Ok (h, pub) -> Ok (h, pub)

let dispatch op args : (string, Types.error) result =
  match op with
  | "random" -> (
      match args with
      | [ n ] -> (
          match Nmwasi_driver.int_arg "len" n with
          | Error _ -> Error Types.Err_input
          | Ok n -> Full.random n)
      | _ -> bad "args")
  | "sha256" -> (
      match args with [ data ] -> Full.sha256 data | _ -> bad "args")
  | "hmac" -> (
      match args with
      | [ key; data ] -> Full.hmac_bytes ~key data
      | _ -> bad "args")
  | "hkdf_extract" -> (
      match args with
      | [ salt; ikm ] -> Full.hkdf_extract ~salt ~ikm
      | _ -> bad "args")
  | "hkdf_expand" -> (
      match args with
      | [ prk; info; len ] -> (
          match Nmwasi_driver.int_arg "len" len with
          | Error _ -> Error Types.Err_input
          | Ok len -> Full.hkdf_expand ~prk ~info ~len)
      | _ -> bad "args")
  | "aead_seal" -> (
      match args with
      | [ suite; key; nonce; aad; pt ] -> (
          match suite_arg suite with
          | Error e -> Error e
          | Ok suite -> (
              match Full.aead_import ~suite ~key ~usage:Types.Nmc with
              | Error e -> Error e
              | Ok h ->
                  let ct = Full.aead_seal ~handle:h ~nonce ~aad pt in
                  Full.drop h;
                  ct))
      | _ -> bad "args")
  | "aead_open" -> (
      match args with
      | [ suite; key; nonce; aad; ct ] -> (
          match suite_arg suite with
          | Error e -> Error e
          | Ok suite -> (
              match Full.aead_import ~suite ~key ~usage:Types.Nmc with
              | Error e -> Error e
              | Ok h ->
                  let pt = Full.aead_open ~handle:h ~nonce ~aad ct in
                  Full.drop h;
                  pt))
      | _ -> bad "args")
  | "ed_from_seed" -> (
      match args with
      | [ seed; usage ] -> (
          match usage_arg "usage" [ usage ] with
          | Error e -> Error e
          | Ok usage -> (
              match ed_handle seed usage with
              | Error e -> Error e
              | Ok (h, pub) ->
                  Full.drop h;
                  Ok pub))
      | _ -> bad "args")
  | "ed_sign" -> (
      match args with
      | [ seed; usage; msg ] -> (
          match usage_arg "usage" [ usage ] with
          | Error e -> Error e
          | Ok usage -> (
              match ed_handle seed usage with
              | Error e -> Error e
              | Ok (h, _) ->
                  let s = Full.ed_sign ~handle:h msg in
                  Full.drop h;
                  s))
      | _ -> bad "args")
  | "ed_verify" -> (
      match args with
      | [ pub; msg; signature ] ->
          Ok (Nmwasi_driver.bool_out (Full.ed_verify ~pub ~msg ~signature))
      | _ -> bad "args")
  | "kem_from_seed" -> (
      match args with
      | [ rho; rho_id; seed ] -> (
          Full.register_rho ~rho_id ~rho;
          match Full.kem_from_seed ~seed ~rho_id with
          | Error e -> Error e
          | Ok (h, pk) ->
              Full.drop h;
              Ok
                (Nmcbor.encode
                   (Nmcbor.Map
                      [
                        (Nmcbor.Text "pk", Nmcbor.Bytes pk);
                        (Nmcbor.Text "kid", Nmcbor.Bytes (Nmcore.Mkem.derive_kid ~rho_id ~pk));
                      ])))
      | _ -> bad "args")
  | "mkem_encap" -> (
      match args with
      | rho :: rho_id :: ctx :: pks -> (
          match Nmcbor.decode ctx with
          | Error _ -> Error Types.Err_input
          | Ok ctx ->
              Full.register_rho ~rho_id ~rho;
              (match Full.mkem_encap ~pks ~ctx ~rho_id with
              | Error e -> Error e
              | Ok res ->
                  Ok
                    (Nmwasi_driver.mkem_out ~header:res.header ~grp:res.grp_id
                       ~shares:res.shares)))
      | _ -> bad "args")
  | "mkem_decap" -> (
      match args with
      | [ rho; rho_id; seed; header_cbor ] -> (
          Full.register_rho ~rho_id ~rho;
          match Full.kem_from_seed ~seed ~rho_id with
          | Error e -> Error e
          | Ok (h, _) ->
              let ss = Full.mkem_decap ~handle:h ~header_cbor in
              Full.drop h;
              (match ss with
              | Error e -> Error e
              | Ok shares -> Ok (Nmcbor.encode (Nmcbor.Array (List.map (fun s -> Nmcbor.Bytes s) shares)))))
      | _ -> bad "args")
  | _ -> Error Types.Err_unsupported

let () =
  Full.use_host_entropy ();
  exit
    (let profile_seal =
       match
         Full.aead_import ~suite:1 ~key:(String.make 32 '\000')
           ~usage:Nmabi.Types.Nmc
       with
       | Error _ -> None
       | Ok handle ->
           Some
             (fun ~nonce ~aad pt ->
               match Full.aead_seal ~handle ~nonce ~aad pt with
               | Ok ct -> ct
               | Error _ -> "")
     in
     Nmwasi_driver.run ?profile_seal ~info:(Full.info ()) ~selftest ~kat
       ~dispatch Sys.argv)