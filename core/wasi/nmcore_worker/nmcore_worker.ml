(* nmcore_worker: the seal-only Worker command (§3.4), built to nmcore.wasm.

   It links [Nmabi.Profile_seal] and nothing from [Full].  The seal-only audit
   (scripts/check-seal-only.sh) proves that property on the artifact. *)

open Nmabi

let sha256_abc =
  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

let hmac_key = "Jefe"
let hmac_msg = "what do ya want for nothing?"

let hmac_want =
  "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"

let hkdf_ikm =
  String.concat "" (List.init 22 (fun _ -> "0b"))

let hkdf_salt = "000102030405060708090a0b0c"
let hkdf_info = "f0f1f2f3f4f5f6f7f8f9"

let hkdf_prk =
  "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"

let hkdf_okm =
  "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
  ^ "34007208d5b887185865"

(* McGrew-Viega GCM specification Appendix B, AES-256 case 14. *)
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

let unhex h =
  match Nmcore.Bytes_util.hex_decode h with Ok s -> s | Error `Hex -> ""

let hex_of = Nmcore.Bytes_util.hex_encode

let ok_or v = function Ok x -> x | Error _ -> v

let sha256_check () = hex_of (ok_or "" (Seal.sha256 "abc")) = sha256_abc

let hmac_check () =
  hex_of (ok_or "" (Seal.hmac_bytes ~key:hmac_key hmac_msg)) = hmac_want

let hkdf_check () =
  let prk = ok_or "" (Seal.hkdf_extract ~salt:(unhex hkdf_salt) ~ikm:(unhex hkdf_ikm)) in
  hex_of prk = hkdf_prk
  && hex_of (ok_or "" (Seal.hkdf_expand ~prk ~info:(unhex hkdf_info) ~len:42)) = hkdf_okm

let aead_check () =
  match Seal.aead_import ~suite:0x0001 ~key:gcm_key ~usage:Types.Nmc with
  | Error _ -> false
  | Ok h ->
      let ct = ok_or "" (Seal.aead_seal ~handle:h ~nonce:gcm_nonce ~aad:"" gcm_pt) in
      Seal.drop h;
      hex_of ct = gcm_ct_tag

let ed25519_check () =
  let pub = unhex ed_pub_hex and sig64 = unhex ed_sig_hex in
  Seal.ed_verify ~pub ~msg:"" ~signature:sig64
  && not (Seal.ed_verify ~pub ~msg:"x" ~signature:sig64)

let random_check () =
  match Seal.random 32 with Ok s -> String.length s = 32 | Error _ -> false

let selftest () =
  let checks =
    [
      ("sha256", sha256_check);
      ("hkdf", hkdf_check);
      ("aead", aead_check);
      ("ed25519", ed25519_check);
      ("random", random_check);
    ]
  in
  List.for_all (fun (_, f) -> f ()) checks

(* The deterministic report uses a fixed entropy source so its bytes are
   reproducible across runs and hosts. *)
let kat () =
  Runtime.set_entropy (Runtime.deterministic_entropy "nmcore-worker-kat");
  let line k v = Printf.printf "%s %s\n" k v in
  line "sha256 abc" (hex_of (ok_or "" (Seal.sha256 "abc")));
  line "hmac-sha256 rfc4231-2" (hex_of (ok_or "" (Seal.hmac_bytes ~key:hmac_key hmac_msg)));
  let prk = ok_or "" (Seal.hkdf_extract ~salt:(unhex hkdf_salt) ~ikm:(unhex hkdf_ikm)) in
  line "hkdf-prk rfc5869-1" (hex_of prk);
  line "hkdf-okm rfc5869-1"
    (hex_of (ok_or "" (Seal.hkdf_expand ~prk ~info:(unhex hkdf_info) ~len:42)));
  (match Seal.aead_import ~suite:0x0001 ~key:gcm_key ~usage:Types.Nmc with
  | Error e -> line "aead-gcm-14" (Types.error_to_string e)
  | Ok h ->
      line "aead-gcm-14"
        (hex_of (ok_or "" (Seal.aead_seal ~handle:h ~nonce:gcm_nonce ~aad:"" gcm_pt)));
      Seal.drop h);
  line "ed25519-test1"
    (if Seal.ed_verify ~pub:(unhex ed_pub_hex) ~msg:"" ~signature:(unhex ed_sig_hex)
     then "true" else "false");
  line "random-32" (hex_of (ok_or "" (Seal.random 32)))

(* ------------------------------------------------------------------ *)
(* invoke                                                              *)
(* ------------------------------------------------------------------ *)

let bad _ = Error Types.Err_input

let dispatch op args : (string, Types.error) result =
  match op with
  | "random" -> (
      match args with
      | [ n ] -> (
          match Nmwasi_driver.int_arg "len" n with
          | Error _ -> Error Types.Err_input
          | Ok n -> Seal.random n)
      | _ -> bad "args")
  | "sha256" -> (
      match args with [ data ] -> Seal.sha256 data | _ -> bad "args")
  | "hmac" -> (
      match args with
      | [ key; data ] -> Seal.hmac_bytes ~key data
      | _ -> bad "args")
  | "hkdf_extract" -> (
      match args with
      | [ salt; ikm ] -> Seal.hkdf_extract ~salt ~ikm
      | _ -> bad "args")
  | "hkdf_expand" -> (
      match args with
      | [ prk; info; len ] -> (
          match Nmwasi_driver.int_arg "len" len with
          | Error _ -> Error Types.Err_input
          | Ok len -> Seal.hkdf_expand ~prk ~info ~len)
      | _ -> bad "args")
  | "aead_seal" -> (
      match args with
      | [ suite; key; nonce; aad; pt ] -> (
          match Nmwasi_driver.int_arg "suite" suite with
          | Error _ -> Error Types.Err_input
          | Ok suite -> (
              match Seal.aead_import ~suite ~key ~usage:Types.Nmc with
              | Error e -> Error e
              | Ok h ->
                  let ct = Seal.aead_seal ~handle:h ~nonce ~aad pt in
                  Seal.drop h;
                  ct))
      | _ -> bad "args")
  | "mkem_encap" -> (
      match args with
      | rho :: rho_id :: ctx :: pks -> (
          match Nmcbor.decode ctx with
          | Error _ -> Error Types.Err_input
          | Ok ctx ->
              Seal.register_rho ~rho_id ~rho;
              (match Seal.mkem_encap ~pks ~ctx ~rho_id with
              | Error e -> Error e
              | Ok res ->
                  Ok
                    (Nmwasi_driver.mkem_out ~header:res.header ~grp:res.grp_id
                       ~shares:res.shares)))
      | _ -> bad "args")
  | "ed_generate" -> (
      match args with
      | [] -> (
          match Seal.random 32 with
          | Error e -> Error e
          | Ok seed ->
              let pub = Nmcore.Ed25519.public_of_seed seed in
              Ok
                (Nmcbor.encode
                   (Nmcbor.Map
                      [
                        (Nmcbor.Text "seed", Nmcbor.Bytes seed);
                        (Nmcbor.Text "pub", Nmcbor.Bytes pub);
                      ])))
      | _ -> bad "args")
  | "ed_sign" -> (
      match args with
      | [ seed; msg ] ->
          if String.length seed <> 32 then Error Types.Err_input
          else Ok (Nmcore.Ed25519.sign ~seed ~msg)
      | _ -> bad "args")
  | "ed_verify" -> (
      match args with
      | [ pub; msg; signature ] ->
          Ok (Nmwasi_driver.bool_out (Seal.ed_verify ~pub ~msg ~signature))
      | _ -> bad "args")
  | _ -> Error Types.Err_unsupported

let () =
  Seal.use_host_entropy ();
  (* The profile's own seal path, which is what the Worker actually calls and
     which selects the fast table GHASH (see lib/nmabi/seal.ml). *)
  let profile_seal =
    match
      Seal.aead_import ~suite:1 ~key:(String.make 32 '\000')
        ~usage:Nmabi.Types.Nmc
    with
    | Error _ -> None
    | Ok handle ->
        Some
          (fun ~nonce ~aad pt ->
            match Seal.aead_seal ~handle ~nonce ~aad pt with
            | Ok ct -> ct
            | Error _ -> "")
  in
  exit
    (Nmwasi_driver.run ?profile_seal ~info:(Seal.info ()) ~selftest ~kat
       ~dispatch Sys.argv)
