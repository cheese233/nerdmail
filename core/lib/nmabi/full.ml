(* NMCA v3, full profile (docs/CRYPTO-CORE.md §3.3).

   The full surface is the seal surface plus the operations §3.4 removes from
   the Worker: [aead_open], [kem_generate], [kem_from_seed], [mkem_decap] and
   [ed_from_seed].  The legacy group (RSA / ECDSA) is exposed with the §3.3
   shapes but answers [ERR_UNSUPPORTED]: RSA and ECDSA WebCrypto paths are
   client-only and §3.1 says the Worker has none, while this monorepo has no
   RSA/ECDSA implementation (both are out of scope, see docs/SPEC-MAP.md).

   {2 Audit canaries}

   The decryption entry points carry unique string literals
   ("NMSEAL_CANARY_*").  They exist only in this module, so
   [scripts/check-seal-only.sh] can prove that the Worker artifact does not
   contain the full profile: the literals must be absent from nmcore.wasm and
   present in nmkem.wasm.  Because wasm_of_ocaml stores OCaml string constants
   as code-point arrays (not raw ASCII), the audit searches several encodings;
   see docs/WASI.md §4. *)

type handle = Types.handle
type error = Types.error
type info = Types.info
type mkem_result = Seal.mkem_result = {
  header : string;
  grp_id : string;
  shares : (string * string) list;
}

let canary_aead_open = "NMSEAL_CANARY_AEAD_OPEN"
let canary_mkem_decap = "NMSEAL_CANARY_MKEM_DECAP"
let canary_kem_from_seed = "NMSEAL_CANARY_KEM_FROM_SEED"
let canary_kem_generate = "NMSEAL_CANARY_KEM_GENERATE"
let canary_ed_from_seed = "NMSEAL_CANARY_ED_FROM_SEED"
let canary_full_profile = "NMSEAL_CANARY_FULL_PROFILE"

let canaries =
  [
    canary_aead_open;
    canary_mkem_decap;
    canary_kem_from_seed;
    canary_kem_generate;
    canary_ed_from_seed;
    canary_full_profile;
  ]

(* Keep a literal reachable on a refusal path without ever printing it or
   making it a failure message (§3.3: error messages carry no bytes, and this
   is not input anyway).  [String.length s < 0] is false; the branch exists so
   the compiler cannot drop the reference. *)
let touch s = if String.length s < 0 then exit 70

let ops : string list =
  List.sort compare
    (Seal.ops
    @ [
        "aead_open";
        "ecdsa_verify";
        "ed_from_seed";
        "kem_from_seed";
        "kem_generate";
        "mkem_decap";
        "rsa_generate";
        "rsa_sign_pkcs1_sha256";
        "rsa_verify_pkcs1_sha256";
      ])

let info () : Types.info =
  { Types.impl = "nmcore-wasm"; abi = 3; profile = "full"; ops }

let table = Seal.Internal.table

(* The seal surface is re-exported unchanged; handles it creates are visible to
   the decryption operations below because the table is shared. *)
let random = Seal.random
let sha256 = Seal.sha256
let hmac_import = Seal.hmac_import
let hmac = Seal.hmac
let hmac_bytes = Seal.hmac_bytes
let hkdf_extract = Seal.hkdf_extract
let hkdf_expand = Seal.hkdf_expand
let aead_import = Seal.aead_import
(* Client profile: the constant-time GHASH, never the table one (§3.6). *)
let aead_seal ~handle ~nonce ~aad pt =
  Seal.aead_seal_with ~ghash:Nmcore.Aes_gcm.Strict ~handle ~nonce ~aad pt
let mkem_encap = Seal.mkem_encap
let ed_generate = Seal.ed_generate
let ed_sign = Seal.ed_sign
let ed_verify = Seal.ed_verify
let drop = Seal.drop
let register_rho = Seal.register_rho
let set_entropy = Seal.set_entropy
let use_host_entropy = Seal.use_host_entropy
let clear_handles = Seal.clear_handles
let check_usage = Seal.check_usage

let use_handle ~kind ~usages id = Handles.require table ~id ~kind ~usages

let aead_open ~handle ~nonce ~aad ct =
  touch canary_aead_open;
  touch canary_full_profile;
  match use_handle ~kind:Types.Aead ~usages:[ Types.Nmc; Types.Wrap; Types.Vault ] handle with
  | Error e -> Error e
  | Ok entry -> (
      match entry.Handles.secret with
      | Handles.Aead_key (suite, key) ->
          if String.length nonce <> 12 then Error Types.Err_input
          else (
            match Nmcore.Aead.of_int suite with
            | Error `Unsupported -> Error Types.Err_unsupported
            | Ok suite -> (
                match
                  Nmcore.Aead.open_ ~suite ~key:(Bytes.to_string key) ~nonce ~aad ct
                with
                | Ok pt -> Ok pt
                | Error `Auth -> Error Types.Err_auth
                | Error `Unsupported -> Error Types.Err_unsupported))
      | _ -> Error Types.Err_internal)

let kem_store ~rho ~rho_id sk =
  let h =
    Handles.add table ~kind:Types.Kem_sk ~usage:Types.Cert
      (Handles.Kem_secret
         { rho; rho_id; sk; seed = Bytes.of_string sk.Nmcore.Mkem.seed })
  in
  h

let kem_generate_of ~rho ~rho_id =
  match
    Nmcore.Mkem.kem_generate ~rho ~rho_id
      ~random:Seal.Internal.random_or_raise
  with
  | exception Seal.Internal.Entropy e -> Error e
  | Error e -> Error (Runtime.mkem_error e)
  | Ok (sk, pk) -> Ok (kem_store ~rho ~rho_id sk, pk)

let kem_generate ~rho_id =
  touch canary_kem_generate;
  match Runtime.rho_of_id rho_id with
  | Error e -> Error e
  | Ok rho -> kem_generate_of ~rho ~rho_id

let kem_generate_with_rho ~rho ~rho_id =
  touch canary_kem_generate;
  Runtime.register_rho ~rho_id ~rho;
  match Runtime.rho_of_id rho_id with
  | Error e -> Error e
  | Ok rho -> kem_generate_of ~rho ~rho_id

let kem_from_seed_of ~rho ~rho_id seed =
  match Nmcore.Mkem.kem_from_seed ~rho ~seed ~rho_id with
  | Error e -> Error (Runtime.mkem_error e)
  | Ok (sk, pk) -> Ok (kem_store ~rho ~rho_id sk, pk)

let kem_from_seed ~seed ~rho_id =
  touch canary_kem_from_seed;
  touch canary_kem_generate;
  if String.length seed <> 32 then Error Types.Err_input
  else
    match Runtime.rho_of_id rho_id with
    | Error e -> Error e
    | Ok rho -> kem_from_seed_of ~rho ~rho_id seed

let kem_from_seed_with_rho ~rho ~seed ~rho_id =
  touch canary_kem_from_seed;
  touch canary_kem_generate;
  Runtime.register_rho ~rho_id ~rho;
  if String.length seed <> 32 then Error Types.Err_input
  else
    match Runtime.rho_of_id rho_id with
    | Error e -> Error e
    | Ok rho -> kem_from_seed_of ~rho ~rho_id seed

let mkem_decap ~handle ~header_cbor =
  touch canary_mkem_decap;
  match
    use_handle ~kind:Types.Kem_sk ~usages:Seal.Internal.kem_usages handle
  with
  | Error e -> Error e
  | Ok entry -> (
      match entry.Handles.secret with
      | Handles.Kem_secret k -> (
          match Nmcbor.decode header_cbor with
          | Error _ -> Error Types.Err_input
          | Ok value -> (
              match Nmcore.Mkem.header_of_cbor value with
              | Error e -> Error (Runtime.mkem_error e)
              | Ok header -> (
                  match Nmcore.Mkem.decap ~sk:k.sk ~header with
                  | Ok shares -> Ok shares
                  | Error e -> Error (Runtime.mkem_error e))))
      | _ -> Error Types.Err_internal)

(* The handle records [Cert] because that is where window/holder KEM keys are
   spent; callers that need another purpose use the optional usage check. *)
let ed_from_seed ~seed ~usage =
  touch canary_ed_from_seed;
  if String.length seed <> 32 then Error Types.Err_input
  else
    let pub = Nmcore.Ed25519.public_of_seed seed in
    let h =
      Handles.add table ~kind:Types.Ed_sk ~usage
        (Handles.Ed_seed { seed = Bytes.of_string seed; pub })
    in
    Ok (h, pub)

(* {2 Legacy group (deferred)} *)

let rsa_generate ~bits:_ ~usage:_ = Error Types.Err_unsupported

let rsa_sign_pkcs1_sha256 ~handle:_ _ = Error Types.Err_unsupported

let rsa_verify_pkcs1_sha256 ~spki:_ ~msg:_ ~signature:_ =
  Error Types.Err_unsupported

let ecdsa_verify ~curve:_ ~spki:_ ~msg:_ ~signature:_ =
  Error Types.Err_unsupported