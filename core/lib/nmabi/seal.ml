(* NMCA v3, seal profile (docs/CRYPTO-CORE.md §3.3 and §3.4).

   This module is the *whole* seal-only surface.  It depends on [Nmcore]'s
   sealing primitives only: SHA-256, HMAC, HKDF, AES-256-GCM seal, the mKEM
   encapsulation path and Ed25519 sign/verify.  It never mentions
   [Nmcore.Aead.open_] nor [Nmcore.Mkem.decap], so the wasm_of_ocaml module
   graph of the Worker artifact cannot contain decryption code.  The full
   surface lives in [Full], which depends on this module (never the reverse).

   The operation set is fixed by §3.4:
     random, sha256, hmac (import + use), hkdf_extract/expand,
     aead_import/seal, mkem_encap, ed_generate/sign/verify. *)

type handle = Types.handle
type error = Types.error
type mkem_result = { header : string; grp_id : string; shares : (string * string) list }

let ops : string list =
  [
    "aead_import";
    "aead_seal";
    "ed_generate";
    "ed_sign";
    "ed_verify";
    "hkdf_expand";
    "hkdf_extract";
    "hmac";
    "hmac_import";
    "mkem_encap";
    "random";
    "sha256";
  ]

let info () : Types.info =
  { Types.impl = "nmcore-wasm"; abi = 3; profile = "seal"; ops }

(* Usage sets.  A key imported for one purpose cannot be spent on an operation
   from another: §3.3's "cross-purpose call returns ERR_USAGE".  The mapping is
   frozen in docs/ABI.md §5. *)
let aead_usages = [ Types.Nmc; Types.Wrap; Types.Vault ]
let hmac_usages = [ Types.Nmc; Types.Wrap; Types.Vault ]
let ed_usages = [ Types.Cert; Types.Log; Types.Ingest; Types.Req; Types.Dkim ]
let kem_usages = [ Types.Cert; Types.Wrap; Types.Vault ]

let table = Handles.create ()

exception Entropy of Types.error

let random_or_raise n =
  match Runtime.random_bytes n with
  | Ok s -> s
  | Error e -> raise (Entropy e)

let protect f = try f () with Entropy e -> Error e

let use_handle ~kind ~usages id = Handles.require table ~id ~kind ~usages

let random n = Runtime.random_bytes n

let sha256 data = Ok (Nmcore.Sha256.digest data)

let hmac_import ~key ~usage =
  let key = Bytes.of_string key in
  Ok (Handles.add table ~kind:Types.Hmac ~usage (Handles.Hmac_key key))

let hmac_bytes ~key data = Ok (Nmcore.Hmac.hmac_sha256 ~key data)

let hmac ~handle data =
  match use_handle ~kind:Types.Hmac ~usages:hmac_usages handle with
  | Error e -> Error e
  | Ok entry -> (
      match entry.Handles.secret with
      | Handles.Hmac_key key ->
          Ok (Nmcore.Hmac.hmac_sha256 ~key:(Bytes.to_string key) data)
      | _ -> Error Types.Err_internal)

let hkdf_extract ~salt ~ikm = Ok (Nmcore.Hkdf.extract ~salt ikm)

let hkdf_expand ~prk ~info ~len =
  match Nmcore.Hkdf.expand ~prk ~info len with
  | Ok out -> Ok out
  | Error `Length -> Error Types.Err_input

let aead_import ~suite ~key ~usage =
  match Runtime.suite_of_int suite with
  | Error e -> Error e
  | Ok suite ->
      if String.length key <> 32 then Error Types.Err_input
      else
        let key = Bytes.of_string key in
        Ok (Handles.add table ~kind:Types.Aead ~usage (Handles.Aead_key (suite, key)))

(* [aead_seal_with] is the shared seal body; [aead_seal] is the seal-only
   profile's entry point.  Since P14 it selects the **constant-time** GHASH,
   like every other profile: the v128 strict GHASH in `nmcore.wasm` is 32-33
   MiB/s, faster than the table variant's 13-17 MiB/s, so there is no longer any
   performance reason to keep a table indexed by the secret GHASH state on the
   Worker either (docs/AEAD.md §4.3, docs/NMSIMD.md §7).  The `~ghash` argument
   stays on the shared body so a caller can still opt into `Table` for a
   measurement, but nothing in this tree does, and `Full.aead_seal` pins
   `Strict` explicitly.  Both paths produce byte-identical output (the tests
   check it), so an object sealed on the Worker opens anywhere. *)
let aead_seal_with ~ghash ~handle ~nonce ~aad pt =
  match use_handle ~kind:Types.Aead ~usages:aead_usages handle with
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
                  Nmcore.Aead.seal ~ghash ~suite ~key:(Bytes.to_string key) ~nonce
                    ~aad pt
                with
                | Ok ct -> Ok ct
                | Error `Unsupported -> Error Types.Err_unsupported))
      | _ -> Error Types.Err_internal)

let aead_seal = aead_seal_with ~ghash:Nmcore.Aes_gcm.Strict

let mkem_encap ~pks ~ctx ~rho_id =
  match Runtime.rho_of_id rho_id with
  | Error e -> Error e
  | Ok rho ->
      protect (fun () ->
          match
            Nmcore.Mkem.encap ~rho ~rho_id ~pks ~ctx ~random:random_or_raise
          with
          | Error e -> Error (Runtime.mkem_error e)
          | Ok (header, shares) ->
              Ok
                {
                  header = Nmcbor.encode (Nmcore.Mkem.header_to_cbor header);
                  grp_id = Nmcore.Mkem.grp_id header;
                  shares;
                })

let ed_generate ~usage =
  protect (fun () ->
      let seed = random_or_raise 32 in
      let pub = Nmcore.Ed25519.public_of_seed seed in
      let h =
        Handles.add table ~kind:Types.Ed_sk ~usage
          (Handles.Ed_seed { seed = Bytes.of_string seed; pub })
      in
      Ok (h, pub))

let ed_sign ~handle msg =
  match use_handle ~kind:Types.Ed_sk ~usages:ed_usages handle with
  | Error e -> Error e
  | Ok entry -> (
      match entry.Handles.secret with
      | Handles.Ed_seed e ->
          Ok (Nmcore.Ed25519.sign ~seed:(Bytes.to_string e.seed) ~msg)
      | _ -> Error Types.Err_internal)

let ed_verify ~pub ~msg ~signature =
  Nmcore.Ed25519.verify_bool ~pub ~msg ~signature

let drop h = Handles.drop table h

(* Exact usage binding check for callers that want to pin a purpose (§3.3's
   "cross-purpose call"): an operation admits the purposes its key class
   serves, and [check_usage] narrows that to one exact usage. *)
let check_usage ~handle ~usage =
  match Handles.check_usage table handle usage with
  | Ok _ -> Ok ()
  | Error e -> Error e

let register_rho ~rho_id ~rho = Runtime.register_rho ~rho_id ~rho

let set_entropy f = Runtime.set_entropy f

let use_host_entropy () = Runtime.use_host_entropy ()

(* Test teardown: wipe every handle.  The RHO table is cleared separately with
   [Runtime.clear_rho]. *)
let clear_handles () = Handles.clear table

(* The full profile shares this table, so a handle imported by
   [Profile_full.aead_import] is accepted by [aead_open].  Not part of the ABI
   surface: it exists so [Full] can be a strict superset without duplicating
   the seal code. *)
module Internal = struct
  let table = table
  let kem_usages = kem_usages
  exception Entropy = Entropy
  let random_or_raise = random_or_raise
end