(** NMCA v3, full profile (docs/CRYPTO-CORE.md §3.3).

    The seal surface of {!Seal} plus the five operations §3.4 compiles out of
    the Worker: [aead_open], [kem_generate], [kem_from_seed], [mkem_decap] and
    [ed_from_seed].  The legacy group ([rsa_generate],
    [rsa_sign_pkcs1_sha256], [rsa_verify_pkcs1_sha256], [ecdsa_verify]) is
    present with the §3.3 signature but answers [ERR_UNSUPPORTED]: RSA/ECDSA
    are client-only WebCrypto paths (§3.1), and no RSA/ECDSA implementation is
    in scope for this monorepo (docs/SPEC-MAP.md §21).

    {2 RHO deviation}

    §3.3's [kem_from_seed(seed32, rho_id)] leaves RHO to the baseline.  This
    profile resolves RHO from the [register_rho] table, and both KEM key entry
    points additionally accept an explicit [?rho] (the P7 deviation): when
    supplied it is registered first, and the primitive re-derives [rho_id] and
    fails on a mismatch.  [mkem_encap] and [mkem_decap] keep exactly the §3.3
    shape.

    {2 Audit canaries}

    [canaries] lists the unique literals embedded in the decryption paths.
    They are the seal-only audit's proof that nmcore.wasm does not contain the
    full profile (absent from nmcore.wasm, present in nmkem.wasm). *)

type handle = Types.handle
type error = Types.error
type info = Types.info

type mkem_result = Seal.mkem_result = {
  header : string;
  grp_id : string;
  shares : (string * string) list;
}

val canaries : string list
(** ["NMSEAL_CANARY_*"], one per decryption entry point plus the profile. *)

val ops : string list
(** The full operation set (the seal set plus nine), sorted. *)

val info : unit -> Types.info
(** [profile = "full"]. *)

(** {2 Seal surface (re-exported unchanged)} *)

val random : int -> (string, error) result
val sha256 : string -> (string, error) result
val hmac_import : key:string -> usage:Types.usage -> (handle, error) result
val hmac : handle:handle -> string -> (string, error) result
val hmac_bytes : key:string -> string -> (string, error) result
val hkdf_extract : salt:string -> ikm:string -> (string, error) result
val hkdf_expand : prk:string -> info:string -> len:int -> (string, error) result
val aead_import : suite:int -> key:string -> usage:Types.usage -> (handle, error) result

val aead_seal :
  handle:handle ->
  nonce:string ->
  aad:string ->
  string ->
  (string, error) result

val mkem_encap :
  pks:string list -> ctx:Nmcbor.t -> rho_id:string -> (mkem_result, error) result

val ed_generate : usage:Types.usage -> (handle * string, error) result

val ed_sign : handle:handle -> string -> (string, error) result

val ed_verify : pub:string -> msg:string -> signature:string -> bool

val check_usage : handle:handle -> usage:Types.usage -> (unit, error) result
(** Exact usage pin; see {!Seal.check_usage}. *)

(** {2 Full-only operations} *)

val aead_open :
  handle:handle ->
  nonce:string ->
  aad:string ->
  string ->
  (string, error) result
(** Every authentication failure is [ERR_AUTH] with no partial plaintext. *)

val kem_generate : rho_id:string -> (handle * string, error) result
(** Resolves RHO from the [register_rho] table. *)

val kem_generate_with_rho :
  rho:string -> rho_id:string -> (handle * string, error) result
(** The explicit-RHO form (the P7 deviation); the primitive re-derives
    [rho_id] and fails on a mismatch. *)

val kem_from_seed :
  seed:string -> rho_id:string -> (handle * string, error) result

val kem_from_seed_with_rho :
  rho:string -> seed:string -> rho_id:string -> (handle * string, error) result

val mkem_decap :
  handle:handle -> header_cbor:string -> (string list, error) result
(** One 32-byte shared secret per header entry whose kid matches the handle's
    key; implicit rejection is a pseudorandom value, not an error. *)

val ed_from_seed :
  seed:string -> usage:Types.usage -> (handle * string, error) result

(** {2 Legacy group (deferred, always [ERR_UNSUPPORTED])} *)

val rsa_generate :
  bits:int -> usage:Types.usage -> (handle * string, error) result

val rsa_sign_pkcs1_sha256 :
  handle:handle -> string -> (string, error) result

val rsa_verify_pkcs1_sha256 :
  spki:string -> msg:string -> signature:string -> (bool, error) result

val ecdsa_verify :
  curve:string -> spki:string -> msg:string -> signature:string -> (bool, error) result

(** {2 Instance configuration} *)

val drop : handle -> unit
val register_rho : rho_id:string -> rho:string -> unit
val set_entropy : (int -> (string, Types.error) result) -> unit
val use_host_entropy : unit -> unit
val clear_handles : unit -> unit