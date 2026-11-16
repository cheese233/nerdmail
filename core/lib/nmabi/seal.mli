(** NMCA v3, seal profile — the Worker surface of docs/CRYPTO-CORE.md §3.3/§3.4.

    The profile exposes exactly the §3.4 operation list and nothing else:

    {v
      random, sha256, hmac_import/hmac, hkdf_extract/hkdf_expand,
      aead_import/aead_seal, mkem_encap, ed_generate/ed_sign/ed_verify
    v}

    There is no [aead_open], no [mkem_decap], no [kem_from_seed/generate] and
    no [ed_from_seed].  Those live in {!Full}; this module never references
    [Full], so the Worker artifact's module graph cannot pull decryption code
    in.  [scripts/check-seal-only.sh] audits the built artifact byte for byte.

    {2 Handles}

    Keys enter through [hmac_import]/[aead_import]/[ed_generate] and leave
    through [drop].  Every handle binds a kind and a usage; a kind mismatch or a
    cross-purpose call is [ERR_USAGE].  Operations accept an optional [?usage]
    that additionally pins the exact usage the caller recorded.

    {2 Errors}

    Every failure is a {!Types.error}; no message or error value ever contains
    input bytes.  A missing RHO for a [rho_id] is [ERR_INPUT]; an entropy source
    that is absent or returns the wrong length is [ERR_INTERNAL].

    {2 Entropy and RHO}

    [set_entropy] installs the CSPRNG callback; the WASI executables call
    {!use_host_entropy}, and tests use
    [Runtime.deterministic_entropy].  [register_rho] is the §3.7.1 baseline
    table that resolves the 8-byte [rho_id] of §3.3's [mkem_encap]. *)

type handle = Types.handle
type error = Types.error

type mkem_result = {
  header : string;  (** the group header as CBOR bytes (store once, §3.7.4) *)
  grp_id : string;  (** 16-byte group id: Hs("mkem-grp", CBOR(header))[0..16) *)
  shares : (string * string) list;  (** [(kid, ss)] in input order *)
}

val info : unit -> Types.info
(** [impl = "nmcore-wasm"], [abi = 3], [profile = "seal"], [ops = {!ops}]. *)

val ops : string list
(** The twelve §3.4 operations, sorted. *)

(** {2 Operations} *)

val random : int -> (string, error) result

val sha256 : string -> (string, error) result

val hmac_import : key:string -> usage:Types.usage -> (handle, error) result

val hmac : handle:handle -> string -> (string, error) result
(** §3.3's [hmac(h | bytes, data)]: this is the handle form. *)

val check_usage : handle:handle -> usage:Types.usage -> (unit, error) result
(** Pins the exact usage recorded at import; a different purpose is
    [ERR_USAGE].  Operations additionally admit only the purposes their key
    class serves (docs/ABI.md §5). *)

val hmac_bytes : key:string -> string -> (string, error) result
(** The bytes form of [hmac]; no handle and therefore no usage binding. *)

val hkdf_extract : salt:string -> ikm:string -> (string, error) result

val hkdf_expand : prk:string -> info:string -> len:int -> (string, error) result
(** [len] outside [1, 255*32] is [ERR_INPUT]. *)

val aead_import :
  suite:int -> key:string -> usage:Types.usage -> (handle, error) result
(** [suite] is the §3.1 wire number (0x0001 AES-256-GCM; 0x0002 is registered
    but deferred, so [aead_seal] on it is [ERR_UNSUPPORTED]).  [key] must be
    32 bytes. *)

val aead_seal_with :
  ghash:Nmcore.Aes_gcm.ghash ->
  handle:Types.handle -> nonce:string -> aad:string -> string ->
  (string, Types.error) result
(** [aead_seal_with ~ghash ~handle ~nonce ~aad pt] is the shared seal body with
    an explicit GHASH choice.  Seal-only callers that own the §L3 trust
    decision use it directly; the exported [aead_seal] is
    [aead_seal_with ~ghash:Nmcore.Aes_gcm.Table]. *)

val aead_seal :
  handle:handle ->
  nonce:string ->
  aad:string ->
  string ->
  (string, error) result
(** [ct || tag16]; a non-12-byte [nonce] is [ERR_INPUT]. *)

val mkem_encap :
  pks:string list ->
  ctx:Nmcbor.t ->
  rho_id:string ->
  (mkem_result, error) result
(** §3.3's [mkem_encap(pks, ctx, rho_id)].  The public matrix seed is resolved
    from the [register_rho] table by [rho_id].  1 <= N <= 64 distinct keys,
    every key 1186 bytes with the 0xFF01 prefix and coefficients below q. *)

val ed_generate : usage:Types.usage -> (handle * string, error) result
(** A fresh 32-byte seed from {!random}; returns the handle and the 32-byte
    public key. *)

val ed_sign : handle:handle -> string -> (string, error) result
(** 64-byte signature. *)

val ed_verify : pub:string -> msg:string -> signature:string -> bool
(** Strict §3.3 semantics (canonical/non-small-order A and R, S < L); any
    malformed length is [false], never an exception. *)

val drop : handle -> unit
(** Erases the slot and zeroizes its mutable secret bytes.  Idempotent; a
    dropped id is never reused. *)

(** {2 Instance configuration (not ABI operations)} *)

val register_rho : rho_id:string -> rho:string -> unit
val set_entropy : (int -> (string, Types.error) result) -> unit
val use_host_entropy : unit -> unit
val clear_handles : unit -> unit
(** Test teardown; wipes every live handle. *)

(** Internal hooks for {!Full}.  Not part of the NMCA surface. *)
module Internal : sig
  val table : Handles.t
      (** The shared handle table, so [Full]'s decryption operations accept
          handles created by this profile's imports. *)
  val kem_usages : Types.usage list

  exception Entropy of Types.error
  (** Raised only by [random_or_raise] and caught in this module; exposed so
      {!Full}'s KEM key generation can use the same seam. *)

  val random_or_raise : int -> string
end