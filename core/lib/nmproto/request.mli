(** Request authentication for the object API (spec §14.2).  The frozen CBOR,
    the replay model and the scope of the check are documented in
    docs/INGEST.md §4.

    §14.2's layer "只防误用和越权写入" -- it stops the wrong certificate, a stale
    clock and a replayed nonce, but the integrity of an object is its own
    signature (§8.3 step 6).  This module is stateless: the caller owns the
    replay set ([seen_nonce]) and the certificate validity/permission checks
    (which need the certificate chain). *)

type t = {
  cert : string;  (** 16-byte certificate id, or the 32-byte Root ik_pub *)
  meth : string;  (** the wire field "method" *)
  path : string;
  body_hash : string;  (** SHA-256 of the request body, 32 bytes *)
  s : int;  (** the signer's slot *)
  nonce : string;  (** 16..64 bytes, single use *)
}

type error =
  | Malformed of string
  | Cert_id_length
  | Method_length
  | Path_length
  | Body_hash_length
  | Body_hash_mismatch
  | Nonce_length
  | S_negative
  | Skew
  | Replayed
  | Signature

val error_to_string : error -> string

(** {2 Constants} *)

val cert_id_min : int
(** 16. *)
val cert_id_max : int
(** 32, the Root `ik_pub` (a ceremony signature). *)
val method_max : int
(** 16. *)
val path_max : int
(** 1024; a path must also be absolute. *)
val body_hash_len : int
(** 32. *)
val nonce_min : int
(** 16. *)
val nonce_max : int
(** 64. *)
val signature_len : int
(** 64. *)
val default_delta : int
(** §2's δ = 32, through the extracted [NmTime.coq_DELTA]. *)

(** {2 Encoding / hashing} *)

val to_cbor : t -> Nmcbor.t
val encode : t -> string
val sig_input : t -> string
(** CBOR(["nm/v3/sig/req", Bytes cbor]), the bytes §14.2's `hdr` signs. *)
val body_hash_of : string -> string
(** SHA-256 of a body (use [""] for a body-less method). *)

(** {2 Construction / validation} *)

val validate : t -> (unit, error) result
val make :
  cert:string ->
  meth:string ->
  path:string ->
  body_hash:string ->
  s:int ->
  nonce:string ->
  unit ->
  (t, error) result
val make_for_body :
  cert:string ->
  meth:string ->
  path:string ->
  body:string ->
  s:int ->
  nonce:string ->
  unit ->
  (t, error) result

(** {2 Checks} *)

val check :
  ?delta:int ->
  worker_slot:int ->
  verify:(cert_id:string -> msg:string -> signature:string -> bool) ->
  seen_nonce:(string -> bool) ->
  t ->
  signature:string ->
  (unit, error) result
(** Structural bounds, `|s - worker_slot| <= delta`, `seen_nonce` false, and a
    64-byte signature over {!sig_input}.  Returns the first failing check. *)

val check_with_body :
  ?delta:int ->
  worker_slot:int ->
  body:string ->
  verify:(cert_id:string -> msg:string -> signature:string -> bool) ->
  seen_nonce:(string -> bool) ->
  t ->
  signature:string ->
  (unit, error) result
(** {!check} plus `body_hash = SHA-256(body)` ([Body_hash_mismatch]). *)

val of_cbor : Nmcbor.t -> (t, error) result
val decode : string -> (t, error) result