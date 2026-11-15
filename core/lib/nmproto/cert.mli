(** Sub-certificates (spec §6.1, §6.3, §6.4).  The CBOR layout is frozen in
    docs/CERTS.md §1.

    {2 What is Coq, what is OCaml}

    [check] builds a [Nmverified.NmCert.coq_Cert] and calls the extracted
    [NmCert.check].  Coq decides R3-R7, R9, R10's window/lifetime/permission
    bounds and R11.  The OCaml layer only supplies the facts that §6.3 defines
    outside the Coq model, and does not re-implement any modelled predicate:

    - R1: [parent] is string-compared with the 16-byte [cert_id] of the parent
      (the prefix of H("cert", parent_cert), §6.1/§8.1) or with [ik_pub] at
      Root;
    - R2: the caller's strict Ed25519 verifier over {!sig_input} with the
      parent holder's [sig_pub] (IK at Root);
    - R8: the caller's [anchor_fresh slot root] light-client predicate (the LC
      proof and the first-seen bound are §15.2 work, out of scope);
    - grant validity for agent certificates: hash, expiry, issuer (parent or
      Root), holder identity, permissions and deadline via {!Grant};
    - structural §6.1 facts Coq does not state: [pk_root] presence for
      device/agent certificates and the parent-key lengths.

    The precise error tells the caller which rule failed; the verdict itself is
    always [NmCert.check]. *)

type role = Device | Agent | Ingest

type holder = { sig_pub : string; kem_pub : string }
(** 32-byte Ed25519 and 1186-byte mKEM public keys. *)

type anchor = { slot : int; root : string }
(** The canonical beacon slot whose 32-byte block root the issuer embedded. *)

type t = {
  v : int;
  role : role;
  parent : string;
  grant : string option;
  holder : holder;
  k : int;
  w_first : int;
  w_last : int;
  anchor : anchor;
  perms : Perm.t;
  pk_root : string option;
}

type error =
  | Malformed of string
  | Bad_version
  | Bad_role
  | Parent_length
  | Parent_missing
  | Parent_is_root_role
  | Parent_hash
  | Signature
  | Holder_length
  | Grant_length
  | Grant_missing
  | Grant_required
  | Grant_unexpected
  | Grant_hash
  | Grant_expired
  | Grant_agent
  | Grant_perms
  | Grant_issuer
  | Grant_invalid of Grant.error
  | Grant_deadline
  | K_role
  | Windows
  | Agent_span
  | Pk_root
  | Anchor_length
  | Delegate_range
  | Delegate
  | K_above_parent
  | Containment
  | Perms_subset
  | Anchor
  | Anchor_fresh
  | Device_requires_root
  | Device_lifetime
  | Issuer_role
  | Agent_perms
  | Ingest_rules
  | Rule

val error_to_string : error -> string

(** {2 Sizes and constants} *)

val version : int
val sig_pub_len : int
val kem_pub_len : int
val anchor_root_len : int
val cert_id_len : int
val grant_hash_len : int
val pk_root_len : int
val ik_pub_len : int
val agent_windows : int
(** 2, from the extracted [NmTime.coq_AGENT_SPAN]. *)
val k_device : int
val k_agent : int
val k_ingest : int

(** {2 Time} *)

val start : t -> int
(** [w_first << k] via the extracted [NmTime.start_of]. *)
val not_after : t -> int
(** [(w_last + 1) << k] via the extracted [NmTime.not_after_of]. *)
val lifetime : t -> int

(** {2 Root} *)

val is_root : t -> bool
(** [k = 32], the Coq model of §6.1's [k = infinity].  No wire certificate has
    k = 32, so this identifies the virtual Root. *)

val root_perms : Perm.t
val root_cert : ik_pub:string -> t
(** The virtual Root certificate: role device, parent [ik_pub], k = 32,
    start = 0, not_after = 2^32, full permissions, delegate = 255, no KEM
    holder, no pk_root.  It is never encoded, hashed or signed; it exists to be
    the parent value of a device certificate.  The Root's *secret* (K_cert) is
    passed to [Cert_chain] by the caller, never derived here. *)

(** {2 Encoding / hashing} *)

val to_cbor : ?with_pk_root:bool -> t -> Nmcbor.t
val encode : t -> string
val encode_sans_root : t -> string
(** The certificate map without the [pk_root] field, the §6.2 seed input. *)

val of_cbor : Nmcbor.t -> (t, error) result
val decode : string -> (t, error) result
(** Strict decoder; §6.1 role constraints (agent needs a grant, only agent may
    carry one, ingest may not carry pk_root) are rejected at the schema level. *)

val hash : t -> string
(** H("cert", cert_cbor), 32 bytes. *)
val cert_id : t -> string
(** The first 16 bytes of {!hash}: §6.1 [parent], §8.1 origin signer, §13.1
    grant issuer. *)
val hash_sans_root : t -> string
(** H("cert-sans-root", cert_cbor \ pk_root). *)
val sig_input : t -> string
(** CBOR(["nm/v3/sig/cert", cert_cbor]), the bytes Ed25519 signs. *)

(** {2 Construction} *)

val make_device :
  ik_pub:string ->
  holder:holder ->
  w_first:int ->
  w_last:int ->
  anchor:anchor ->
  perms:Perm.t ->
  (t, error) result
(** k = 11; [parent = ik_pub].  [pk_root] is attached later by {!with_pk_root}
    once the window chain has been derived. *)

val make_agent :
  parent:string ->
  grant:string ->
  holder:holder ->
  w_first:int ->
  w_last:int ->
  anchor:anchor ->
  perms:Perm.t ->
  (t, error) result
(** k = 6, span <= 2 windows, grant hash required. *)

val make_ingest :
  parent:string ->
  holder:holder ->
  w_first:int ->
  w_last:int ->
  anchor:anchor ->
  perms:Perm.t ->
  (t, error) result
(** k = 11, no pk_root, no grant. *)

val with_pk_root : t -> string -> (t, error) result

(** {2 Validation} *)

val check :
  ?grant_policy:Grant.policy ->
  now_s:int ->
  parent:t option ->
  parent_is_root:bool ->
  root_pub:string ->
  signature:string ->
  verify:(pub:string -> msg:string -> signature:string -> bool) ->
  grant:Grant.t option ->
  anchor_fresh:(slot:int -> root:string -> bool) ->
  t ->
  (unit, error) result
(** §6.3 for one child certificate.  [parent] is ignored when [parent_is_root]
    (the [NmCert.root] value is used).  [signature] is the §6.1
    [SIG(signer(parent), "cert", cert)].  [grant_policy] is the device's
    rate/whitelist gate for a `send = "auto"` grant. *)

val valid_at : ?grant:Grant.t -> t -> int -> bool -> bool
(** [valid_at c s revoked] = extracted [NmCert.valid_at] and, when the grant
    object is supplied, [s < grant.not_after]. *)

val grant_issuer : t -> Grant.issuer
(** The issuer summary for a certificate (Root when {!is_root}). *)

(** {2 §6.4 purposes} *)

val can_receive_inbound :
  ?grant:Grant.t -> ?filter_matches:bool -> t -> bool
val can_vault : t -> bool
val can_write_log : t -> bool
val can_sign_nmc : ?ctx:string -> t -> bool
val can_dkim_send : t -> bool
val can_sign_ingest_cert : t -> bool
val can_sign_grant : t -> bool
val can_sign_agent_cert : t -> bool