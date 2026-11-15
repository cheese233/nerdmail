(** Agent grants (spec §13.1).  Frozen CBOR layout, hashing/signing inputs,
    validation and the permission containment rules; see docs/CERTS.md §3.

    The Coq model has no grant type: §6.3 R10 only consumes the inputs
    `grant_ok` / `grant_not_after`.  This module computes them.  The permission
    comparison goes through {!Perm.subset}, which delegates the modelled fields
    to the extracted [NmPerms.subset]. *)

type holder = { sig_pub : string; kem_pub : string }
(** The Agent's long-lived identity keys: 32-byte Ed25519 and 1186-byte mKEM. *)

type read = {
  meta : bool;
  body : bool;
  mailboxes : string list option;
  from_filter : string list option;
  since_s : int option;
  max_msgs : int option;
  history : bool;
}

type send = Send_none | Send_approve | Send_auto

type rate = { refresh_per_hour : int; objects_per_hour : int }
type delivery = Pull | Push
type approve = Approve_auto | Approve_each

type refresh = { approve : approve; max_idle : int }

type perms = {
  read : read;
  search : bool;
  draft : bool;
  send : send;
  rate : rate;
}

type t = {
  v : int;
  issuer : string;
  agent : holder;
  not_after : int;
  perms : perms;
  delivery : delivery;
  refresh : refresh;
}

type issuer = {
  hash : string;
  is_root : bool;
  not_after : int;
  perms : Perm.t;
}
(** The issuer-certificate summary the verifier supplies.  Root: [hash] is
    [ik_pub] (32 bytes), [is_root] true, [not_after] ignored.  Device: [hash]
    is the 16-byte certificate id and [not_after] the certificate deadline. *)

type policy = { auto_send_permitted : bool }
(** The documented rate / recipient-whitelist gate for `send = auto` (§13.1).
    The device supplies it; the default rejects every auto grant. *)

val default_policy : policy

type error =
  | Malformed of string
  | Version
  | Issuer_length
  | Issuer_mismatch
  | Not_after_alignment
  | Not_after_outlives_issuer
  | Holder_length
  | Push_requires_meta
  | Push_requires_body
  | Auto_send_requires_policy
  | Rate_zero
  | Perms_escalation

val error_to_string : error -> string

(** {2 Encoding / hashing} *)

val to_cbor : t -> Nmcbor.t
val encode : t -> string
(** Canonical CBOR; layout frozen in docs/CERTS.md §3. *)

val of_cbor : Nmcbor.t -> (t, error) result
val decode : string -> (t, error) result
(** Strict: the exact §13.1 key set, optional fields only when set, unknown
    keys and duplicate keys rejected (duplicates also by the CBOR decoder). *)

val hash : t -> string
(** [H("grant", grant)] = SHA-256(CBOR(["nm/v3/h/grant", grant])), 32 bytes.
    This is the value a certificate stores in its `grant` field. *)

val sig_input : t -> string
(** [CBOR(["nm/v3/sig/grant", grant])], the bytes Ed25519 signs. *)

(** {2 Rules} *)

val validate : ?policy:policy -> issuer:issuer -> now_s:int -> t -> (unit, error) result
(** §13.1 checks, in order: version, issuer length/equality, `not_after`
    aligned to 2^6, `not_after <= issuer.not_after` unless Root, agent key
    lengths, non-zero rate fields, `push` requires `read.meta` and `read.body`,
    `send = auto` requires {!policy}, and the grant's permissions are a subset
    of the issuer certificate's.  Expiry is {!valid}, not this function. *)

val perms_subset_of_cert : t -> issuer -> bool
(** The §13.1 containment: the grant's permission set (with `send = none` ->
    false, `approve`/`auto` -> true) is within the issuer certificate's. *)

val to_perm : perms -> Perm.t
(** The permission view used for containment; exposed for tests and for the
    R10 certificate-vs-grant check in [Cert]. *)

val valid : t -> int -> bool
(** [valid g s] = [s < g.not_after] (§2's single expiry comparison).
    Revocation (§6.5, §13.1) is the caller's state. *)