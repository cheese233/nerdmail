(** The append-only signed log (spec §16.2).  The frozen CBOR, the signer table,
    the Coq wiring and the rollback model are documented in docs/INGEST.md §5.

    `Nmverified.NmLog` decides the structural predicate (`wf`: prev/hash linkage
    and non-increasing slots over the newest-first model).  This module supplies
    the entry hash [H("log", cbor)], the signatures (the caller's Ed25519), the
    wire/oldest-first order and the two rules the model does not state (the first
    entry's [prev] is 32 zero bytes, and the §16.2 signer table). *)

type etype =
  | Cert_add
  | Cert_revoke
  | Cert_retire
  | Grant_add
  | Grant_revoke
  | Vault_add
  | Ingest_cp
  | Countersign
  | Dkim_state

val etype_to_text : etype -> string
val etype_of_text : string -> etype option
(** The §16.2 wire strings (`cert_add`, ..., `ingest_cp`, `countersign`,
    `dkim_state`). *)

val etype_index : etype -> int
(** 0..8, the value handed to the extracted [NmLog.entry.etype]. *)

(** The signer kinds of §16.2, as resolved by the caller from the signing
    certificate (the library has no certificate chain here). *)
type signer_kind =
  | Signer_parent
  | Signer_self
  | Signer_ancestor
  | Signer_grant_issuer
  | Signer_vault_admin
  | Signer_ingest
  | Signer_device
  | Signer_dns_device
  | Signer_ceremony

val signer_kind_to_text : signer_kind -> string

val allowed_signers : etype -> signer_kind list
(** The §16.2 table:

    | type | kinds |
    |---|---|
    | `cert_add` | parent holder, ceremony (IK) |
    | `cert_revoke` | ancestor |
    | `cert_retire` | holder |
    | `grant_add` | grant issuer |
    | `grant_revoke` | grant issuer, ancestor |
    | `vault_add` | vault ∧ admin device |
    | `ingest_cp` | ingest certificate |
    | `countersign` | any device |
    | `dkim_state` | dns device, ceremony | *)

type t = { prev : string; s : int; etype : etype; body : string }

type signed = { entry : t; signature : string }

type log = signed list
(** Oldest first, i.e. the physical append order. *)

type error =
  | Malformed of string
  | Prev_length
  | S_negative
  | Body
  | Prev_first
  | Prev_mismatch
  | Order
  | Chain
  | Signer_denied
  | Signature_length
  | Signature
  | Rollback_gen
  | Rollback_seq
  | Rollback_length
  | Forked_head
  | Inconsistent_head

val error_to_string : error -> string

(** {2 Constants} *)

val hash_len : int
(** 32. *)
val signature_len : int
(** 64. *)
val max_body : int
(** 1 MiB; [body] is opaque CBOR and must decode, but its schema belongs to the
    consumer of the entry type. *)
val zero_hash : string
(** 32 zero bytes, the first entry's [prev]. *)

(** {2 Encoding / hashing} *)

val to_cbor : t -> Nmcbor.t
val encode : t -> string
val hash : t -> string
(** H("log", cbor), 32 bytes; the next entry's [prev]. *)
val sig_input : t -> string
(** CBOR(["nm/v3/sig/log", Bytes cbor]). *)

(** {2 Construction / validation} *)

val validate : t -> (unit, error) result
val make : ?prev:string -> s:int -> etype:etype -> body:string -> unit -> (t, error) result
(** [prev] defaults to {!zero_hash}. *)

(** {2 Adaptation to the extracted model} *)

val to_nmlog_entry : t -> NmLog.entry
val to_nmlog : log -> NmLog.entry list
(** Newest first, matching `Nmverified.NmLog`'s model. *)

(** {2 Chain verification / append} *)

val verify_chain :
  check_sig:(t -> string -> bool) ->
  signer_kind:(t -> signer_kind) ->
  log ->
  (unit, error) result
(** Per-entry validation, the first-entry [prev] rule, `prev = hash` linkage,
    non-decreasing [s] (also decided by [NmLog.wf]), the §16.2 signer table and
    every signature.  Verifies a complete history from genesis; an incrementally
    synced client uses {!append} per entry instead. *)

val append :
  sign:(t -> string) ->
  t ->
  log ->
  (log * t * string, error) result
(** Appends one entry, returning (new log, entry, signature).  The link is
    decided by the extracted [NmLog.linkable]; a wrong [prev] or an earlier [s]
    is rejected. *)

(** {2 Views} *)

val head : log -> t option
val length : log -> int
val head_hash : log -> string
(** The head's hash, or {!zero_hash} for an empty log. *)
val find : string -> log -> t option
(** By entry hash. *)

(** {2 Anti-rollback (spec §16.2 "防回滚")} *)

type max_seen = { gen : int; seq : int; length : int; head : string }
(** The persisted maximum: the manifest `(gen, seq)` (§16.1) plus the log length
    and head hash. *)

val max_seen_of : ?gen:int -> ?seq:int -> log -> max_seen

val check_not_rollback : seen:max_seen -> observed:max_seen -> (unit, error) result
(** [Rollback_gen] / [Rollback_seq] / [Rollback_length] for an older or shorter
    observation, [Forked_head] for the same length with a different head,
    [Inconsistent_head] for a longer log carrying the recorded head hash. *)

val of_cbor : Nmcbor.t -> (t, error) result
val decode : string -> (t, error) result