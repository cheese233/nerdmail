(** Permission sets of spec §6.1 (`Perms`), the §5.2 presets and R6's subset
    order.  See docs/CERTS.md §2 for the frozen CBOR layout and the Coq/OCaml
    split.

    Every field the Coq model has (the ten booleans, `delegate`,
    `hist_from_e`, `since_s`) is decided by the extracted
    [NmPerms.subset] / [NmPerms.agent_perms_ok].  The three §6.1 fields Coq
    does not model (`mailboxes`, `from_filter`, `max_msgs`) carry the subset
    rules documented in [subset]. *)

(** The §6.1 `read` sub-map, flattened together with the capability booleans.
    Field names match the Coq record so the mapping is mechanical. *)
type t = {
  read_inbound : bool;
  read_body : bool;
  mailboxes : string list option;  (** `None` = every mailbox *)
  from_filter : string list option;  (** `None` = no sender filter *)
  since_s : int option;  (** only mail received at/after this Unix time *)
  max_msgs : int option;  (** `None` = unbounded *)
  hist_from_e : int option;  (** first vault epoch the holder may open *)
  vault : bool;
  search : bool;
  send : bool;
  state_write : bool;
  draft : bool;
  ingest : bool;
  dns : bool;
  admin : bool;
  delegate : int;  (** u8; 0 means "may not sign sub-certificates" *)
}

type error = Malformed of string | Out_of_range of string

val error_to_string : error -> string

val to_coq : t -> NmPerms.coq_Perms
(** The modelled projection handed to the extracted rules. *)

val of_coq : ?mailboxes:string list -> ?from_filter:string list -> ?max_msgs:int -> NmPerms.coq_Perms -> t
(** Inverse projection; the opaque fields are supplied by the caller. *)

val subset : t -> t -> bool
(** [subset child parent] is R6's [child ⊆ parent] (no wider authority).
    Modelled fields: [NmPerms.subset].  Opaque fields:
    - [from_filter]: [parent.from_filter] is an AND of clauses, so the child's
      clause list must contain every parent clause ([None] at the parent
      accepts anything);
    - [mailboxes]: the child allow-list must be a subset of the parent's
      ([None] = all; an all-mailboxes child under a finite parent is rejected);
    - [max_msgs]: only shrink; `None` (unbounded) is allowed only when the
      parent is also `None`. *)

val opaque_subset : t -> t -> bool
(** Only [from_filter] / [mailboxes] / [max_msgs], the fields the Coq model
    does not have.  [Cert.check] uses this separately so the modelled R6
    fields keep the extracted rule's precise diagnosis. *)

val agent_ok : t -> bool
(** R10's extracted [NmPerms.agent_perms_ok].  The opaque read fields are
    narrowing and are checked by {!subset} against the grant, not here. *)

(** {2 §5.2 presets} *)

val complete : t
val readonly : t
val readonly_recent : vault_epoch:int -> t
(** [hist_from_e = vault_epoch - 1], clamped at 0. *)
val metadata_only : t
val preset_complete : t
val preset_readonly : t
val preset_readonly_recent : vault_epoch:int -> t
val preset_metadata_only : t

(** {2 Frozen encoding (docs/CERTS.md §2)} *)

val to_cbor : t -> Nmcbor.t
val encode : t -> string
val of_cbor : Nmcbor.t -> (t, error) result
val decode : string -> (t, error) result
(** Strict: required keys present exactly once, optional keys only when set,
    unknown keys rejected, `delegate` in 0..255, bounds non-negative. *)