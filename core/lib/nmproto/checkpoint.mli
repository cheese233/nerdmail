(** Ingest checkpoints and the checkpoint chain (spec §9.3).  The frozen CBOR,
    the hash/signature labels, the interval rule and the inclusion proof are
    documented in docs/INGEST.md §3.

    The §9.3 signature label is frozen to ["ingest-cp"] even though §9.3 writes
    `SIG(ingest_sk, "ingest", cp_n)`; see the implementation comment and
    docs/INGEST.md §3 for the deviation note.  The log entry type stays the
    spec's `ingest_cp`.

    No checkpoint rule is modelled in Coq; the 2^6 interval comes from the
    extracted [NmTime.pow2 6] and the tree is RFC 6962's [Merkle.mth] (the same
    function as the certificate window tree, over §9.3 leaves rather than key
    data).  Signatures are the caller's strict Ed25519. *)

type anchor = { slot : int; root : string }

type t = {
  ingest_cert : string;  (** 16-byte ingest certificate id *)
  n : int;
  prev : string;  (** 32-byte hash of cp_{n-1}; {!zero_hash} when n = 0 *)
  s_from : int;
  s_to : int;  (** the half-open interval [s_from, s_to) *)
  root : string;  (** MTH over the interval's §9.3 leaves *)
  anchor : anchor option;
}

(** An RFC 6962 inclusion proof for one leaf.  [size] is the interval's leaf
    count; it is not part of the checkpoint record (see {!contains}). *)
type proof = { index : int; size : int; path : string list }

type error =
  | Malformed of string
  | Empty_chain
  | Ingest_cert_length
  | Prev_length
  | Root_length
  | N_negative
  | Range_negative
  | Range_order
  | Range_empty
  | Range_too_long
  | Anchor
  | Chain_gap
  | Prev_mismatch
  | Range_gap
  | Root_mismatch
  | Leaf_length
  | Signature

val error_to_string : error -> string

(** {2 Constants} *)

val interval : int
(** 2^6 = 64 slots, the §9.3 checkpoint interval. *)
val ingest_cert_len : int
(** 16. *)
val hash_len : int
(** 32. *)
val anchor_root_len : int
(** 32. *)
val leaf_len : int
(** 32, the size of a §9.3 leaf. *)
val zero_hash : string
(** 32 zero bytes, the [prev] of the first checkpoint. *)

(** {2 Encoding / hashing} *)

val to_cbor : t -> Nmcbor.t
val encode : t -> string
val hash : t -> string
(** H("ingest-cp", cbor), 32 bytes; the next checkpoint's [prev]. *)
val sig_input : t -> string
(** CBOR(["nm/v3/sig/ingest-cp", Bytes cbor]), the bytes the ingest key signs. *)

val root_of_leaves : leaves:string list -> (string, error) result
(** RFC 6962 MTH over §9.3 leaves (32 bytes each; {!Leaf_length} otherwise). *)

(** {2 Construction} *)

val make :
  ingest_cert:string ->
  n:int ->
  prev:string ->
  s_from:int ->
  s_to:int ->
  leaves:string list ->
  anchor:anchor option ->
  unit ->
  (t, error) result
(** Computes [root] from [leaves] and validates: 16-byte id, 32-byte prev/root,
    non-negative n and slots, `0 < s_to - s_from <= 2^6`, a well-formed anchor. *)

val make_first :
  ingest_cert:string ->
  n:int ->
  s_from:int ->
  s_to:int ->
  leaves:string list ->
  anchor:anchor option ->
  unit ->
  (t, error) result
(** {!make} with [prev = zero_hash]. *)

val validate : t -> (unit, error) result

(** {2 Chain verification} *)

val verify_chain :
  check_sig:(t -> string -> bool) ->
  leaves_of_range:(s_from:int -> s_to:int -> string list) ->
  (t * string) list ->
  (unit, error) result
(** Contiguous [n], `prev = hash` linkage, `s_to(i-1) <= s_from(i)`, at most 2^6
    slots per interval, [root] equal to the recomputed MTH of the supplied
    leaves, and every signature accepted by [check_sig].  A chain that starts at
    `n > 0` is accepted as a prefix (its first [prev] is the caller's trusted
    head); a chain starting at `n = 0` must carry {!zero_hash}. *)

(** {2 Inclusion (a device proving its own object is inside a checkpoint)} *)

val contains : leaf:string -> proof:proof -> t -> bool
(** RFC 6962 inclusion against [cp.root].  [proof.size] is not authenticated by
    the record, and the audit walk is not size-binding, so this proves the leaf
    and the shape but not the interval's leaf count; a caller with the leaf list
    should use {!contains_with_leaves}. *)

val contains_with_leaves : leaves:string list -> leaf:string -> proof:proof -> t -> bool
(** [proof.size = length leaves], `MTH leaves = cp.root`, and then {!contains}. *)

val proof_of_leaves : leaf:string -> string list -> proof option
(** The proof for the first occurrence of [leaf], or [None] when absent. *)

val proof_to_cbor : proof -> Nmcbor.t
val encode_proof : proof -> string
val proof_of_cbor : Nmcbor.t -> (proof, error) result
val decode_proof : string -> (proof, error) result

val of_cbor : Nmcbor.t -> (t, error) result
val decode : string -> (t, error) result