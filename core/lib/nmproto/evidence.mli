(** Ingest evidence records (spec §9.2).  The frozen CBOR layout, the bounds and
    the "the Worker collects, the client verifies" split are documented in
    docs/INGEST.md §2.

    Nothing here is a Coq rule: the record is a data shape plus SHA-256, and the
    §9.3 leaf is one §3.2 `H` call over a CBOR array.  The platform claims
    ([env], [spf]) and the opaque DNSSEC bytes are carried, never trusted; the
    R8 anchor arithmetic lives in {!Lc_fresh}. *)

type status = Collected | Insecure | Split | Fail

val status_to_text : status -> string
val status_of_text : string -> status option
(** The four §9.2 status strings; nothing else decodes. *)

type anchor = { slot : int; root : string }
(** The REST head observed alongside the DNS answers: a beacon slot and its
    32-byte block root. *)

type dns_entry = {
  qname : string;
  rrtype : string;  (** frozen to ["TXT"] *)
  rrset : string list;
  ttl : int;
  resolvers : string list;  (** distinct; at least two unless [status = Fail] *)
  dnssec : string option;  (** opaque CBOR (RFC 9102-style chain/denial) *)
  status : status;
}

type env = { mail_from : string; rcpt_to : string list; client_ip : string; helo : string }
(** The SMTP envelope, a platform claim. *)

type spf = { result : string; asserted : bool }
(** §9.2 `{ result, asserted: true }`; the client cannot recompute SPF. *)

type t = {
  v : int;
  obj_id : string;
  raw_hash : string;  (** SHA-256 of the raw message bytes *)
  env : env;
  s_recv : int;
  anchor : anchor option;
  dns : dns_entry list;
  spf : spf;
  arc : string list;
}

type error =
  | Malformed of string
  | Version
  | Obj_id_length
  | Raw_hash_length
  | Envelope
  | S_recv
  | Anchor
  | Dns_count
  | Dns_entry of int
  | Spf
  | Arc
  | Too_large

val error_to_string : error -> string

(** {2 Constants of §9.2} *)

val version : int
(** 3. *)
val obj_id_len : int
(** 16. *)
val hash_len : int
(** 32, the [raw_hash] size. *)
val anchor_root_len : int
(** 32. *)
val max_dns : int
(** 8, the §9.2 "at most 8 entries" bound. *)
val max_encoded_bytes : int
(** 65536, the §9.2 64 KiB evidence cap. *)
val rrtype : string
(** ["TXT"]. *)

(** {2 Encoding / hashing} *)

val to_cbor : t -> Nmcbor.t
val encode : t -> string
(** Canonical CBOR; every field is present, the optional ones as explicit
    [null].  This is the plaintext of a `mail/{id}/ev` NMC3 object. *)

val digest : t -> string
(** [raw_hash], i.e. SHA-256 of the raw message (§9.2).  Not the NMC3 trailer
    digest {!leaf} takes. *)

val raw_matches : t -> string -> bool
(** [raw_matches ev raw] = constant-time compare (SHA-256(raw), ev.raw_hash). *)

(** {2 The §9.3 leaf}

    [leaf ev ~ctx ~digest ~s_created] = H("ingest-leaf", [obj_id, ctx, digest,
    s_created]), 32 bytes.  [digest] and [s_created] are the sealed object's NMC3
    trailer values; the evidence record is bound transitively through that
    digest.  The leaves of one checkpoint interval, in [s_created] order, are the
    tree input of {!Checkpoint}. *)

val leaf : t -> ctx:string -> digest:string -> s_created:int -> string

(** {2 Validation and construction} *)

val validate : t -> (unit, error) result
(** The complete §9.2 predicate: version 3, 16/32-byte identifiers, envelope
    bounds, non-negative [s_recv], a 32-byte anchor root with a non-negative
    slot, at most 8 well-formed DNS entries, a bounded SPF result and ARC list,
    and an encoded record of at most 64 KiB. *)

val create :
  obj_id:string ->
  raw:string ->
  env:env ->
  s_recv:int ->
  anchor:anchor option ->
  dns:dns_entry list ->
  spf:spf ->
  arc:string list ->
  unit ->
  (t, error) result
(** Builder: computes [raw_hash] from [raw] and applies {!validate}. *)

val of_cbor : Nmcbor.t -> (t, error) result
val decode : string -> (t, error) result
(** Strict decoder: unknown/missing/duplicate keys, wrong value types, unknown
    status strings, malformed anchors, an oversized input (> 64 KiB) and
    trailing bytes are all rejected. *)