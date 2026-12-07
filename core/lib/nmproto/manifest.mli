(** Signed manifest baseline (docs/CRYPTO-CORE.md §16.1).

    The manifest baseline is signed by the Root Identity Key (IK) during each
    login ceremony and pins the account's public keys, historical mKEM [RHO]
    values, release constraints, active device certificates, Root grants,
    vault versions, DKIM selectors, DNS root trust anchor, light-client trust
    checkpoint, and log head. *)

type archive_ref = { kid : string; pk : string }

type rho_entry = { gen : int; rho_id : string; rho : string }

type mkem_config = {
  kem_id : int;
  current : string;
  rhos : rho_entry list;
}

type release_pin = {
  sigstore_identity : string;
  release_key_pub : string;
  min_version : string;
  nmcore_exports_hash : string;
}

type vault_entry = { e : int; vv : int; kid : string }

type dkim_state = Active | Nulled | Published

type dkim_entry = {
  cert_hash : string;
  sel_ed : string;
  sel_rsa : string;
  state : dkim_state;
}

type dns_trust = { root_ksk : string list }

type lc_trust = { epoch : int; root : string; slot : int }

type t = {
  v : int;
  gen : int;
  seq : int;
  not_after_slot : int;
  ik_pub : string;
  archive : archive_ref;
  mkem : mkem_config;
  release_pin : release_pin;
  suites : int list;
  certs : string list;
  grants : string list;
  vault : vault_entry list;
  dkim : dkim_entry list;
  dns_trust : dns_trust;
  lc_trust : lc_trust;
  log_head : string;
}

type signed = { base : t; signature : string }

type error =
  | Malformed of string
  | Bad_version
  | Bad_length of string
  | Bad_kem_id
  | Missing_current_rho
  | Bad_signature
  | Rollback

val error_to_string : error -> string

val to_cbor : t -> Nmcbor.t
val of_cbor : Nmcbor.t -> (t, error) result
val encode : t -> string
val decode : string -> (t, error) result

val signed_to_cbor : signed -> Nmcbor.t
val signed_of_cbor : Nmcbor.t -> (signed, error) result
val encode_signed : signed -> string
val decode_signed : string -> (signed, error) result

val sign : ik_seed:string -> t -> (signed, error) result
(** Signs [base] with [SIG(IK, "manifest", base)] (§3.2, §16.1). *)

val verify : expected_ik_pub:string -> signed -> (unit, error) result
(** Verifies [base.ik_pub = expected_ik_pub] and strict Ed25519 signature over
    [SIG(IK, "manifest", base)]. *)

val check_monotonic : prev:t -> next:t -> (unit, error) result
(** Anti-rollback check (§16.2): requires [(next.gen, next.seq) >= (prev.gen, prev.seq)]
    lexicographically; returns [Error Rollback] otherwise. *)

val find_rho : t -> rho_id:string -> string option
(** Looks up a historical or current [RHO] by its 8-byte [rho_id] (§3.7.1). *)
