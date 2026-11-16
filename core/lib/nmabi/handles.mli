(** The §3.3 capability table: every handle binds a kind and a usage, ids are
    monotone and never reused, and [drop] erases the slot and wipes the
    mutable secret copies it holds. *)

type secret =
  | Aead_key of int * Bytes.t
  | Hmac_key of Bytes.t
  | Kem_secret of {
      rho : string;
      rho_id : string;
      sk : Nmcore.Mkem.secret_key;
      seed : Bytes.t;
    }
  | Ed_seed of { seed : Bytes.t; pub : string }
  | Rsa_material of Bytes.t

type entry = {
  id : Types.handle;
  kind : Types.kind;
  usage : Types.usage;
  secret : secret;
}

type t

val create : unit -> t
val length : t -> int

val add : t -> kind:Types.kind -> usage:Types.usage -> secret -> Types.handle

val find : t -> Types.handle -> (entry, Types.error) result
(** Unknown and dropped ids are [ERR_USAGE]. *)

val check_usage : t -> Types.handle -> Types.usage -> (entry, Types.error) result
(** Exact usage binding ("cross-purpose call"). *)

val require :
  t -> id:Types.handle -> kind:Types.kind -> usages:Types.usage list ->
  (entry, Types.error) result
(** Kind mismatch and a usage outside [usages] are both [ERR_USAGE]. *)

val drop : t -> Types.handle -> unit
(** Idempotent; zeroizes the slot's mutable bytes. *)

val clear : t -> unit
(** Wipes every live slot ([drop] in bulk); test teardown. *)



val wipe : Bytes.t -> unit