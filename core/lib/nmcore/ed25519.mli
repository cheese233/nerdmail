(* Ed25519 signing and strict verification (RFC 8032; spec §3.1/§3.2/§3.3).

   The group and encoding helpers are exposed for tests and for later phases
   (certificates P9, ingest P9, request auth); signatures are the only
   operation the rest of the protocol needs.  Scalars are
   [Scalar25519.t]. *)

type point

val base_point : point
val identity : point

val point_add : point -> point -> point
val point_double : point -> point
val point_equal : point -> point -> bool
val is_identity : point -> bool

val is_small_order : point -> bool
(** 8*P == identity, i.e. P has order 1, 2, 4 or 8. *)

(** [scalarmult k p] = [k]P for a 256-bit scalar.  Constant-time in [k]: fixed
    256 iterations, both candidates computed, masked select only. *)
val scalarmult : Scalar25519.t -> point -> point

val point_mul_base : Scalar25519.t -> point

val point_encode : point -> string
(** 32 little-endian bytes: canonical y with bit 255 = parity of x. *)

val point_decode : string -> point option
(** RFC 8032 §5.1.3.  Rejects y >= p, non-square x, x = 0 with the sign bit
    set, and every length other than 32. *)

val point_len : int
val seed_len : int
val signature_len : int

val public_of_seed : string -> string
(** [public_of_seed seed] is the 32-byte public key for a 32-byte seed.
    Raises [Invalid_argument] for any other seed length. *)

val sign : seed:string -> msg:string -> string
(** 64-byte signature ([R || S]).  Raises [Invalid_argument] only for a seed
    that is not 32 bytes. *)

val verify :
  pub:string ->
  msg:string ->
  signature:string ->
  (unit, [> `Invalid ]) result
(** Strict verification: canonical and non-small-order A and R, S < L,
    no cofactor multiplication.  Every failure is [Error `Invalid]; no input
    makes it raise. *)

val verify_bool : pub:string -> msg:string -> signature:string -> bool

val selftest : unit -> (string * bool) list