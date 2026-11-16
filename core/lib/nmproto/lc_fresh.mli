(** Light-client anchor freshness: spec §2 F(k) and §6.3 R8 (arithmetic only).

    `F(k) = clamp(2^(k+2), 2^8, 2^15)`; R8's freshness rule is
    `0 <= first_seen(c) - anchor.slot <= F(c.k)`, and its light-client premise
    ("[anchor.root] is the canonical block root at [anchor.slot]") is supplied by
    the caller (§15.2, out of scope for this library).

    Both predicates are the extracted [NmTime] functions
    ([NmTime.anchor_fresh_b], [NmTime.anchor_not_future_b]); this module only
    supplies the range guard, the precise errors and the [Cert.check] adapter. *)

val max_k : int
(** 32: the Root model's `k = infinity` (§6.1).  A [k] outside `0..32` cannot come
    from a parsed certificate and is rejected. *)

val f_min : int
(** 2^8 = 256. *)
val f_max : int
(** 2^15 = 32768. *)

val f : int -> int
(** [f k] = F(k), the extracted clamp.  Raises [Invalid_argument] outside
    `0..32` (the extraction maps `nat` to `int`; a negative exponent would not
    terminate). *)

val anchor_not_future : first_seen_slot:int -> anchor_slot:int -> bool
(** R8 (c): [anchor_slot <= first_seen_slot].  Necessary separately because
    natural-number subtraction truncates at 0. *)

val anchor_fresh : k:int -> first_seen_slot:int -> anchor_slot:int -> bool
(** R8 (b) and (c): `0 <= first_seen_slot - anchor_slot <= F(k)`.  [false] for a
    [k] outside the protocol range or a negative slot. *)

type error = Bad_k | Anchor_length | Bad_slot | Anchor_future | Anchor_stale

val error_to_string : error -> string

val check : k:int -> first_seen_slot:int -> anchor_slot:int -> root:string -> (unit, error) result
(** The arithmetic half of R8 with a precise error.  [root] is length-checked
    (32 bytes) only; canonicity is the light client's verdict. *)

val cert_predicate :
  k:int -> first_seen_slot:int -> canonical:(slot:int -> root:string -> bool) ->
  slot:int -> root:string -> bool
(** The R8 predicate in [Cert.check]'s `anchor_fresh` shape:
    `canonical slot root && anchor_fresh`.  [canonical] is the caller's LC proof;
    [first_seen_slot] is the client's own observation, never the signer's claim. *)