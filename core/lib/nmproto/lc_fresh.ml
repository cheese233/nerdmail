(* Light-client anchor freshness: spec §2 F(k) and §6.3 R8.

   R8 is the one certificate rule that needs a light client: on the *first*
   registration of a certificate c with `anchor = {slot = h; root}`, the client
   must establish

     (a) `anchor.root` is the canonical block root at slot h   (LC proof, §15.2)
     (b) `first_seen(c) - h <= F(c.k)`                          (freshness)
     (c) `h <= first_seen(c)`                                   (not the future)

   with §2's freshness window

     `F(k) = clamp(2^(k+2), 2^8, 2^15)`

     | k | F(k) | slots × 12 s |
     |---|---|---|
     | 6 (agent) | 256 | 51.2 min |
     | 11 (device / ingest) | 8192 | 27.3 h |
     | 16 (vault) | 32768 | 109.2 h |

   (a) is out of scope for this library: the beacon REST/proof pipeline belongs
   to the light client (§15.2) and the trust assumption is `sync committee
   honest` (§6.3).  This module is (b) and (c) only, and both are decided by the
   extracted [NmTime.anchor_fresh_b] / [NmTime.anchor_not_future_b] functions --
   the arithmetic is Coq, the light-client fact is the caller's.

   {2 Range guard}

   The extracted functions are total over `nat`; the OCaml extraction maps `nat`
   to `int`, so a negative argument would recurse forever inside [NmTime.pow2].
   Protocol `k` is 6, 11 or 16 and never exceeds the Root model's 32 (§6.1
   "k = infinity" is modelled as 32), so [f] rejects anything outside `0..32`
   with [Invalid_argument] (a programmer error -- a [k] that extreme cannot come
   from a parsed certificate) and [anchor_fresh]/[check] return a verdict
   instead of raising on negative slots. *)

let max_k = 32

(** 2^8, the §2 lower clamp bound. *)
let f_min = NmTime.pow2 8

(** 2^15, the §2 upper clamp bound. *)
let f_max = NmTime.pow2 15

type error =
  | Bad_k
  | Anchor_length
  | Bad_slot
  | Anchor_future
  | Anchor_stale

let error_to_string = function
  | Bad_k -> "lc_fresh: k is outside 0..32"
  | Anchor_length -> "lc_fresh: the anchor root is not 32 bytes"
  | Bad_slot -> "lc_fresh: a slot is negative"
  | Anchor_future -> "lc_fresh: the anchor slot is later than the first sighting"
  | Anchor_stale -> "lc_fresh: the anchor is older than F(k)"

(** [f k] = F(k) = clamp(2^(k+2), 2^8, 2^15), the extracted [NmTime] function. *)
let f (k : int) : int =
  if k < 0 || k > max_k then invalid_arg "Lc_fresh.f: k outside 0..32";
  NmTime.anchor_fresh_bound k

(** (c) of the R8 preamble: the anchor cannot be later than the observation that
    first saw it (a client cannot prove a root it has not reached). *)
let anchor_not_future ~(first_seen_slot : int) ~(anchor_slot : int) : bool =
  NmTime.anchor_not_future_b first_seen_slot anchor_slot

(** (b) and (c) together: the extracted [NmTime.anchor_fresh_b], i.e.
    `0 <= first_seen_slot - anchor_slot <= F(k)`.  [false] -- never an exception
    -- for a [k] outside the protocol range or a negative slot. *)
let anchor_fresh ~(k : int) ~(first_seen_slot : int) ~(anchor_slot : int) : bool =
  k >= 0 && k <= max_k && first_seen_slot >= 0 && anchor_slot >= 0
  && NmTime.anchor_fresh_b k first_seen_slot anchor_slot

(** The arithmetic half of R8 with a precise error, for callers that want to
    distinguish "stale" from "impossible".  [root] is checked for length only;
    whether it is the canonical root is (a), the caller's light-client proof. *)
let check ~(k : int) ~(first_seen_slot : int) ~(anchor_slot : int)
    ~(root : string) : (unit, error) result =
  if k < 0 || k > max_k then Error Bad_k
  else if String.length root <> 32 then Error Anchor_length
  else if first_seen_slot < 0 || anchor_slot < 0 then Error Bad_slot
  else if not (anchor_not_future ~first_seen_slot ~anchor_slot) then
    Error Anchor_future
  else if not (anchor_fresh ~k ~first_seen_slot ~anchor_slot) then Error Anchor_stale
  else Ok ()

(** The §6.3 R8 predicate in the shape [Cert.check] expects:
    `anchor_fresh:(slot:int -> root:string -> bool)`.  [canonical slot root] is
    the caller's light-client proof (a) -- e.g. "the REST header at `slot` has
    this beacon block root, and it is finalised" -- and is required as well as
    the freshness bound, because a fresh anchor that is not canonical is
    worthless.

    [first_seen_slot] is the client's own observation (the LC slot at which it
    first saw the certificate's `cert_add` entry, §6.3), not the signer's claim. *)
let cert_predicate ~(k : int) ~(first_seen_slot : int)
    ~(canonical : slot:int -> root:string -> bool) : slot:int -> root:string -> bool =
 fun ~slot ~root ->
  canonical ~slot ~root && anchor_fresh ~k ~first_seen_slot ~anchor_slot:slot