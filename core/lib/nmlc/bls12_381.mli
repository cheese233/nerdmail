(** Pure-OCaml BLS12-381 signature verification for the Ethereum Beacon Chain
    Light Client (docs/CRYPTO-CORE.md §15.2, §3.0).

    Implements the Ethereum Consensus min-pubkey-size ciphersuite
    [BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_]:
    - Public keys: 48-byte compressed G1 points (ZCash/IETF format) with
      on-curve and prime-order subgroup validation.
    - Signatures: 96-byte compressed G2 points with on-curve and subgroup
      validation.
    - Hash-to-G2: RFC 9380 [expand_message_xmd] (SHA-256), Simplified SWU on
      the 3-isogenous curve [E2'], 3-isogeny map [E2' -> E2], and cofactor
      clearing.
    - Optimal Ate pairing with final exponentiation.

    Processes public data only (sync committee keys and aggregate signatures). *)

type error =
  | Invalid_length
  | Invalid_encoding
  | Not_on_curve
  | Not_in_subgroup
  | Point_at_infinity
  | Empty_pubkeys

val error_to_string : error -> string

val dst_pop : string
(** ["BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_"]. *)

val pk_size : int
(** 48 bytes. *)

val sig_size : int
(** 96 bytes. *)

val sk_to_pk : sk:string -> (string, error) result
(** Derives the 48-byte compressed G1 public key from a 32-byte big-endian
    scalar [sk] (reduced mod r; rejects 0). *)

val sign : sk:string -> msg:string -> (string, error) result
(** Signs [msg] under [sk] using [dst_pop], returning the 96-byte compressed G2
    signature.  Used for self-tests and synthetic light-client vectors. *)

val aggregate_pks : string list -> (string, error) result
(** Validates each 48-byte G1 public key (on-curve, subgroup, non-infinity) and
    returns their compressed sum.  Rejects empty lists. *)

val aggregate_sigs : string list -> (string, error) result
(** Validates each 96-byte G2 signature and returns their compressed sum. *)

val hash_to_g2 : dst:string -> string -> string
(** RFC 9380 hash-to-curve returning the 96-byte compressed G2 point. *)

val verify : pk:string -> msg:string -> signature:string -> bool
(** Verifies a single BLS signature [e(pk, H(msg)) == e(G1, sig)].  Returns
    [false] for any invalid encoding, infinity, or subgroup failure. *)

val fast_aggregate_verify :
  pks:string list -> msg:string -> signature:string -> bool
(** Ethereum Consensus [bls.FastAggregateVerify]: validates and sums [pks] in
    G1, then verifies [signature] over [msg] against the aggregate key. *)

val fast_aggregate_verify_with_agg_pk :
  agg_pk:string -> msg:string -> signature:string -> bool
(** Same as {!fast_aggregate_verify} when the caller already holds the
    pre-validated aggregate public key. *)
