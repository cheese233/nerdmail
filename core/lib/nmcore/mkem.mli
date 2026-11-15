(** mMLKEM768-X25519, the multi-recipient KEM of NerdMail Crypto Core v3 §3.7:
    one shared ML-KEM-768 ciphertext-1 and one shared X25519 ephemeral key, one
    per-recipient ciphertext-2, and a hybrid combiner that uses K_pq and the
    X25519 shared secret as HKDF input key material.

    {2 Contract}

    - A public key is [0xFF01 || ByteEncode12(t_hat) || pk_x], 1186 bytes.  The
      two-byte prefix distinguishes it from a bare FIPS 203 ML-KEM-768
      encapsulation key (1184 bytes), which would otherwise silently produce
      ciphertexts no one can open.
    - [encap] requires 1 <= N <= 64 distinct public keys with every coefficient
      below q; any violation fails the whole encapsulation.  [rho] must be the
      global public parameter whose [derive_rho_id] is [rho_id] (the ABI passes
      only the 8-byte id; the baseline resolves it, §3.7.1).
    - [decap] is implicit-rejection: a wrong c1, c2 or ctx yields a
      pseudorandom 32-byte value, not an error.  Only a wrong kem id or rho_id
      is an explicit error.
    - [Comb] is the only place where raw concatenation appears: K_pq || ss_x is
      the spec's own HKDF input key material (§3.7.3 [F11]); every public value
      goes into the CBOR info array.

    {2 Not in the ABI}

    [Internal] injects m and esk for known-answer tests and exposes the
    derivation helpers the self-KAT and the K-PKE cross-check need.  §3.3
    forbids an ABI entry point that can inject m or esk. *)

type header = {
  kem : int; (** 0xFF01 *)
  rho_id : string; (** 8 bytes *)
  ctx : Nmcbor.t; (** the caller's CBOR context value, echoed in the header *)
  c1 : string; (** 960 bytes *)
  epk : string; (** 32 bytes *)
  entries : (string * string) list; (** [(kid, c2)], kid 16 bytes, c2 128 *)
}

(** The expanded secret-key handle.  The persistence form is [seed] (32 bytes)
    plus [rho_id]; everything else is recomputed by [kem_from_seed]. *)
type secret_key = {
  rho : string;
  rho_id : string;
  s_hat : Mlkem.vec;
  t_hat : Mlkem.vec;
  z : string; (** implicit-rejection seed, 32 bytes *)
  sk_x : string; (** clamped X25519 scalar, 32 bytes *)
  pk : string; (** 1186 bytes *)
  h_pk : string; (** SHA3-256(pk) *)
  kid : string; (** 16 bytes *)
  seed : string; (** 32 bytes *)
}

type error =
  | No_recipients
  | Too_many_recipients
  | Duplicate_public_key
  | Public_key_length
  | Public_key_prefix
  | Public_key_coefficient
  | Low_order_public_key
  | Randomness_length
  | Seed_length
  | Rho_length
  | Rho_mismatch
  | Header_invalid
  | Header_kem
  | Header_rho_mismatch

val error_to_string : error -> string

val kem_id : int
(** 0xFF01 *)

val pk_bytes : int
(** 1186 *)

val sk_seed_bytes : int
(** 32 *)

val rho_id_bytes : int
(** 8 *)

val kid_bytes : int
(** 16 *)

val c1_bytes : int
(** 960 *)

val c2_bytes : int
(** 128 *)

val ss_bytes : int
(** 32 *)

val n_max : int
(** 64 *)

(** {2 Public parameters} *)

val derive_rho_id : string -> string
(** [derive_rho_id rho] = Hs("mkem-rho", rho)[0..8). *)

val derive_rho : root_seed:string -> gen:int -> string * string
(** [derive_rho ~root_seed ~gen] = (RHO, rho_id) with
    `RHO = KDF(root_seed, "mkem/rho", gen)` (§3.7.1). *)

val derive_kid : rho_id:string -> pk:string -> string
(** [kid] = Hs("kid", [0xFF01, rho_id, pk])[0..16). *)

(** {2 Keys} *)

(** [kem_from_seed ~rho ~seed ~rho_id] expands a 32-byte seed:
    (sigma, z, x) = KDF(seed, "mkem/kg", L = 96), s_hat/e_hat from
    PRF(sigma, 0..2 / 3..5), t_hat = A o s_hat + e_hat, sk_x = clamp(x),
    pk_x = X25519(sk_x, 9), pk = prefix || Encode12(t_hat) || pk_x, kid. *)
val kem_from_seed :
  rho:string ->
  seed:string ->
  rho_id:string ->
  (secret_key * string, error) result

(** [kem_generate ~rho ~rho_id ~random] draws a fresh seed from the callback. *)
val kem_generate :
  rho:string ->
  rho_id:string ->
  random:(int -> string) ->
  (secret_key * string, error) result

(** {2 Encapsulation and decapsulation} *)

(** [encap ~rho ~rho_id ~pks ~ctx ~random] returns the group header and one
    [(kid, ss)] per public key, in input order.  The group id is
    [grp_id header].  m and esk are drawn from [random]; the whole
    encapsulation fails if any X25519 shared secret is all zero. *)
val encap :
  rho:string ->
  rho_id:string ->
  pks:string list ->
  ctx:Nmcbor.t ->
  random:(int -> string) ->
  (header * (string * string) list, error) result

(** [decap ~sk ~header] returns one 32-byte shared secret per header entry
    whose kid matches [sk.kid] (all matching entries are tried).  Implicit
    rejection is a pseudorandom value, not an error. *)
val decap : sk:secret_key -> header:header -> (string list, error) result

(** {2 The combiner and the wrapping KDF (§3.7.3)} *)

val comb :
  rho:string ->
  k_pq:string ->
  ss_x:string ->
  c1:string ->
  c2:string ->
  epk:string ->
  pk:string ->
  ctx:Nmcbor.t ->
  string

val k_pq_of : m:string -> c1:string -> ctx:Nmcbor.t -> string
(** J_m("K", m, H(c1), ctx). *)

val wrap_key :
  ss:string -> grp_id:string -> ctx_obj:Nmcbor.t -> obj_id:string -> string
(** KDF(ss, "mkem/wrap", [grp_id, ctx_obj, obj_id]): the AES-256-GCM wrapping
    key for one object, so the fixed 0^12 NMC3 nonce is safe. *)

(** {2 Header CBOR}

    The frozen map documented in [docs/MKEM.md].  [header_of_cbor] is strict:
    exactly the six keys, the frozen lengths, at most 64 entries. *)
val header_to_cbor : header -> Nmcbor.t
val header_of_cbor : Nmcbor.t -> (header, error) result

val grp_id : header -> string
(** Hs("mkem-grp", CBOR(header))[0..16). *)

(** {2 Internal hooks (tests and the self-KAT; not in the ABI)} *)
module Internal : sig
  val encap_derand :
    rho:string ->
    rho_id:string ->
    pks:string list ->
    ctx:Nmcbor.t ->
    m:string ->
    esk:string ->
    (header * (string * string) list, error) result
  (** [encap] with m and esk injected. *)

  val sigma_r_of : m:string -> ctx:Nmcbor.t -> string
  (** G_m("coins", m, ctx)[0..32), the shared lattice coins. *)

  val k_pq : m:string -> c1:string -> ctx:Nmcbor.t -> string
  val comb :
    rho:string ->
    k_pq:string ->
    ss_x:string ->
    c1:string ->
    c2:string ->
    epk:string ->
    pk:string ->
    ctx:Nmcbor.t ->
    string
  val derive_kid : rho_id:string -> pk:string -> string
  val derive_rho_id : string -> string
  val header_to_cbor : header -> Nmcbor.t
  val header_of_cbor : Nmcbor.t -> (header, error) result
  val grp_id : header -> string
  val bytes_of_string : string -> int list
  val diff : string -> string -> int
  val eq_mask : int -> int
  val select_bytes : mask:int -> string -> string -> string
end