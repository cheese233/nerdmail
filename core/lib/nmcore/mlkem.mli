(** FIPS 203 ML-KEM-768 (final, August 2024): n = 256, q = 3329, k = 3,
    eta1 = eta2 = 2, du = 10, dv = 4.

    The module is pure OCaml (no Unix, Bigarray, Int64 or C stubs) and works on
    31-bit [int]s, so it is valid under [wasm_of_ocaml].  It exports the
    ML-KEM-768 KEM (key generation, encapsulation, decapsulation with implicit
    rejection), the derandomised entry points used by KATs, and an [Internal]
    sub-module with the K-PKE and lattice building blocks that the §3.7 mKEM
    reuses.  [Internal] is not part of the future ABI: §3.3 forbids injecting
    [m], [d], [z] or [esk] through [NmCrypto].

    {2 Input checking}

    [encaps] performs the FIPS 203 §7.2 encapsulation key check (length and
    modulus); [decaps] performs the §7.3 length and hash checks.  A failure is
    an [error] value, never an exception, and the error constructors carry no
    input bytes.

    {2 Randomness}

    [keygen] and [encaps] take the ABI's [random:n -> bytes] callback (P10
    supplies entropy) and verify the returned length.  The [*_derand] functions
    take the FIPS seeds directly and exist for known-answer tests. *)

type error =
  | Seed_length
  | Encapsulation_key_length
  | Encapsulation_key_modulus
  | Decapsulation_key_length
  | Decapsulation_key_hash
  | Ciphertext_length
  | Randomness_length

val error_to_string : error -> string

(** FIPS 203 Table 3 sizes for ML-KEM-768. *)
val seed_bytes : int
(** 32 *)

val ss_bytes : int
(** 32 *)

val ek_bytes : int
(** 1184: 384k + 32 *)

val dk_bytes : int
(** 2400: 768k + 96 *)

val ct_bytes : int
(** 1088: 32(du k + dv) *)

(** {2 The KEM} *)

(** [keygen_derand ~d ~z] is ML-KEM.KeyGen_internal(d, z) (Algorithm 16).
    Returns [(ek, dk)] with [dk = dkPKE || ek || H(ek) || z].  Both seeds must
    be 32 bytes. *)
val keygen_derand : d:string -> z:string -> (string * string, error) result

(** [keygen ~random] is ML-KEM.KeyGen (Algorithm 19): it draws [d] and [z] from
    the callback and calls [keygen_derand]. *)
val keygen : random:(int -> string) -> (string * string, error) result

(** [encaps_derand ~ek ~m] is ML-KEM.Encaps_internal (Algorithm 17), preceded
    by the §7.2 encapsulation key check.  [m] must be 32 bytes.  Returns
    [(K, c)] with [K = G(m || H(ek))[0..32)].

    Note that this is the FIPS 203 variant of the FO transform: [K] does *not*
    depend on the ciphertext; only decapsulation compares ciphertexts. *)
val encaps_derand : ek:string -> m:string -> (string * string, error) result

(** [encaps ~random ~ek] is ML-KEM.Encaps (Algorithm 20). *)
val encaps : random:(int -> string) -> ek:string -> (string * string, error) result

(** [decaps ~dk ~c] is ML-KEM.Decaps (Algorithm 21): §7.3 input checks, then
    [m' = K-PKE.Decrypt(dkPKE, c)], recomputation of [c'], a constant-time
    comparison and the constant-time implicit-rejection selection
    [K = c = c' ? G(m' || h)[0..32) : J(z || c)].  It returns a pseudorandom
    32-byte value, not an error, on a ciphertext mismatch. *)
val decaps : dk:string -> c:string -> (string, error) result

(** {2 Polynomials exposed for the mKEM and for tests} *)

type poly = int array
(** 256 coefficients in canonical [0, q) (or a d-bit range, for the packed
    forms). *)

type vec = poly array
type matrix = vec array
(** [matrix.(i).(j)] is the row-i, column-j entry of the k x k matrix. *)

type kpke_key = {
  rho : string;
  s_hat : vec;
  e_hat : vec;
  t_hat : vec;
  ek : string;
  dk : string;
}
(** K-PKE key material in expanded form.  [s_hat], [e_hat] and [t_hat] are NTT
    representations; [dk] is [ByteEncode12(s_hat)] and [ek] is
    [ByteEncode12(t_hat) || rho]. *)

(** {2 Internal building blocks}

    These functions implement FIPS 203 Algorithms 5-14.  They are used by
    {!Mkem} to reuse the same lattice core with different seeds (§3.7.2) and by
    the test suite to check every stage against the vendored FIPS 203
    intermediate-value trace.  They are not exported through [NmCrypto]. *)
module Internal : sig
  val q : int
  val n : int
  val k : int
  val eta1 : int
  val eta2 : int
  val du : int
  val dv : int

  val zetas : int array
  (** [zetas.(i) = 17^BitRev7(i) mod q] (FIPS 203 Appendix A). *)

  val gammas : int array
  (** [gammas.(i) = 17^(2 BitRev7(i)+1) mod q] (FIPS 203 Appendix A). *)

  val add_mod : int -> int -> int
  val sub_mod : int -> int -> int
  val mul_mod : int -> int -> int

  val ntt : poly -> poly
  val intt : poly -> poly
  val basemul : int -> int -> int -> int -> int -> int * int
  val mul_ntts : poly -> poly -> poly
  val poly_add : poly -> poly -> poly
  val poly_sub : poly -> poly -> poly
  val poly_zero : unit -> poly

  val cbd : int -> string -> poly
  (** SamplePolyCBD_eta over a 64*eta-byte seed; coefficients in [0, q). *)

  val prf : int -> string -> int -> string
  (** PRF_eta(s, b) = SHAKE256(s || b, 64 eta). *)

  val prf_e2 : string -> string -> string
  (** SHAKE256(s || 0xE2 || h, 64 eta2): the §3.7 per-recipient noise
      derivation. *)

  val sample_ntt : string -> poly
  (** SampleNTT over its 34-byte input (a 32-byte seed followed by two index
      bytes). *)

  val matrix_from_rho : string -> matrix
  (** [A.(i).(j) = SampleNTT(rho || j || i)] (FIPS 203 Algorithm 13 line 5). *)

  val matrix_mul_vec : matrix -> vec -> vec
  val matrix_transpose_mul_vec : matrix -> vec -> vec
  val dot : vec -> vec -> poly

  val compress : int -> int -> int
  val decompress : int -> int -> int
  val byte_encode : int -> poly -> string
  val byte_decode : int -> string -> poly
  (** Algorithm 6; for d = 12 the result is reduced mod q. *)

  val byte_decode_raw : int -> string -> poly
  (** The d-bit values before the mod-q reduction. *)

  val coefficients_ok : string -> bool
  (** The §7.2 modulus check on an encapsulation key: every raw 12-bit
      coefficient of the first 384k bytes is < q. *)

  val diff : string -> string -> int
  (** Byte-wise OR of XORs; 0 exactly when the inputs are equal.  No early
      exit, no data-dependent branch. *)

  val eq_mask : int -> int
  (** [eq_mask 0 = 0xFF], [eq_mask d = 0x00] for every non-zero byte-wise
      difference accumulator d.  Branch-free. *)

  val select_bytes : mask:int -> string -> string -> string
  (** [select_bytes ~mask a b] is [a] where [mask] is [0xFF] and [b] where it
      is [0x00]; branch-free byte selection used by implicit rejection. *)

  val h : string -> string
  val g : string -> string * string
  val j : string -> string

  val kpke_keygen : string -> kpke_key
  val kpke_encrypt_parts :
    rho:string ->
    t_hat:vec ->
    m:string ->
    r_seed:string ->
    e2:poly option ->
    string * string
  (** K-PKE.Encrypt's shared computation, returning [(c1, c2)].  [e2] overrides
      the last CBD sample (the mKEM keys it per recipient). *)

  val kpke_encrypt : string -> string -> string -> string
  (** [kpke_encrypt ek m r] returns the 1088-byte ciphertext. *)

  val kpke_decrypt : string -> string -> string
  (** [kpke_decrypt dkPKE c] returns the 32-byte message. *)

  val encode12_vec : vec -> string
  val decode12_vec : string -> vec
end