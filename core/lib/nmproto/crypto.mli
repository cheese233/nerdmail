(** The injected cryptographic interface of the protocol layer (spec §3.0).

    [nmproto] never calls a primitive directly.  §3.0 requires the protocol
    logic ("CBOR · mKEM combiner and key wrapping · NMC3 · sub-certificates ·
    logs · DKIM evidence") to be written exactly once and to reach the
    primitives only through an injected [NmCrypto] object, so that the Worker
    (nmcore.wasm) and the client (WebCrypto / nmkem.wasm) cannot develop
    different semantics.  This module is that seam: {!S} is the interface the
    protocol layer is parameterised over, and {!Default} is the in-process
    implementation backed by [Nmcore].

    The interface is deliberately smaller than the full NMCA v3 ABI of §3.3:
    it carries exactly the operations NMC3 needs (hash, HMAC, HKDF, AEAD,
    constant-time comparison, §3.2 domain separation), plus the suite registry
    helpers so the wire suite number is resolved through the injected layer
    instead of by a hard-coded match in [Nmc3].  Phase P10 supplies the real
    [NmCrypto] object from the ABI and this module's [Default] remains the
    native/test implementation.

    {2 Secrets and errors}

    Everything is a [string] (an immutable byte string) because the rest of
    this repository is written against [string] and because the ABI boundary
    that copies into mutable, zeroizable buffers is P10 work.  Every function
    that can fail returns a [result]; a failure value never contains input
    bytes.  [aead_seal] returns a bare string because suites are checked with
    {!S.aead_available} first; an unavailable suite cannot reach it.

    [random] is the entropy seam.  [Nmcore] has no CSPRNG (pure OCaml, no
    Unix, no FFI), so {!Default.random} raises instead of silently returning
    weak bytes.  Tests and the P10 ABI inject a real source. *)

(** The protocol-facing crypto interface.  All lengths are bytes. *)
module type S = sig
  (** [random n] is [n] bytes from a CSPRNG.  The caller checks the length;
      [Default] raises because it has no entropy source. *)
  val random : int -> string

  (** SHA-256. *)
  val sha256 : string -> string

  (** [hmac_sha256 ~key msg] (RFC 2104/RFC 4231). *)
  val hmac_sha256 : key:string -> string -> string

  (** [hkdf_extract ~salt ikm] = HMAC-SHA256(salt, ikm) (RFC 5869); an empty
      [salt] is the RFC's HashLen-zeros salt. *)
  val hkdf_extract : salt:string -> string -> string

  (** [hkdf_expand ~prk ~info len] (RFC 5869), [1 <= len <= 255*32]. *)
  val hkdf_expand : prk:string -> info:string -> int -> (string, [> `Length ]) result

  (** [aead_seal ~suite ~key ~nonce ~aad pt] = [ct || tag16].  The suite must
      already have passed {!aead_available}; a key/nonce of the wrong length
      is a programmer error. *)
  val aead_seal :
    suite:Nmcore.Aead.suite -> key:string -> nonce:string -> aad:string -> string -> string

  (** [aead_open] returns [Error `Auth] for every authentication failure and
      [Error `Unsupported] for a suite that is not compiled. *)
  val aead_open :
    suite:Nmcore.Aead.suite ->
    key:string ->
    nonce:string ->
    aad:string ->
    string ->
    (string, [> `Auth | `Unsupported ]) result

  (** Constant-time equality for tags/hashes of equal length. *)
  val ct_eq : string -> string -> bool

  (** §3.2 H: [SHA-256(CBOR(["nm/v3/h/" ^ type, obj]))]. *)
  val domain_h : string -> Nmcbor.t -> string

  (** §3.2 KDF: HKDF-SHA256 over [CBOR(["nm/v3/" ^ label, f1, ...])], with an
      optional salt (default: RFC 5869 HashLen-zeros) and length.  The NMC3
      call sites use a fixed length, so a bad length is a programmer error
      here (it raises); use {!expand} for lengths derived from input. *)
  val domain_kdf : ?salt:string -> label:string -> Nmcbor.t list -> string -> int -> string

  (** §3.2 KDF-Expand with the same CBOR info array.  Used by §8.2's
      [KDF-Expand(PRK, "nmc/enc", ...)] derivations. *)
  val expand :
    prk:string -> label:string -> Nmcbor.t list -> int -> (string, [> `Length ]) result

  (** §3.2 [SIG] input: [CBOR(["nm/v3/sig/" ^ type, obj])], the exact bytes an
      Ed25519 signer signs.  NMC3 hands this value to its [sign]/[verify]
      callbacks, so the callbacks stay raw Ed25519 and the §3.2 wrapping is
      not duplicated at every call site. *)
  val sig_input : string -> Nmcbor.t -> string

  (** §3.1 registry mapping for the wire suite number. *)
  val suite_to_int : Nmcore.Aead.suite -> int

  (** [suite_of_int] recognises the registered suites (0x0001 and 0x0002);
      everything else is [Error `Unsupported]. *)
  val suite_of_int : int -> (Nmcore.Aead.suite, [> `Unsupported ]) result

  (** [aead_available suite] probes whether the suite is actually compiled.
      0x0002 is registered but deferred, so the registry lookup succeeds and
      this predicate is false. *)
  val aead_available : Nmcore.Aead.suite -> bool
end

(** The in-process implementation backed by [Nmcore].

    [random] raises [Invalid_argument]: [Nmcore] deliberately contains no
    entropy source (a WASI module imports only [random_get], and the native
    build must not link Unix).  The P10 ABI replaces it; tests wrap this module
    and override [random].  Everything else is a direct [Nmcore] call. *)
module Default : S