(* The injected crypto interface of the protocol layer — see crypto.mli and
   docs/CRYPTO-CORE.md §3.0.

   This module is the only place in `nmproto` that may name an `Nmcore`
   primitive.  `Default` is the in-process implementation used by the native
   build and by the tests; phase P10 supplies the equivalent object from the
   NMCA v3 ABI (nmcore.wasm / WebCrypto).

   `Default.random` deliberately raises: `Nmcore` has no CSPRNG (pure OCaml, no
   Unix, no FFI), and returning a deterministic placeholder would be a silent
   security failure.  The ABI injects the real source in P10; tests wrap
   `Default` and override `random`. *)

module type S = sig
  val random : int -> string
  val sha256 : string -> string
  val hmac_sha256 : key:string -> string -> string
  val hkdf_extract : salt:string -> string -> string
  val hkdf_expand : prk:string -> info:string -> int -> (string, [> `Length ]) result

  val aead_seal :
    suite:Nmcore.Aead.suite -> key:string -> nonce:string -> aad:string -> string -> string

  val aead_open :
    suite:Nmcore.Aead.suite ->
    key:string ->
    nonce:string ->
    aad:string ->
    string ->
    (string, [> `Auth | `Unsupported ]) result

  val ct_eq : string -> string -> bool
  val domain_h : string -> Nmcbor.t -> string
  val domain_kdf : ?salt:string -> label:string -> Nmcbor.t list -> string -> int -> string

  val expand :
    prk:string -> label:string -> Nmcbor.t list -> int -> (string, [> `Length ]) result

  val sig_input : string -> Nmcbor.t -> string
  val suite_to_int : Nmcore.Aead.suite -> int
  val suite_of_int : int -> (Nmcore.Aead.suite, [> `Unsupported ]) result
  val aead_available : Nmcore.Aead.suite -> bool
end

module Default : S = struct
  let random n =
    ignore n;
    invalid_arg
      "Nmproto.Crypto.Default.random: no entropy source; inject the P10 ABI \
       CSPRNG (or a deterministic test implementation)"

  let sha256 = Nmcore.Sha256.digest
  let hmac_sha256 ~key msg = Nmcore.Hmac.hmac_sha256 ~key msg
  let hkdf_extract ~salt ikm = Nmcore.Hkdf.extract ~salt ikm

  let hkdf_expand ~prk ~info len = Nmcore.Hkdf.expand ~prk ~info len

  let aead_seal ~suite ~key ~nonce ~aad pt =
    match Nmcore.Aead.seal ~suite ~key ~nonce ~aad pt with
    | Ok ct -> ct
    | Error `Unsupported ->
        (* Nmc3 checks `aead_available` before sealing; reaching this is a
           programmer error, not a wire condition. *)
        invalid_arg "Nmproto.Crypto.Default.aead_seal: suite is not compiled"

  let aead_open ~suite ~key ~nonce ~aad ct = Nmcore.Aead.open_ ~suite ~key ~nonce ~aad ct
  let ct_eq = Nmcore.Bytes_util.equal_ct
  let domain_h ty obj = Nmcore.Domain.h ty obj

  let domain_kdf ?salt ~label fields ikm len =
    Nmcore.Domain.kdf ?salt ~label fields ikm len

  let expand ~prk ~label fields len = Nmcore.Domain.expand ~prk ~label fields len
  let sig_input ty obj = Nmcore.Domain.sig_input ty obj
  let suite_to_int = Nmcore.Aead.to_int
  let suite_of_int = Nmcore.Aead.of_int

  (* Capability probe: the registry recognises 0x0002 but the dispatcher does
     not implement it yet.  Sealing the empty plaintext with a zero key/nonce
     is one block of work and is the same code path a real seal takes, so this
     stays correct when ChaCha is compiled in. *)
  let aead_available suite =
    match
      Nmcore.Aead.seal ~suite ~key:(String.make 32 '\000')
        ~nonce:(String.make 12 '\000') ~aad:"" ""
    with
    | Ok _ -> true
    | Error `Unsupported -> false
end