(** NMC3 object container (docs/CRYPTO-CORE.md §8).

    The wire object of {!t} is, exactly as §8.1 specifies:

    {v  "NMC3" || u16be hdr_len || header
         || u32be rcp_len || recipients
         || payload
         || u16be trl_len || trailer  v}

    Every cryptographic operation goes through the injected {!Crypto.S}
    interface; {!Make} is parameterised over it and {!Default} instantiates the
    in-process [Nmcore] implementation.  The only non-injected calls are the
    extracted rule modules: the Padmé class arithmetic ({!Padme}) and the §8.2
    nonce schedule ([NmNonce]) are Coq-verified code, not primitives.

    {2 Freezing notes}

    - The header is a CBOR map with integer keys 1..10.  Field 7 is [commit];
      the commit is computed over the canonical encoding of the header
      *without* field 7, and the AAD is [SHA-256] of the full encoded header.
    - The recipients array is outside the AAD and outside the commit: entries
      may be appended or reordered without invalidating the object.  The DEK
      binding is the commit, checked before any payload decryption.
    - The trailer is a CBOR map with integer keys {1 = digest, 2 = signature}.
      Both values are fixed-size (32 and 64 bytes), so its canonical encoding
      is exactly {!trailer_len} = 103 bytes; the parser requires that value in
      the [trl_len] field and then decodes exactly those bytes.  A future
      trailer field is a new container version.
    - §8.2 writes the mKEM wrap KDF as `KDF(ss_i, "mkem/wrap", ctx, obj_id)`
      while §3.7.3 -- the authoritative definition of the wrapper -- includes
      [grp_id]: `KDF(ss_i, "mkem/wrap", grp_id, ctx_obj, obj_id)`.  This
      implementation follows §3.7.3 and binds the wrapping key to the concrete
      group id; see [docs/NMC3.md].

    See [docs/NMC3.md] for the complete field table, the derivation ladder, the
    exact check order and the error taxonomy. *)

(** Where the object came from.  The 16-byte signer id is the signing
    certificate hash prefix (§8.1), or [H("kid", ik_pub)[0..16)] when Root
    signs during a ceremony. *)
type origin = Ingest of string | Cert of string

val origin_signer : origin -> string
val origin_kind : origin -> string
(** ["ingest"] or ["cert"], the [kind] text of the origin map. *)

(** The parsed header (field numbers are the CBOR map keys of §8.1). *)
type header = {
  v : int;  (** field 1, always 3 *)
  suite : Nmcore.Aead.suite;  (** field 2 *)
  ctx : string;  (** field 3, e.g. ["mail/body"] *)
  chunk : int;  (** field 4, plaintext bytes per chunk *)
  obj_id : string;  (** field 5, 16 bytes *)
  salt : string;  (** field 6, 32 bytes *)
  commit : string;  (** field 7, 32 bytes *)
  origin : origin;  (** field 8 *)
  s_created : int;  (** field 10, seconds since the epoch *)
}

(** A recipient entry (§8.1).  The variants are the two wire shapes; [t = 2]
    and [t = 1] are implied by the constructor. *)
type recipient =
  | Mkem of { grp : string; entries : (string * string) list }
      (** [grp] is the 16-byte [grp_id] of a stored mKEM group header;
          [entries] are [(kid, ct)] with a 48-byte wrapped-DEK ciphertext. *)
  | Sym of { kid : string; nonce : string; ct : string }
      (** [kid] 16 bytes, [nonce] 12 bytes, [ct] 48 bytes. *)

(** The trailer CBOR map. *)
type trailer = { digest : string; signature : string }

(** A whole parsed object.  [payload] is the concatenated chunk ciphertexts
    (each chunk is plaintext || 16-byte tag); its plaintext length is implicit
    and is recovered during {!S.open_}. *)
type t = {
  header : header;
  recipients : recipient list;
  payload : string;
  trailer : trailer;
}

(** Seal input: one mKEM group with already-computed shared secrets.  The seal
    call wraps the same DEK for every [(kid, ss)] entry. *)
type mkem_target = { grp : string; shares : (string * string) list }

(** Seal input: one vault recipient.  The 12-byte nonce is drawn from
    [Crypto.random], which is why {!Default.random} must be injected. *)
type sym_target = { kid : string; vault_key : string }

(** Seal input for one recipient. *)
type target = Mkem_t of mkem_target | Sym_t of sym_target

(** Failures.  Every variant is distinct so an attacker (and a test) can tell
    exactly which check rejected the object; no value ever carries input
    bytes and no failure returns partial plaintext. *)
type error =
  | Magic  (** the four magic bytes are not ["NMC3"] *)
  | Version  (** header field 1 is not 3 *)
  | Truncated  (** a length field overruns the buffer / the object is cut *)
  | Trailing  (** unconsumed bytes after the object *)
  | Malformed  (** strict-CBOR or schema violation (unknown/non-minimal field) *)
  | Length  (** a caller-supplied value has the wrong size *)
  | Ctx  (** header field 3 differs from the caller's expected ctx *)
  | Obj_id  (** header field 5 differs from the caller's expected obj_id *)
  | Suite_unsupported  (** field 2 is not a compiled §3.1 suite *)
  | No_dek  (** no recipient entry could be opened to a DEK candidate *)
  | Commit  (** a DEK candidate exists but none reproduces field 7 *)
  | Auth  (** a payload chunk failed AEAD authentication *)
  | Chunk  (** chunk framing/continuity is inconsistent *)
  | Digest  (** the recomputed payload digest differs from the trailer *)
  | Sig  (** the trailer signature did not verify *)
  | Padding  (** the decrypted Padmé frame is invalid *)
  | Too_large  (** a length does not fit its wire field *)

val error_to_string : error -> string
(** Stable, input-free description. *)

(** The injected interface. *)
module type Crypto = Crypto.S

val default_chunk : int
(** 65536, the §8.1 default. *)

val max_chunk : int
(** 2^24.  Much smaller than the GCM/inc32 bound, so the per-chunk nonce
    counter can never reach its limit. *)

val trailer_len : int
(** 103, the canonical encoded size of the fixed-shape trailer. *)

(** The operations of one instantiation. *)
module type S = sig
  val header_to_cbor : header -> Nmcbor.t
  val header_of_cbor : Nmcbor.t -> (header, error) result
  val encode_header : header -> string

  val encode_header_no_commit : header -> string
  (** Canonical header CBOR with field 7 omitted; this is the commit input. *)

  val decode_header : string -> (header, error) result
  val origin_to_cbor : origin -> Nmcbor.t
  val origin_of_cbor : Nmcbor.t -> (origin, error) result
  val recipient_to_cbor : recipient -> Nmcbor.t
  val recipient_of_cbor : Nmcbor.t -> (recipient, error) result
  val encode_recipients : recipient list -> string
  val decode_recipients : string -> (recipient list, error) result
  val trailer_to_cbor : trailer -> Nmcbor.t
  val trailer_of_cbor : Nmcbor.t -> (trailer, error) result
  val encode_trailer : trailer -> string
  val decode_trailer : string -> (trailer, error) result

  val commit_of_header : k_commit:string -> header -> string
  (** [HMAC-SHA256(K_commit, CBOR(header without field 7))] (§8.2). *)

  val aad_of_header : header -> string
  (** [SHA-256(CBOR(header))] (§8.2). *)

  val serialise : t -> (string, error) result
  val parse : string -> (t, error) result

  val seal :
    dek:string ->
    suite:Nmcore.Aead.suite ->
    ctx:string ->
    obj_id:string ->
    chunk:int ->
    s_created:int ->
    origin:origin ->
    salt:string ->
    recipients:target list ->
    plaintext:string ->
    sign:(string -> string) ->
    (t, error) result
  (** [seal] pads, chunks, wraps the DEK for every recipient and signs.
      [chunk] is the header's field 4; pass {!default_chunk} for the §8.1
      default (it is explicit so the header value and the chunking can never
      disagree).  [sign] receives the §3.2 signing input
      [CBOR(["nm/v3/sig/nmc", digest])] and must return 64 bytes.  [salt] must
      be 32 random bytes from the caller (the container does not generate it,
      so a retry never reuses a salt). *)

  val open_ :
    t ->
    ctx:string ->
    obj_id:string ->
    ss_for:(string -> string -> string option) ->
    vault_key:(string -> string option) ->
    verify:(origin -> string -> string -> bool) ->
    (string, error) result
  (** [open_] follows §8.3 exactly: expected ctx/obj_id, suite whitelist, all
      matching recipient entries, constant-time commit match, chunk
      decryption with the verified nonce schedule, digest, signature, and only
      then Padmé unpadding.  [ss_for grp kid] returns the 32-byte shared
      secret for one mKEM entry (the group is resolved by the caller, which
      also checks that the stored group header's ctx refers to this object's
      mail -- a §8.3 step-3 check that belongs to the group resolver, not to
      the container).  [vault_key kid] returns the 32-byte vault key for a
      [sym] entry.  [verify] receives the same §3.2 signing input the signer
      signed. *)
end

module Make (C : Crypto) : S
(** The container parameterised over the injected crypto interface. *)

module Default : S
(** [Make (Crypto.Default)]; usable for mKEM-only seals, but a seal that
    includes a [sym] recipient needs a real entropy source and therefore a
    {!Make} over an implementation that overrides [Crypto.Default.random]. *)
