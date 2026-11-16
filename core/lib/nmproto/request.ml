(* Request authentication for the object API (spec §14.2).

     auth = { cert : cert_hash, method, path, body_hash, s, nonce }
     hdr  = SIG(holder.sig, "req", auth)

   The Worker uses this layer to reject a request made with an expired or
   over-scoped certificate, a clock far from its own, a replayed nonce or a
   forged signature.  §14.2 is explicit that this is *not* a security boundary
   against the platform: the real integrity of an object is its own signature
   (§8.3 step 6).  This module therefore implements exactly the four checks the
   spec names (validity/permission matching stay with the caller's certificate
   resolution) and nothing more.

   {2 Replay state belongs to the caller}

   This module is stateless: `seen_nonce` is the caller's durable set.  The
   caller must insert the nonce only after the whole request (signature, object
   write, ...) has been accepted, atomically with respect to concurrent requests
   on the same certificate -- otherwise two concurrent replays can both observe
   "unused".  The nonce is scoped by certificate at the caller's discretion:
   the predicate receives only the nonce string, so a caller that wants
   per-certificate scoping closes over the certificate id (and must then pass the
   same closure for every request of every certificate, e.g. keyed by
   `(cert, nonce)`).

   {2 The certificate id}

   §14.2 says `cert: cert_hash`.  The rest of the protocol identifies
   certificates by the 16-byte prefix (§6.1, §8.1 origin signer); the Root
   (ceremony) signs with its 32-byte `ik_pub`.  The wire field is therefore
   bounded to 16 or 32 bytes, and the caller resolves it to a public key.

   {2 What is Coq, what is OCaml}

   The skew bound is the extracted `NmTime.coq_DELTA` (§2's δ = 32); everything
   else here is CBOR shape plus one SHA-256 and one Ed25519 verification supplied
   by the caller. *)

let ( let* ) = Wire.( let* )

let cert_id_min = 16
let cert_id_max = 32
let method_max = 16
let path_max = 1024
let body_hash_len = 32
let nonce_min = 16
let nonce_max = 64
let signature_len = 64

(** §2's δ, through the extracted constant. *)
let default_delta = NmTime.coq_DELTA

type t = {
  cert : string;  (** 16-byte certificate id, or the 32-byte Root `ik_pub` *)
  meth : string;  (** the wire field "method" (`method` is an OCaml keyword) *)
  path : string;
  body_hash : string;  (** SHA-256 of the request body; 32 bytes *)
  s : int;  (** the signer's slot *)
  nonce : string;  (** at least 16 bytes, single use *)
}

type error =
  | Malformed of string
  | Cert_id_length
  | Method_length
  | Path_length
  | Body_hash_length
  | Body_hash_mismatch
  | Nonce_length
  | S_negative
  | Skew
  | Replayed
  | Signature

let error_to_string = function
  | Malformed k -> "request: malformed or missing field " ^ k
  | Cert_id_length -> "request: cert is neither a 16-byte id nor a 32-byte ik_pub"
  | Method_length -> "request: method is empty or longer than 16 bytes"
  | Path_length -> "request: path is empty, relative or longer than 1024 bytes"
  | Body_hash_length -> "request: body_hash is not 32 bytes"
  | Body_hash_mismatch -> "request: body_hash does not equal SHA-256(body)"
  | Nonce_length ->
      Printf.sprintf "request: nonce is shorter than %d or longer than %d bytes"
        nonce_min nonce_max
  | S_negative -> "request: s is negative"
  | Skew -> "request: |s - worker slot| exceeds delta"
  | Replayed -> "request: the nonce was already used"
  | Signature -> "request: the signature did not verify"

(* ------------------------------------------------------------------ *)
(* Frozen encoding (docs/INGEST.md §4)                                 *)
(* ------------------------------------------------------------------ *)

let to_cbor (a : t) : Nmcbor.t =
  Wire.map_of
    [
      ("cert", Nmcbor.Bytes a.cert);
      ("method", Nmcbor.Text a.meth);
      ("path", Nmcbor.Text a.path);
      ("body_hash", Nmcbor.Bytes a.body_hash);
      ("s", Nmcbor.Int a.s);
      ("nonce", Nmcbor.Bytes a.nonce);
    ]

let encode (a : t) : string = Nmcbor.encode (to_cbor a)

(** CBOR(["nm/v3/sig/req", Bytes auth_cbor]), the bytes the holder's Ed25519 key
    signs (§14.2's `hdr`). *)
let sig_input (a : t) : string =
  Nmcore.Domain.sig_input "req" (Nmcbor.Bytes (encode a))

let body_hash_of (body : string) : string = Nmcore.Sha256.digest body

(* ------------------------------------------------------------------ *)
(* Construction / validation                                           *)
(* ------------------------------------------------------------------ *)

let validate (a : t) : (unit, error) result =
  if String.length a.cert < cert_id_min || String.length a.cert > cert_id_max then
    Error Cert_id_length
  else if String.length a.meth < 1 || String.length a.meth > method_max then
    Error Method_length
  else if
    String.length a.path < 1
    || String.length a.path > path_max
    || not (String.length a.path > 0 && a.path.[0] = '/')
  then Error Path_length
  else if String.length a.body_hash <> body_hash_len then Error Body_hash_length
  else if String.length a.nonce < nonce_min || String.length a.nonce > nonce_max
  then Error Nonce_length
  else if a.s < 0 then Error S_negative
  else Ok ()

let make ~(cert : string) ~(meth : string) ~(path : string)
    ~(body_hash : string) ~(s : int) ~(nonce : string) () : (t, error) result =
  let a = { cert; meth; path; body_hash; s; nonce } in
  match validate a with Ok () -> Ok a | Error e -> Error e

(** A builder for the common case where the caller has the body bytes. *)
let make_for_body ~(cert : string) ~(meth : string) ~(path : string)
    ~(body : string) ~(s : int) ~(nonce : string) () : (t, error) result =
  make ~cert ~meth ~path ~body_hash:(body_hash_of body) ~s ~nonce ()

(* ------------------------------------------------------------------ *)
(* Checks (spec §14.2)                                                 *)
(* ------------------------------------------------------------------ *)

(** [check ?delta ~worker_slot ~verify ~seen_nonce auth ~signature] applies, in
    order:

    1. the structural bounds ({!validate}) -- the certificate id is non-empty
       (16 or 32 bytes), method/path/body_hash/nonce are bounded;
    2. [s] is non-negative and `|s - worker_slot| <= delta` (§2 δ, 32 by default);
    3. the nonce is unused (`seen_nonce` is the caller's replay state);
    4. [signature] is 64 bytes and [verify ~cert_id ~msg:(sig_input auth)] accepts
       it.

    [verify] resolves the certificate id to the holder's Ed25519 public key
    itself; the module never sees a key.  The returned error identifies the first
    failing check.  The nonce must be recorded by the caller only after the whole
    request has been accepted. *)
let check ?(delta = default_delta) ~(worker_slot : int)
    ~(verify : cert_id:string -> msg:string -> signature:string -> bool)
    ~(seen_nonce : string -> bool) (a : t) ~(signature : string) :
    (unit, error) result =
  if delta < 0 then invalid_arg "Request.check: delta must be non-negative"
  else
    let* () = validate a in
    let skew = a.s - worker_slot in
    let skew = if skew < 0 then -skew else skew in
    if skew > delta then Error Skew
    else if seen_nonce a.nonce then Error Replayed
    else if String.length signature <> signature_len then Error Signature
    else if
      not (verify ~cert_id:a.cert ~msg:(sig_input a) ~signature)
    then Error Signature
    else Ok ()

(** [check_with_body] is {!check} with the body binding of §14.2 made explicit:
    [body_hash] must equal SHA-256(body).  For a body-less method pass [""] (the
    SHA-256 of the empty string, which a client must use too). *)
let check_with_body ?(delta = default_delta) ~(worker_slot : int) ~(body : string)
    ~(verify : cert_id:string -> msg:string -> signature:string -> bool)
    ~(seen_nonce : string -> bool) (a : t) ~(signature : string) :
    (unit, error) result =
  let* () = validate a in
  if not (Nmcore.Bytes_util.equal_ct (body_hash_of body) a.body_hash) then
    Error Body_hash_mismatch
  else check ~delta ~worker_slot ~verify ~seen_nonce a ~signature

(* ------------------------------------------------------------------ *)
(* Strict decoder                                                      *)
(* ------------------------------------------------------------------ *)

let of_cbor (v : Nmcbor.t) : (t, error) result =
  match v with
  | Nmcbor.Map kvs ->
      let* () =
        Wire.check_keys ~err:(fun k -> Malformed k)
          ~required:[ "cert"; "method"; "path"; "body_hash"; "s"; "nonce" ]
          ~optional:[] kvs
      in
      let* cert = Wire.get_bytes ~err:(fun k -> Malformed k) kvs "cert" in
      let* meth = Wire.get_text ~err:(fun k -> Malformed k) kvs "method" in
      let* path = Wire.get_text ~err:(fun k -> Malformed k) kvs "path" in
      let* body_hash =
        Wire.get_bytes ~err:(fun k -> Malformed k) kvs "body_hash"
      in
      let* s = Wire.get_int ~err:(fun k -> Malformed k) kvs "s" in
      let* nonce = Wire.get_bytes ~err:(fun k -> Malformed k) kvs "nonce" in
      let a = { cert; meth; path; body_hash; s; nonce } in
      (match validate a with Ok () -> Ok a | Error e -> Error e)
  | _ -> Error (Malformed "auth")

let decode (s : string) : (t, error) result =
  match Nmcbor.decode s with
  | Ok v -> of_cbor v
  | Error e -> Error (Malformed (Nmcbor.error_to_string e))