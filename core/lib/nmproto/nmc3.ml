(* NMC3 object container — docs/CRYPTO-CORE.md §8, frozen in docs/NMC3.md.

   Layout (§8.1):

     "NMC3" || u16be hdr_len || header
            || u32be rcp_len || recipients
            || payload
            || u16be trl_len || trailer

   The header is a CBOR map with integer keys 1..10; the recipients are a CBOR
   array (outside the AAD and the commit); the payload is the concatenated
   chunk ciphertexts; the trailer is a CBOR map {1: digest, 2: sig}.  The
   trailer's fields are fixed-size, so its canonical encoding is always
   `trailer_len` = 103 bytes: the parser validates the stored u16 against that
   value and decodes exactly those bytes instead of scanning for the trailer.

   `Nmc3` never calls a primitive directly: every cryptographic operation goes
   through the injected `Crypto.S` (see crypto.mli).  The only direct calls are
   to the extracted Coq rules `NmPad` (via Padme) and `NmNonce` (the §8.2
   nonce schedule), which are verified arithmetic rather than primitives. *)

type origin = Ingest of string | Cert of string

let origin_signer = function Ingest s -> s | Cert s -> s
let origin_kind = function Ingest _ -> "ingest" | Cert _ -> "cert"

type header = {
  v : int;
  suite : Nmcore.Aead.suite;
  ctx : string;
  chunk : int;
  obj_id : string;
  salt : string;
  commit : string;
  origin : origin;
  s_created : int;
}

type recipient =
  | Mkem of { grp : string; entries : (string * string) list }
  | Sym of { kid : string; nonce : string; ct : string }

type trailer = { digest : string; signature : string }

type t = { header : header; recipients : recipient list; payload : string; trailer : trailer }

type mkem_target = { grp : string; shares : (string * string) list }
type sym_target = { kid : string; vault_key : string }
type target = Mkem_t of mkem_target | Sym_t of sym_target

type error =
  | Magic
  | Version
  | Truncated
  | Trailing
  | Malformed
  | Length
  | Ctx
  | Obj_id
  | Suite_unsupported
  | No_dek
  | Commit
  | Auth
  | Chunk
  | Digest
  | Sig
  | Padding
  | Too_large

let error_to_string = function
  | Magic -> "not an NMC3 object (bad magic)"
  | Version -> "unsupported NMC3 version"
  | Truncated -> "truncated NMC3 object"
  | Trailing -> "unconsumed bytes after the NMC3 object"
  | Malformed -> "malformed NMC3 field"
  | Length -> "wrong input length"
  | Ctx -> "NMC3 ctx does not match the expected value"
  | Obj_id -> "NMC3 obj_id does not match the expected value"
  | Suite_unsupported -> "NMC3 AEAD suite is not supported"
  | No_dek -> "no NMC3 recipient entry could be opened"
  | Commit -> "NMC3 commit does not match the DEK"
  | Auth -> "NMC3 chunk authentication failed"
  | Chunk -> "NMC3 chunk framing is inconsistent"
  | Digest -> "NMC3 payload digest mismatch"
  | Sig -> "NMC3 trailer signature did not verify"
  | Padding -> "NMC3 Padme frame is invalid"
  | Too_large -> "NMC3 field does not fit its wire length"

let default_chunk = 65536
let max_chunk = 1 lsl 24

(* "a2 01 58 20 <32> 02 58 40 <64>" = 103 bytes. *)
let trailer_len = 103

let dek_len = 32
let salt_len = 32
let obj_id_len = 16
let kid_len = 16
let grp_len = 16
let signer_len = 16
let sym_nonce_len = 12
let ct_len = 48
let tag_size = 16
let digest_len = 32
let sig_len = 64
let magic = "NMC3"

exception Wire of error

let bad e = raise (Wire e)
let guard f = try Ok (f ()) with Wire e -> Error e

let be16 n =
  if n < 0 || n > 0xFFFF then invalid_arg "Nmc3.be16";
  String.init 2 (fun i -> Char.chr ((n lsr ((1 - i) * 8)) land 0xFF))

let be16_at s off =
  (Char.code (String.unsafe_get s off) lsl 8)
  lor Char.code (String.unsafe_get s (off + 1))

module type Crypto = Crypto.S

(** The signature of one instantiation (kept here only so [Make] can be
    annotated; the documented copy lives in nmc3.mli). *)
module type S = sig
  val header_to_cbor : header -> Nmcbor.t
  val header_of_cbor : Nmcbor.t -> (header, error) result
  val encode_header : header -> string
  val encode_header_no_commit : header -> string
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
  val aad_of_header : header -> string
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

  val open_ :
    t ->
    ctx:string ->
    obj_id:string ->
    ss_for:(string -> string -> string option) ->
    vault_key:(string -> string option) ->
    verify:(origin -> string -> string -> bool) ->
    (string, error) result
end

module Make (C : Crypto) : S = struct
  (* ------------------------------------------------------------------ *)
  (* Small schema helpers                                                *)
  (* ------------------------------------------------------------------ *)

  let expect_int = function Nmcbor.Int n -> n | _ -> bad Malformed

  let expect_text = function Nmcbor.Text s -> s | _ -> bad Malformed

  let expect_bytes n = function
    | Nmcbor.Bytes b when String.length b = n -> b
    | _ -> bad Malformed

  let expect_map = function Nmcbor.Map kvs -> kvs | _ -> bad Malformed

  (* The strict decoder already enforces unique, canonically ordered keys, so
     length + membership pins the exact key set. *)
  let only_keys kvs keys =
    List.for_all (fun (k, _) -> List.mem k keys) kvs

  let find key kvs =
    match List.assoc_opt key kvs with Some v -> v | None -> bad Malformed

  (* ------------------------------------------------------------------ *)
  (* Origin                                                              *)
  (* ------------------------------------------------------------------ *)

  let origin_to_cbor = function
    | Ingest s ->
        Nmcbor.Map
          [ (Nmcbor.Text "kind", Nmcbor.Text "ingest"); (Nmcbor.Text "signer", Nmcbor.Bytes s) ]
    | Cert s ->
        Nmcbor.Map
          [ (Nmcbor.Text "kind", Nmcbor.Text "cert"); (Nmcbor.Text "signer", Nmcbor.Bytes s) ]

  let origin_of_cbor_raw = function
    | Nmcbor.Map kvs ->
        if List.length kvs <> 2 then bad Malformed;
        if not (only_keys kvs [ Nmcbor.Text "kind"; Nmcbor.Text "signer" ]) then bad Malformed;
        let signer = expect_bytes signer_len (find (Nmcbor.Text "signer") kvs) in
        (match find (Nmcbor.Text "kind") kvs with
        | Nmcbor.Text "ingest" -> Ingest signer
        | Nmcbor.Text "cert" -> Cert signer
        | _ -> bad Malformed)
    | _ -> bad Malformed

  let origin_of_cbor v = guard (fun () -> origin_of_cbor_raw v)

  (* ------------------------------------------------------------------ *)
  (* Header                                                              *)
  (* ------------------------------------------------------------------ *)

  let header_pairs ~with_commit h =
    let base =
      [
        (Nmcbor.Int 1, Nmcbor.Int h.v);
        (Nmcbor.Int 2, Nmcbor.Int (C.suite_to_int h.suite));
        (Nmcbor.Int 3, Nmcbor.Text h.ctx);
        (Nmcbor.Int 4, Nmcbor.Int h.chunk);
        (Nmcbor.Int 5, Nmcbor.Bytes h.obj_id);
        (Nmcbor.Int 6, Nmcbor.Bytes h.salt);
      ]
    in
    let commit = if with_commit then [ (Nmcbor.Int 7, Nmcbor.Bytes h.commit) ] else [] in
    base
    @ commit
    @ [
        (Nmcbor.Int 8, origin_to_cbor h.origin);
        (Nmcbor.Int 9, Nmcbor.Text "padme");
        (Nmcbor.Int 10, Nmcbor.Int h.s_created);
      ]

  let header_to_cbor h = Nmcbor.Map (header_pairs ~with_commit:true h)
  let header_to_cbor_no_commit h = Nmcbor.Map (header_pairs ~with_commit:false h)
  let encode_header h = Nmcbor.encode (header_to_cbor h)
  let encode_header_no_commit h = Nmcbor.encode (header_to_cbor_no_commit h)

  let header_of_cbor_raw = function
    | Nmcbor.Map kvs ->
        if List.length kvs <> 10 then bad Malformed;
        (* Canonical integer keys 1..10, in that order (the decoder guarantees
           the order, so this also pins the set). *)
        List.iteri
          (fun i (k, _) ->
            match k with Nmcbor.Int n when n = i + 1 -> () | _ -> bad Malformed)
          kvs;
        let f i = snd (List.nth kvs (i - 1)) in
        let v = expect_int (f 1) in
        if v <> 3 then bad Version;
        let suite =
          match C.suite_of_int (expect_int (f 2)) with
          | Ok s -> s
          | Error _ -> bad Suite_unsupported
        in
        let ctx = expect_text (f 3) in
        let chunk = expect_int (f 4) in
        if chunk < 1 || chunk > max_chunk then bad Malformed;
        let obj_id = expect_bytes obj_id_len (f 5) in
        let salt = expect_bytes salt_len (f 6) in
        let commit = expect_bytes 32 (f 7) in
        let origin = origin_of_cbor_raw (f 8) in
        (match f 9 with Nmcbor.Text "padme" -> () | _ -> bad Malformed);
        let s_created = expect_int (f 10) in
        if s_created < 0 then bad Malformed;
        { v; suite; ctx; chunk; obj_id; salt; commit; origin; s_created }
    | _ -> bad Malformed

  let header_of_cbor v = guard (fun () -> header_of_cbor_raw v)

  let decode_header s =
    guard (fun () ->
        match Nmcbor.decode s with
        | Ok v -> header_of_cbor_raw v
        | Error _ -> bad Malformed)

  (* ------------------------------------------------------------------ *)
  (* Recipients                                                          *)
  (* ------------------------------------------------------------------ *)

  let recipient_to_cbor = function
    | Mkem { grp; entries } ->
        Nmcbor.Map
          [
            (Nmcbor.Text "t", Nmcbor.Int 2);
            (Nmcbor.Text "grp", Nmcbor.Bytes grp);
            ( Nmcbor.Text "w",
              Nmcbor.Array
                (List.map
                   (fun (kid, ct) ->
                     Nmcbor.Map
                       [ (Nmcbor.Text "kid", Nmcbor.Bytes kid); (Nmcbor.Text "ct", Nmcbor.Bytes ct) ])
                   entries) );
          ]
    | Sym { kid; nonce; ct } ->
        Nmcbor.Map
          [
            (Nmcbor.Text "t", Nmcbor.Int 1);
            (Nmcbor.Text "kid", Nmcbor.Bytes kid);
            (Nmcbor.Text "nonce", Nmcbor.Bytes nonce);
            (Nmcbor.Text "ct", Nmcbor.Bytes ct);
          ]

  let recipient_of_cbor_raw = function
    | Nmcbor.Map kvs -> (
        match find (Nmcbor.Text "t") kvs with
        | Nmcbor.Int 1 ->
            if List.length kvs <> 4 then bad Malformed;
            if
              not
                (only_keys kvs
                   [ Nmcbor.Text "t"; Nmcbor.Text "kid"; Nmcbor.Text "nonce"; Nmcbor.Text "ct" ])
            then bad Malformed;
            Sym
              {
                kid = expect_bytes kid_len (find (Nmcbor.Text "kid") kvs);
                nonce = expect_bytes sym_nonce_len (find (Nmcbor.Text "nonce") kvs);
                ct = expect_bytes ct_len (find (Nmcbor.Text "ct") kvs);
              }
        | Nmcbor.Int 2 ->
            if List.length kvs <> 3 then bad Malformed;
            if
              not
                (only_keys kvs
                   [ Nmcbor.Text "t"; Nmcbor.Text "grp"; Nmcbor.Text "w" ])
            then bad Malformed;
            let grp = expect_bytes grp_len (find (Nmcbor.Text "grp") kvs) in
            let entries =
              match find (Nmcbor.Text "w") kvs with
              | Nmcbor.Array l ->
                  List.map
                    (fun e ->
                      match e with
                      | Nmcbor.Map ekvs ->
                          if List.length ekvs <> 2 then bad Malformed;
                          if
                            not
                              (only_keys ekvs
                                 [ Nmcbor.Text "kid"; Nmcbor.Text "ct" ])
                          then bad Malformed;
                          ( expect_bytes kid_len (find (Nmcbor.Text "kid") ekvs),
                            expect_bytes ct_len (find (Nmcbor.Text "ct") ekvs) )
                      | _ -> bad Malformed)
                    l
              | _ -> bad Malformed
            in
            Mkem { grp; entries }
        | _ -> bad Malformed)
    | _ -> bad Malformed

  let recipient_of_cbor v = guard (fun () -> recipient_of_cbor_raw v)

  let encode_recipients rs = Nmcbor.encode (Nmcbor.Array (List.map recipient_to_cbor rs))

  let decode_recipients s =
    guard (fun () ->
        match Nmcbor.decode s with
        | Ok (Nmcbor.Array l) -> List.map recipient_of_cbor_raw l
        | _ -> bad Malformed)

  (* ------------------------------------------------------------------ *)
  (* Trailer                                                             *)
  (* ------------------------------------------------------------------ *)

  let trailer_to_cbor t =
    Nmcbor.Map [ (Nmcbor.Int 1, Nmcbor.Bytes t.digest); (Nmcbor.Int 2, Nmcbor.Bytes t.signature) ]

  let trailer_of_cbor_raw = function
    | Nmcbor.Map kvs ->
        if List.length kvs <> 2 then bad Malformed;
        List.iteri
          (fun i (k, _) ->
            match k with Nmcbor.Int n when n = i + 1 -> () | _ -> bad Malformed)
          kvs;
        {
          digest = expect_bytes digest_len (snd (List.nth kvs 0));
          signature = expect_bytes sig_len (snd (List.nth kvs 1));
        }
    | _ -> bad Malformed

  let trailer_of_cbor v = guard (fun () -> trailer_of_cbor_raw v)

  let encode_trailer t = Nmcbor.encode (trailer_to_cbor t)

  let decode_trailer s =
    guard (fun () ->
        match Nmcbor.decode s with
        | Ok v -> trailer_of_cbor_raw v
        | Error _ -> bad Malformed)

  (* ------------------------------------------------------------------ *)
  (* Commit and AAD (§8.2)                                               *)
  (* ------------------------------------------------------------------ *)

  let commit_of_header ~k_commit h = C.hmac_sha256 ~key:k_commit (encode_header_no_commit h)
  let aad_of_header h = C.sha256 (encode_header h)

  (* ------------------------------------------------------------------ *)
  (* Serialisation and strict parsing                                    *)
  (* ------------------------------------------------------------------ *)

  let serialise (x : t) =
    guard (fun () ->
        let h = encode_header x.header in
        let r = encode_recipients x.recipients in
        let tr = encode_trailer x.trailer in
        if String.length h > 0xFFFF then bad Too_large;
        if String.length tr > 0xFFFF then bad Too_large;
        if Int64.of_int (String.length r) > 0xFFFFFFFFL then bad Too_large;
        magic ^ be16 (String.length h) ^ h
        ^ Nmcore.Bytes_util.u32_be (String.length r)
        ^ r ^ x.payload ^ be16 (String.length tr) ^ tr)

  let parse s =
    guard (fun () ->
        let n = String.length s in
        if n < 4 + 2 + 4 + 2 + trailer_len then bad Truncated;
        if String.sub s 0 4 <> magic then bad Magic;
        let hdr_len = be16_at s 4 in
        if 6 + hdr_len > n then bad Truncated;
        if 6 + hdr_len + 4 > n then bad Truncated;
        let rcp_len = Nmcore.Bytes_util.u32_be_at s (6 + hdr_len) in
        if rcp_len > n - (6 + hdr_len + 4) then bad Truncated;
        let payload_start = 6 + hdr_len + 4 + rcp_len in
        (* The trailer is the last [trailer_len] bytes; its u16 length field
           sits immediately before it.  The payload therefore ends at the
           length field, not at the trailer. *)
        let trailer_start = n - trailer_len in
        let len_pos = trailer_start - 2 in
        if len_pos < payload_start then bad Truncated;
        if be16_at s len_pos <> trailer_len then bad Malformed;
        let payload_len = len_pos - payload_start in
        if payload_len <= 0 then bad Malformed;
        let header =
          match decode_header (String.sub s 6 hdr_len) with
          | Ok h -> h
          | Error e -> bad e
        in
        let recipients =
          match decode_recipients (String.sub s (6 + hdr_len + 4) rcp_len) with
          | Ok r -> r
          | Error e -> bad e
        in
        let trailer =
          match decode_trailer (String.sub s trailer_start trailer_len) with
          | Ok t -> t
          | Error e -> bad e
        in
        {
          header;
          recipients;
          payload = String.sub s payload_start payload_len;
          trailer;
        })

  (* ------------------------------------------------------------------ *)
  (* §8.2 nonce schedule through the extracted NmNonce                   *)
  (* ------------------------------------------------------------------ *)

  let nonce_of np i is_last =
    if String.length np <> 7 then bad Length;
    let prefix = List.init 7 (fun k -> Char.code (String.unsafe_get np k)) in
    let bytes = Array.of_list (NmNonce.nonce prefix i is_last) in
    if Array.length bytes <> 12 then bad Length;
    String.init 12 (fun k -> Char.chr bytes.(k))

  (* ------------------------------------------------------------------ *)
  (* Seal                                                                *)
  (* ------------------------------------------------------------------ *)

  let check_len n s = if String.length s <> n then bad Length

  let validate_target = function
    | Mkem_t { grp; shares } ->
        check_len grp_len grp;
        List.iter
          (fun (kid, ss) ->
            check_len kid_len kid;
            check_len dek_len ss)
          shares
    | Sym_t { kid; vault_key } ->
        check_len kid_len kid;
        check_len dek_len vault_key

  let ok_expand r =
    match r with Ok s -> s | Error _ -> bad Length

  let ok32 ~what s = if String.length s <> 32 then bad Length; ignore what; s
  let ok7 s = if String.length s <> 7 then bad Length; s

  let wrap_recipient ~suite ~ctx ~obj_id ~aad ~dek = function
    | Mkem_t { grp; shares } ->
        let entries =
          List.map
            (fun (kid, ss) ->
              let key =
                C.domain_kdf ~label:"mkem/wrap"
                  [ Nmcbor.Bytes grp; Nmcbor.Text ctx; Nmcbor.Bytes obj_id ]
                  ss dek_len
              in
              let ct =
                C.aead_seal ~suite ~key
                  ~nonce:(String.make sym_nonce_len '\000')
                  ~aad dek
              in
              (kid, ct))
            shares
        in
        Mkem { grp; entries }
    | Sym_t { kid; vault_key } ->
        let nonce = C.random sym_nonce_len in
        if String.length nonce <> sym_nonce_len then bad Length;
        let key =
          C.domain_kdf ~label:"vault/wrap" [ Nmcbor.Bytes obj_id ] vault_key dek_len
        in
        let ct = C.aead_seal ~suite ~key ~nonce ~aad dek in
        Sym { kid; nonce; ct }

  let seal ~dek ~suite ~ctx ~obj_id ~chunk ~s_created ~origin
      ~salt ~recipients ~plaintext ~sign =
    guard (fun () ->
        check_len dek_len dek;
        check_len salt_len salt;
        check_len obj_id_len obj_id;
        check_len signer_len (origin_signer origin);
        if chunk < 1 || chunk > max_chunk then bad Length;
        if s_created < 0 then bad Malformed;
        if not (C.aead_available suite) then bad Suite_unsupported;
        List.iter validate_target recipients;
        let padded = Padme.pad plaintext in
        let total = String.length padded in
        let n = NmNonce.nchunks total chunk in
        if n <= 0 || Int64.of_int n > 0xFFFFFFFFL then bad Too_large;
        let prk = C.hkdf_extract ~salt dek in
        let fields =
          [
            Nmcbor.Int (C.suite_to_int suite);
            Nmcbor.Text ctx;
            Nmcbor.Bytes obj_id;
          ]
        in
        let k_enc = ok32 ~what:"nmc/enc" (ok_expand (C.expand ~prk ~label:"nmc/enc" fields 32)) in
        let k_commit =
          ok32 ~what:"nmc/commit" (ok_expand (C.expand ~prk ~label:"nmc/commit" fields 32))
        in
        let np = ok7 (ok_expand (C.expand ~prk ~label:"nmc/nonce" fields 7)) in
        let base =
          { v = 3; suite; ctx; chunk; obj_id; salt; commit = ""; origin; s_created }
        in
        let commit = commit_of_header ~k_commit base in
        let header = { base with commit } in
        let aad = aad_of_header header in
        let recips =
          List.map (wrap_recipient ~suite ~ctx ~obj_id ~aad ~dek) recipients
        in
        let cts =
          Array.init n (fun i ->
              let off = NmNonce.chunk_off chunk i in
              let len = NmNonce.chunk_len total chunk i in
              let is_last = NmNonce.chunk_is_last total chunk i in
              let nonce = nonce_of np i is_last in
              let pt = String.sub padded off len in
              C.aead_seal ~suite ~key:k_enc ~nonce ~aad pt)
        in
        let payload = String.concat "" (Array.to_list cts) in
        let tags =
          Array.to_list
            (Array.map
               (fun ct -> String.sub ct (String.length ct - tag_size) tag_size)
               cts)
        in
        let digest =
          C.domain_h "payload"
            (Nmcbor.Array
               (Nmcbor.Bytes (C.sha256 (encode_header header))
               :: List.map (fun t -> Nmcbor.Bytes t) tags))
        in
        let signature = sign (C.sig_input "nmc" (Nmcbor.Bytes digest)) in
        if String.length signature <> sig_len then bad Sig;
        let obj =
          { header; recipients = recips; payload; trailer = { digest; signature } }
        in
        (match serialise obj with Ok _ -> obj | Error e -> bad e))

  (* ------------------------------------------------------------------ *)
  (* Open — §8.3 order                                                   *)
  (* ------------------------------------------------------------------ *)

  let open_ (obj : t) ~ctx ~obj_id ~ss_for ~vault_key ~verify =
    let h = obj.header in
    if h.v <> 3 then Error Version
    else if h.chunk < 1 || h.chunk > max_chunk then Error Malformed
    else if
      String.length h.salt <> salt_len
      || String.length h.obj_id <> obj_id_len
      || String.length h.commit <> 32
      || String.length (origin_signer h.origin) <> signer_len
      || String.length obj.trailer.digest <> digest_len
      || String.length obj.trailer.signature <> sig_len
    then Error Malformed
    else if h.ctx <> ctx then Error Ctx
    else if h.obj_id <> obj_id then Error Obj_id
    else if not (C.aead_available h.suite) then Error Suite_unsupported
    else
      guard (fun () ->
          let aad = aad_of_header h in
          let fields =
            [
              Nmcbor.Int (C.suite_to_int h.suite);
              Nmcbor.Text h.ctx;
              Nmcbor.Bytes h.obj_id;
            ]
          in
          (* Step 3: try *every* matching recipient entry; the first DEK whose
             commit matches wins.  A forged entry with a colliding kid cannot
             shadow the real one because a failed aead_open just moves on. *)
          let saw_candidate = ref false in
          let found = ref None in
          let consider dek =
            saw_candidate := true;
            if !found = None then begin
              let prk = C.hkdf_extract ~salt:h.salt dek in
              let k_commit =
                ok32 ~what:"nmc/commit"
                  (ok_expand (C.expand ~prk ~label:"nmc/commit" fields 32))
              in
              let expected = commit_of_header ~k_commit h in
              if C.ct_eq expected h.commit then found := Some dek
            end
          in
          List.iter
            (fun r ->
              if !found = None then
                match r with
                | Sym { kid; nonce; ct } -> (
                    match vault_key kid with
                    | Some vk
                      when String.length vk = dek_len
                           && String.length ct = ct_len
                           && String.length nonce = sym_nonce_len -> (
                        let key =
                          C.domain_kdf ~label:"vault/wrap"
                            [ Nmcbor.Bytes h.obj_id ] vk dek_len
                        in
                        match
                          C.aead_open ~suite:h.suite ~key ~nonce ~aad ct
                        with
                        | Ok dek -> consider dek
                        | Error _ -> ())
                    | _ -> ())
                | Mkem { grp; entries } ->
                    if String.length grp = grp_len then
                      List.iter
                        (fun (kid, ct) ->
                          if !found = None then
                            match ss_for grp kid with
                            | Some ss
                              when String.length ss = dek_len
                                   && String.length ct = ct_len -> (
                                let key =
                                  C.domain_kdf ~label:"mkem/wrap"
                                    [
                                      Nmcbor.Bytes grp;
                                      Nmcbor.Text h.ctx;
                                      Nmcbor.Bytes h.obj_id;
                                    ]
                                    ss dek_len
                                in
                                match
                                  C.aead_open ~suite:h.suite ~key
                                    ~nonce:(String.make sym_nonce_len '\000')
                                    ~aad ct
                                with
                                | Ok dek -> consider dek
                                | Error _ -> ())
                            | _ -> ())
                        entries)
            obj.recipients;
          let dek =
            match !found with
            | Some d -> d
            | None -> if !saw_candidate then bad Commit else bad No_dek
          in
          (* Step 5: chunk decryption, with the nonce slot and last flag from
             the extracted schedule. *)
          let prk = C.hkdf_extract ~salt:h.salt dek in
          let k_enc =
            ok32 ~what:"nmc/enc" (ok_expand (C.expand ~prk ~label:"nmc/enc" fields 32))
          in
          let np = ok7 (ok_expand (C.expand ~prk ~label:"nmc/nonce" fields 7)) in
          let lp = String.length obj.payload in
          if lp < tag_size + 1 then bad Truncated;
          let ct_per_chunk = h.chunk + tag_size in
          let n = (lp + ct_per_chunk - 1) / ct_per_chunk in
          if n <= 0 then bad Chunk;
          let total = lp - (tag_size * n) in
          if total <= 0 then bad Chunk;
          if NmNonce.nchunks total h.chunk <> n then bad Chunk;
          let buf = Buffer.create total in
          let tags = ref [] in
          let off = ref 0 in
          for i = 0 to n - 1 do
            let len = NmNonce.chunk_len total h.chunk i in
            let ctlen = len + tag_size in
            if !off + ctlen > lp then bad Chunk;
            let ct = String.sub obj.payload !off ctlen in
            let is_last = NmNonce.chunk_is_last total h.chunk i in
            let nonce = nonce_of np i is_last in
            (match C.aead_open ~suite:h.suite ~key:k_enc ~nonce ~aad ct with
            | Ok pt ->
                if String.length pt <> len then bad Chunk;
                Buffer.add_string buf pt;
                tags := String.sub ct (ctlen - tag_size) tag_size :: !tags
            | Error `Auth -> bad Auth
            | Error _ -> bad Suite_unsupported);
            off := !off + ctlen
          done;
          if !off <> lp then bad Chunk;
          let padded = Buffer.contents buf in
          if String.length padded <> total then bad Chunk;
          (* Step 6: digest, then the signature (last), then unpad. *)
          let digest =
            C.domain_h "payload"
              (Nmcbor.Array
                 (Nmcbor.Bytes (C.sha256 (encode_header h))
                 :: List.map
                      (fun t -> Nmcbor.Bytes t)
                      (List.rev !tags)))
          in
          if not (C.ct_eq digest obj.trailer.digest) then bad Digest;
          let sig_msg = C.sig_input "nmc" (Nmcbor.Bytes digest) in
          if not (verify h.origin sig_msg obj.trailer.signature) then bad Sig;
          match Padme.unpad padded with Ok pt -> pt | Error _ -> bad Padding)
end

module Default = Make (Crypto.Default)
