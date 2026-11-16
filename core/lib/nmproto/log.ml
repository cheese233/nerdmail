(* The append-only signed log (spec §16.2).

     entry = { prev : H("log", previous entry)   (32 zero bytes for the first),
               s,
               type,
               body : opaque CBOR }
     entry_hash = H("log", entry_cbor)
                = SHA-256(CBOR(["nm/v3/h/log", Bytes entry_cbor]))
     sig_input  = CBOR(["nm/v3/sig/log", Bytes entry_cbor])
     sig        = SIG(signer, "log", entry)

   The log is a list of (entry, signature) pairs ordered oldest first, which is
   the physical append order of the wire log.  `Nmverified.NmLog` models the same
   chain newest first; {!to_nmlog} is the documented adaptation and {!verify_chain}
   gives that extracted predicate the final structural verdict.

   {2 Types and signers (spec §16.2 table)}

   | type | signer |
   |---|---|
   | `cert_add` | the parent certificate's holder (a device certificate is only written by IK during a ceremony) |
   | `cert_revoke` | any ancestor of the target |
   | `cert_retire` | the holder itself |
   | `grant_add` | the grant issuer |
   | `grant_revoke` | the grant issuer or one of its ancestors |
   | `vault_add` | a device with `vault ∧ admin` |
   | `ingest_cp` | the ingest certificate |
   | `countersign` | any valid device |
   | `dkim_state` | a `dns` device or the ceremony |

   The table is advisory structure, not proof: the library cannot know which
   certificate signed an entry (that needs the certificate chain and the
   signature key), so the caller resolves the signer's kind and {!verify_chain}
   checks the kind against the table.  A caller that lies about the kind weakens
   only its own audit trail.

   {2 Time and rollback}

   §16.2 requires `entry.s >= prev.s` (checked here, and by the extracted
   `NmLog.link_ok`/`wf`) and `|entry.s - writer LC slot| <= δ` (the writer's
   light client, supplied by the caller before signing; not visible here).

   Rollback detection is client state: §16.2 says every client persists the
   largest `(gen, seq, log length, log_head)` it has seen and warns on an older
   value.  {!max_seen} is that record and {!check_not_rollback} the comparison;
   the persistence belongs to the client (documented in docs/INGEST.md §5).

   {2 What is Coq, what is OCaml}

   `NmLog.wf` decides the chain: prev/hash linkage and the non-increasing slot
   order.  This module supplies the entry hash (`H("log", cbor)`) and the
   signatures, maps the wire order to the model's newest-first order, and adds
   the two rules the Coq model does not state: the first entry's `prev` is 32
   zero bytes, and the signer-kind table. *)

let ( let* ) = Wire.( let* )

let hash_len = 32
let signature_len = 64
let max_body = 1 lsl 20

(** 32 zero bytes: the `prev` of the first entry of a complete history. *)
let zero_hash : string = String.make hash_len '\000'

type etype =
  | Cert_add
  | Cert_revoke
  | Cert_retire
  | Grant_add
  | Grant_revoke
  | Vault_add
  | Ingest_cp
  | Countersign
  | Dkim_state

let etype_to_text = function
  | Cert_add -> "cert_add"
  | Cert_revoke -> "cert_revoke"
  | Cert_retire -> "cert_retire"
  | Grant_add -> "grant_add"
  | Grant_revoke -> "grant_revoke"
  | Vault_add -> "vault_add"
  | Ingest_cp -> "ingest_cp"
  | Countersign -> "countersign"
  | Dkim_state -> "dkim_state"

let etype_of_text = function
  | "cert_add" -> Some Cert_add
  | "cert_revoke" -> Some Cert_revoke
  | "cert_retire" -> Some Cert_retire
  | "grant_add" -> Some Grant_add
  | "grant_revoke" -> Some Grant_revoke
  | "vault_add" -> Some Vault_add
  | "ingest_cp" -> Some Ingest_cp
  | "countersign" -> Some Countersign
  | "dkim_state" -> Some Dkim_state
  | _ -> None

(** The entry type as the extracted [NmLog.entry.etype] integer (0..8).  Stable:
    it is only used to feed [NmLog.wf], which compares nothing but for equality
    of the field it never reads. *)
let etype_index = function
  | Cert_add -> 0
  | Cert_revoke -> 1
  | Cert_retire -> 2
  | Grant_add -> 3
  | Grant_revoke -> 4
  | Vault_add -> 5
  | Ingest_cp -> 6
  | Countersign -> 7
  | Dkim_state -> 8

(** The §16.2 signer kinds, as resolved by the caller. *)
type signer_kind =
  | Signer_parent  (** the parent certificate's holder (IK for a device) *)
  | Signer_self  (** the target certificate's holder *)
  | Signer_ancestor  (** any ancestor of the target, including Root *)
  | Signer_grant_issuer  (** the grant's issuer *)
  | Signer_vault_admin  (** a device with vault ∧ admin *)
  | Signer_ingest  (** the ingest certificate *)
  | Signer_device  (** any valid device *)
  | Signer_dns_device  (** a device with `dns` (or the ceremony) *)
  | Signer_ceremony  (** the Root / IK signing during a ceremony *)

let signer_kind_to_text = function
  | Signer_parent -> "parent"
  | Signer_self -> "self"
  | Signer_ancestor -> "ancestor"
  | Signer_grant_issuer -> "grant_issuer"
  | Signer_vault_admin -> "vault_admin"
  | Signer_ingest -> "ingest"
  | Signer_device -> "device"
  | Signer_dns_device -> "dns_device"
  | Signer_ceremony -> "ceremony"

(** The §16.2 table. *)
let allowed_signers = function
  | Cert_add -> [ Signer_parent; Signer_ceremony ]
  | Cert_revoke -> [ Signer_ancestor ]
  | Cert_retire -> [ Signer_self ]
  | Grant_add -> [ Signer_grant_issuer ]
  | Grant_revoke -> [ Signer_grant_issuer; Signer_ancestor ]
  | Vault_add -> [ Signer_vault_admin ]
  | Ingest_cp -> [ Signer_ingest ]
  | Countersign -> [ Signer_device ]
  | Dkim_state -> [ Signer_dns_device; Signer_ceremony ]

type t = {
  prev : string;  (** 32-byte hash of the previous entry, or {!zero_hash} *)
  s : int;
  etype : etype;
  body : string;  (** opaque CBOR, interpreted per type by the API layer *)
}

(** One wire log record: the entry and the signer's 64-byte Ed25519 signature. *)
type signed = { entry : t; signature : string }

(** The physical log, oldest first. *)
type log = signed list

type error =
  | Malformed of string
  | Prev_length
  | S_negative
  | Body
  | Prev_first
  | Prev_mismatch
  | Order
  | Chain
  | Signer_denied
  | Signature_length
  | Signature
  | Rollback_gen
  | Rollback_seq
  | Rollback_length
  | Forked_head
  | Inconsistent_head

let error_to_string = function
  | Malformed k -> "log: malformed or missing field " ^ k
  | Prev_length -> "log: prev is not 32 bytes"
  | S_negative -> "log: s is negative"
  | Body -> "log: body is not opaque CBOR within the size bound"
  | Prev_first -> "log: the first entry's prev is not 32 zero bytes"
  | Prev_mismatch -> "log: prev does not hash the previous entry"
  | Order -> "log: entry.s is earlier than the previous entry's s"
  | Chain -> "log: the extracted NmLog.wf predicate rejected the chain"
  | Signer_denied -> "log: the entry type does not allow this signer kind"
  | Signature_length -> "log: the signature is not 64 bytes"
  | Signature -> "log: the signature did not verify"
  | Rollback_gen -> "log: rollback (generation older than the recorded maximum)"
  | Rollback_seq -> "log: rollback (sequence older than the recorded maximum)"
  | Rollback_length -> "log: rollback (log shorter than the recorded maximum)"
  | Forked_head -> "log: two different heads at the same length (fork)"
  | Inconsistent_head ->
      "log: a longer log with the recorded maximum's head hash is impossible"

(* ------------------------------------------------------------------ *)
(* Frozen encoding (docs/INGEST.md §5)                                 *)
(* ------------------------------------------------------------------ *)

let to_cbor (e : t) : Nmcbor.t =
  Wire.map_of
    [
      ("prev", Nmcbor.Bytes e.prev);
      ("s", Nmcbor.Int e.s);
      ("type", Nmcbor.Text (etype_to_text e.etype));
      ("body", Nmcbor.Bytes e.body);
    ]

let encode (e : t) : string = Nmcbor.encode (to_cbor e)

(** H("log", entry_cbor), 32 bytes; the next entry's [prev]. *)
let hash (e : t) : string =
  Nmcore.Domain.h "log" (Nmcbor.Bytes (encode e))

let sig_input (e : t) : string =
  Nmcore.Domain.sig_input "log" (Nmcbor.Bytes (encode e))

(* ------------------------------------------------------------------ *)
(* Construction / validation                                           *)
(* ------------------------------------------------------------------ *)

let validate (e : t) : (unit, error) result =
  if String.length e.prev <> hash_len then Error Prev_length
  else if e.s < 0 then Error S_negative
  else if String.length e.body > max_body then Error Body
  else if (match Nmcbor.decode e.body with Ok _ -> true | Error _ -> false) = false
  then Error Body
  else Ok ()

(** [make ?prev ~s ~etype ~body ()]; [prev] defaults to {!zero_hash} (the first
    entry). *)
let make ?(prev = zero_hash) ~(s : int) ~(etype : etype) ~(body : string) () :
    (t, error) result =
  let e = { prev; s; etype; body } in
  match validate e with Ok () -> Ok e | Error err -> Error err

(* ------------------------------------------------------------------ *)
(* Adaptation to the extracted model                                   *)
(* ------------------------------------------------------------------ *)

(** One entry in the shape `Nmverified.NmLog` reasons about. *)
let to_nmlog_entry (e : t) : NmLog.entry =
  { NmLog.prev = e.prev; NmLog.s = e.s; NmLog.etype = etype_index e.etype;
    NmLog.h = hash e }

(** The whole log in the model's newest-first order.  This is the one documented
    adaptation: §16.2/append order is oldest first, `NmLog` is a cons list whose
    head is the latest entry. *)
let to_nmlog (l : log) : NmLog.entry list =
  List.rev_map (fun sd -> to_nmlog_entry sd.entry) l

(* ------------------------------------------------------------------ *)
(* Chain verification (spec §16.2)                                     *)
(* ------------------------------------------------------------------ *)

let check_entries (l : log) : (unit, error) result =
  let rec go = function
    | [] -> Ok ()
    | sd :: tl ->
        let* () = validate sd.entry in
        go tl
  in
  go l

let check_links (l : log) : (unit, error) result =
  match l with
  | [] -> Ok ()
  | first :: _ ->
      if not (String.equal first.entry.prev zero_hash) then Error Prev_first
      else
        let rec go = function
          | [] | [ _ ] -> Ok ()
          | older :: ((newer :: _) as tl) ->
              if not (String.equal newer.entry.prev (hash older.entry)) then
                Error Prev_mismatch
              else if newer.entry.s < older.entry.s then Error Order
              else go tl
        in
        go l

(** [verify_chain ~check_sig ~signer_kind l] checks a complete history, oldest
    entry first:

    1. every entry is well formed ({!validate}: 32-byte prev, non-negative s,
       body is CBOR within 1 MiB);
    2. the first entry's prev is 32 zero bytes (the chain starts at genesis --
       an incrementally synced client verifies each {!append} instead);
    3. `entry_i.prev = H("log", entry_{i-1})` and `entry_{i-1}.s <= entry_i.s`
       (checked precisely here, and again by the extracted [NmLog.wf] through
       {!to_nmlog}, whose verdict is binding);
    4. the signer kind the caller resolved is allowed by the §16.2 table;
    5. [check_sig] accepts the 64-byte signature over {!sig_input}.

    [signer_kind] must be derived from the signature-validating certificate
    resolution; the caller knows the certificate chain, this module does not. *)
let verify_chain ~(check_sig : t -> string -> bool)
    ~(signer_kind : t -> signer_kind) (l : log) : (unit, error) result =
  let* () = check_entries l in
  let* () = check_links l in
  let* () = if NmLog.wf (to_nmlog l) then Ok () else Error Chain in
  let rec sigs = function
    | [] -> Ok ()
    | sd :: tl ->
        if not (List.mem (signer_kind sd.entry) (allowed_signers sd.entry.etype))
        then Error Signer_denied
        else if String.length sd.signature <> signature_len then
          Error Signature_length
        else if not (check_sig sd.entry sd.signature) then Error Signature
        else sigs tl
  in
  sigs l

(* ------------------------------------------------------------------ *)
(* Append                                                              *)
(* ------------------------------------------------------------------ *)

(** [append ~sign entry l] appends one entry to the log, returning the new log,
    the entry and its signature.  The link is decided by the extracted
    [NmLog.linkable] (and the first-entry rule), so a caller cannot append a
    non-chaining entry; a non-monotone [s] is [Order].  [sign] receives {!t} and
    must return the 64-byte §16.2 signature over {!sig_input}. *)
let append ~(sign : t -> string) (e : t) (l : log) :
    (log * t * string, error) result =
  let* () = validate e in
  let* () =
    match List.rev l with
    | [] -> if String.equal e.prev zero_hash then Ok () else Error Prev_mismatch
    | head :: _ ->
        if not (NmLog.linkable (to_nmlog_entry e) (to_nmlog l)) then
          if not (String.equal e.prev (hash head.entry)) then Error Prev_mismatch
          else if e.s < head.entry.s then Error Order
          else Error Chain
        else Ok ()
  in
  let signature = sign e in
  if String.length signature <> signature_len then Error Signature_length
  else Ok (l @ [ { entry = e; signature } ], e, signature)

(* ------------------------------------------------------------------ *)
(* Views                                                              *)
(* ------------------------------------------------------------------ *)

let rec last = function
  | [] -> None
  | [ x ] -> Some x
  | _ :: tl -> last tl

(** The newest entry (the log's head), or [None] for an empty log. *)
let head (l : log) : t option = Option.map (fun sd -> sd.entry) (last l)

let length (l : log) : int = List.length l

(** The head's hash, or {!zero_hash} for an empty log. *)
let head_hash (l : log) : string =
  match head l with None -> zero_hash | Some e -> hash e

(** Look an entry up by its hash. *)
let find (h : string) (l : log) : t option =
  let rec go = function
    | [] -> None
    | sd :: tl -> if String.equal (hash sd.entry) h then Some sd.entry else go tl
  in
  go l

(* ------------------------------------------------------------------ *)
(* Anti-rollback (spec §16.2 "防回滚")                                 *)
(* ------------------------------------------------------------------ *)

(** §16.2's persisted maximum: the manifest generation and sequence the client
    has seen, plus the log length and head hash.  The first two are the
    manifest's (§16.1 `gen`/`seq`); the last two are this log's. *)
type max_seen = { gen : int; seq : int; length : int; head : string }

let max_seen_of ?(gen = 0) ?(seq = 0) (l : log) : max_seen =
  { gen; seq; length = length l; head = head_hash l }

(** [check_not_rollback ~seen ~observed] is the §16.2 warning predicate:

    - a smaller `(gen, seq)` is a rollback of the manifest lineage;
    - a shorter log is a rollback of the log;
    - the same length with a different head is a fork (two histories of the same
      size);
    - a longer log with the maximum's head hash cannot exist (the entry hash
      chains), so it is reported as inconsistent rather than accepted.

    A strictly longer log with a different head is the normal forward case. *)
let check_not_rollback ~(seen : max_seen) ~(observed : max_seen) :
    (unit, error) result =
  if observed.gen < seen.gen then Error Rollback_gen
  else if observed.seq < seen.seq then Error Rollback_seq
  else if observed.length < seen.length then Error Rollback_length
  else if
    observed.length = seen.length && not (String.equal observed.head seen.head)
  then Error Forked_head
  else if
    observed.length > seen.length && String.equal observed.head seen.head
  then Error Inconsistent_head
  else Ok ()

(* ------------------------------------------------------------------ *)
(* Strict decoder                                                      *)
(* ------------------------------------------------------------------ *)

let of_cbor (v : Nmcbor.t) : (t, error) result =
  match v with
  | Nmcbor.Map kvs ->
      let* () =
        Wire.check_keys ~err:(fun k -> Malformed k)
          ~required:[ "prev"; "s"; "type"; "body" ] ~optional:[] kvs
      in
      let* prev = Wire.get_bytes ~err:(fun k -> Malformed k) kvs "prev" in
      let* s = Wire.get_int ~err:(fun k -> Malformed k) kvs "s" in
      let* type_text = Wire.get_text ~err:(fun k -> Malformed k) kvs "type" in
      let* body = Wire.get_bytes ~err:(fun k -> Malformed k) kvs "body" in
      let* etype =
        match etype_of_text type_text with
        | Some e -> Ok e
        | None -> Error (Malformed "type")
      in
      let e = { prev; s; etype; body } in
      (match validate e with Ok () -> Ok e | Error err -> Error err)
  | _ -> Error (Malformed "entry")

let decode (s : string) : (t, error) result =
  match Nmcbor.decode s with
  | Ok v -> of_cbor v
  | Error e -> Error (Malformed (Nmcbor.error_to_string e))