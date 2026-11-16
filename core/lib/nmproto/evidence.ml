(* Ingest evidence records (spec §9.2).

   The Worker does not judge DKIM.  It records what the DNS said at receipt time
   and hands that record to the client, signed by the ingest certificate
   (§9.1/§9.3).  This module freezes the record:

     ev = { v = 3, obj_id, raw_hash = SHA-256(raw),
            env    = { mail_from, rcpt_to, client_ip, helo },   platform claim
            s_recv = s,
            anchor = { slot, root } | null,                     REST 2-of-3 head
            dns    = [ dns_entry ],                             <= 8 entries
            spf    = { result, asserted },                      platform claim
            arc    = [ raw ARC-* headers ] }

     dns_entry = { qname, rrtype = "TXT", rrset = [ rdata ], ttl,
                   resolvers = [ resolver_id ],
                   dnssec = Chain | null,   opaque CBOR bytes
                   status = "collected" | "insecure" | "split" | "fail" }

   The record carries no signature of its own: it is the plaintext of a
   `mail/{id}/ev` NMC3 object (§9.2), so the ingest certificate's trailer
   signature covers the anchor and every DNS entry through the container
   digest.  The wire layout, the bounds below and the DoH/DNSSEC out-of-scope
   list are frozen in docs/INGEST.md §2.

   {2 What is Coq, what is OCaml}

   §9.2 is a data shape plus SHA-256 and the §9.3 leaf.  The Coq layer has no
   statement about it (there is no arithmetic to decide), so this module
   supplies the hash itself through [Nmcore] -- exactly as the certificate and
   grant layers already reach the primitives -- and leaves the light-client
   facts to the caller: whether `anchor.root` is the canonical block root at
   `anchor.slot` is a §15.2 proof, and the R8 freshness arithmetic lives in
   [Lc_fresh] on the extracted [NmTime] functions. *)

let ( let* ) = Wire.( let* )

let version = 3
let obj_id_len = 16
let hash_len = 32
let anchor_root_len = 32
let max_dns = 8
let max_encoded_bytes = 65536
let rrtype = "TXT"

(* §9.2's collection bounds.  They are tighter than the DNS standards on
   purpose: an evidence record is small, and an oversized one only wastes the
   64 KiB object budget. *)
let max_text = 1024
let max_rcpt = 256
let max_ttl = 0x7FFFFFFF
let max_qname = 255
let max_rrset = 32
let max_rdata = 4096
let max_resolvers = 8
let max_resolver_id = 256
let max_dnssec = 16384
let max_arc = 64
let max_arc_header = 8192
let max_spf_result = 64

type status = Collected | Insecure | Split | Fail

let status_to_text = function
  | Collected -> "collected"
  | Insecure -> "insecure"
  | Split -> "split"
  | Fail -> "fail"

let status_of_text = function
  | "collected" -> Some Collected
  | "insecure" -> Some Insecure
  | "split" -> Some Split
  | "fail" -> Some Fail
  | _ -> None

(** The REST head the Worker collected alongside the DNS answers (§9.3: "REST
    2-of-3 一致的 head 区块根").  [root] is a 32-byte beacon block root. *)
type anchor = { slot : int; root : string }

type dns_entry = {
  qname : string;  (** the queried name, e.g. `sel._domainkey.example.com` *)
  rrtype : string;  (** frozen to ["TXT"]; §9.2 has no other record type *)
  rrset : string list;  (** the rdata strings, in resolver order *)
  ttl : int;
  resolvers : string list;  (** at least two independent DoH resolvers *)
  dnssec : string option;
      (** RFC 9102-style chain (or NSEC/NSEC3 denial) as opaque CBOR; this
          module never validates it (docs/INGEST.md §7) *)
  status : status;
}

type env = {
  mail_from : string;
  rcpt_to : string list;
  client_ip : string;
  helo : string;
}

(** §9.2 `{ result, asserted: true }`.  The result text is the Worker's SPF
    verdict; the client cannot recompute it (it depends on the receiving IP), so
    it stays a platform claim carried for display, never a verification input. *)
type spf = { result : string; asserted : bool }

type t = {
  v : int;
  obj_id : string;  (** 16 bytes, the §8.1 object id *)
  raw_hash : string;  (** SHA-256 of the raw message bytes *)
  env : env;
  s_recv : int;  (** the slot at receipt, from the Worker's clock *)
  anchor : anchor option;
  dns : dns_entry list;
  spf : spf;
  arc : string list;
}

type error =
  | Malformed of string
  | Version
  | Obj_id_length
  | Raw_hash_length
  | Envelope
  | S_recv
  | Anchor
  | Dns_count
  | Dns_entry of int
  | Spf
  | Arc
  | Too_large

let error_to_string = function
  | Malformed k -> "evidence: malformed or missing field " ^ k
  | Version -> "evidence: version is not 3"
  | Obj_id_length -> "evidence: obj_id is not 16 bytes"
  | Raw_hash_length -> "evidence: raw_hash is not 32 bytes"
  | Envelope -> "evidence: envelope field out of bounds"
  | S_recv -> "evidence: s_recv is negative"
  | Anchor -> "evidence: anchor is not a valid {slot; root} pair"
  | Dns_count -> "evidence: more than 8 DNS entries"
  | Dns_entry i -> Printf.sprintf "evidence: DNS entry %d is out of bounds" i
  | Spf -> "evidence: SPF field out of bounds"
  | Arc -> "evidence: ARC header list out of bounds"
  | Too_large -> "evidence: encoded record exceeds 64 KiB"

(* ------------------------------------------------------------------ *)
(* Frozen encoding (docs/INGEST.md §2)                                 *)
(* ------------------------------------------------------------------ *)

let anchor_to_cbor (a : anchor) : Nmcbor.t =
  Wire.map_of [ ("slot", Nmcbor.Int a.slot); ("root", Nmcbor.Bytes a.root) ]

let env_to_cbor (e : env) : Nmcbor.t =
  Wire.map_of
    [
      ("mail_from", Nmcbor.Text e.mail_from);
      ("rcpt_to", Wire.text_list e.rcpt_to);
      ("client_ip", Nmcbor.Text e.client_ip);
      ("helo", Nmcbor.Text e.helo);
    ]

let dns_to_cbor (d : dns_entry) : Nmcbor.t =
  Wire.map_of
    [
      ("qname", Nmcbor.Text d.qname);
      ("rrtype", Nmcbor.Text d.rrtype);
      ("rrset", Wire.text_list d.rrset);
      ("ttl", Nmcbor.Int d.ttl);
      ("resolvers", Wire.text_list d.resolvers);
      ("dnssec", (match d.dnssec with None -> Nmcbor.Null | Some s -> Nmcbor.Bytes s));
      ("status", Nmcbor.Text (status_to_text d.status));
    ]

let spf_to_cbor (s : spf) : Nmcbor.t =
  Wire.map_of
    [ ("result", Nmcbor.Text s.result); ("asserted", Nmcbor.Bool s.asserted) ]

(** The canonical map of §9.2; every field is always present, the two optional
    ones as an explicit CBOR [null]. *)
let to_cbor (ev : t) : Nmcbor.t =
  Wire.map_of
    [
      ("v", Nmcbor.Int ev.v);
      ("obj_id", Nmcbor.Bytes ev.obj_id);
      ("raw_hash", Nmcbor.Bytes ev.raw_hash);
      ("env", env_to_cbor ev.env);
      ("s_recv", Nmcbor.Int ev.s_recv);
      ( "anchor",
        match ev.anchor with None -> Nmcbor.Null | Some a -> anchor_to_cbor a );
      ("dns", Nmcbor.Array (List.map dns_to_cbor ev.dns));
      ("spf", spf_to_cbor ev.spf);
      ("arc", Wire.text_list ev.arc);
    ]

let encode (ev : t) : string = Nmcbor.encode (to_cbor ev)

(** The §9.2 digest: [raw_hash = SHA-256(raw)].  Named [digest] so callers do not
    confuse it with the NMC3 *trailer* digest that {!leaf} takes. *)
let digest (ev : t) : string = ev.raw_hash

(** [raw_matches ev raw] is the §9.2 integrity relation between the record and
    the message bytes that were actually received. *)
let raw_matches (ev : t) (raw : string) : bool =
  Nmcore.Bytes_util.equal_ct (Nmcore.Sha256.digest raw) ev.raw_hash

(* ------------------------------------------------------------------ *)
(* §9.3 leaf                                                           *)
(* ------------------------------------------------------------------ *)

(** [leaf ev ~ctx ~digest ~s_created] =
    H("ingest-leaf", [obj_id, ctx, digest, s_created]).

    [digest] and [s_created] come from the sealed object's NMC3 trailer (§8.1),
    not from the evidence record: the leaf binds the ciphertext that was stored
    and the slot the container claims, and [obj_id]/[ctx] pin which object it
    is.  The evidence record is bound transitively, because the trailer digest
    covers its plaintext bytes.  The leaf is 32 bytes and is the input to the
    checkpoint tree. *)
let leaf (ev : t) ~(ctx : string) ~(digest : string) ~(s_created : int) : string =
  Nmcore.Domain.h "ingest-leaf"
    (Nmcbor.Array
       [
         Nmcbor.Bytes ev.obj_id;
         Nmcbor.Text ctx;
         Nmcbor.Bytes digest;
         Nmcbor.Int s_created;
       ])

(* ------------------------------------------------------------------ *)
(* Validation                                                          *)
(* ------------------------------------------------------------------ *)

let text_ok ~(min : int) ~(max : int) (s : string) : bool =
  let n = String.length s in
  n >= min && n <= max

let distinct (l : string list) : bool =
  List.length (List.sort_uniq String.compare l) = List.length l

let dns_entry_valid (d : dns_entry) : bool =
  let resolver_floor = if d.status = Fail then 0 else 2 in
  text_ok ~min:1 ~max:max_qname d.qname
  && String.equal d.rrtype rrtype
  && List.length d.rrset <= max_rrset
  && List.for_all (fun r -> String.length r <= max_rdata) d.rrset
  && d.ttl >= 0
  && d.ttl <= max_ttl
  && List.length d.resolvers >= resolver_floor
  && List.length d.resolvers <= max_resolvers
  && distinct d.resolvers
  && List.for_all (fun r -> text_ok ~min:1 ~max:max_resolver_id r) d.resolvers
  && (match d.dnssec with
     | None -> true
     | Some b ->
         String.length b <= max_dnssec
         && (match Nmcbor.decode b with Ok _ -> true | Error _ -> false))

(** The complete §9.2 well-formedness predicate.  Shared by {!create} and the
    strict decoder, so a record that arrives over the wire is held to exactly
    the bounds a locally built one is. *)
let validate (ev : t) : (unit, error) result =
  if ev.v <> version then Error Version
  else if String.length ev.obj_id <> obj_id_len then Error Obj_id_length
  else if String.length ev.raw_hash <> hash_len then Error Raw_hash_length
  else if not (text_ok ~min:0 ~max:max_text ev.env.mail_from) then Error Envelope
  else if not (text_ok ~min:1 ~max:max_text ev.env.client_ip) then Error Envelope
  else if not (text_ok ~min:0 ~max:max_text ev.env.helo) then Error Envelope
  else if
    List.length ev.env.rcpt_to < 1
    || List.length ev.env.rcpt_to > max_rcpt
    || not (List.for_all (fun r -> text_ok ~min:1 ~max:max_text r) ev.env.rcpt_to)
  then Error Envelope
  else if ev.s_recv < 0 then Error S_recv
  else if
    (match ev.anchor with
    | None -> true
    | Some a -> a.slot >= 0 && String.length a.root = anchor_root_len)
    = false
  then Error Anchor
  else if List.length ev.dns > max_dns then Error Dns_count
  else begin
    let rec check i = function
      | [] -> Ok ()
      | d :: tl ->
          if dns_entry_valid d then check (i + 1) tl else Error (Dns_entry i)
    in
    match check 0 ev.dns with
    | Error e -> Error e
    | Ok () ->
        if not (text_ok ~min:1 ~max:max_spf_result ev.spf.result) then Error Spf
        else if List.length ev.arc > max_arc then Error Arc
        else if
          not (List.for_all (fun s -> String.length s <= max_arc_header) ev.arc)
        then Error Arc
        else if String.length (encode ev) > max_encoded_bytes then Error Too_large
        else Ok ()
  end

(** §9.2 builder.  Computes [raw_hash] from the raw message bytes and applies
    {!validate}; the caller supplies everything the Worker observed. *)
let create ~(obj_id : string) ~(raw : string) ~(env : env) ~(s_recv : int)
    ~(anchor : anchor option) ~(dns : dns_entry list) ~(spf : spf)
    ~(arc : string list) () : (t, error) result =
  let ev =
    {
      v = version;
      obj_id;
      raw_hash = Nmcore.Sha256.digest raw;
      env;
      s_recv;
      anchor;
      dns;
      spf;
      arc;
    }
  in
  match validate ev with Ok () -> Ok ev | Error e -> Error e

(* ------------------------------------------------------------------ *)
(* Strict decoder                                                      *)
(* ------------------------------------------------------------------ *)

let malformed where = Error (Malformed where)

let env_of_cbor (v : Nmcbor.t) : (env, error) result =
  match v with
  | Nmcbor.Map kvs ->
      let* () =
        Wire.check_keys ~err:(fun k -> Malformed k)
          ~required:[ "mail_from"; "rcpt_to"; "client_ip"; "helo" ]
          ~optional:[] kvs
      in
      let* mail_from = Wire.get_text ~err:(fun k -> Malformed k) kvs "mail_from" in
      let* rcpt_to = Wire.get_text_list ~err:(fun k -> Malformed k) kvs "rcpt_to" in
      let* client_ip = Wire.get_text ~err:(fun k -> Malformed k) kvs "client_ip" in
      let* helo = Wire.get_text ~err:(fun k -> Malformed k) kvs "helo" in
      Ok { mail_from; rcpt_to; client_ip; helo }
  | _ -> malformed "env"

let spf_of_cbor (v : Nmcbor.t) : (spf, error) result =
  match v with
  | Nmcbor.Map kvs ->
      let* () =
        Wire.check_keys ~err:(fun k -> Malformed k)
          ~required:[ "result"; "asserted" ] ~optional:[] kvs
      in
      let* result = Wire.get_text ~err:(fun k -> Malformed k) kvs "result" in
      let* asserted = Wire.get_bool ~err:(fun k -> Malformed k) kvs "asserted" in
      Ok { result; asserted }
  | _ -> malformed "spf"

let anchor_of_cbor (v : Nmcbor.t) : (anchor, error) result =
  match v with
  | Nmcbor.Map kvs ->
      let* () =
        Wire.check_keys ~err:(fun k -> Malformed k)
          ~required:[ "slot"; "root" ] ~optional:[] kvs
      in
      let* slot = Wire.get_int ~err:(fun k -> Malformed k) kvs "slot" in
      let* root = Wire.get_bytes ~err:(fun k -> Malformed k) kvs "root" in
      Ok { slot; root }
  | _ -> malformed "anchor"

let dns_of_cbor (v : Nmcbor.t) : (dns_entry, error) result =
  match v with
  | Nmcbor.Map kvs ->
      let* () =
        Wire.check_keys ~err:(fun k -> Malformed k)
          ~required:
            [ "qname"; "rrtype"; "rrset"; "ttl"; "resolvers"; "dnssec"; "status" ]
          ~optional:[] kvs
      in
      let* qname = Wire.get_text ~err:(fun k -> Malformed k) kvs "qname" in
      let* rrtype = Wire.get_text ~err:(fun k -> Malformed k) kvs "rrtype" in
      let* rrset = Wire.get_text_list ~err:(fun k -> Malformed k) kvs "rrset" in
      let* ttl = Wire.get_int ~err:(fun k -> Malformed k) kvs "ttl" in
      let* resolvers =
        Wire.get_text_list ~err:(fun k -> Malformed k) kvs "resolvers"
      in
      let* dnssec = Wire.get_opt_bytes ~err:(fun k -> Malformed k) kvs "dnssec" in
      let* status_text =
        Wire.get_text ~err:(fun k -> Malformed k) kvs "status"
      in
      let* status =
        match status_of_text status_text with
        | Some s -> Ok s
        | None -> malformed "status"
      in
      Ok { qname; rrtype; rrset; ttl; resolvers; dnssec; status }
  | _ -> malformed "dns"

let of_cbor (v : Nmcbor.t) : (t, error) result =
  match v with
  | Nmcbor.Map kvs ->
      let* () =
        Wire.check_keys ~err:(fun k -> Malformed k)
          ~required:
            [ "v"; "obj_id"; "raw_hash"; "env"; "s_recv"; "anchor"; "dns"; "spf"; "arc" ]
          ~optional:[] kvs
      in
      let* v_int = Wire.get_int ~err:(fun k -> Malformed k) kvs "v" in
      if v_int <> version then Error Version
      else
        let* obj_id = Wire.get_bytes ~err:(fun k -> Malformed k) kvs "obj_id" in
        let* raw_hash = Wire.get_bytes ~err:(fun k -> Malformed k) kvs "raw_hash" in
        let* env_v = Wire.get_map ~err:(fun k -> Malformed k) kvs "env" in
        let* env = env_of_cbor (Nmcbor.Map env_v) in
        let* s_recv = Wire.get_int ~err:(fun k -> Malformed k) kvs "s_recv" in
        let* anchor =
          match Wire.find "anchor" kvs with
          | None | Some Nmcbor.Null -> Ok None
          | Some m ->
              let* a = anchor_of_cbor m in
              Ok (Some a)
        in
        let* dns_maps =
          Wire.get_map_list ~err:(fun k -> Malformed k) kvs "dns"
        in
        let rec dns_all acc = function
          | [] -> Ok (List.rev acc)
          | m :: tl ->
              let* d = dns_of_cbor (Nmcbor.Map m) in
              dns_all (d :: acc) tl
        in
        let* dns = dns_all [] dns_maps in
        let* spf_v = Wire.get_map ~err:(fun k -> Malformed k) kvs "spf" in
        let* spf = spf_of_cbor (Nmcbor.Map spf_v) in
        let* arc = Wire.get_text_list ~err:(fun k -> Malformed k) kvs "arc" in
        let ev = { v = v_int; obj_id; raw_hash; env; s_recv; anchor; dns; spf; arc } in
        (match validate ev with Ok () -> Ok ev | Error e -> Error e)
  | _ -> malformed "evidence"

(** §9.2 hard cap: an encoded record larger than 64 KiB is rejected before the
    CBOR parser allocates anything. *)
let decode (s : string) : (t, error) result =
  if String.length s > max_encoded_bytes then Error Too_large
  else
    match Nmcbor.decode s with
    | Ok v -> of_cbor v
    | Error e -> Error (Malformed (Nmcbor.error_to_string e))