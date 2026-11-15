(* Agent grants (spec §13.1).

   A grant is a long-lived, user-selected authorisation for one Agent.  It
   contains no key material; it says which device may sign the Agent's short
   certificates, what the Agent may read/do, how it is refreshed and how mail
   is delivered.  This module freezes the wire shape, the grant hash / signing
   input, the validity comparison and the permission containment rules.

   A grant's `issuer` is either a device certificate id (the 16-byte prefix of
   H("cert", device_cert), §6.1/§8.1) or the Root's IK public key (32 bytes,
   §5.1).  Root grants are exempt from the "must not outlive the issuer" rule;
   device grants are not.  Both kinds must have a `not_after` aligned down to
   the 2^6 Agent window (§2 alignDown, §13.1).

   {2 The Coq/OCaml boundary}

   The Coq model does not know grants at all: §6.3 R10 reduces a grant to the
   inputs `grant_ok` and `grant_not_after` plus a permission comparison.  This
   module supplies those inputs; `Cert.check` passes them into
   [NmCert.check].  The comparison itself reuses [Perm.subset], which delegates
   the modelled fields to [NmPerms.subset], so the grant path does not
   re-implement the R6 lattice either.

   `history` is a material-distribution switch (§13.3: a device enforces the
   filter and the history/rate bounds when it hands objects out); it is not a
   certificate permission and is therefore not part of the R10 certificate-vs-
   grant comparison.  This is documented in docs/CERTS.md §4. *)

type holder = {
  sig_pub : string;  (** 32-byte Ed25519 public key *)
  kem_pub : string;  (** 1186-byte mKEM public key *)
}

type read = {
  meta : bool;  (** equivalent to the cert's `read.inbound` *)
  body : bool;
  mailboxes : string list option;
  from_filter : string list option;
  since_s : int option;
  max_msgs : int option;
  history : bool;  (** may the Agent receive historical objects at all *)
}

(** §13.1's `send` enum.  `approve` means the device signs with its own DKIM
    key after the user confirms; `auto` additionally needs the rate and
    recipient-whitelist hook of {!policy}. *)
type send = Send_none | Send_approve | Send_auto

type rate = { refresh_per_hour : int; objects_per_hour : int }

type delivery = Pull | Push

type approve = Approve_auto | Approve_each

type refresh = {
  approve : approve;  (** "each" requires a user confirmation per refresh *)
  max_idle : int;  (** slots/seconds before the refresh is refused *)
}

type perms = {
  read : read;
  search : bool;
  draft : bool;
  send : send;
  rate : rate;
}

type t = {
  v : int;  (** 3 *)
  issuer : string;  (** 16-byte cert id or 32-byte ik_pub *)
  agent : holder;
  not_after : int;  (** aligned to 2^6 *)
  perms : perms;
  delivery : delivery;
  refresh : refresh;
}

(** The verifying side's view of the issuer.  [Cert.grant_issuer] builds it
    from a parent certificate; for Root the hash is [ik_pub] and [is_root] is
    true. *)
type issuer = {
  hash : string;
  is_root : bool;
  not_after : int;
  perms : Perm.t;
}

(** The device's documented auto-send gate: rate enforcement and the recipient
    whitelist live here (§13.1 "auto 受 rate 与收件人白名单约束").  Without an
    explicit policy that permits it, a `send = "auto"` grant is rejected. *)
type policy = { auto_send_permitted : bool }

let default_policy : policy = { auto_send_permitted = false }

type error =
  | Malformed of string
  | Version
  | Issuer_length
  | Issuer_mismatch
  | Not_after_alignment
  | Not_after_outlives_issuer
  | Holder_length
  | Push_requires_meta
  | Push_requires_body
  | Auto_send_requires_policy
  | Rate_zero
  | Perms_escalation

let error_to_string = function
  | Malformed k -> "grant: malformed or missing field " ^ k
  | Version -> "grant: version is not 3"
  | Issuer_length -> "grant: issuer is neither a 16-byte cert id nor a 32-byte ik_pub"
  | Issuer_mismatch -> "grant: issuer does not match the supplied issuer"
  | Not_after_alignment -> "grant: not_after is not aligned to 2^6"
  | Not_after_outlives_issuer -> "grant: not_after is after the issuer's not_after"
  | Holder_length -> "grant: agent public key has the wrong length"
  | Push_requires_meta -> "grant: push delivery requires read.meta"
  | Push_requires_body -> "grant: push delivery requires read.body"
  | Auto_send_requires_policy ->
      "grant: send=auto requires the rate/whitelist policy hook"
  | Rate_zero -> "grant: rate fields must be non-zero"
  | Perms_escalation -> "grant: permissions exceed the issuer's certificate"

let version = 3
let agent_window = 64 (* 2^6, the §13.1 alignment / §6.3 R10 window *)
let sig_pub_len = 32
let kem_pub_len = 1186

(* ------------------------------------------------------------------ *)
(* Views                                                               *)
(* ------------------------------------------------------------------ *)

let send_to_text = function
  | Send_none -> "none"
  | Send_approve -> "approve"
  | Send_auto -> "auto"

let send_of_text = function
  | "none" -> Some Send_none
  | "approve" -> Some Send_approve
  | "auto" -> Some Send_auto
  | _ -> None

let delivery_to_text = function Pull -> "pull" | Push -> "push"
let delivery_of_text = function "pull" -> Some Pull | "push" -> Some Push | _ -> None

let approve_to_text = function Approve_auto -> "auto" | Approve_each -> "each"

let approve_of_text = function
  | "auto" -> Some Approve_auto
  | "each" -> Some Approve_each
  | _ -> None

(** The permission view used for both containment directions.  The `send`
    enum maps to the certificate's boolean exactly as §13.1 requires:
    `none -> false`, `approve` / `auto` -> true (the device is authorised to
    send on the Agent's behalf).  `history` and `rate` have no certificate
    counterpart and are not part of this view. *)
let to_perm (p : perms) : Perm.t =
  {
    Perm.read_inbound = p.read.meta;
    read_body = p.read.body;
    mailboxes = p.read.mailboxes;
    from_filter = p.read.from_filter;
    since_s = p.read.since_s;
    max_msgs = p.read.max_msgs;
    hist_from_e = None;
    vault = false;
    search = p.search;
    send = (p.send <> Send_none);
    state_write = false;
    draft = p.draft;
    ingest = false;
    dns = false;
    admin = false;
    delegate = 0;
  }

(** [perms_subset_of_cert g issuer] is the §13.1 requirement that a device can
    only delegate authority it holds: the grant's permissions are a subset of
    the issuer certificate's.  Uses [Perm.subset], so booleans, `delegate`,
    `hist_from_e`/`since_s` are decided by the extracted Coq lattice and the
    three opaque fields by the documented OCaml rules. *)
let perms_subset_of_cert (g : t) (issuer : issuer) : bool =
  Perm.subset (to_perm g.perms) issuer.perms

(* ------------------------------------------------------------------ *)
(* Hashing / signing (spec §3.2, §6.1, §13.1)                          *)
(* ------------------------------------------------------------------ *)

(* ------------------------------------------------------------------ *)
(* Frozen encoding (docs/CERTS.md §3)                                  *)
(* ------------------------------------------------------------------ *)

let bl v = Nmcbor.Bool v
let in_ v = Nmcbor.Int v

let text_list l = Nmcbor.Array (List.map (fun s -> Nmcbor.Text s) l)

let read_to_cbor (r : read) : Nmcbor.t =
  let fields =
    [ ("meta", bl r.meta); ("body", bl r.body) ]
    @ (match r.mailboxes with None -> [] | Some l -> [ ("mailboxes", text_list l) ])
    @ (match r.from_filter with
      | None -> []
      | Some l -> [ ("from_filter", text_list l) ])
    @ (match r.since_s with None -> [] | Some v -> [ ("since_s", in_ v) ])
    @ (match r.max_msgs with None -> [] | Some v -> [ ("max_msgs", in_ v) ])
    @ [ ("history", bl r.history) ]
  in
  Nmcbor.Map (List.map (fun (k, v) -> (Nmcbor.Text k, v)) fields)

let holder_to_cbor (h : holder) : Nmcbor.t =
  Nmcbor.Map
    [
      (Nmcbor.Text "sig_pub", Nmcbor.Bytes h.sig_pub);
      (Nmcbor.Text "kem_pub", Nmcbor.Bytes h.kem_pub);
    ]

let rate_to_cbor (r : rate) : Nmcbor.t =
  Nmcbor.Map
    [
      (Nmcbor.Text "refresh_per_hour", in_ r.refresh_per_hour);
      (Nmcbor.Text "objects_per_hour", in_ r.objects_per_hour);
    ]

let perms_to_cbor (p : perms) : Nmcbor.t =
  Nmcbor.Map
    [
      (Nmcbor.Text "read", read_to_cbor p.read);
      (Nmcbor.Text "search", bl p.search);
      (Nmcbor.Text "draft", bl p.draft);
      (Nmcbor.Text "send", Nmcbor.Text (send_to_text p.send));
      (Nmcbor.Text "rate", rate_to_cbor p.rate);
    ]

let refresh_to_cbor (r : refresh) : Nmcbor.t =
  Nmcbor.Map
    [
      (Nmcbor.Text "approve", Nmcbor.Text (approve_to_text r.approve));
      (Nmcbor.Text "max_idle", in_ r.max_idle);
    ]

(** The canonical CBOR map of §13.1, frozen in docs/CERTS.md §3. *)
let to_cbor (g : t) : Nmcbor.t =
  Nmcbor.Map
    [
      (Nmcbor.Text "v", in_ g.v);
      (Nmcbor.Text "issuer", Nmcbor.Bytes g.issuer);
      (Nmcbor.Text "agent", holder_to_cbor g.agent);
      (Nmcbor.Text "not_after", in_ g.not_after);
      (Nmcbor.Text "perms", perms_to_cbor g.perms);
      (Nmcbor.Text "delivery", Nmcbor.Text (delivery_to_text g.delivery));
      (Nmcbor.Text "refresh", refresh_to_cbor g.refresh);
    ]

let encode (g : t) : string = Nmcbor.encode (to_cbor g)

(** H("grant", grant) -- 32 bytes. *)
let hash (g : t) : string =
  Nmcore.Domain.h "grant" (Nmcbor.Bytes (encode g))

(** The §3.2 signing input CBOR(["nm/v3/sig/grant", grant]). *)
let sig_input (g : t) : string =
  Nmcore.Domain.sig_input "grant" (Nmcbor.Bytes (encode g))

(* ------------------------------------------------------------------ *)
(* Strict decoder                                                      *)
(* ------------------------------------------------------------------ *)

let malformed k = Error (Malformed k)

let check_keys ~where ~required ~optional kvs =
  let seen = Hashtbl.create 16 in
  let ok = ref true in
  List.iter
    (fun (k, _) ->
      match k with
      | Nmcbor.Text s ->
          if not (List.mem s required || List.mem s optional) then ok := false
          else if Hashtbl.mem seen s then ok := false
          else Hashtbl.add seen s ()
      | _ -> ok := false)
    kvs;
  if not !ok then malformed where
  else if not (List.for_all (fun r -> Hashtbl.mem seen r) required) then
    malformed where
  else Ok ()

let find k kvs = List.assoc_opt (Nmcbor.Text k) kvs

let get_bool where kvs k =
  match find k kvs with Some (Nmcbor.Bool v) -> Ok v | _ -> malformed where

let get_int where kvs k =
  match find k kvs with Some (Nmcbor.Int v) -> Ok v | _ -> malformed where

let get_bytes where kvs k =
  match find k kvs with Some (Nmcbor.Bytes v) -> Ok v | _ -> malformed where

let get_text where kvs k =
  match find k kvs with Some (Nmcbor.Text v) -> Ok v | _ -> malformed where

let get_map where kvs k =
  match find k kvs with Some (Nmcbor.Map v) -> Ok v | _ -> malformed where

let get_opt_int where kvs k =
  match find k kvs with
  | None -> Ok None
  | Some (Nmcbor.Int v) -> Ok (Some v)
  | _ -> malformed where

let get_opt_text_list where kvs k =
  match find k kvs with
  | None -> Ok None
  | Some (Nmcbor.Array l) ->
      let rec go acc = function
        | [] -> Ok (Some (List.rev acc))
        | Nmcbor.Text s :: tl -> go (s :: acc) tl
        | _ -> malformed where
      in
      go [] l
  | _ -> malformed where

let ( let* ) (r : ('a, error) result) (f : 'a -> ('b, error) result) :
    ('b, error) result =
  match r with Ok v -> f v | Error e -> Error e

let of_cbor (v : Nmcbor.t) : (t, error) result =
  match v with
  | Nmcbor.Map kvs ->
      let* () =
        check_keys ~where:"grant"
          ~required:
            [ "v"; "issuer"; "agent"; "not_after"; "perms"; "delivery"; "refresh" ]
          ~optional:[] kvs
      in
      let* v = get_int "grant" kvs "v" in
      if v <> 3 then Error Version
      else
        let* issuer = get_bytes "grant" kvs "issuer" in
        let* akvs = get_map "grant" kvs "agent" in
        let* () =
          check_keys ~where:"agent" ~required:[ "sig_pub"; "kem_pub" ]
            ~optional:[] akvs
        in
        let* sig_pub = get_bytes "agent" akvs "sig_pub" in
        let* kem_pub = get_bytes "agent" akvs "kem_pub" in
        let* not_after = get_int "grant" kvs "not_after" in
        let* pkvs = get_map "grant" kvs "perms" in
        let* delivery_text = get_text "grant" kvs "delivery" in
        let* rkvs = get_map "grant" kvs "refresh" in
        let* () =
          check_keys ~where:"perms"
            ~required:[ "read"; "search"; "draft"; "send"; "rate" ]
            ~optional:[] pkvs
        in
        let* () =
          check_keys ~where:"refresh" ~required:[ "approve"; "max_idle" ]
            ~optional:[] rkvs
        in
        let* rd = get_map "perms" pkvs "read" in
        let* search = get_bool "perms" pkvs "search" in
        let* draft = get_bool "perms" pkvs "draft" in
        let* send_text = get_text "perms" pkvs "send" in
        let* ratekvs = get_map "perms" pkvs "rate" in
        let* approve_text = get_text "refresh" rkvs "approve" in
        let* max_idle = get_int "refresh" rkvs "max_idle" in
        let* () =
          check_keys ~where:"read" ~required:[ "meta"; "body"; "history" ]
            ~optional:[ "mailboxes"; "from_filter"; "since_s"; "max_msgs" ]
            rd
        in
        let* () =
          check_keys ~where:"rate"
            ~required:[ "refresh_per_hour"; "objects_per_hour" ]
            ~optional:[] ratekvs
        in
        let* meta = get_bool "read" rd "meta" in
        let* body = get_bool "read" rd "body" in
        let* mailboxes = get_opt_text_list "read" rd "mailboxes" in
        let* from_filter = get_opt_text_list "read" rd "from_filter" in
        let* since_s = get_opt_int "read" rd "since_s" in
        let* max_msgs = get_opt_int "read" rd "max_msgs" in
        let* history = get_bool "read" rd "history" in
        let* refresh_per_hour = get_int "rate" ratekvs "refresh_per_hour" in
        let* objects_per_hour = get_int "rate" ratekvs "objects_per_hour" in
        let* send =
          match send_of_text send_text with
          | Some s -> Ok s
          | None -> malformed "send"
        in
        let* delivery =
          match delivery_of_text delivery_text with
          | Some d -> Ok d
          | None -> malformed "delivery"
        in
        let* approve =
          match approve_of_text approve_text with
          | Some a -> Ok a
          | None -> malformed "approve"
        in
        Ok
          {
            v;
            issuer;
            agent = { sig_pub; kem_pub };
            not_after;
            perms =
              {
                read =
                  {
                    meta;
                    body;
                    mailboxes;
                    from_filter;
                    since_s;
                    max_msgs;
                    history;
                  };
                search;
                draft;
                send;
                rate = { refresh_per_hour; objects_per_hour };
              };
            delivery;
            refresh = { approve; max_idle };
          }
  | _ -> malformed "grant"

let decode (s : string) : (t, error) result =
  match Nmcbor.decode s with
  | Ok v -> of_cbor v
  | Error e -> Error (Malformed (Nmcbor.error_to_string e))

(* ------------------------------------------------------------------ *)
(* Validation                                                          *)
(* ------------------------------------------------------------------ *)

let aligned n = n > 0 && n land (agent_window - 1) = 0

(** §13.1 grant validation.  [now_s] is accepted so callers cannot forget to
    order the expiry check with the other checks; it is not used for expiry
    (that is {!valid}, which is one comparison, §2).  The policy hook is the
    caller's rate/whitelist gate for `send = auto`. *)
let validate ?(policy = default_policy) ~(issuer : issuer) ~(now_s : int) (g : t)
    : (unit, error) result =
  ignore now_s;
  if g.v <> 3 then Error Version
  else if String.length g.issuer <> 16 && String.length g.issuer <> 32 then
    Error Issuer_length
  else if not (String.equal g.issuer issuer.hash) then Error Issuer_mismatch
  else if not (aligned g.not_after) then Error Not_after_alignment
  else if (not issuer.is_root) && g.not_after > issuer.not_after then
    Error Not_after_outlives_issuer
  else if String.length g.agent.sig_pub <> sig_pub_len then Error Holder_length
  else if String.length g.agent.kem_pub <> kem_pub_len then Error Holder_length
  else if g.perms.rate.refresh_per_hour <= 0 then Error Rate_zero
  else if g.perms.rate.objects_per_hour <= 0 then Error Rate_zero
  else if g.delivery = Push && not g.perms.read.meta then Error Push_requires_meta
  else if g.delivery = Push && not g.perms.read.body then Error Push_requires_body
  else if g.perms.send = Send_auto && not policy.auto_send_permitted then
    Error Auto_send_requires_policy
  else if not (perms_subset_of_cert g issuer) then Error Perms_escalation
  else Ok ()

(** §13.1 validity: one comparison, exactly §2's expiry rule.  Revocation is
    the caller's state (§6.5): a revoked grant is filtered before this call. *)
let valid (g : t) (s : int) : bool = s < g.not_after
