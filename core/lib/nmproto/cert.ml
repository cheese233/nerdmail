(* Sub-certificates (spec §6.1, §6.3, §6.4).

   The OCaml record is the §6.1 shape; the wire layout is frozen in
   docs/CERTS.md §1.  `Cert.check` is a thin input builder around the
   *extracted* rule predicate `Nmverified.NmCert.check`: every rule Coq models
   (R3, R4, R5, R6, R7, R9, R10's agent span/lifetime/grant-deadline/agent-perms,
   R11) is decided by Coq, not re-implemented here.  The OCaml layer supplies
   exactly the facts the Coq model abstracts, and documents each one:

   - R1 (parent hash equality) is a string comparison against
     `cert_id parent` (the 16-byte prefix of H("cert", parent_cert), the id used
     by §8.1 origins and §6.1's `parent` field) or, for a Root parent, the
     32-byte `ik_pub`;
   - R2 (signature) is the caller's Ed25519 verifier over `sig_input`;
   - R8 (LC anchor freshness) is the caller's `anchor_fresh slot root`
     predicate: the light-client proof that `anchor.root` is the canonical root
     at `anchor.slot` and the first-seen bound live outside this module (§15.2);
   - grant validity (§13.1) is `Grant.validate` plus the R10 identity checks
     (holder, permissions, deadline, issuer).  Coq only receives the resulting
     `grant_ok` / `grant_not_after` booleans/integers.

   R9's "device parent is Root" is a Coq rule; this module additionally rejects
   an agent/ingest certificate anchored at Root because §6.1's table has no such
   issuer.  The `pk_root` presence for device/agent certificates is also
   OCaml-only: the Coq model only states `ingest => pk_root = null` (R11). *)

type role = Device | Agent | Ingest

type holder = {
  sig_pub : string;  (** 32-byte Ed25519 public key *)
  kem_pub : string;  (** 1186-byte mKEM public key *)
}

type anchor = {
  slot : int;  (** beacon slot h whose root is embedded *)
  root : string;  (** 32-byte beacon block root *)
}

type t = {
  v : int;  (** always 3 *)
  role : role;
  parent : string;  (** 32-byte ik_pub for a device, 16-byte cert id otherwise *)
  grant : string option;  (** 32-byte grant hash; agent certificates only *)
  holder : holder;
  k : int;  (** window exponent: 11 device/ingest, 6 agent *)
  w_first : int;
  w_last : int;
  anchor : anchor;
  perms : Perm.t;
  pk_root : string option;  (** 32-byte RFC 6962 root; null for ingest *)
}

let version = 3
let sig_pub_len = 32
let kem_pub_len = 1186
let anchor_root_len = 32
let cert_id_len = 16
let grant_hash_len = 32
let pk_root_len = 32
let ik_pub_len = 32
let agent_windows = NmTime.coq_AGENT_SPAN
let k_device = NmTime.coq_K_DEV
let k_agent = NmTime.coq_K_AGENT
let k_ingest = NmTime.coq_K_DEV

type error =
  | Malformed of string
  | Bad_version
  | Bad_role
  | Parent_length
  | Parent_missing
  | Parent_is_root_role
  | Parent_hash
  | Signature
  | Holder_length
  | Grant_length
  | Grant_missing
  | Grant_required
  | Grant_unexpected
  | Grant_hash
  | Grant_expired
  | Grant_agent
  | Grant_perms
  | Grant_issuer
  | Grant_invalid of Grant.error
  | Grant_deadline
  | K_role
  | Windows
  | Agent_span
  | Pk_root
  | Anchor_length
  | Delegate_range
  | Delegate
  | K_above_parent
  | Containment
  | Perms_subset
  | Anchor
  | Anchor_fresh
  | Device_requires_root
  | Device_lifetime
  | Issuer_role
  | Agent_perms
  | Ingest_rules
  | Rule

let error_to_string = function
  | Malformed k -> "cert: malformed or missing field " ^ k
  | Bad_version -> "cert: version is not 3"
  | Bad_role -> "cert: unknown role"
  | Parent_length -> "cert: parent has the wrong length for its role"
  | Parent_missing -> "cert: no parent supplied"
  | Parent_is_root_role -> "cert: only a device certificate may be anchored at Root"
  | Parent_hash -> "cert: R1 parent hash does not match the supplied parent"
  | Signature -> "cert: R2 signature does not verify"
  | Holder_length -> "cert: holder public key has the wrong length"
  | Grant_length -> "cert: grant hash has the wrong length"
  | Grant_missing -> "cert: the grant named by the certificate was not supplied"
  | Grant_required -> "cert: an agent certificate requires a grant"
  | Grant_unexpected -> "cert: only an agent certificate may carry a grant"
  | Grant_hash -> "cert: grant hash does not match the supplied grant"
  | Grant_expired -> "cert: the grant has expired"
  | Grant_agent -> "cert: holder is not the grant's agent"
  | Grant_perms -> "cert: R10 permissions are not within the grant"
  | Grant_issuer -> "cert: the grant issuer is neither the parent nor Root"
  | Grant_invalid e -> "cert: invalid grant: " ^ Grant.error_to_string e
  | Grant_deadline -> "cert: R10 certificate deadline exceeds the grant's"
  | K_role -> "cert: window exponent is wrong for the role"
  | Windows -> "cert: w_first > w_last"
  | Agent_span -> "cert: agent certificate spans more than 2 windows"
  | Pk_root -> "cert: pk_root presence/length is wrong for the role"
  | Anchor_length -> "cert: anchor root is not 32 bytes"
  | Delegate_range -> "cert: delegate is not a u8"
  | Delegate -> "cert: R3 delegation rule"
  | K_above_parent -> "cert: R4 child window exponent exceeds the parent's"
  | Containment -> "cert: R5 child lifetime is not inside the parent's"
  | Perms_subset -> "cert: R6 permissions are not a subset of the parent's"
  | Anchor -> "cert: R7 anchor slot regression or start before the anchor window"
  | Anchor_fresh -> "cert: R8 anchor freshness (light-client) check failed"
  | Device_requires_root -> "cert: R9 a device certificate must be issued by Root"
  | Device_lifetime -> "cert: R9 device lifetime exceeds MAX_DEV"
  | Issuer_role -> "cert: the parent role may not issue this certificate"
  | Agent_perms -> "cert: R10 agent holds forbidden permissions"
  | Ingest_rules -> "cert: R11 ingest invariants"
  | Rule -> "cert: the extracted certificate rule rejected this certificate"

(* ------------------------------------------------------------------ *)
(* Time                                                                *)
(* ------------------------------------------------------------------ *)

let start (c : t) : int = NmTime.start_of c.k c.w_first
let not_after (c : t) : int = NmTime.not_after_of c.k c.w_last
let lifetime (c : t) : int = let n = not_after c - start c in if n < 0 then 0 else n

(** The virtual Root of §6.1, modelled as k = 32 by the Coq model (there is no
    infinity in the extracted arithmetic).  It is not a wire certificate: it
    has no holder KEM key and never gets hashed/signed.  Its secret is passed
    to [Cert_chain] by the caller, not derived. *)
let is_root (c : t) : bool = c.k = NmCert.coq_ROOT_K

let root_perms : Perm.t =
  {
    Perm.read_inbound = true;
    read_body = true;
    mailboxes = None;
    from_filter = None;
    since_s = None;
    max_msgs = None;
    hist_from_e = None;
    vault = true;
    search = true;
    send = true;
    state_write = true;
    draft = true;
    ingest = true;
    dns = true;
    admin = true;
    delegate = 255;
  }

let root_cert ~(ik_pub : string) : t =
  {
    v = 3;
    role = Device;
    parent = ik_pub;
    grant = None;
    holder = { sig_pub = ik_pub; kem_pub = "" };
    k = NmCert.coq_ROOT_K;
    w_first = 0;
    w_last = 0;
    anchor = { slot = 0; root = String.make anchor_root_len '\000' };
    perms = root_perms;
    pk_root = None;
  }

(* ------------------------------------------------------------------ *)
(* Frozen encoding (docs/CERTS.md §1)                                  *)
(* ------------------------------------------------------------------ *)

let role_to_text = function Device -> "device" | Agent -> "agent" | Ingest -> "ingest"

let role_of_text = function
  | "device" -> Some Device
  | "agent" -> Some Agent
  | "ingest" -> Some Ingest
  | _ -> None

let holder_to_cbor (h : holder) : Nmcbor.t =
  Nmcbor.Map
    [
      (Nmcbor.Text "sig_pub", Nmcbor.Bytes h.sig_pub);
      (Nmcbor.Text "kem_pub", Nmcbor.Bytes h.kem_pub);
    ]

let anchor_to_cbor (a : anchor) : Nmcbor.t =
  Nmcbor.Map
    [
      (Nmcbor.Text "slot", Nmcbor.Int a.slot);
      (Nmcbor.Text "root", Nmcbor.Bytes a.root);
    ]

let to_cbor ?(with_pk_root = true) (c : t) : Nmcbor.t =
  let fields =
    [
      ("v", Nmcbor.Int c.v);
      ("role", Nmcbor.Text (role_to_text c.role));
      ("parent", Nmcbor.Bytes c.parent);
    ]
    @ (match c.grant with None -> [] | Some g -> [ ("grant", Nmcbor.Bytes g) ])
    @ [
        ("holder", holder_to_cbor c.holder);
        ("k", Nmcbor.Int c.k);
        ("w_first", Nmcbor.Int c.w_first);
        ("w_last", Nmcbor.Int c.w_last);
        ("anchor", anchor_to_cbor c.anchor);
        ("perms", Perm.to_cbor c.perms);
      ]
    @ (match c.pk_root with
      | Some r when with_pk_root -> [ ("pk_root", Nmcbor.Bytes r) ]
      | _ -> [])
  in
  Nmcbor.Map (List.map (fun (k, v) -> (Nmcbor.Text k, v)) fields)

let encode (c : t) : string = Nmcbor.encode (to_cbor c)

(** [encode_sans_root] is the §6.2 seed input: the certificate CBOR map with
    the `pk_root` field removed (no null placeholder). *)
let encode_sans_root (c : t) : string = Nmcbor.encode (to_cbor ~with_pk_root:false c)

(** H("cert", cert_cbor), 32 bytes. *)
let hash (c : t) : string = Nmcore.Domain.h "cert" (Nmcbor.Bytes (encode c))

(** The 16-byte certificate id used by §6.1 `parent`, §8.1 origin signers and
    §13.1 grant issuers: the prefix of {!hash}. *)
let cert_id (c : t) : string = String.sub (hash c) 0 cert_id_len

(** H("cert-sans-root", cert \ {pk_root}). *)
let hash_sans_root (c : t) : string =
  Nmcore.Domain.h "cert-sans-root" (Nmcbor.Bytes (encode_sans_root c))

(** CBOR(["nm/v3/sig/cert", cert_cbor]), the Ed25519 signing input. *)
let sig_input (c : t) : string =
  Nmcore.Domain.sig_input "cert" (Nmcbor.Bytes (encode c))

(* ------------------------------------------------------------------ *)
(* Constructors                                                        *)
(* ------------------------------------------------------------------ *)

let windows_ok w_first w_last =
  w_first >= 0 && w_last >= 0 && w_first <= w_last

let make_device ~(ik_pub : string) ~(holder : holder) ~(w_first : int)
    ~(w_last : int) ~(anchor : anchor) ~(perms : Perm.t) : (t, error) result =
  if String.length ik_pub <> ik_pub_len then Error Parent_length
  else if String.length holder.sig_pub <> sig_pub_len then Error Holder_length
  else if String.length holder.kem_pub <> kem_pub_len then Error Holder_length
  else if String.length anchor.root <> anchor_root_len then Error Anchor_length
  else if not (windows_ok w_first w_last) then Error Windows
  else
    Ok
      {
        v = 3;
        role = Device;
        parent = ik_pub;
        grant = None;
        holder;
        k = k_device;
        w_first;
        w_last;
        anchor;
        perms;
        pk_root = None;
      }

let make_agent ~(parent : string) ~(grant : string) ~(holder : holder)
    ~(w_first : int) ~(w_last : int) ~(anchor : anchor) ~(perms : Perm.t) :
    (t, error) result =
  if String.length parent <> cert_id_len then Error Parent_length
  else if String.length grant <> grant_hash_len then Error Grant_length
  else if String.length holder.sig_pub <> sig_pub_len then Error Holder_length
  else if String.length holder.kem_pub <> kem_pub_len then Error Holder_length
  else if String.length anchor.root <> anchor_root_len then Error Anchor_length
  else if not (windows_ok w_first w_last) then Error Windows
  else if w_last - w_first + 1 > agent_windows then Error Agent_span
  else
    Ok
      {
        v = 3;
        role = Agent;
        parent;
        grant = Some grant;
        holder;
        k = k_agent;
        w_first;
        w_last;
        anchor;
        perms;
        pk_root = None;
      }

let make_ingest ~(parent : string) ~(holder : holder) ~(w_first : int)
    ~(w_last : int) ~(anchor : anchor) ~(perms : Perm.t) : (t, error) result =
  if String.length parent <> cert_id_len then Error Parent_length
  else if String.length holder.sig_pub <> sig_pub_len then Error Holder_length
  else if String.length holder.kem_pub <> kem_pub_len then Error Holder_length
  else if String.length anchor.root <> anchor_root_len then Error Anchor_length
  else if not (windows_ok w_first w_last) then Error Windows
  else
    Ok
      {
        v = 3;
        role = Ingest;
        parent;
        grant = None;
        holder;
        k = k_ingest;
        w_first;
        w_last;
        anchor;
        perms;
        pk_root = None;
      }

(** Attach the RFC 6962 root after [Cert_chain] has derived the windows. *)
let with_pk_root (c : t) (root : string) : (t, error) result =
  if c.role = Ingest then Error Pk_root
  else if String.length root <> pk_root_len then Error Pk_root
  else Ok { c with pk_root = Some root }

(* ------------------------------------------------------------------ *)
(* Decoder                                                             *)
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

let get_int where kvs k =
  match find k kvs with Some (Nmcbor.Int v) -> Ok v | _ -> malformed where

let get_bytes where kvs k =
  match find k kvs with Some (Nmcbor.Bytes v) -> Ok v | _ -> malformed where

let get_text where kvs k =
  match find k kvs with Some (Nmcbor.Text v) -> Ok v | _ -> malformed where

let get_map where kvs k =
  match find k kvs with Some (Nmcbor.Map v) -> Ok v | _ -> malformed where

let check_holder where h =
  match (String.length h.sig_pub, String.length h.kem_pub) with
  | 32, 1186 -> Ok ()
  | _ -> malformed where

let ( let* ) (r : ('a, error) result) (f : 'a -> ('b, error) result) :
    ('b, error) result =
  match r with Ok v -> f v | Error e -> Error e

let of_cbor (v : Nmcbor.t) : (t, error) result =
  match v with
  | Nmcbor.Map kvs ->
      let* () =
        check_keys ~where:"cert"
          ~required:
            [ "v"; "role"; "parent"; "holder"; "k"; "w_first"; "w_last";
              "anchor"; "perms" ]
          ~optional:[ "grant"; "pk_root" ] kvs
      in
      let* v = get_int "cert" kvs "v" in
      if v <> 3 then Error Bad_version
      else
        let* role_text = get_text "cert" kvs "role" in
        let* role =
          match role_of_text role_text with Some r -> Ok r | None -> malformed "role"
        in
        let* parent = get_bytes "cert" kvs "parent" in
        let* hkvs = get_map "cert" kvs "holder" in
        let* () =
          check_keys ~where:"holder" ~required:[ "sig_pub"; "kem_pub" ]
            ~optional:[] hkvs
        in
        let* sig_pub = get_bytes "holder" hkvs "sig_pub" in
        let* kem_pub = get_bytes "holder" hkvs "kem_pub" in
        let* akvs = get_map "cert" kvs "anchor" in
        let* () =
          check_keys ~where:"anchor" ~required:[ "slot"; "root" ] ~optional:[] akvs
        in
        let* slot = get_int "anchor" akvs "slot" in
        let* root = get_bytes "anchor" akvs "root" in
        let* k = get_int "cert" kvs "k" in
        let* w_first = get_int "cert" kvs "w_first" in
        let* w_last = get_int "cert" kvs "w_last" in
        let* perms =
          match find "perms" kvs with
          | Some v -> (
              match Perm.of_cbor v with
              | Ok p -> Ok p
              | Error e -> Error (Malformed (Perm.error_to_string e)))
          | None -> malformed "perms"
        in
        let* grant =
          match find "grant" kvs with
          | None -> Ok None
          | Some (Nmcbor.Bytes g) -> Ok (Some g)
          | _ -> malformed "grant"
        in
        let* pk_root =
          match find "pk_root" kvs with
          | None -> Ok None
          | Some (Nmcbor.Bytes r) -> Ok (Some r)
          | _ -> malformed "pk_root"
        in
        (* §6.1 role field constraints, checked at the schema level. *)
        let* () =
          match (role, grant, pk_root) with
          | Agent, None, _ -> malformed "grant"
          | (Device | Ingest), Some _, _ -> malformed "grant"
          | Ingest, _, Some _ -> malformed "pk_root"
          | _ -> Ok ()
        in
        let holder = { sig_pub; kem_pub } in
        let* () = check_holder "holder" holder in
        if String.length root <> anchor_root_len then malformed "anchor"
        else if slot < 0 then malformed "anchor"
        else
          Ok
            {
              v;
              role;
              parent;
              grant;
              holder;
              k;
              w_first;
              w_last;
              anchor = { slot; root };
              perms;
              pk_root;
            }
  | _ -> malformed "cert"

let decode (s : string) : (t, error) result =
  match Nmcbor.decode s with
  | Ok v -> of_cbor v
  | Error e -> Error (Malformed (Nmcbor.error_to_string e))

(* ------------------------------------------------------------------ *)
(* The Coq input builder and the rule layer                            *)
(* ------------------------------------------------------------------ *)

let role_to_coq = function
  | Device -> NmCert.Device
  | Agent -> NmCert.Agent
  | Ingest -> NmCert.Ingest

let to_coq ?(is_root = false) ?(parent_ok = true) ?(sig_ok = true)
    ?(grant_ok = true) ?(grant_not_after = None) (c : t) : NmCert.coq_Cert =
  {
    NmCert.role = role_to_coq c.role;
    is_root;
    parent_hash = c.parent;
    parent_ok;
    sig_ok;
    grant_hash = c.grant;
    grant_ok;
    grant_not_after;
    holder_sig = c.holder.sig_pub;
    holder_kem = c.holder.kem_pub;
    k = c.k;
    w_first = c.w_first;
    w_last = c.w_last;
    anchor_slot = c.anchor.slot;
    perms = Perm.to_coq c.perms;
    pk_root = c.pk_root;
  }

let structural_checks (c : t) : (unit, error) result =
  if c.v <> 3 then Error Bad_version
  else if String.length c.holder.sig_pub <> sig_pub_len then Error Holder_length
  else if String.length c.holder.kem_pub <> kem_pub_len then Error Holder_length
  else if String.length c.anchor.root <> anchor_root_len then Error Anchor_length
  else if c.anchor.slot < 0 then Error Anchor
  else if not (windows_ok c.w_first c.w_last) then Error Windows
  else if c.perms.delegate < 0 || c.perms.delegate > 255 then Error Delegate_range
  else
    match c.role with
    | Device ->
        if c.k <> k_device then Error K_role
        else if String.length c.parent <> ik_pub_len then Error Parent_length
        else if c.grant <> None then Error Grant_unexpected
        else
          (match c.pk_root with
          | Some r when String.length r = pk_root_len -> Ok ()
          | _ -> Error Pk_root)
    | Agent ->
        if c.k <> k_agent then Error K_role
        else if String.length c.parent <> cert_id_len then Error Parent_length
        else (
          match c.grant with
          | Some g when String.length g = grant_hash_len ->
              if c.w_last - c.w_first + 1 > agent_windows then Error Agent_span
              else (
                match c.pk_root with
                | Some r when String.length r = pk_root_len -> Ok ()
                | _ -> Error Pk_root)
          | Some _ -> Error Grant_length
          | None -> Error Grant_required)
    | Ingest ->
        if c.k <> k_ingest then Error K_role
        else if String.length c.parent <> cert_id_len then Error Parent_length
        else if c.grant <> None then Error Grant_unexpected
        else if c.pk_root <> None then Error Pk_root
        else Ok ()

(** [grant_issuer c] is the summary [Grant.validate] expects for a grant
    signed by [c]: the Root for {!root_cert}, otherwise the device's cert id,
    deadline and permissions. *)
let grant_issuer (c : t) : Grant.issuer =
  {
    Grant.hash = (if is_root c then c.parent else cert_id c);
    is_root = is_root c;
    not_after = not_after c;
    perms = c.perms;
  }

(** The R10 grant checks.  Returns the Coq inputs [grant_ok] and
    [grant_not_after], or the first precise failure. *)
let check_agent_grant ~(now_s : int) ~(parent : t option) ~(parent_is_root : bool)
    ~(root_pub : string) ~(grant : Grant.t option) ~(policy : Grant.policy)
    (c : t) : (bool * int option, error) result =
  match (c.grant, grant) with
  | None, _ -> Error Grant_required
  | Some _, None -> Error Grant_missing
  | Some gh, Some g ->
      if not (String.equal (Grant.hash g) gh) then Error Grant_hash
      else if not (Grant.valid g now_s) then Error Grant_expired
      else
        let* issuer =
          if String.length root_pub = ik_pub_len && String.equal g.issuer root_pub
          then
            Ok
              {
                Grant.hash = root_pub;
                is_root = true;
                not_after = 0;
                perms = root_perms;
              }
          else
            match parent with
            | Some p when String.equal g.issuer (cert_id p) ->
                Ok (grant_issuer p)
            | _ -> Error Grant_issuer
        in
        let* () =
          match Grant.validate ~policy ~issuer ~now_s g with
          | Ok () -> Ok ()
          | Error e -> Error (Grant_invalid e)
        in
        if
          not
            (String.equal g.agent.sig_pub c.holder.sig_pub
            && String.equal g.agent.kem_pub c.holder.kem_pub)
        then Error Grant_agent
        else if parent_is_root then Error Issuer_role
        else if not (Perm.subset c.perms (Grant.to_perm g.perms)) then
          Error Grant_perms
        else Ok (true, Some g.not_after)

(** [check ~now_s ~parent ~parent_is_root ~root_pub ~signature ~verify ~grant
    ~anchor_fresh c] implements §6.3 for one certificate.

    [parent] is the actual parent certificate (ignored when [parent_is_root]);
    [root_pub] is the IK public key.  [verify] must be a strict Ed25519
    verifier (the caller injects `Nmcore.Ed25519.verify_bool` or the P10 ABI).
    [anchor_fresh] is the R8 light-client predicate.  [grant] is the grant
    named by an agent certificate. *)
let rec check ?(grant_policy = Grant.default_policy) ~(now_s : int)
    ~(parent : t option) ~(parent_is_root : bool) ~(root_pub : string)
    ~(signature : string)
    ~(verify : pub:string -> msg:string -> signature:string -> bool)
    ~(grant : Grant.t option) ~(anchor_fresh : slot:int -> root:string -> bool)
    (c : t) : (unit, error) result =
  let* () = structural_checks c in
  (* The parent must exist unless it is the virtual Root, and only a device
     certificate may hang directly off Root (§6.1's table). *)
  let* () =
    if parent_is_root then
      if c.role = Device then
        if String.length root_pub = ik_pub_len then Ok ()
        else Error Parent_length
      else Error Parent_is_root_role
    else
      match parent with Some _ -> Ok () | None -> Error Parent_missing
  in
  let* () =
    match parent with
    | Some p when not parent_is_root ->
        if p.role = Device then Ok () else Error Issuer_role
    | _ -> Ok ()
  in
  (* R1: the parent field is the parent's certificate id, or ik_pub at Root. *)
  let* expected =
    if parent_is_root then Ok root_pub
    else
      match parent with Some p -> Ok (cert_id p) | None -> Error Parent_missing
  in
  if not (String.equal c.parent expected) then Error Parent_hash
  else
    (* R2: signer is IK at Root, otherwise the parent holder's Ed25519 key. *)
    let signer =
      if parent_is_root then root_pub
      else match parent with Some p -> p.holder.sig_pub | None -> ""
    in
    if not (verify ~pub:signer ~msg:(sig_input c) ~signature) then Error Signature
    else
      (* R8: the caller's light-client predicate. *)
      if not (anchor_fresh ~slot:c.anchor.slot ~root:c.anchor.root) then
        Error Anchor_fresh
      else
        (* §13.1 grant validity for agent certificates; device/ingest have no
           grant and pass the Coq inputs by as `true` / `None`. *)
        let* grant_ok, grant_not_after =
          match c.role with
          | Device | Ingest -> Ok (true, None)
          | Agent ->
              check_agent_grant ~now_s ~parent ~parent_is_root ~root_pub ~grant
                ~policy:grant_policy c
        in
        (* R6's fields that Coq does not model (from_filter / mailboxes /
           max_msgs) are enforced here; the modelled fields are decided by the
           extracted rule below. *)
        let* () =
          if parent_is_root then Ok ()
          else
            match parent with
            | Some p ->
                if Perm.opaque_subset c.perms p.perms then Ok ()
                else Error Perms_subset
            | None -> Ok ()
        in
        let coq_parent =
          if parent_is_root then NmCert.root
          else
            match parent with
            | Some p -> to_coq ~is_root:false p
            | None -> NmCert.root
        in
        let coq_child =
          to_coq ~is_root:false ~parent_ok:true ~sig_ok:true ~grant_ok
            ~grant_not_after c
        in
        if NmCert.check coq_parent coq_child then Ok ()
        else Error (diagnose ~coq_parent ~coq_child ~c)

and diagnose ~(coq_parent : NmCert.coq_Cert) ~(coq_child : NmCert.coq_Cert)
    ~(c : t) : error =
  if not (NmCert.delegate_rule_b coq_parent coq_child) then Delegate
  else if not (NmCert.window_rules_b coq_parent coq_child) then K_above_parent
  else if not (NmCert.containment_rules_b coq_parent coq_child) then Containment
  else if not (NmCert.subset_rule_b coq_parent coq_child) then Perms_subset
  else if not (NmCert.anchor_rules_b coq_parent coq_child) then Anchor
  else if not (NmCert.role_rule_b coq_parent coq_child) then
    match c.role with
    | Device ->
        if not coq_parent.is_root then Device_requires_root
        else Device_lifetime
    | Agent ->
        if
          not
            (NmCert.role_eqb coq_parent.role NmCert.Device
            && not coq_parent.is_root)
        then Issuer_role
        else if not (NmCert.agent_span_ok_b coq_child) then Agent_span
        else if not (NmPerms.agent_perms_ok coq_child.perms) then
          Agent_perms
        else if not (NmCert.grant_deadline_rule_b coq_child) then Grant_deadline
        else Issuer_role
    | Ingest -> Ingest_rules
  else Rule

(* ------------------------------------------------------------------ *)
(* Runtime validity (§6.3: valid(c,s) with the grant)                  *)
(* ------------------------------------------------------------------ *)

(** [valid_at ?grant c s revoked] = the extracted [NmCert.valid_at] (window
    containment and the revocation flag) plus, when a grant object is supplied,
    [s < grant.not_after].  A validated agent certificate always has a grant;
    callers that only cache the certificate hash pass `~grant` when they have
    the grant object. *)
let valid_at ?grant (c : t) (s : int) (revoked : bool) : bool =
  let grant : Grant.t option = grant in
  let coq =
    to_coq ~is_root:false ~parent_ok:true ~sig_ok:true ~grant_ok:true
      ~grant_not_after:(Option.map (fun (g : Grant.t) -> g.not_after) grant)
      c
  in
  NmCert.valid_at coq s revoked
  && (match grant with None -> true | Some g -> Grant.valid g s)

(* ------------------------------------------------------------------ *)
(* §6.4 purposes                                                       *)
(* ------------------------------------------------------------------ *)

(** §6.4 "encapsulated on inbound": a device needs `read.inbound`; an agent
    needs a push grant with its filter matching.  [filter_matches] is the
    caller's evaluation of the grant's filter on the plaintext metadata
    (§13.1/§13.3: the device performs it); it defaults to [false] so an
    unevaluated filter never authorises delivery. *)
let can_receive_inbound ?(grant : Grant.t option) ?(filter_matches = false)
    (c : t) : bool =
  match c.role with
  | Device -> c.perms.read_inbound
  | Agent -> (
      match grant with
      | Some g ->
          g.delivery = Grant.Push
          && g.perms.read.meta && g.perms.read.body
          && filter_matches
      | None -> false)
  | Ingest -> false

(** §6.4 "obtain vault keys": device with `vault`.  The epoch range is the
    caller's (§5.2: only epochs inside the deadline and after `hist_from_e`). *)
let can_vault (c : t) : bool = c.role = Device && c.perms.vault

(** §6.4 "write the log": every valid certificate may write, subject to the
    §16.2 per-entry-type rules, which are P10 log-layer work.  The caller must
    have validated the certificate first. *)
let can_write_log (_ : t) : bool = true

(** §6.4 "sign an NMC origin": devices may sign any context; an agent only
    `draft/*` and `relay/*`; ingest certificates sign evidence (§9) rather than
    NMC origins. *)
let can_sign_nmc ?(ctx = "") (c : t) : bool =
  match c.role with
  | Device -> true
  | Agent ->
      let starts p =
        String.length ctx >= String.length p
        && String.sub ctx 0 (String.length p) = p
      in
      starts "draft/" || starts "relay/"
  | Ingest -> false

(** §6.4 "sign DKIM": a device with `send` (its selector is bound to this
    certificate, §12). *)
let can_dkim_send (c : t) : bool = c.role = Device && c.perms.send

(** §6.4 "sign an ingest certificate": the parent needs `ingest` (§6.3 R3). *)
let can_sign_ingest_cert (c : t) : bool = c.perms.ingest

(** §6.4 "sign a grant": `delegate >= 1`. *)
let can_sign_grant (c : t) : bool = c.perms.delegate >= 1

(** §6.4 "sign an Agent certificate": a device with `delegate >= 1` (R10's
    parent-role requirement); Root signs grants and device certificates, not
    agent certificates. *)
let can_sign_agent_cert (c : t) : bool =
  (not (is_root c)) && c.role = Device && c.perms.delegate >= 1
