(* Permissions (spec §6.1 `Perms`, §5.2 presets, §6.3 R6/R10).

   The record is the §6.1 shape, flattened: the `read` sub-map's booleans and
   bounds are top-level fields with the same names the extracted Coq model uses
   (`read_inbound`, `read_body`, `hist_from_e`, `since_s`, ...), so mapping onto
   `NmPerms.coq_Perms` is a field-for-field copy rather than a re-derivation.

   Three fields exist in §6.1 but not in the Coq model, and therefore carry an
   OCaml-side subset rule (documented per field, frozen by tests):

   - `mailboxes : string list option` -- `None` means "every mailbox", `Some l`
     is an allow-list.  R6 "sets can only shrink": a child's set must be a
     subset of the parent's (a `None` parent accepts any child list; a `None`
     child under a `Some` parent is *not* allowed).
   - `from_filter : string list option` -- `None` means no sender filter (every
     sender matches); `Some l` is an AND of opaque filter clauses (sender
     address/domain clauses evaluated on the plaintext metadata).  R6 says
     `from_filter = p.from_filter AND extra`, so a child's clause list must be a
     *superset* of the parent's list (`None` at the parent accepts anything).
   - `max_msgs : int option` -- `None` means unbounded.  R6 "the bound can only
     shrink": `child <= parent`, and `None` at a `Some` parent is rejected
     (an unbounded child would widen the bound).

   Every other field is decided by the extracted Coq `NmPerms.subset`, which
   this module calls; nothing here re-implements a predicate that Coq models.

   The CBOR layout is frozen in docs/CERTS.md §2. *)

type t = {
  read_inbound : bool;
  read_body : bool;
  mailboxes : string list option;
  from_filter : string list option;
  since_s : int option;
  max_msgs : int option;
  hist_from_e : int option;
  vault : bool;
  search : bool;
  send : bool;
  state_write : bool;
  draft : bool;
  ingest : bool;
  dns : bool;
  admin : bool;
  delegate : int; (** u8, 0 .. 255 *)
}

type error = Malformed of string | Out_of_range of string

let error_to_string = function
  | Malformed k -> "perms: malformed or missing field " ^ k
  | Out_of_range k -> "perms: field out of range: " ^ k

(* ------------------------------------------------------------------ *)
(* The extracted Coq model                                             *)
(* ------------------------------------------------------------------ *)

(** The modelled part: every boolean, `delegate`, `hist_from_e`, `since_s`.
    The four opaque fields are not passed to Coq (they are not in its record);
    see {!subset}. *)
let to_coq (p : t) : NmPerms.coq_Perms =
  {
    NmPerms.read_inbound = p.read_inbound;
    read_body = p.read_body;
    vault = p.vault;
    search = p.search;
    send = p.send;
    state_write = p.state_write;
    draft = p.draft;
    ingest = p.ingest;
    dns = p.dns;
    admin = p.admin;
    delegate = p.delegate;
    hist_from_e = p.hist_from_e;
    since_s = p.since_s;
  }

(** Inverse of {!to_coq} with explicit opaque fields. *)
let of_coq ?mailboxes ?from_filter ?max_msgs (p : NmPerms.coq_Perms) : t =
  {
    read_inbound = p.NmPerms.read_inbound;
    read_body = p.read_body;
    mailboxes;
    from_filter;
    since_s = p.since_s;
    max_msgs;
    hist_from_e = p.hist_from_e;
    vault = p.vault;
    search = p.search;
    send = p.send;
    state_write = p.state_write;
    draft = p.draft;
    ingest = p.ingest;
    dns = p.dns;
    admin = p.admin;
    delegate = p.delegate;
  }

(* ------------------------------------------------------------------ *)
(* The R6 subset order                                                 *)
(* ------------------------------------------------------------------ *)

(* Parent clause list is an AND; a child is narrower iff it keeps every parent
   clause and may add more.  `None` at the parent matches everything. *)
let filter_subset (child : string list option) (parent : string list option) =
  match parent with
  | None -> true
  | Some ps -> (
      match child with
      | None -> false
      | Some cs -> List.for_all (fun p -> List.mem p cs) ps)

(* Mailbox sets can only shrink. *)
let mailbox_subset (child : string list option) (parent : string list option) =
  match parent with
  | None -> true
  | Some ps -> (
      match child with
      | None -> false (* "all mailboxes" is not a subset of a finite allow-list *)
      | Some cs -> List.for_all (fun m -> List.mem m ps) cs)

(* Message count bounds can only shrink. *)
let max_msgs_subset (child : int option) (parent : int option) =
  match parent with
  | None -> true
  | Some pm -> (
      match child with
      | None -> false (* unbounded is not <= a finite bound *)
      | Some cm -> cm <= pm)

(** The three fields the Coq model does not have.  [Cert.check] uses this
    separately so the modelled R6 fields keep their precise Coq diagnosis. *)
let opaque_subset (a : t) (b : t) : bool =
  filter_subset a.from_filter b.from_filter
  && mailbox_subset a.mailboxes b.mailboxes
  && max_msgs_subset a.max_msgs b.max_msgs

(** [subset a b] is R6's [a ⊆ b]: the permission set [a] is no wider than [b].
    The modelled fields are decided by the extracted [NmPerms.subset]; the four
    opaque fields use the rules documented above.  Both sides must also be
    structurally valid (u8 delegate), which {!of_cbor} enforces; a hand-built
    record with an out-of-range delegate simply fails the Coq comparison. *)
let subset (a : t) (b : t) : bool =
  NmPerms.subset (to_coq a) (to_coq b) && opaque_subset a b

(** R10's "an agent may not hold any authority": exactly the extracted
    predicate.  The opaque read fields are narrowing, not authority, and are
    constrained by {!subset} against the grant. *)
let agent_ok (p : t) : bool = NmPerms.agent_perms_ok (to_coq p)

(* ------------------------------------------------------------------ *)
(* §5.2 presets                                                        *)
(* ------------------------------------------------------------------ *)

let all_booleans v =
  {
    read_inbound = v;
    read_body = v;
    mailboxes = None;
    from_filter = None;
    since_s = None;
    max_msgs = None;
    hist_from_e = None;
    vault = v;
    search = v;
    send = v;
    state_write = v;
    draft = v;
    ingest = v;
    dns = v;
    admin = v;
    delegate = (if v then 1 else 0);
  }

(** §5.2 "完整": every capability, one further delegation level. *)
let complete : t = all_booleans true

(** §5.2 "只读": read, body, vault and search; no write/send/admin. *)
let readonly : t =
  {
    (all_booleans false) with
    read_inbound = true;
    read_body = true;
    vault = true;
    search = true;
  }

(** §5.2 "只读近期": {!readonly} with `hist_from_e = e - 1` for vault epoch
    [vault_epoch].  Epochs are non-negative, so epoch 0 maps to 0 (the whole
    history) rather than to a negative number. *)
let readonly_recent ~vault_epoch : t =
  let e = if vault_epoch < 1 then 0 else vault_epoch - 1 in
  { readonly with hist_from_e = Some e }

(** §5.2 "仅元数据": inbound metadata only. *)
let metadata_only : t =
  { (all_booleans false) with read_inbound = true }

(** Convenience aliases named after the §5.2 rows. *)
let preset_complete = complete
let preset_readonly = readonly
let preset_readonly_recent = readonly_recent
let preset_metadata_only = metadata_only

(* ------------------------------------------------------------------ *)
(* Deterministic CBOR (docs/CERTS.md §2)                               *)
(* ------------------------------------------------------------------ *)

let b v = Nmcbor.Bool v
let i v = Nmcbor.Int v

let text_list (l : string list) = Nmcbor.Array (List.map (fun s -> Nmcbor.Text s) l)

let read_to_cbor (p : t) : Nmcbor.t =
  let fields =
    [
      ("inbound", b p.read_inbound);
      ("body", b p.read_body);
    ]
    @ (match p.mailboxes with None -> [] | Some l -> [ ("mailboxes", text_list l) ])
    @ (match p.from_filter with
      | None -> []
      | Some l -> [ ("from_filter", text_list l) ])
    @ (match p.since_s with None -> [] | Some v -> [ ("since_s", i v) ])
    @ (match p.max_msgs with None -> [] | Some v -> [ ("max_msgs", i v) ])
    @ (match p.hist_from_e with
      | None -> []
      | Some v -> [ ("hist_from_e", i v) ])
  in
  Nmcbor.Map (List.map (fun (k, v) -> (Nmcbor.Text k, v)) fields)

(** The canonical CBOR value of a permission set.  Optional fields are omitted
    (not encoded as `null`); an explicit empty array is a real empty
    allow-list / empty AND, which is different from an absent field. *)
let to_cbor (p : t) : Nmcbor.t =
  Nmcbor.Map
    [
      (Nmcbor.Text "read", read_to_cbor p);
      (Nmcbor.Text "vault", b p.vault);
      (Nmcbor.Text "search", b p.search);
      (Nmcbor.Text "send", b p.send);
      (Nmcbor.Text "state_write", b p.state_write);
      (Nmcbor.Text "draft", b p.draft);
      (Nmcbor.Text "ingest", b p.ingest);
      (Nmcbor.Text "dns", b p.dns);
      (Nmcbor.Text "admin", b p.admin);
      (Nmcbor.Text "delegate", i p.delegate);
    ]

let encode (p : t) : string = Nmcbor.encode (to_cbor p)

(* ------------------------------------------------------------------ *)
(* Strict decoder                                                      *)
(* ------------------------------------------------------------------ *)

let malformed k = Error (Malformed k)

(* Reject unknown keys so a future field cannot be silently ignored. *)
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
  match find k kvs with
  | Some (Nmcbor.Bool v) -> Ok v
  | _ -> malformed where

let get_int where kvs k =
  match find k kvs with Some (Nmcbor.Int v) -> Ok v | _ -> malformed where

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

let int_opt_ge0 where = function
  | Some v when v < 0 -> Error (Out_of_range where)
  | x -> Ok x

let ( let* ) (r : ('a, error) result) (f : 'a -> ('b, error) result) :
    ('b, error) result =
  match r with Ok v -> f v | Error e -> Error e

let of_cbor (v : Nmcbor.t) : (t, error) result =
  match v with
  | Nmcbor.Map kvs ->
      let base =
        [ "vault"; "search"; "send"; "state_write"; "draft"; "ingest"; "dns";
          "admin"; "delegate" ]
      in
      let* () =
        check_keys ~where:"perms" ~required:("read" :: base) ~optional:[] kvs
      in
      let* rd =
        match find "read" kvs with
        | Some (Nmcbor.Map rkvs) -> Ok rkvs
        | _ -> malformed "read"
      in
      let* () =
        check_keys ~where:"read" ~required:[ "inbound"; "body" ]
          ~optional:
            [ "mailboxes"; "from_filter"; "since_s"; "max_msgs"; "hist_from_e" ]
          rd
      in
      let* read_inbound = get_bool "read" rd "inbound" in
      let* read_body = get_bool "read" rd "body" in
      let* mailboxes = get_opt_text_list "read" rd "mailboxes" in
      let* from_filter = get_opt_text_list "read" rd "from_filter" in
      let* since_s = get_opt_int "read" rd "since_s" in
      let* max_msgs = get_opt_int "read" rd "max_msgs" in
      let* hist_from_e = get_opt_int "read" rd "hist_from_e" in
      let* since_s = int_opt_ge0 "since_s" since_s in
      let* max_msgs = int_opt_ge0 "max_msgs" max_msgs in
      let* hist_from_e = int_opt_ge0 "hist_from_e" hist_from_e in
      let* vault = get_bool "perms" kvs "vault" in
      let* search = get_bool "perms" kvs "search" in
      let* send = get_bool "perms" kvs "send" in
      let* state_write = get_bool "perms" kvs "state_write" in
      let* draft = get_bool "perms" kvs "draft" in
      let* ingest = get_bool "perms" kvs "ingest" in
      let* dns = get_bool "perms" kvs "dns" in
      let* admin = get_bool "perms" kvs "admin" in
      let* delegate = get_int "perms" kvs "delegate" in
      if delegate < 0 || delegate > 255 then Error (Out_of_range "delegate")
      else
        Ok
          {
            read_inbound;
            read_body;
            mailboxes;
            from_filter;
            since_s;
            max_msgs;
            hist_from_e;
            vault;
            search;
            send;
            state_write;
            draft;
            ingest;
            dns;
            admin;
            delegate;
          }
  | _ -> malformed "perms"

let decode (s : string) : (t, error) result =
  match Nmcbor.decode s with
  | Ok v -> of_cbor v
  | Error e -> Error (Malformed (Nmcbor.error_to_string e))
