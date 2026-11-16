(* Shared strict-CBOR helpers for the P10 wire records (spec §9.2, §9.3, §14.2,
   §16.2).

   `Evidence`, `Checkpoint`, `Request` and `Log` each freeze one canonical CBOR
   map with text keys (docs/INGEST.md).  The accessors here do three things and
   nothing else:

   - reject an unknown, duplicate or missing key (`check_keys`);
   - insist on the declared value type instead of coercing;
   - turn a *present* CBOR `null` into `None` for the optional fields, so an
     absent value and an explicit null are the same wire spelling.

   A caller supplies its own `err : string -> 'e` constructor, so a malformed
   object surfaces that module's own error type.  The label passed to `err` is a
   fixed field name, never a fragment of the input: no input bytes can reach an
   error value, a log line or an exception (the discipline of the whole
   library).

   The `let*` operator is re-exported so the four records can chain their strict
   decoders without a local definition each. *)

let ( let* ) (r : ('a, 'e) result) (f : 'a -> ('b, 'e) result) : ('b, 'e) result =
  match r with Ok v -> f v | Error e -> Error e

let find (k : string) (kvs : (Nmcbor.t * Nmcbor.t) list) : Nmcbor.t option =
  List.assoc_opt (Nmcbor.Text k) kvs

(** The map is a canonical text-keyed map with exactly the declared fields.
    Duplicates cannot survive the decoder, but a hand-built [Nmcbor.Map] can
    carry them, so they are checked here too. *)
let check_keys ~(err : string -> 'e) ~(required : string list)
    ~(optional : string list) (kvs : (Nmcbor.t * Nmcbor.t) list) : (unit, 'e) result =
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
  if not !ok then Error (err "keys")
  else if not (List.for_all (fun r -> Hashtbl.mem seen r) required) then
    Error (err "keys")
  else Ok ()

let get_int ~err kvs k =
  match find k kvs with Some (Nmcbor.Int v) -> Ok v | _ -> Error (err k)

let get_bytes ~err kvs k =
  match find k kvs with Some (Nmcbor.Bytes v) -> Ok v | _ -> Error (err k)

let get_text ~err kvs k =
  match find k kvs with Some (Nmcbor.Text v) -> Ok v | _ -> Error (err k)

let get_map ~err kvs k =
  match find k kvs with Some (Nmcbor.Map v) -> Ok v | _ -> Error (err k)

let get_bool ~err kvs k =
  match find k kvs with Some (Nmcbor.Bool v) -> Ok v | _ -> Error (err k)

(** An optional integer: absent or [null] is [None]. *)
let get_opt_int ~err kvs k =
  match find k kvs with
  | None | Some Nmcbor.Null -> Ok None
  | Some (Nmcbor.Int v) -> Ok (Some v)
  | Some _ -> Error (err k)

(** An optional byte string (an explicit [null] is absence). *)
let get_opt_bytes ~err kvs k =
  match find k kvs with
  | None | Some Nmcbor.Null -> Ok None
  | Some (Nmcbor.Bytes v) -> Ok (Some v)
  | Some _ -> Error (err k)

(** An array of text strings. *)
let get_text_list ~err kvs k =
  match find k kvs with
  | Some (Nmcbor.Array l) ->
      let rec go acc = function
        | [] -> Ok (List.rev acc)
        | Nmcbor.Text s :: tl -> go (s :: acc) tl
        | _ -> Error (err k)
      in
      go [] l
  | _ -> Error (err k)

(** An array of byte strings (a Merkle audit path). *)
let get_bytes_list ~err kvs k =
  match find k kvs with
  | Some (Nmcbor.Array l) ->
      let rec go acc = function
        | [] -> Ok (List.rev acc)
        | Nmcbor.Bytes s :: tl -> go (s :: acc) tl
        | _ -> Error (err k)
      in
      go [] l
  | _ -> Error (err k)

(** An array of maps, decoded element-wise in wire order. *)
let get_map_list ~err kvs k =
  match find k kvs with
  | Some (Nmcbor.Array l) ->
      let rec go acc = function
        | [] -> Ok (List.rev acc)
        | Nmcbor.Map m :: tl -> go (m :: acc) tl
        | _ -> Error (err k)
      in
      go [] l
  | _ -> Error (err k)

(** {2 Encoder conveniences} *)

let text_list (l : string list) : Nmcbor.t =
  Nmcbor.Array (List.map (fun s -> Nmcbor.Text s) l)

let bytes_list (l : string list) : Nmcbor.t =
  Nmcbor.Array (List.map (fun s -> Nmcbor.Bytes s) l)

let map_of (fields : (string * Nmcbor.t) list) : Nmcbor.t =
  Nmcbor.Map (List.map (fun (k, v) -> (Nmcbor.Text k, v)) fields)

(** A field line that disappears when the option is [None].  Used for fields
    whose *presence* is semantic, opposed to {!null_field}. *)
let opt_field k f = function None -> [] | Some x -> [ (k, f x) ]

(** A field line that is written as CBOR [null] when the option is [None].  The
    P10 records use this spelling so every key is always present and a reader
    cannot confuse "not collected" with "field omitted by an old encoder". *)
let null_field k f = function None -> [ (k, Nmcbor.Null) ] | Some x -> [ (k, f x) ]