(* Ingest checkpoints and the checkpoint chain (spec §9.3).

   Every 2^6 slots the Worker closes a checkpoint over the ingest leaves of that
   interval:

     cp_n  = { ingest_cert : cert_id(16),
               n,
               prev : H("ingest-cp", cp_{n-1})   (32 zero bytes for n = 0),
               s_from, s_to,                    s_to - s_from <= 2^6
               root : MTH(leaves of [s_from, s_to)),
               anchor : { slot, root } | null }  the REST head it collected

     cp_hash   = H("ingest-cp", cp_cbor)
               = SHA-256(CBOR(["nm/v3/h/ingest-cp", Bytes cp_cbor]))
     sig_input = CBOR(["nm/v3/sig/ingest-cp", Bytes cp_cbor])
     SIG(ingest_sk, "ingest-cp", cp) is stored as the body of the log entry of
     type `ingest_cp` (§16.2).

   {2 The signature type label}

   §9.3 writes the checkpoint signature as `SIG(ingest_sk, "ingest", cp_n)`.
   This implementation freezes the §3.2 type label to ["ingest-cp"] instead, so
   a checkpoint signature can never be replayed as any other "ingest"-labelled
   signature (§3.2 domain separation is the reason the label exists), and so the
   hash and the signature domains of the checkpoint are visibly the same object.
   The *log entry type* stays the spec's `ingest_cp` with an underscore.  The
   deviation is recorded in docs/INGEST.md §3.

   {2 What is Coq, what is OCaml}

   The chain rules below are not modelled: `NmLog` models §16.2's entry chain and
   `NmCert`/`NmTime` model §2/§6.3, but §9.3's checkpoint interval and
   prev/range rules are pure structure plus one IVT-style arithmetic bound
   (`s_to - s_from <= 2^6`), which uses the extracted [NmTime.pow2 6].  The
   Merkle root is RFC 6962's [Merkle.mth] (also used by §6.2).  Signatures are
   the caller's strict Ed25519; the Merkle audit path verification below is the
   same RFC 6962 §2.1.1 check as the certificate tree. *)

let ( let* ) = Wire.( let* )

let ingest_cert_len = 16
let hash_len = 32
let anchor_root_len = 32
let leaf_len = 32

(** 2^6 slots, the §9.3 checkpoint interval, through the extracted [NmTime.pow2]
    (the checkpoint cadence is the Agent window size, not the Agent rule). *)
let interval = NmTime.pow2 6

(** The `prev` of the first checkpoint: 32 zero bytes, mirroring §16.2's
    first-entry convention. *)
let zero_hash : string = String.make hash_len '\000'

type anchor = { slot : int; root : string }

type t = {
  ingest_cert : string;  (** 16-byte ingest certificate id *)
  n : int;
  prev : string;  (** 32-byte hash of cp_{n-1} *)
  s_from : int;
  s_to : int;
  root : string;  (** MTH over the leaves with s_created in [s_from, s_to) *)
  anchor : anchor option;
}

(** An RFC 6962 inclusion proof for one leaf inside a checkpoint.

    [size] must be the number of leaves in the checkpoint's interval: it is the
    tree size the progress of the audit path depends on.  It is not carried by
    [t] (the frozen §9.3 record has no count field); the device obtains it from
    the same [leaves_of_range] list it used to verify the chain, or recomputes
    it with {!proof_of_leaves}.  See {!contains}. *)
type proof = { index : int; size : int; path : string list }

type error =
  | Malformed of string
  | Empty_chain
  | Ingest_cert_length
  | Prev_length
  | Root_length
  | N_negative
  | Range_negative
  | Range_order
  | Range_empty
  | Range_too_long
  | Anchor
  | Chain_gap
  | Prev_mismatch
  | Range_gap
  | Root_mismatch
  | Leaf_length
  | Signature

let error_to_string = function
  | Malformed k -> "checkpoint: malformed or missing field " ^ k
  | Empty_chain -> "checkpoint: the chain is empty"
  | Ingest_cert_length -> "checkpoint: ingest_cert is not 16 bytes"
  | Prev_length -> "checkpoint: prev is not 32 bytes"
  | Root_length -> "checkpoint: root is not 32 bytes"
  | N_negative -> "checkpoint: n is negative"
  | Range_negative -> "checkpoint: s_from/s_to is negative"
  | Range_order -> "checkpoint: s_from is after s_to"
  | Range_empty -> "checkpoint: the slot range is empty"
  | Range_too_long ->
      Printf.sprintf "checkpoint: the slot range exceeds the 2^6 interval (%d)"
        interval
  | Anchor -> "checkpoint: anchor is not a valid {slot; root} pair"
  | Chain_gap -> "checkpoint: n is not contiguous"
  | Prev_mismatch -> "checkpoint: prev does not hash the previous checkpoint"
  | Range_gap -> "checkpoint: the slot ranges overlap or run backwards"
  | Root_mismatch -> "checkpoint: root does not match the interval's leaves"
  | Leaf_length -> "checkpoint: a leaf is not 32 bytes"
  | Signature -> "checkpoint: the signature did not verify"

(* ------------------------------------------------------------------ *)
(* Frozen encoding (docs/INGEST.md §3)                                 *)
(* ------------------------------------------------------------------ *)

let anchor_to_cbor (a : anchor) : Nmcbor.t =
  Wire.map_of [ ("slot", Nmcbor.Int a.slot); ("root", Nmcbor.Bytes a.root) ]

let to_cbor (cp : t) : Nmcbor.t =
  Wire.map_of
    [
      ("ingest_cert", Nmcbor.Bytes cp.ingest_cert);
      ("n", Nmcbor.Int cp.n);
      ("prev", Nmcbor.Bytes cp.prev);
      ("s_from", Nmcbor.Int cp.s_from);
      ("s_to", Nmcbor.Int cp.s_to);
      ("root", Nmcbor.Bytes cp.root);
      ( "anchor",
        match cp.anchor with None -> Nmcbor.Null | Some a -> anchor_to_cbor a );
    ]

let encode (cp : t) : string = Nmcbor.encode (to_cbor cp)

(** H("ingest-cp", cp_cbor), 32 bytes.  This is also the value the next
    checkpoint stores in [prev]. *)
let hash (cp : t) : string =
  Nmcore.Domain.h "ingest-cp" (Nmcbor.Bytes (encode cp))

(** The bytes the ingest key signs (see the module header for the label choice). *)
let sig_input (cp : t) : string =
  Nmcore.Domain.sig_input "ingest-cp" (Nmcbor.Bytes (encode cp))

(* ------------------------------------------------------------------ *)
(* Construction                                                        *)
(* ------------------------------------------------------------------ *)

let leaves_valid (leaves : string list) : bool =
  List.for_all (fun l -> String.length l = leaf_len) leaves

(** [root_of_leaves leaves] = RFC 6962 MTH over the interval's leaves.  The
    leaves are already the §9.3 [H("ingest-leaf", ...)] values, so they are used
    as leaf hashes directly (no extra 0x00 prefix -- that prefix belongs to the
    §6.2 certificate tree, where the leaf data is a key, not a hash). *)
let root_of_leaves ~(leaves : string list) : (string, error) result =
  if leaves_valid leaves then Ok (Merkle.mth leaves) else Error Leaf_length

let validate (cp : t) : (unit, error) result =
  if String.length cp.ingest_cert <> ingest_cert_len then Error Ingest_cert_length
  else if String.length cp.prev <> hash_len then Error Prev_length
  else if String.length cp.root <> hash_len then Error Root_length
  else if cp.n < 0 then Error N_negative
  else if cp.s_from < 0 || cp.s_to < 0 then Error Range_negative
  else if cp.s_from > cp.s_to then Error Range_order
  else if cp.s_from = cp.s_to then Error Range_empty
  else if cp.s_to - cp.s_from > interval then Error Range_too_long
  else if
    (match cp.anchor with
    | None -> true
    | Some a -> a.slot >= 0 && String.length a.root = anchor_root_len)
    = false
  then Error Anchor
  else Ok ()

(** [make ~ingest_cert ~n ~prev ~s_from ~s_to ~leaves ~anchor] computes the root
    from the supplied interval leaves and validates the record.  A Worker calls
    it with [prev = hash cp_{n-1}] (or {!zero_hash} for the first checkpoint). *)
let make ~(ingest_cert : string) ~(n : int) ~(prev : string) ~(s_from : int)
    ~(s_to : int) ~(leaves : string list) ~(anchor : anchor option) () :
    (t, error) result =
  match root_of_leaves ~leaves with
  | Error e -> Error e
  | Ok root ->
      let cp = { ingest_cert; n; prev; s_from; s_to; root; anchor } in
      (match validate cp with Ok () -> Ok cp | Error e -> Error e)

(** [make_first ...] is {!make} with [prev = zero_hash] (n = 0 in practice). *)
let make_first ~(ingest_cert : string) ~(n : int) ~(s_from : int) ~(s_to : int)
    ~(leaves : string list) ~(anchor : anchor option) () : (t, error) result =
  make ~ingest_cert ~n ~prev:zero_hash ~s_from ~s_to ~leaves ~anchor ()

(* ------------------------------------------------------------------ *)
(* Chain verification (spec §9.3)                                      *)
(* ------------------------------------------------------------------ *)

(** [verify_chain ~check_sig ~leaves_of_range cps] checks a chain of
    checkpoints, newest position last:

    - every record is well formed ({!validate});
    - [n] is contiguous: `n(i) = n(0) + i`;
    - [prev] links: `cp_i.prev = H("ingest-cp", cp_{i-1})`.  For the first record
      the link can only be checked when `n = 0`, in which case [prev] must be
      {!zero_hash}; a chain that starts at `n > 0` is accepted as a *prefix* whose
      first [prev] is the caller's trusted head commitment (documented);
    - the slot ranges do not overlap and do not run backwards:
      `s_to(i-1) <= s_from(i)` (a gap is allowed; the spec only forbids insertion
      into an already closed interval);
    - every interval is non-empty and at most 2^6 slots;
    - [root] equals the MTH recomputed from `leaves_of_range s_from s_to`;
    - [check_sig] accepts the signature over {!sig_input}.

    [check_sig] never receives the key: the caller resolves the ingest
    certificate id (or its own trusted key) and closes over it. *)
let verify_chain ~(check_sig : t -> string -> bool)
    ~(leaves_of_range : s_from:int -> s_to:int -> string list)
    (cps : (t * string) list) : (unit, error) result =
  if cps = [] then Error Empty_chain
  else
    let rec go prev = function
      | [] -> Ok ()
      | (cp, signature) :: tl ->
          let* () = validate cp in
          let* () =
            match prev with
            | None ->
                if cp.n = 0 && not (String.equal cp.prev zero_hash) then
                  Error Prev_mismatch
                else Ok ()
            | Some p ->
                if cp.n <> p.n + 1 then Error Chain_gap
                else if not (String.equal cp.prev (hash p)) then Error Prev_mismatch
                else if cp.s_from < p.s_to then Error Range_gap
                else Ok ()
          in
          let leaves = leaves_of_range ~s_from:cp.s_from ~s_to:cp.s_to in
          let* () =
            if leaves_valid leaves then Ok () else Error Leaf_length
          in
          if not (String.equal (Merkle.mth leaves) cp.root) then Error Root_mismatch
          else if not (check_sig cp signature) then Error Signature
          else go (Some cp) tl
    in
    go None cps

(* ------------------------------------------------------------------ *)
(* Inclusion (spec §9.3)                                               *)
(* ------------------------------------------------------------------ *)

(** [contains ~leaf ~proof cp] proves that one leaf is inside [cp]'s interval,
    using [cp.root] as the RFC 6962 root and the proof's index/size/path.

    [proof.size] is the number of leaves in the interval.  It is *not*
    authenticated by the checkpoint record itself, and RFC 6962's audit walk is
    not size-binding (for some indices a path built for one size verifies under
    another claimed size).  So [contains] alone must never be used to conclude
    the interval's leaf count: a caller that has the full interval list should
    use {!contains_with_leaves}, which additionally pins the size to that list
    and recomputes the root. *)
let contains ~(leaf : string) ~(proof : proof) (cp : t) : bool =
  String.length leaf = leaf_len
  && proof.size > 0
  && proof.index >= 0
  && proof.index < proof.size
  && Merkle.verify_inclusion ~leaf ~index:proof.index ~size:proof.size
       ~root:cp.root ~path:proof.path

(** [contains_with_leaves ~leaves ~leaf ~proof cp] is the authenticated form:
    the supplied interval list must hash to [cp.root], [proof.size] must equal its
    length, and the audit path must then verify. *)
let contains_with_leaves ~(leaves : string list) ~(leaf : string) ~(proof : proof)
    (cp : t) : bool =
  List.length leaves = proof.size
  && String.equal (Merkle.mth leaves) cp.root
  && contains ~leaf ~proof cp

(** An inclusion proof for [leaf] in [leaves] (first occurrence, 0-based), or
    [None] when the leaf is not present.  Raises [Invalid_argument] only when the
    list is huge enough to be a caller bug. *)
let proof_of_leaves ~(leaf : string) (leaves : string list) : proof option =
  let rec index_of i = function
    | [] -> None
    | x :: tl -> if String.equal x leaf then Some i else index_of (i + 1) tl
  in
  match index_of 0 leaves with
  | None -> None
  | Some index ->
      if not (leaves_valid leaves) then None
      else
        Some { index; size = List.length leaves; path = Merkle.audit_path index leaves }

(* ------------------------------------------------------------------ *)
(* Proof encoding (frozen wire layout, docs/INGEST.md §3)              *)
(* ------------------------------------------------------------------ *)

let proof_to_cbor (p : proof) : Nmcbor.t =
  Wire.map_of
    [
      ("index", Nmcbor.Int p.index);
      ("size", Nmcbor.Int p.size);
      ("path", Wire.bytes_list p.path);
    ]

let encode_proof (p : proof) : string = Nmcbor.encode (proof_to_cbor p)

let proof_of_cbor (v : Nmcbor.t) : (proof, error) result =
  match v with
  | Nmcbor.Map kvs ->
      let* () =
        Wire.check_keys ~err:(fun k -> Malformed k)
          ~required:[ "index"; "size"; "path" ] ~optional:[] kvs
      in
      let* index = Wire.get_int ~err:(fun k -> Malformed k) kvs "index" in
      let* size = Wire.get_int ~err:(fun k -> Malformed k) kvs "size" in
      let* path = Wire.get_bytes_list ~err:(fun k -> Malformed k) kvs "path" in
      Ok { index; size; path }
  | _ -> Error (Malformed "proof")

let decode_proof (s : string) : (proof, error) result =
  match Nmcbor.decode s with
  | Ok v -> proof_of_cbor v
  | Error e -> Error (Malformed (Nmcbor.error_to_string e))

(* ------------------------------------------------------------------ *)
(* Strict decoder                                                      *)
(* ------------------------------------------------------------------ *)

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
  | _ -> Error (Malformed "anchor")

let of_cbor (v : Nmcbor.t) : (t, error) result =
  match v with
  | Nmcbor.Map kvs ->
      let* () =
        Wire.check_keys ~err:(fun k -> Malformed k)
          ~required:
            [ "ingest_cert"; "n"; "prev"; "s_from"; "s_to"; "root"; "anchor" ]
          ~optional:[] kvs
      in
      let* ingest_cert =
        Wire.get_bytes ~err:(fun k -> Malformed k) kvs "ingest_cert"
      in
      let* n = Wire.get_int ~err:(fun k -> Malformed k) kvs "n" in
      let* prev = Wire.get_bytes ~err:(fun k -> Malformed k) kvs "prev" in
      let* s_from = Wire.get_int ~err:(fun k -> Malformed k) kvs "s_from" in
      let* s_to = Wire.get_int ~err:(fun k -> Malformed k) kvs "s_to" in
      let* root = Wire.get_bytes ~err:(fun k -> Malformed k) kvs "root" in
      let* anchor =
        match Wire.find "anchor" kvs with
        | None | Some Nmcbor.Null -> Ok None
        | Some m ->
            let* a = anchor_of_cbor m in
            Ok (Some a)
      in
      let cp = { ingest_cert; n; prev; s_from; s_to; root; anchor } in
      (match validate cp with Ok () -> Ok cp | Error e -> Error e)
  | _ -> Error (Malformed "checkpoint")

let decode (s : string) : (t, error) result =
  match Nmcbor.decode s with
  | Ok v -> of_cbor v
  | Error e -> Error (Malformed (Nmcbor.error_to_string e))