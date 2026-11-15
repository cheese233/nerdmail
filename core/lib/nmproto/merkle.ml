(* RFC 6962 Merkle tree over the certificate window chain (spec §6.2).

   The tree is the RFC 6962 §2.1 history tree, unmodified:

     leaf_w = SHA-256(0x00 || u64be(w) || pk_w)      pk_w is 1186 bytes
     node   = SHA-256(0x01 || left || right)
     MTH([]) = SHA-256("")
     MTH(D[0:n]) with n > 1 splits at k = the largest power of two < n:
       MTH(D[0:n]) = node(MTH(D[0:k]), MTH(D[k:n]))

   The 0x00 / 0x01 domain bytes and the empty-root convention are RFC 6962's
   own; this is not a §3.2 `H` call, so SHA-256 is used directly.  The hash
   inputs are byte-exact and frozen in docs/CERTS.md §5.

   The inclusion path is the RFC 6962 §2.1.1 AUDIT path, ordered bottom-up:
   the sibling of the leaf first, the sibling of the subtree root last. *)

let pk_len = 1186
let leaf_prefix = "\x00"
let node_prefix = "\x01"

let u64_be = Nmcore.Bytes_util.u64_be
let sha256 = Nmcore.Sha256.digest

(** [leaf_hash w pk] = SHA-256(0x00 || u64be w || pk).  [w] is the window
    index, not a leaf index: the tree is keyed by the window number so a
    re-signed certificate cannot move a key to a different position. *)
let leaf_hash ~(w : int) (pk : string) : string =
  sha256 (leaf_prefix ^ u64_be (Int64.of_int w) ^ pk)

(** [node_hash l r] = SHA-256(0x01 || l || r). *)
let node_hash (l : string) (r : string) : string = sha256 (node_prefix ^ l ^ r)

(** The RFC 6962 empty tree root, SHA-256(""). *)
let empty_root : string = sha256 ""

let rec largest_pow2_lt n =
  if n <= 1 then invalid_arg "Merkle.largest_pow2_lt: n must be > 1";
  let rec go p = if p * 2 < n then go (p * 2) else p in
  go 1

let take n l =
  let rec go acc n = function
    | _ when n = 0 -> List.rev acc
    | [] -> List.rev acc
    | x :: tl -> go (x :: acc) (n - 1) tl
  in
  go [] n l

let drop n l =
  let rec go n = function
    | l when n = 0 -> l
    | [] -> []
    | _ :: tl -> go (n - 1) tl
  in
  go n l

(** [mth leaves] is RFC 6962's MTH; the empty list is {!empty_root}. *)
let rec mth (leaves : string list) : string =
  match leaves with
  | [] -> empty_root
  | [ x ] -> x
  | _ ->
      let k = largest_pow2_lt (List.length leaves) in
      node_hash (mth (take k leaves)) (mth (drop k leaves))

(** [audit_path index leaves] is the RFC 6962 inclusion path for the leaf at
    [index], bottom-up.  Raises [Invalid_argument] for an index outside the
    list (a programmer error: the caller knows the leaf exists). *)
let audit_path (index : int) (leaves : string list) : string list =
  let n = List.length leaves in
  if index < 0 || index >= n then
    invalid_arg "Merkle.audit_path: index outside the leaf list";
  let rec go m l =
    match l with
    | [] -> invalid_arg "Merkle.audit_path: empty leaf list"
    | [ _ ] -> []
    | _ ->
        let k = largest_pow2_lt (List.length l) in
        if m < k then go m (take k l) @ [ mth (drop k l) ]
        else go (m - k) (drop k l) @ [ mth (take k l) ]
  in
  go index leaves

(** RFC 6962 §2.1.1 inclusion verification.  Returns [false] for a wrong
    leaf, index, size, root or path (including a path that is too short or too
    long); never raises. *)
let verify_inclusion ~(leaf : string) ~(index : int) ~(size : int)
    ~(root : string) ~(path : string list) : bool =
  if size <= 0 || index < 0 || index >= size then false
  else begin
    let fn = ref index in
    let sn = ref (size - 1) in
    let r = ref leaf in
    let ok = ref true in
    List.iter
      (fun p ->
        if not !ok then ()
        else if !sn = 0 then ok := false
        else begin
          if !fn land 1 = 1 || !fn = !sn then begin
            r := node_hash p !r;
            while !fn land 1 = 0 && !fn <> 0 do
              fn := !fn lsr 1;
              sn := !sn lsr 1
            done
          end
          else r := node_hash !r p;
          fn := !fn lsr 1;
          sn := !sn lsr 1
        end)
      path;
    !ok && !sn = 0 && !r = root
  end

(** [pk_root_of_pks ~w_first pks] is [MTH] of the leaves for consecutive
    windows starting at [w_first].  Every public key must be {!pk_len} bytes
    (a wrong length is a programmer error, because the caller built the chain
    from [Mkem.kem_from_seed]). *)
let pk_root_of_pks ~(w_first : int) (pks : string list) : string =
  let rec go w acc = function
    | [] -> List.rev acc
    | pk :: tl ->
        if String.length pk <> pk_len then
          invalid_arg "Merkle.pk_root_of_pks: public key is not 1186 bytes";
        go (w + 1) (leaf_hash ~w pk :: acc) tl
  in
  mth (go w_first [] pks)