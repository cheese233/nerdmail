(* Ethereum Consensus SSZ Merkleization and Merkle branch verification
   (docs/CRYPTO-CORE.md §15.2). *)

let sha256 = Nmcore.Sha256.digest

let hash_pair (a : string) (b : string) : string =
  if String.length a <> 32 || String.length b <> 32 then
    invalid_arg "Ssz.hash_pair: expected two 32-byte chunks";
  sha256 (a ^ b)

(* Precomputed zero hashes up to depth 40 (covers 2^40 leaves). *)
let zero_hashes : string array =
  let arr = Array.make 41 "" in
  arr.(0) <- String.make 32 '\000';
  for i = 1 to 40 do
    arr.(i) <- sha256 (arr.(i - 1) ^ arr.(i - 1))
  done;
  arr

let zero_hash depth =
  if depth < 0 || depth > 40 then invalid_arg "Ssz.zero_hash: depth out of 0..40";
  zero_hashes.(depth)

let next_pow2 n =
  if n <= 1 then 1
  else
    let rec go p = if p >= n then p else go (p lsl 1) in
    go 1

let depth_of_pow2 n =
  let rec go d p = if p >= n then d else go (d + 1) (p lsl 1) in
  go 0 1

let merkleize ?limit (chunks : string list) : string =
  List.iter
    (fun c ->
      if String.length c <> 32 then invalid_arg "Ssz.merkleize: chunk must be 32 bytes")
    chunks;
  let count = List.length chunks in
  let width =
    match limit with
    | None -> next_pow2 count
    | Some l ->
        if count > l then invalid_arg "Ssz.merkleize: chunk count exceeds limit";
        next_pow2 l
  in
  let depth = depth_of_pow2 width in
  if count = 0 then zero_hash depth
  else
    (* Bottom-up sparse merkleization so large limits with few chunks stay fast *)
    let rec level d nodes =
      if d = depth then
        match nodes with [ r ] -> r | _ -> assert false
      else
        let rec pair acc = function
          | [] -> List.rev acc
          | [ l ] -> List.rev (hash_pair l (zero_hash d) :: acc)
          | l :: r :: rest -> pair (hash_pair l r :: acc) rest
        in
        level (d + 1) (pair [] nodes)
    in
    level 0 chunks

let uint64_le_bytes (v : int) : string =
  if v < 0 then invalid_arg "Ssz.uint64_le_bytes: negative value";
  let x = Int64.of_int v in
  let out = Bytes.create 8 in
  for i = 0 to 7 do
    Bytes.unsafe_set out i
      (Char.chr (Int64.to_int (Int64.logand (Int64.shift_right_logical x (i * 8)) 0xffL)))
  done;
  Bytes.unsafe_to_string out

let uint64_root (v : int) : string = uint64_le_bytes v ^ String.make 24 '\000'

let bytes4_root (s : string) : string =
  if String.length s <> 4 then invalid_arg "Ssz.bytes4_root: expected 4 bytes";
  s ^ String.make 28 '\000'

let bytes48_root (s : string) : string =
  if String.length s <> 48 then invalid_arg "Ssz.bytes48_root: expected 48 bytes";
  let c0 = String.sub s 0 32 in
  let c1 = String.sub s 32 16 ^ String.make 16 '\000' in
  hash_pair c0 c1

let mix_in_length (root : string) (len : int) : string =
  hash_pair root (uint64_root len)

let is_valid_merkle_branch ~leaf ~branch ~depth ~index ~root =
  if
    String.length leaf <> 32
    || String.length root <> 32
    || depth < 0 || index < 0
    || List.length branch <> depth
    || not (List.for_all (fun n -> String.length n = 32) branch)
  then false
  else
    let rec go i cur = function
      | [] -> Nmcore.Bytes_util.equal_ct cur root
      | sibling :: rest ->
          let bit = (index lsr i) land 1 in
          let next = if bit = 1 then hash_pair sibling cur else hash_pair cur sibling in
          go (i + 1) next rest
    in
    go 0 leaf branch

let verify_gindex_proof ~leaf ~branch ~gindex ~root =
  if gindex < 1 then false
  else
    let rec floor_log2 d v = if v <= 1 then d else floor_log2 (d + 1) (v lsr 1) in
    let depth = floor_log2 0 gindex in
    let index = gindex - (1 lsl depth) in
    is_valid_merkle_branch ~leaf ~branch ~depth ~index ~root

type beacon_block_header = {
  slot : int;
  proposer_index : int;
  parent_root : string;
  state_root : string;
  body_root : string;
}

let hash_tree_root_header (h : beacon_block_header) : string =
  if
    String.length h.parent_root <> 32
    || String.length h.state_root <> 32
    || String.length h.body_root <> 32
  then invalid_arg "Ssz.hash_tree_root_header: root fields must be 32 bytes";
  merkleize
    [
      uint64_root h.slot;
      uint64_root h.proposer_index;
      h.parent_root;
      h.state_root;
      h.body_root;
    ]

type sync_committee = {
  pubkeys : string list;
  aggregate_pubkey : string;
}

let hash_tree_root_sync_committee (sc : sync_committee) : string =
  let pk_roots = List.map bytes48_root sc.pubkeys in
  let pks_root = merkleize ~limit:512 pk_roots in
  let agg_root = bytes48_root sc.aggregate_pubkey in
  hash_pair pks_root agg_root

let compute_fork_data_root ~current_version ~genesis_validators_root =
  if String.length genesis_validators_root <> 32 then
    invalid_arg "Ssz.compute_fork_data_root: genesis_validators_root must be 32 bytes";
  hash_pair (bytes4_root current_version) genesis_validators_root

let compute_domain ~domain_type ~fork_version ~genesis_validators_root =
  if String.length domain_type <> 4 then
    invalid_arg "Ssz.compute_domain: domain_type must be 4 bytes";
  let fork_data_root = compute_fork_data_root ~current_version:fork_version ~genesis_validators_root in
  domain_type ^ String.sub fork_data_root 0 28

let compute_signing_root ~object_root ~domain = hash_pair object_root domain

let domain_sync_committee = "\x07\x00\x00\x00"
