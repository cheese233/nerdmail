(** Ethereum Consensus SSZ Merkleization and Merkle branch verification
    (docs/CRYPTO-CORE.md §15.2).

    Pure OCaml over [Nmcore.Sha256], covering the light-client containers
    across Altair, Bellatrix, Capella, Deneb, and Electra. *)

val zero_hash : int -> string
(** [zero_hash depth] is the SSZ zero-tree root at [depth]
    ([zero_hash 0 = 0^32], [zero_hash (d+1) = SHA256(z_d || z_d)]). *)

val hash_pair : string -> string -> string
(** [SHA-256(left || right)] for two 32-byte nodes. *)

val merkleize : ?limit:int -> string list -> string
(** SSZ [merkleize(chunks, limit)]: pads to the next power of two (at least
    [limit] if given) using precomputed zero hashes and hashes pairwise. *)

val mix_in_length : string -> int -> string
(** SSZ [mix_in_length(root, length)] = [SHA-256(root || le64(length) || 0^24)]. *)

val uint64_root : int -> string
(** 32-byte chunk [le64(v) || 0^24]. *)

val bytes4_root : string -> string
(** 32-byte chunk [bytes4 || 0^28]. *)

val bytes48_root : string -> string
(** [hash_tree_root] of a 48-byte BLS public key (2 chunks: [b[0..32]], [b[32..48] || 0^16]). *)

val is_valid_merkle_branch :
  leaf:string -> branch:string list -> depth:int -> index:int -> root:string -> bool
(** Ethereum Consensus [is_valid_merkle_branch]: verifies that [leaf] (32 B)
    at leaf position [index] and tree [depth] hashes through [branch] to
    [root] (32 B). *)

val verify_gindex_proof :
  leaf:string -> branch:string list -> gindex:int -> root:string -> bool
(** Convenience wrapper deriving [(depth, index)] from generalized index
    [gindex >= 1]. *)

type beacon_block_header = {
  slot : int;
  proposer_index : int;
  parent_root : string;  (** 32 B *)
  state_root : string;  (** 32 B *)
  body_root : string;  (** 32 B *)
}

val hash_tree_root_header : beacon_block_header -> string
(** SSZ [hash_tree_root(BeaconBlockHeader)] (5 fields -> depth 3). *)

type sync_committee = {
  pubkeys : string list;  (** 512 x 48 B (or smaller in unit tests when explicitly sized) *)
  aggregate_pubkey : string;  (** 48 B *)
}

val hash_tree_root_sync_committee : sync_committee -> string
(** SSZ [hash_tree_root(SyncCommittee)] = [hash_pair(merkleize(map bytes48_root pubkeys, 512), bytes48_root aggregate_pubkey)]. *)

val compute_fork_data_root : current_version:string -> genesis_validators_root:string -> string
(** SSZ [hash_tree_root(ForkData { current_version: Bytes4; genesis_validators_root: Bytes32 })]. *)

val compute_domain :
  domain_type:string -> fork_version:string -> genesis_validators_root:string -> string
(** [domain_type (4 B) || compute_fork_data_root(...)[0..28]] (32 B). *)

val compute_signing_root : object_root:string -> domain:string -> string
(** SSZ [hash_tree_root(SigningData { object_root; domain })] = [hash_pair(object_root, domain)]. *)

val domain_sync_committee : string
(** [0x07000000] (4 bytes). *)
