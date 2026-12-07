(** Ethereum Beacon Chain Light Client (docs/CRYPTO-CORE.md §15.2).

    Runs on the client (and inside [nmlc.wasm]) over public consensus data only.
    All fork gindex tables, supermajority thresholds (>= 342/512), weak
    subjectivity checks (~2 weeks), clock-drift warnings (> 4 slots), and
    [block_roots] / [historical_summaries] index algebra come directly from the
    Coq-extracted [NmLc] module. *)

type fork = NmLc.fork = Altair | Bellatrix | Capella | Deneb | Electra

val fork_of_string : string -> fork option
(** Parses [Eth-Consensus-Version] header values (["altair"], ["bellatrix"],
    ["capella"], ["deneb"], ["electra"], case-insensitive). *)

val fork_to_string : fork -> string

type sync_aggregate = {
  sync_committee_bits : string;  (** 64-byte bitvector (512 bits, little-endian per byte) *)
  sync_committee_signature : string;  (** 96-byte compressed G2 aggregate signature *)
}

type bootstrap = {
  header : Ssz.beacon_block_header;
  current_sync_committee : Ssz.sync_committee;
  current_sync_committee_branch : string list;
}

type update = {
  attested_header : Ssz.beacon_block_header;
  next_sync_committee : Ssz.sync_committee option;
  next_sync_committee_branch : string list;
  finalized_header : Ssz.beacon_block_header option;
  finalized_branch : string list;
  sync_aggregate : sync_aggregate;
  signature_slot : int;
  fork : fork;
  fork_version : string;  (** 4-byte fork version for [signature_slot] *)
}

type store = {
  genesis_validators_root : string;  (** 32 B *)
  finalized_header : Ssz.beacon_block_header;
  optimistic_header : Ssz.beacon_block_header;
  current_sync_committee : Ssz.sync_committee;
  next_sync_committee : Ssz.sync_committee option;
  fork : fork;
}

type block_root_proof =
  | Recent_block_roots of {
      target_slot : int;
      block_root : string;  (** 32 B *)
      block_roots_root : string;  (** 32 B: hash_tree_root(state.block_roots) *)
      state_branch : string list;  (** proves [block_roots_root] in [finalized.state_root] *)
      slot_branch : string list;  (** depth 13: proves [block_root] at [target_slot mod 8192] *)
    }
  | Historical_summary of {
      target_slot : int;
      capella_start_slot : int;
      block_root : string;  (** 32 B *)
      block_summary_root : string;  (** 32 B *)
      summary_root : string;  (** 32 B: hash_tree_root(HistoricalSummary) *)
      summaries_list_root : string;  (** 32 B: hash_tree_root(state.historical_summaries) *)
      summaries_data_root : string;  (** 32 B: data root before mix_in_length *)
      summaries_length : int;
      state_branch : string list;  (** proves [summaries_list_root] in [finalized.state_root] *)
      summary_branch : string list;  (** proves [summary_root] at [summary_idx] in [summaries_data_root] *)
      block_summary_branch : string list;  (** depth 1: proves [block_summary_root] at index 0 of [summary_root] *)
      slot_branch : string list;  (** depth 13: proves [block_root] at [target_slot mod 8192] *)
    }

type error =
  | Bad_length of string
  | Trust_root_mismatch
  | Invalid_merkle_branch of string
  | Insufficient_participation of int
  | Invalid_slot_order
  | Period_mismatch
  | Invalid_bls_signature
  | Weak_subjectivity_expired
  | Out_of_block_roots_window
  | Unsupported_fork_for_historical

val error_to_string : error -> string

val count_participants : string -> int
(** Counts set bits in the 64-byte [sync_committee_bits] bitvector. *)

val initialize_store :
  genesis_validators_root:string ->
  trusted_block_root:string ->
  fork:fork ->
  bootstrap ->
  (store, error) result
(** Bootstraps a [store] from a trusted checkpoint root (from [Manifest.lc_trust],
    §15.2/§16.1), verifying the header root and [current_sync_committee] Merkle
    branch for [fork]. *)

val process_update :
  ?min_participants:int ->
  current_slot:int ->
  store ->
  update ->
  (store, error) result
(** Validates and applies a [LightClientUpdate]:
    - checks weak subjectivity against [current_slot],
    - checks slot ordering ([finalized <= attested < signature_slot]) via [NmLc],
    - checks sync committee participation (>= 342/512 supermajority by default),
    - verifies the BLS [FastAggregateVerify] signature over the attested header,
    - verifies the finalized header & next sync committee Merkle branches using
      the fork's gindex table from [NmLc],
    - advances [optimistic_header], [finalized_header], and sync committees. *)

val verify_block_root_proof :
  store -> block_root_proof -> (unit, error) result
(** Verifies a self-contained SSZ proof that [block_root] is the canonical
    beacon block root at [target_slot] under [store.finalized_header.state_root],
    supporting both [block_roots] (recent 8192 slots) and [historical_summaries]
    (older slots, Capella+). *)

val clock_drift_ok : store -> local_slot:int -> bool
(** Returns [true] iff [|optimistic_header.slot - local_slot| <= 4] (§15.2). *)

val within_weak_subjectivity : store -> current_slot:int -> bool
(** Returns [true] iff the store has not been offline beyond the ~2-week weak
    subjectivity period (§15.2). *)

val r8_canonical_predicate :
  store ->
  proof_for:(slot:int -> root:string -> block_root_proof option) ->
  slot:int ->
  root:string ->
  bool
(** Bridges directly into [Nmproto.Lc_fresh.cert_predicate]: checks that
    [(slot, root)] has a valid canonical block-root proof under [store]. *)
