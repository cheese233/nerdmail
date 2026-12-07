
val coq_SLOTS_PER_EPOCH : int

val coq_EPOCHS_PER_SYNC_COMMITTEE_PERIOD : int

val coq_SLOTS_PER_SYNC_COMMITTEE_PERIOD : int

val coq_SLOTS_PER_HISTORICAL_ROOT : int

val coq_SYNC_COMMITTEE_SIZE : int

val coq_SYNC_COMMITTEE_SUPERMAJORITY : int

val coq_MIN_SYNC_COMMITTEE_PARTICIPANTS : int

val coq_CLOCK_DRIFT_WARN_SLOTS : int

val coq_WEAK_SUBJECTIVITY_SLOTS : int

type fork =
| Altair
| Bellatrix
| Capella
| Deneb
| Electra

val fork_rect : 'a1 -> 'a1 -> 'a1 -> 'a1 -> 'a1 -> fork -> 'a1

val fork_rec : 'a1 -> 'a1 -> 'a1 -> 'a1 -> 'a1 -> fork -> 'a1

val is_electra_or_later : fork -> bool

val has_execution_payload : fork -> bool

val finalized_root_gindex : fork -> int

val finalized_root_depth : fork -> int

val finalized_root_index : fork -> int

val current_sync_committee_gindex : fork -> int

val current_sync_committee_depth : fork -> int

val current_sync_committee_index : fork -> int

val next_sync_committee_gindex : fork -> int

val next_sync_committee_depth : fork -> int

val next_sync_committee_index : fork -> int

val block_roots_gindex : fork -> int

val block_roots_depth : fork -> int

val block_roots_index_in_state : fork -> int

val historical_summaries_gindex : fork -> int

val historical_summaries_depth : fork -> int

val historical_summaries_index_in_state : fork -> int

val execution_payload_gindex : fork -> int

val execution_payload_depth : fork -> int

val execution_payload_index : fork -> int

val epoch_of_slot : int -> int

val sync_committee_period : int -> int

val has_supermajority : int -> bool

val within_weak_subjectivity : int -> int -> bool

val clock_drift_ok : int -> int -> bool

val in_block_roots_window : int -> int -> bool

val block_roots_slot_index : int -> int

val historical_summary_index : int -> int -> int

val update_slots_valid : int -> int -> int -> bool

val period_matches_store : int -> int -> bool -> bool
