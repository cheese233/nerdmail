(** * NerdMail Crypto Core v3 — Ethereum Beacon Chain Light Client Rules (§15.2).

    Formally verified arithmetic and fork-dispatch rules for [lib/nmlc] and
    [nmlc.wasm]:

    - Per-fork generalized indices (Altair/Bellatrix/Capella/Deneb vs Electra),
      matching Ethereum Consensus Specifications (and §15.2: Electra
      FINALIZED_ROOT = 169, CURRENT_SYNC_COMMITTEE = 86,
      NEXT_SYNC_COMMITTEE = 87).
    - Sync committee supermajority: [3 * count >= 2 * 512 <-> count >= 342].
    - Weak subjectivity window (~2 weeks = 100,800 slots) and clock-drift
      threshold (4 slots, §15.2).
    - [block_roots] (recent 8,192 slots) and [historical_summaries] index
      algebra for canonical block-root proofs (§15.2, §10.2, §6.3 R8).
    - Update slot ordering: [finalized_slot <= attested_slot < signature_slot].

    All theorems are proved without axioms or [Admitted]. *)

From Coq Require Import Arith Bool Lia.

(** ** Consensus constants (written as products of small nats so extraction
    stays stdlib-only without referencing Coq's [Decimal] module). *)

Definition SLOTS_PER_EPOCH : nat := 32.
Definition EPOCHS_PER_SYNC_COMMITTEE_PERIOD : nat := 256.
Definition SLOTS_PER_SYNC_COMMITTEE_PERIOD : nat := 32 * 256.
Definition SLOTS_PER_HISTORICAL_ROOT : nat := 32 * 256.
Definition SYNC_COMMITTEE_SIZE : nat := 512.
Definition SYNC_COMMITTEE_SUPERMAJORITY : nat := 342.
Definition MIN_SYNC_COMMITTEE_PARTICIPANTS : nat := 1.
Definition CLOCK_DRIFT_WARN_SLOTS : nat := 4.
Definition WEAK_SUBJECTIVITY_SLOTS : nat := 14 * 72 * 100.

(** ** Consensus forks and generalized indices (§15.2) *)

Inductive fork : Type :=
  | Altair
  | Bellatrix
  | Capella
  | Deneb
  | Electra.

Definition is_electra_or_later (f : fork) : bool :=
  match f with
  | Electra => true
  | _ => false
  end.

Definition has_execution_payload (f : fork) : bool :=
  match f with
  | Capella | Deneb | Electra => true
  | Altair | Bellatrix => false
  end.

Definition finalized_root_gindex (f : fork) : nat :=
  match f with
  | Electra => 169
  | _ => 105
  end.

Definition finalized_root_depth (f : fork) : nat :=
  match f with
  | Electra => 7
  | _ => 6
  end.

Definition finalized_root_index (f : fork) : nat := 41.

Definition current_sync_committee_gindex (f : fork) : nat :=
  match f with
  | Electra => 86
  | _ => 54
  end.

Definition current_sync_committee_depth (f : fork) : nat :=
  match f with
  | Electra => 6
  | _ => 5
  end.

Definition current_sync_committee_index (f : fork) : nat := 22.

Definition next_sync_committee_gindex (f : fork) : nat :=
  match f with
  | Electra => 87
  | _ => 55
  end.

Definition next_sync_committee_depth (f : fork) : nat :=
  match f with
  | Electra => 6
  | _ => 5
  end.

Definition next_sync_committee_index (f : fork) : nat := 23.

Definition block_roots_gindex (f : fork) : nat :=
  match f with
  | Electra => 69
  | _ => 37
  end.

Definition block_roots_depth (f : fork) : nat :=
  match f with
  | Electra => 6
  | _ => 5
  end.

Definition block_roots_index_in_state (f : fork) : nat := 5.

Definition historical_summaries_gindex (f : fork) : nat :=
  match f with
  | Electra => 91
  | Capella | Deneb => 59
  | Altair | Bellatrix => 0
  end.

Definition historical_summaries_depth (f : fork) : nat :=
  match f with
  | Electra => 6
  | Capella | Deneb => 5
  | Altair | Bellatrix => 0
  end.

Definition historical_summaries_index_in_state (f : fork) : nat :=
  match f with
  | Altair | Bellatrix => 0
  | Capella | Deneb | Electra => 27
  end.

Definition execution_payload_gindex (f : fork) : nat :=
  match f with
  | Capella | Deneb | Electra => 25
  | Altair | Bellatrix => 0
  end.

Definition execution_payload_depth (f : fork) : nat :=
  match f with
  | Capella | Deneb | Electra => 4
  | Altair | Bellatrix => 0
  end.

Definition execution_payload_index (f : fork) : nat :=
  match f with
  | Capella | Deneb | Electra => 9
  | Altair | Bellatrix => 0
  end.

(** ** Proof that every gindex matches [2^depth + index] *)

Lemma finalized_root_gindex_spec : forall f,
  finalized_root_gindex f =
    Nat.pow 2 (finalized_root_depth f) + finalized_root_index f.
Proof. destruct f; reflexivity. Qed.

Lemma current_sync_committee_gindex_spec : forall f,
  current_sync_committee_gindex f =
    Nat.pow 2 (current_sync_committee_depth f) + current_sync_committee_index f.
Proof. destruct f; reflexivity. Qed.

Lemma next_sync_committee_gindex_spec : forall f,
  next_sync_committee_gindex f =
    Nat.pow 2 (next_sync_committee_depth f) + next_sync_committee_index f.
Proof. destruct f; reflexivity. Qed.

Lemma block_roots_gindex_spec : forall f,
  block_roots_gindex f =
    Nat.pow 2 (block_roots_depth f) + block_roots_index_in_state f.
Proof. destruct f; reflexivity. Qed.

Lemma historical_summaries_gindex_spec : forall f,
  has_execution_payload f = true ->
  historical_summaries_gindex f =
    Nat.pow 2 (historical_summaries_depth f) + historical_summaries_index_in_state f.
Proof. destruct f; simpl; try discriminate; reflexivity. Qed.

Lemma execution_payload_gindex_spec : forall f,
  has_execution_payload f = true ->
  execution_payload_gindex f =
    Nat.pow 2 (execution_payload_depth f) + execution_payload_index f.
Proof. destruct f; simpl; try discriminate; reflexivity. Qed.

(** ** Slot, epoch, period, and supermajority rules *)

Definition epoch_of_slot (s : nat) : nat := s / SLOTS_PER_EPOCH.

Definition sync_committee_period (s : nat) : nat :=
  s / SLOTS_PER_SYNC_COMMITTEE_PERIOD.

Definition has_supermajority (participants : nat) : bool :=
  Nat.leb SYNC_COMMITTEE_SUPERMAJORITY participants.

Theorem supermajority_iff : forall n,
  has_supermajority n = true <-> 3 * n >= 2 * SYNC_COMMITTEE_SIZE.
Proof.
  intro n. unfold has_supermajority, SYNC_COMMITTEE_SUPERMAJORITY, SYNC_COMMITTEE_SIZE.
  rewrite Nat.leb_le. lia.
Qed.

Definition within_weak_subjectivity (current_slot finalized_slot : nat) : bool :=
  andb (Nat.leb finalized_slot current_slot)
       (Nat.leb (current_slot - finalized_slot) WEAK_SUBJECTIVITY_SLOTS).

Theorem within_weak_subjectivity_iff : forall cur fin,
  within_weak_subjectivity cur fin = true <->
    fin <= cur /\ cur - fin <= WEAK_SUBJECTIVITY_SLOTS.
Proof.
  intros cur fin. unfold within_weak_subjectivity.
  rewrite andb_true_iff, !Nat.leb_le. tauto.
Qed.

Definition clock_drift_ok (lc_slot local_slot : nat) : bool :=
  let diff :=
    if Nat.leb lc_slot local_slot then local_slot - lc_slot
    else lc_slot - local_slot
  in
  Nat.leb diff CLOCK_DRIFT_WARN_SLOTS.

Theorem clock_drift_sym : forall a b,
  clock_drift_ok a b = clock_drift_ok b a.
Proof.
  intros a b. unfold clock_drift_ok.
  destruct (Nat.leb a b) eqn:Hab; destruct (Nat.leb b a) eqn:Hba;
    rewrite ?Nat.leb_le, ?Nat.leb_gt in *;
    try (assert (a = b) by lia; subst; reflexivity);
    reflexivity.
Qed.

(** ** Block-root proof index algebra (§15.2) *)

Definition in_block_roots_window (finalized_slot target_slot : nat) : bool :=
  andb (Nat.ltb target_slot finalized_slot)
       (Nat.leb (finalized_slot - target_slot) SLOTS_PER_HISTORICAL_ROOT).

Definition block_roots_slot_index (target_slot : nat) : nat :=
  target_slot mod SLOTS_PER_HISTORICAL_ROOT.

Theorem block_roots_slot_index_lt : forall s,
  block_roots_slot_index s < SLOTS_PER_HISTORICAL_ROOT.
Proof.
  intro s. unfold block_roots_slot_index, SLOTS_PER_HISTORICAL_ROOT.
  apply Nat.mod_upper_bound. discriminate.
Qed.

Theorem block_roots_window_unique : forall fin s1 s2,
  in_block_roots_window fin s1 = true ->
  in_block_roots_window fin s2 = true ->
  block_roots_slot_index s1 = block_roots_slot_index s2 ->
  s1 = s2.
Proof.
  intros fin s1 s2 H1 H2 Hmod.
  unfold in_block_roots_window in H1, H2.
  rewrite andb_true_iff, Nat.ltb_lt, Nat.leb_le in H1, H2.
  unfold block_roots_slot_index in Hmod.
  pose proof (Nat.div_mod s1 SLOTS_PER_HISTORICAL_ROOT ltac:(discriminate)) as E1.
  pose proof (Nat.div_mod s2 SLOTS_PER_HISTORICAL_ROOT ltac:(discriminate)) as E2.
  set (N := SLOTS_PER_HISTORICAL_ROOT) in *.
  assert (HN : N > 0) by (unfold N; lia).
  destruct (Nat.lt_trichotomy (s1 / N) (s2 / N)) as [Hlt | [Heq | Hgt]]; nia.
Qed.

Definition historical_summary_index (capella_start_slot target_slot : nat) : nat :=
  (target_slot - capella_start_slot) / SLOTS_PER_HISTORICAL_ROOT.

(** ** Light client update slot ordering *)

Definition update_slots_valid (signature_slot attested_slot finalized_slot : nat) : bool :=
  andb (Nat.leb finalized_slot attested_slot)
       (Nat.ltb attested_slot signature_slot).

Theorem update_slots_valid_iff : forall sig_s att_s fin_s,
  update_slots_valid sig_s att_s fin_s = true <->
    fin_s <= att_s /\ att_s < sig_s.
Proof.
  intros sig_s att_s fin_s. unfold update_slots_valid.
  rewrite andb_true_iff, Nat.leb_le, Nat.ltb_lt. tauto.
Qed.

Definition period_matches_store (store_period sig_slot : nat) (has_next : bool) : bool :=
  let sp := sync_committee_period sig_slot in
  orb (Nat.eqb sp store_period)
      (andb has_next (Nat.eqb sp (store_period + 1))).
