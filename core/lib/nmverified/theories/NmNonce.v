(** * NmNonce — NMC3 payload chunking and the nonce schedule (spec §8.2).

    Spec §8.1 chunks the payload into blocks of [chunk] bytes (header field 4
    "chunk", default 65536) and seals each block separately; §8.2 derives the
    per-block nonce as

      nonce_i = NP ‖ u32be(i) ‖ (i == last ? 0x01 : 0x00)          (12 bytes)

    where [NP] is a 7-byte KDF output and [i] is the block index.  This file
    models the *arithmetic* of that schedule: the number of blocks, the byte
    ranges each block covers, the big-endian index encoding and the injectivity
    of the map [i ↦ nonce_i].  The AEAD itself is phase P4 and the container
    encoding is P8; here everything is over lengths and small naturals.

    Conventions:
    - [sum_range f k] is Σ_{i<k} f i (the extraction is a simple fixpoint);
    - [u32be i] is the four-byte big-endian representation of [i] for
      [i < 2^32]; the reconstruction theorem is the only "byte-level" fact and
      is what makes nonce injectivity provable at this layer. *)

Require Import Coq.Arith.PeanoNat.
Require Import Coq.Lists.List.
Require Import Coq.micromega.Lia.
Require Import NmTime.

Import List.ListNotations.
Open Scope list_scope.

(** ** Sums over an initial segment *)

Fixpoint sum_range (f : nat -> nat) (k : nat) : nat :=
  match k with
  | 0 => 0
  | S k' => sum_range f k' + f k'
  end.

Lemma sum_range_succ : forall f k, sum_range f (S k) = sum_range f k + f k.
Proof. reflexivity. Qed.

Lemma sum_range_ext : forall (f g : nat -> nat) k,
  (forall i, i < k -> f i = g i) -> sum_range f k = sum_range g k.
Proof.
  intros f g k. revert f g. induction k as [|k IH]; intros f g H.
  - reflexivity.
  - rewrite !sum_range_succ. rewrite (H k ltac:(lia)).
    rewrite (IH f g ltac:(intros i Hi; apply H; lia)). reflexivity.
Qed.

Lemma sum_range_const : forall c k, sum_range (fun _ => c) k = k * c.
Proof.
  intros c k. induction k as [|k IH]; simpl.
  - reflexivity.
  - rewrite IH. nia.
Qed.

(** ** Chunk count: ceil(len / chunk), and zero when either side is zero. *)

Definition nchunks (len chunk : nat) : nat :=
  match len, chunk with
  | 0, _ => 0
  | _, 0 => 0
  | _, _ => (len + chunk - 1) / chunk
  end.

Lemma nchunks_zero : forall len chunk,
  len = 0 \/ chunk = 0 -> nchunks len chunk = 0.
Proof.
  intros len chunk [H | H]; subst.
  - reflexivity.
  - destruct len; reflexivity.
Qed.

Lemma nchunks_ceil : forall len chunk, 0 < len -> 0 < chunk ->
  nchunks len chunk = (len + chunk - 1) / chunk.
Proof.
  intros len chunk Hlen Hchunk.
  destruct len as [|len']; [lia|]. destruct chunk as [|chunk']; [lia|].
  reflexivity.
Qed.

Lemma nchunks_pos : forall len chunk, 0 < len -> 0 < chunk ->
  0 < nchunks len chunk.
Proof.
  intros len chunk Hlen Hchunk.
  rewrite (nchunks_ceil len chunk Hlen Hchunk).
  assert (H1 : (1 * chunk) / chunk <= (len + chunk - 1) / chunk)
    by (apply Nat.div_le_mono; lia).
  rewrite Nat.div_mul in H1; [lia | lia].
Qed.

Lemma nchunks_mul_ge : forall len chunk, 0 < len -> 0 < chunk ->
  len <= nchunks len chunk * chunk.
Proof.
  intros len chunk Hlen Hchunk.
  rewrite (nchunks_ceil len chunk Hlen Hchunk).
  set (a := len + chunk - 1).
  assert (Ha : a = chunk * (a / chunk) + a mod chunk)
    by (subst a; apply Nat.div_mod; lia).
  pose proof (Nat.mod_upper_bound a chunk ltac:(lia)) as Hmod.
  nia.
Qed.

Lemma nchunks_pred_mul_lt : forall len chunk, 0 < len -> 0 < chunk ->
  (nchunks len chunk - 1) * chunk < len.
Proof.
  intros len chunk Hlen Hchunk.
  rewrite (nchunks_ceil len chunk Hlen Hchunk).
  set (a := len + chunk - 1).
  assert (Ha : a = chunk * (a / chunk) + a mod chunk)
    by (subst a; apply Nat.div_mod; lia).
  pose proof (Nat.mod_upper_bound a chunk ltac:(lia)) as Hmod.
  rewrite (Nat.mul_sub_distr_r (a / chunk) 1 chunk).
  nia.
Qed.

Lemma nchunks_le_len : forall len chunk, nchunks len chunk <= len.
Proof.
  intros len chunk.
  destruct len as [|len'].
  - rewrite nchunks_zero; [lia | left; reflexivity].
  - destruct chunk as [|chunk'].
    + rewrite nchunks_zero; [lia | right; reflexivity].
    + pose proof (nchunks_pred_mul_lt (S len') (S chunk') ltac:(lia) ltac:(lia)) as H.
      nia.
Qed.

Lemma nchunks_bound : forall len chunk, len < pow2 32 ->
  nchunks len chunk <= pow2 32.
Proof.
  intros len chunk H. pose proof (nchunks_le_len len chunk). lia.
Qed.

(** ** Blocks: offsets and truncated lengths *)

Definition chunk_off (chunk i : nat) : nat := i * chunk.

Definition chunk_len (len chunk i : nat) : nat :=
  Nat.min chunk (len - i * chunk).

Lemma chunk_off_strict : forall chunk i j,
  0 < chunk -> i < j -> chunk_off chunk i < chunk_off chunk j.
Proof.
  intros chunk i j Hc Hij. unfold chunk_off.
  apply Nat.mul_lt_mono_pos_r; auto.
Qed.

Lemma chunk_len_le : forall len chunk i, chunk_len len chunk i <= chunk.
Proof. intros. unfold chunk_len. apply Nat.le_min_l. Qed.

Lemma chunk_len_pos : forall len chunk i,
  0 < chunk -> i < nchunks len chunk -> 0 < chunk_len len chunk i.
Proof.
  intros len chunk i Hc Hi.
  assert (Hni : i * chunk < len).
  { destruct len as [|len'].
    - simpl in Hi. lia.
    - destruct chunk as [|chunk'].
      + simpl in Hi. lia.
      + pose proof (nchunks_pred_mul_lt (S len') (S chunk') ltac:(lia) ltac:(lia)) as Hk.
        assert (Hpred : i <= nchunks (S len') (S chunk') - 1) by lia.
        pose proof (Nat.mul_le_mono_r i (nchunks (S len') (S chunk') - 1)
                      (S chunk') Hpred).
        lia. }
  unfold chunk_len.
  apply (Nat.min_case chunk (len - i * chunk) (fun x => 0 < x)); lia.
Qed.

(** Every block except the last one is full. *)

Lemma chunk_len_full : forall len chunk i,
  0 < chunk -> i + 1 < nchunks len chunk -> chunk_len len chunk i = chunk.
Proof.
  intros len chunk i Hc Hi.
  assert (Hle : chunk <= len - i * chunk).
  { destruct len as [|len'].
    - simpl in Hi. lia.
    - destruct chunk as [|chunk'].
      + simpl in Hi. lia.
      + pose proof (nchunks_pred_mul_lt (S len') (S chunk') ltac:(lia) ltac:(lia)) as Hk.
        assert (Hle2 : i + 1 <= nchunks (S len') (S chunk') - 1) by lia.
        pose proof (Nat.mul_le_mono_r (i + 1) (nchunks (S len') (S chunk') - 1)
                      (S chunk') Hle2).
        nia. }
  unfold chunk_len. apply Nat.min_l. exact Hle.
Qed.

Lemma chunk_len_last : forall len chunk,
  0 < len -> 0 < chunk ->
  chunk_len len chunk (nchunks len chunk - 1) = len - (nchunks len chunk - 1) * chunk.
Proof.
  intros len chunk Hlen Hchunk.
  assert (Hle : len - (nchunks len chunk - 1) * chunk <= chunk).
  { pose proof (nchunks_mul_ge len chunk Hlen Hchunk) as Hge.
    pose proof (nchunks_pos len chunk Hlen Hchunk) as Hpos.
    assert (Hk : nchunks len chunk = S (nchunks len chunk - 1)) by lia.
    nia. }
  unfold chunk_len. apply Nat.min_r. exact Hle.
Qed.

Theorem chunk_partition_sum : forall len chunk,
  0 < chunk -> 0 < len ->
  sum_range (chunk_len len chunk) (nchunks len chunk) = len.
Proof.
  intros len chunk Hc Hlen.
  set (k := nchunks len chunk).
  assert (Hk : 0 < k) by (subst k; apply nchunks_pos; auto).
  assert (Hge : len <= k * chunk) by (subst k; apply nchunks_mul_ge; auto).
  assert (Hlt : (k - 1) * chunk < len) by (subst k; apply nchunks_pred_mul_lt; auto).
  assert (Hpred : k = S (k - 1)) by lia.
  rewrite Hpred, sum_range_succ.
  assert (Hfull : sum_range (chunk_len len chunk) (k - 1) = (k - 1) * chunk).
  { rewrite <- sum_range_const.
    apply sum_range_ext. intros i Hi.
    unfold chunk_len. apply Nat.min_l.
    assert (Hi1 : i + 1 <= k - 1) by lia.
    pose proof (Nat.mul_le_mono_r (i + 1) (k - 1) chunk Hi1).
    nia. }
  rewrite Hfull.
  assert (Hlast : chunk_len len chunk (k - 1) = len - (k - 1) * chunk).
  { unfold chunk_len. apply Nat.min_r. nia. }
  rewrite Hlast. nia.
Qed.

(** The full statement of the deliverable: the blocks partition [0, len), each
    is non-empty and at most [chunk] bytes, every block but the last is full,
    and the offsets increase strictly. *)

Theorem chunk_partition : forall len chunk,
  0 < len -> 0 < chunk ->
  sum_range (chunk_len len chunk) (nchunks len chunk) = len /\
  (forall i, i < nchunks len chunk -> 0 < chunk_len len chunk i) /\
  (forall i, chunk_len len chunk i <= chunk) /\
  (forall i, i + 1 < nchunks len chunk -> chunk_len len chunk i = chunk) /\
  (forall i j, i < j -> j < nchunks len chunk ->
     chunk_off chunk i < chunk_off chunk j).
Proof.
  intros len chunk Hlen Hchunk.
  split; [apply chunk_partition_sum; auto|].
  split; [intros i Hi; apply chunk_len_pos; auto|].
  split; [intros i; apply chunk_len_le|].
  split; [intros i Hi; apply chunk_len_full; auto|].
  intros i j Hij Hj. apply chunk_off_strict; auto.
Qed.

(** ** The big-endian 32-bit index *)

Definition u32_byte (i k : nat) : nat := (i / pow2 (8 * k)) mod 256.

Definition u32be (i : nat) : list nat :=
  [u32_byte i 3; u32_byte i 2; u32_byte i 1; u32_byte i 0].

Definition u32val (l : list nat) : nat :=
  match l with
  | [a; b; c; d] => a * pow2 24 + b * pow2 16 + c * pow2 8 + d
  | _ => 0
  end.

Lemma u32be_len : forall i, length (u32be i) = 4.
Proof. intros i. reflexivity. Qed.

Lemma pow2_32_eq : pow2 32 = 256 * (256 * (256 * 256)).
Proof.
  assert (H8 : pow2 8 = 256) by reflexivity.
  assert (E : 32 = 8 + 8 + 8 + 8) by lia.
  rewrite E. rewrite !pow2_add. rewrite H8. nia.
Qed.

Lemma div256_lt : forall i, i < pow2 32 -> i / 256 / 256 / 256 < 256.
Proof.
  intros i Hi.
  rewrite pow2_32_eq in Hi.
  apply Nat.div_lt_upper_bound; [lia|].
  apply Nat.div_lt_upper_bound; [lia|].
  apply Nat.div_lt_upper_bound; [lia|].
  lia.
Qed.

Lemma pow2_8_eq : pow2 8 = 256.
Proof. reflexivity. Qed.

Lemma pow2_16_eq : pow2 16 = 256 * 256.
Proof.
  assert (H8 : pow2 8 = 256) by reflexivity.
  assert (E : 16 = 8 + 8) by lia.
  rewrite E, pow2_add, H8. nia.
Qed.

Lemma pow2_24_eq : pow2 24 = 256 * (256 * 256).
Proof.
  assert (H8 : pow2 8 = 256) by reflexivity.
  assert (E : 24 = 8 + 8 + 8) by lia.
  rewrite E, !pow2_add, H8. nia.
Qed.

Lemma pow2_0_eq : pow2 0 = 1.
Proof. reflexivity. Qed.

Lemma u32be_value : forall i, i < pow2 32 -> u32val (u32be i) = i.
Proof.
  intros i Hi.
  unfold u32be, u32val, u32_byte.
  change ((i / pow2 24) mod 256 * pow2 24 +
          (i / pow2 16) mod 256 * pow2 16 +
          (i / pow2 8) mod 256 * pow2 8 +
          (i / pow2 0) mod 256 = i).
  rewrite pow2_8_eq, pow2_16_eq, pow2_24_eq, pow2_0_eq, Nat.div_1_r.
  set (r0 := i mod 256).
  set (q0 := i / 256).
  assert (H0 : i = 256 * q0 + r0).
  { subst q0 r0. apply Nat.div_mod. lia. }
  set (r1 := q0 mod 256).
  set (q1 := q0 / 256).
  assert (H1 : q0 = 256 * q1 + r1).
  { subst q1 r1. apply Nat.div_mod. lia. }
  set (r2 := q1 mod 256).
  set (q2 := q1 / 256).
  assert (H2 : q1 = 256 * q2 + r2).
  { subst q2 r2. apply Nat.div_mod. lia. }
  assert (Hq2 : q2 < 256) by (subst q2 q1 q0; apply div256_lt; auto).
  (* the two non-trivial digit identities *)
  assert (E3 : i / (256 * (256 * 256)) = q2).
  { rewrite <- (Nat.div_div i 256 (256 * 256) ltac:(lia) ltac:(lia)).
    rewrite <- (Nat.div_div (i / 256) 256 256 ltac:(lia) ltac:(lia)).
    subst q2 q1 q0. reflexivity. }
  assert (E2 : i / (256 * 256) = q1).
  { rewrite <- (Nat.div_div i 256 256 ltac:(lia) ltac:(lia)).
    subst q1 q0. reflexivity. }
  rewrite E3, E2.
  rewrite (Nat.mod_small q2 256 Hq2).
  subst r0 r1 r2. nia.
Qed.

Lemma u32be_inj : forall i j, i < pow2 32 -> j < pow2 32 ->
  u32be i = u32be j -> i = j.
Proof.
  intros i j Hi Hj Heq.
  rewrite <- (u32be_value i Hi).
  rewrite <- (u32be_value j Hj).
  rewrite Heq. reflexivity.
Qed.

(** ** The nonce schedule *)

Definition nonce_suffix (i : nat) (is_last : bool) : list nat :=
  u32be i ++ [if is_last then 1 else 0].

Definition nonce (prefix : list nat) (i : nat) (is_last : bool) : list nat :=
  prefix ++ nonce_suffix i is_last.

Lemma nonce_len : forall prefix i is_last,
  length prefix = 7 -> length (nonce prefix i is_last) = 12.
Proof.
  intros prefix i is_last H. unfold nonce, nonce_suffix.
  rewrite app_length, app_length, H, u32be_len. simpl. lia.
Qed.

Lemma nchunks_index_bound : forall len chunk i, len < pow2 32 ->
  i < nchunks len chunk -> i < pow2 32.
Proof.
  intros len chunk i Hlen Hi.
  pose proof (nchunks_bound len chunk Hlen). lia.
Qed.

(** Same prefix and same index: the nonce is determined; different indices give
    different nonces.  This is the arithmetic content of §8.2 ("nonce_i = NP ‖
    u32be(i) ‖ flag"). *)

Lemma nonce_i_inj : forall prefix i j a b,
  i < pow2 32 -> j < pow2 32 ->
  nonce prefix i a = nonce prefix j b -> i = j.
Proof.
  intros prefix i j a b Hi Hj H.
  unfold nonce in H.
  apply app_inv_head in H.
  unfold nonce_suffix in H.
  assert (Hx : u32be i = u32be j).
  { destruct (app_inj_tail (u32be i) (u32be j)
                (if a then 1 else 0) (if b then 1 else 0) H) as [H1 H2].
    exact H1. }
  apply u32be_inj; auto.
Qed.

(** The flag byte distinguishes the last block from every other block. *)

Lemma nonce_flag_diff : forall prefix i j,
  nonce prefix i true <> nonce prefix j false.
Proof.
  intros prefix i j H.
  unfold nonce in H.
  apply app_inv_head in H.
  unfold nonce_suffix in H.
  destruct (app_inj_tail (u32be i) (u32be j) 1 0 H) as [_ Hf].
  discriminate Hf.
Qed.

(** ** "last" is the final block index *)

Definition chunk_is_last (len chunk i : nat) : bool :=
  Nat.eqb i (nchunks len chunk - 1).

Lemma chunk_is_last_spec : forall len chunk i,
  i < nchunks len chunk ->
  chunk_is_last len chunk i = true <-> i = nchunks len chunk - 1.
Proof.
  intros len chunk i Hi. unfold chunk_is_last. apply Nat.eqb_eq.
Qed.

Lemma chunk_is_last_iff : forall len chunk i,
  i < nchunks len chunk ->
  chunk_is_last len chunk i = true -> i = nchunks len chunk - 1.
Proof. intros len chunk i Hi H. apply (proj1 (chunk_is_last_spec len chunk i Hi)); auto. Qed.

Theorem last_flag_unique : forall len chunk i j,
  0 < chunk -> i < nchunks len chunk -> j < nchunks len chunk ->
  chunk_is_last len chunk i = true -> chunk_is_last len chunk j = true -> i = j.
Proof.
  intros len chunk i j Hc Hi Hj Hi' Hj'.
  apply (chunk_is_last_iff len chunk i Hi) in Hi'.
  apply (chunk_is_last_iff len chunk j Hj) in Hj'.
  lia.
Qed.

Lemma last_flag_exists : forall len chunk,
  chunk_is_last len chunk (nchunks len chunk - 1) = true.
Proof.
  intros len chunk. unfold chunk_is_last. apply Nat.eqb_eq. reflexivity.
Qed.

(** ** All chunk nonces of one message are distinct *)

Definition message_nonces (prefix : list nat) (len chunk : nat) : list (list nat) :=
  map (fun i => nonce prefix i (chunk_is_last len chunk i))
      (seq 0 (nchunks len chunk)).

Lemma nodup_map : forall (A B : Type) (f : A -> B) (l : list A),
  NoDup l ->
  (forall x y, In x l -> In y l -> f x = f y -> x = y) ->
  NoDup (map f l).
Proof.
  intros A B f l. induction l as [|x xs IH]; intros Hnd Hinj.
  - simpl. constructor.
  - simpl. apply NoDup_cons_iff in Hnd. destruct Hnd as [Hnotin Hnd].
    apply NoDup_cons.
    + intro Hin.
      apply in_map_iff in Hin. destruct Hin as [y [Hy Hiny]].
      assert (Hxy : x = y).
      { apply Hinj.
        - left; reflexivity.
        - right; exact Hiny.
        - symmetry; exact Hy. }
      subst y. apply Hnotin. exact Hiny.
    + apply IH; [exact Hnd |].
      intros a b Ha Hb. apply Hinj; right; auto.
Qed.

Theorem nonce_distinct : forall prefix len chunk,
  len < pow2 32 -> 0 < len -> 0 < chunk ->
  NoDup (message_nonces prefix len chunk).
Proof.
  intros prefix len chunk Hlen Hpos Hc.
  unfold message_nonces.
  apply nodup_map.
  - apply seq_NoDup.
  - intros x y Hx Hy Heq.
    apply in_seq in Hx. apply in_seq in Hy.
    apply (nonce_i_inj prefix x y
             (chunk_is_last len chunk x) (chunk_is_last len chunk y)).
    + apply (nchunks_index_bound len chunk x Hlen). lia.
    + apply (nchunks_index_bound len chunk y Hlen). lia.
    + exact Heq.
Qed.