(** * NmChaCha — machine-checked soundness of [NmGen.chacha20_block_prog].

    Proof-only theory (built by [check-coq.sh], not extracted).
    Proves that running the v128 IR program [NmGen.chacha20_block_prog] on four
    128-bit row registers computes the exact 16-word RFC 8439 §2.3 ChaCha20
    block function (20 rounds + feed-forward 32-bit addition).

    Zero axioms; [Print Assumptions chacha20_block_prog_correct] is closed. *)

Require Import Coq.Lists.List.
Require Import Coq.Bool.Bool.
Require Import Coq.Arith.PeanoNat.
Require Import Coq.micromega.Lia.
Require Import NmGen.
Import ListNotations.

(** ** 1. Independent RFC 8439 scalar ChaCha20 specification on 32-bit bit lists *)

Definition w32 := list bool.
Definition wf32 (w : w32) : Prop := length w = 32.

Definition w32_add (a b : w32) : w32 :=
  bits 32 ((of_bits a + of_bits b) mod pow2 32).

Definition w32_xor (a b : w32) : w32 := zip_bb xorb a b.

Definition w32_rotl (k : nat) (w : w32) : w32 :=
  skipn (32 - k) w ++ firstn (32 - k) w.

Lemma w32_add_wf : forall a b, wf32 (w32_add a b).
Proof. intros a b. unfold wf32, w32_add. apply bits_length. Qed.

Arguments w32_add : simpl never.
Arguments w32_xor : simpl never.
Arguments w32_rotl : simpl never.
Arguments pow2 : simpl never.

Lemma w32_xor_wf : forall a b, wf32 a -> wf32 b -> wf32 (w32_xor a b).
Proof.
  intros a b Ha Hb. unfold wf32, w32_xor in *.
  rewrite zip_bb_length, Ha, Hb. reflexivity.
Qed.

Lemma w32_rotl_wf : forall k w, k <= 32 -> wf32 w -> wf32 (w32_rotl k w).
Proof.
  intros k w Hk Hw. unfold wf32, w32_rotl in *.
  rewrite app_length, skipn_length, firstn_length, Hw. lia.
Qed.

Definition qr_spec (a b c d : w32) : w32 * w32 * w32 * w32 :=
  let a1 := w32_add a b in
  let d1 := w32_rotl 16 (w32_xor d a1) in
  let c1 := w32_add c d1 in
  let b1 := w32_rotl 12 (w32_xor b c1) in
  let a2 := w32_add a1 b1 in
  let d2 := w32_rotl 8 (w32_xor d1 a2) in
  let c2 := w32_add c1 d2 in
  let b2 := w32_rotl 7 (w32_xor b1 c2) in
  (a2, b2, c2, d2).

Record chacha_state : Type := mkCC {
  s0 : w32; s1 : w32; s2 : w32; s3 : w32;
  s4 : w32; s5 : w32; s6 : w32; s7 : w32;
  s8 : w32; s9 : w32; s10 : w32; s11 : w32;
  s12 : w32; s13 : w32; s14 : w32; s15 : w32
}.

Definition wf_cc (st : chacha_state) : Prop :=
  wf32 (s0 st) /\ wf32 (s1 st) /\ wf32 (s2 st) /\ wf32 (s3 st) /\
  wf32 (s4 st) /\ wf32 (s5 st) /\ wf32 (s6 st) /\ wf32 (s7 st) /\
  wf32 (s8 st) /\ wf32 (s9 st) /\ wf32 (s10 st) /\ wf32 (s11 st) /\
  wf32 (s12 st) /\ wf32 (s13 st) /\ wf32 (s14 st) /\ wf32 (s15 st).

Definition col_round_spec (st : chacha_state) : chacha_state :=
  let '(a0, b0, c0, d0) := qr_spec (s0 st) (s4 st) (s8 st) (s12 st) in
  let '(a1, b1, c1, d1) := qr_spec (s1 st) (s5 st) (s9 st) (s13 st) in
  let '(a2, b2, c2, d2) := qr_spec (s2 st) (s6 st) (s10 st) (s14 st) in
  let '(a3, b3, c3, d3) := qr_spec (s3 st) (s7 st) (s11 st) (s15 st) in
  mkCC a0 a1 a2 a3 b0 b1 b2 b3 c0 c1 c2 c3 d0 d1 d2 d3.

Definition diag_round_spec (st : chacha_state) : chacha_state :=
  let '(a0, b1, c2, d3) := qr_spec (s0 st) (s5 st) (s10 st) (s15 st) in
  let '(a1, b2, c3, d0) := qr_spec (s1 st) (s6 st) (s11 st) (s12 st) in
  let '(a2, b3, c0, d1) := qr_spec (s2 st) (s7 st) (s8 st) (s13 st) in
  let '(a3, b0, c1, d2) := qr_spec (s3 st) (s4 st) (s9 st) (s14 st) in
  mkCC a0 a1 a2 a3 b0 b1 b2 b3 c0 c1 c2 c3 d0 d1 d2 d3.

Definition double_round_spec (st : chacha_state) : chacha_state :=
  diag_round_spec (col_round_spec st).

Fixpoint iter_dr (n : nat) (st : chacha_state) : chacha_state :=
  match n with
  | 0 => st
  | S n' => iter_dr n' (double_round_spec st)
  end.

Definition add_state_spec (a b : chacha_state) : chacha_state :=
  mkCC
    (w32_add (s0 a) (s0 b)) (w32_add (s1 a) (s1 b))
    (w32_add (s2 a) (s2 b)) (w32_add (s3 a) (s3 b))
    (w32_add (s4 a) (s4 b)) (w32_add (s5 a) (s5 b))
    (w32_add (s6 a) (s6 b)) (w32_add (s7 a) (s7 b))
    (w32_add (s8 a) (s8 b)) (w32_add (s9 a) (s9 b))
    (w32_add (s10 a) (s10 b)) (w32_add (s11 a) (s11 b))
    (w32_add (s12 a) (s12 b)) (w32_add (s13 a) (s13 b))
    (w32_add (s14 a) (s14 b)) (w32_add (s15 a) (s15 b)).

Definition chacha20_block_spec (init : chacha_state) : chacha_state :=
  add_state_spec (iter_dr 10 init) init.

(** ** 2. Packing 4 x 32-bit words into a Vec128 and lane-level lemmas *)

Definition pack4 (w0 w1 w2 w3 : w32) : Vec128 := w0 ++ w1 ++ w2 ++ w3.

Lemma pack4_length : forall w0 w1 w2 w3,
  wf32 w0 -> wf32 w1 -> wf32 w2 -> wf32 w3 ->
  length (pack4 w0 w1 w2 w3) = 128.
Proof.
  intros w0 w1 w2 w3 H0 H1 H2 H3. unfold pack4, wf32 in *.
  rewrite !app_length, H0, H1, H2, H3. reflexivity.
Qed.

Lemma firstn_app_exact : forall (A : Type) (l1 l2 : list A) n,
  length l1 = n -> firstn n (l1 ++ l2) = l1.
Proof.
  intros A l1 l2 n H. subst. rewrite firstn_app, firstn_all, Nat.sub_diag.
  simpl. rewrite app_nil_r. reflexivity.
Qed.

Lemma skipn_app_exact : forall (A : Type) (l1 l2 : list A) n,
  length l1 = n -> skipn n (l1 ++ l2) = l2.
Proof.
  intros A l1 l2 n H. subst. rewrite skipn_app, skipn_all, Nat.sub_diag.
  reflexivity.
Qed.

Lemma firstn_pack4_0 : forall w0 w1 w2 w3,
  wf32 w0 -> firstn 32 (pack4 w0 w1 w2 w3) = w0.
Proof. intros. apply firstn_app_exact; assumption. Qed.

Lemma skipn_pack4_32 : forall w0 w1 w2 w3,
  wf32 w0 -> skipn 32 (pack4 w0 w1 w2 w3) = w1 ++ w2 ++ w3.
Proof. intros. apply skipn_app_exact; assumption. Qed.

Lemma skipn_pack4_64 : forall w0 w1 w2 w3,
  wf32 w0 -> wf32 w1 -> skipn 64 (pack4 w0 w1 w2 w3) = w2 ++ w3.
Proof.
  intros w0 w1 w2 w3 H0 H1. unfold pack4.
  replace (w0 ++ w1 ++ w2 ++ w3) with ((w0 ++ w1) ++ (w2 ++ w3)) by (rewrite !app_assoc; reflexivity).
  apply skipn_app_exact. rewrite app_length, H0, H1. reflexivity.
Qed.

Lemma skipn_pack4_96 : forall w0 w1 w2 w3,
  wf32 w0 -> wf32 w1 -> wf32 w2 -> skipn 96 (pack4 w0 w1 w2 w3) = w3.
Proof.
  intros w0 w1 w2 w3 H0 H1 H2. unfold pack4.
  replace (w0 ++ w1 ++ w2 ++ w3) with ((w0 ++ w1 ++ w2) ++ w3) by (rewrite !app_assoc; reflexivity).
  apply skipn_app_exact. rewrite !app_length, H0, H1, H2. reflexivity.
Qed.

Lemma lane32_pack4 : forall w0 w1 w2 w3,
  wf32 w0 -> wf32 w1 -> wf32 w2 -> wf32 w3 ->
  lane32 0 (pack4 w0 w1 w2 w3) = of_bits w0 /\
  lane32 1 (pack4 w0 w1 w2 w3) = of_bits w1 /\
  lane32 2 (pack4 w0 w1 w2 w3) = of_bits w2 /\
  lane32 3 (pack4 w0 w1 w2 w3) = of_bits w3.
Proof.
  intros w0 w1 w2 w3 H0 H1 H2 H3.
  unfold lane32. simpl (32 * 0); simpl (32 * 1); simpl (32 * 2); simpl (32 * 3).
  rewrite skipn_O, firstn_pack4_0 by assumption.
  rewrite skipn_pack4_32 by assumption.
  rewrite firstn_app_exact by assumption.
  rewrite skipn_pack4_64 by assumption.
  rewrite firstn_app_exact by assumption.
  rewrite skipn_pack4_96 by assumption.
  rewrite firstn_all2 by (unfold wf32 in H3; lia).
  repeat split; reflexivity.
Qed.

Lemma v_add32_pack4 : forall a0 a1 a2 a3 b0 b1 b2 b3,
  wf32 a0 -> wf32 a1 -> wf32 a2 -> wf32 a3 ->
  wf32 b0 -> wf32 b1 -> wf32 b2 -> wf32 b3 ->
  v_add32 (pack4 a0 a1 a2 a3) (pack4 b0 b1 b2 b3) =
  pack4 (w32_add a0 b0) (w32_add a1 b1) (w32_add a2 b2) (w32_add a3 b3).
Proof.
  intros a0 a1 a2 a3 b0 b1 b2 b3 Ha0 Ha1 Ha2 Ha3 Hb0 Hb1 Hb2 Hb3.
  destruct (lane32_pack4 a0 a1 a2 a3 Ha0 Ha1 Ha2 Ha3) as [La0 [La1 [La2 La3]]].
  destruct (lane32_pack4 b0 b1 b2 b3 Hb0 Hb1 Hb2 Hb3) as [Lb0 [Lb1 [Lb2 Lb3]]].
  unfold v_add32, w32_add.
  rewrite La0, La1, La2, La3, Lb0, Lb1, Lb2, Lb3.
  unfold pack4. rewrite !app_assoc. reflexivity.
Qed.

Lemma zip_bb_app_eq : forall f (a1 a2 b1 b2 : list bool),
  length a1 = length b1 ->
  zip_bb f (a1 ++ a2) (b1 ++ b2) = zip_bb f a1 b1 ++ zip_bb f a2 b2.
Proof.
  intros f a1. induction a1 as [|x xs IH]; intros a2 [|y ys] b2 H; simpl in *; try lia.
  - reflexivity.
  - f_equal. apply IH. lia.
Qed.

Lemma v_xor_pack4 : forall a0 a1 a2 a3 b0 b1 b2 b3,
  wf32 a0 -> wf32 a1 -> wf32 a2 -> wf32 a3 ->
  wf32 b0 -> wf32 b1 -> wf32 b2 -> wf32 b3 ->
  v_xor (pack4 a0 a1 a2 a3) (pack4 b0 b1 b2 b3) =
  pack4 (w32_xor a0 b0) (w32_xor a1 b1) (w32_xor a2 b2) (w32_xor a3 b3).
Proof.
  intros a0 a1 a2 a3 b0 b1 b2 b3 Ha0 Ha1 Ha2 Ha3 Hb0 Hb1 Hb2 Hb3.
  unfold v_xor, pack4, w32_xor, wf32 in *.
  rewrite !zip_bb_app_eq by lia. reflexivity.
Qed.

Lemma v_or_pack4 : forall a0 a1 a2 a3 b0 b1 b2 b3,
  wf32 a0 -> wf32 a1 -> wf32 a2 -> wf32 a3 ->
  wf32 b0 -> wf32 b1 -> wf32 b2 -> wf32 b3 ->
  v_or (pack4 a0 a1 a2 a3) (pack4 b0 b1 b2 b3) =
  pack4 (zip_bb orb a0 b0) (zip_bb orb a1 b1) (zip_bb orb a2 b2) (zip_bb orb a3 b3).
Proof.
  intros a0 a1 a2 a3 b0 b1 b2 b3 Ha0 Ha1 Ha2 Ha3 Hb0 Hb1 Hb2 Hb3.
  unfold v_or, pack4, wf32 in *.
  rewrite !zip_bb_app_eq by lia. reflexivity.
Qed.

Lemma zip_orb_false_l : forall n l,
  length l = n -> zip_bb orb (repeat false n) l = l.
Proof.
  induction n as [|n IH]; intros [|x xs] H; simpl in *; try lia.
  - reflexivity.
  - f_equal. apply IH. lia.
Qed.

Lemma zip_orb_false_r : forall n l,
  length l = n -> zip_bb orb l (repeat false n) = l.
Proof.
  induction n as [|n IH]; intros [|x xs] H; simpl in *; try lia.
  - reflexivity.
  - rewrite orb_false_r. f_equal. apply IH. lia.
Qed.

Lemma rotl_via_shift_lane : forall k (w : w32),
  k <= 32 -> wf32 w ->
  zip_bb orb (shl32_lane k w) (shr32_lane (32 - k) w) = w32_rotl k w.
Proof.
  intros k w Hk Hw.
  unfold shl32_lane, shr32_lane, w32_rotl, wf32 in *.
  assert (Hlen1 : length (repeat false k) = length (skipn (32 - k) w)).
  { rewrite repeat_length, skipn_length, Hw. lia. }
  assert (Hlen2 : length (firstn (32 - k) w) = 32 - k).
  { rewrite firstn_length, Hw. lia. }
  rewrite zip_bb_app_eq by exact Hlen1.
  rewrite zip_orb_false_l by (rewrite skipn_length, Hw; lia).
  rewrite zip_orb_false_r by exact Hlen2.
  reflexivity.
Qed.

Lemma v_rotl32_shift_pack4 : forall k w0 w1 w2 w3,
  k <= 32 -> wf32 w0 -> wf32 w1 -> wf32 w2 -> wf32 w3 ->
  v_or (v_shl32 k (pack4 w0 w1 w2 w3)) (v_shr32 (32 - k) (pack4 w0 w1 w2 w3)) =
  pack4 (w32_rotl k w0) (w32_rotl k w1) (w32_rotl k w2) (w32_rotl k w3).
Proof.
  intros k w0 w1 w2 w3 Hk H0 H1 H2 H3.
  unfold v_shl32, v_shr32.
  rewrite firstn_pack4_0 by assumption.
  rewrite skipn_pack4_32 by assumption.
  rewrite firstn_app_exact by assumption.
  rewrite skipn_pack4_64 by assumption.
  rewrite firstn_app_exact by assumption.
  rewrite skipn_pack4_96 by assumption.
  rewrite firstn_all2 by (unfold wf32 in H3; lia).
  assert (Hshl : forall w, wf32 w -> wf32 (shl32_lane k w)).
  { intros w Hw. unfold wf32, shl32_lane in *.
    rewrite app_length, repeat_length, firstn_length, Hw. lia. }
  assert (Hshr : forall w, wf32 w -> wf32 (shr32_lane (32 - k) w)).
  { intros w Hw. unfold wf32, shr32_lane in *.
    rewrite app_length, skipn_length, repeat_length, Hw. lia. }
  change (v_or (pack4 (shl32_lane k w0) (shl32_lane k w1) (shl32_lane k w2) (shl32_lane k w3))
               (pack4 (shr32_lane (32 - k) w0) (shr32_lane (32 - k) w1)
                      (shr32_lane (32 - k) w2) (shr32_lane (32 - k) w3)) =
          pack4 (w32_rotl k w0) (w32_rotl k w1) (w32_rotl k w2) (w32_rotl k w3)).
  rewrite v_or_pack4 by (apply Hshl || apply Hshr; assumption).
  rewrite !rotl_via_shift_lane by assumption.
  reflexivity.
Qed.

(** ** 3. Shuffle lemmas for byte rotations (16, 8) and word rotations (1, 2, 3) *)

Lemma byte_of_pack4 : forall w0 w1 w2 w3 b,
  wf32 w0 -> wf32 w1 -> wf32 w2 -> wf32 w3 -> b < 16 ->
  firstn 8 (skipn (8 * b) (pack4 w0 w1 w2 w3)) =
  if b <? 4 then firstn 8 (skipn (8 * b) w0)
  else if b <? 8 then firstn 8 (skipn (8 * (b - 4)) w1)
  else if b <? 12 then firstn 8 (skipn (8 * (b - 8)) w2)
  else firstn 8 (skipn (8 * (b - 12)) w3).
Proof.
  intros w0 w1 w2 w3 b H0 H1 H2 H3 Hb.
  destruct (b <? 4) eqn:E4.
  - apply Nat.ltb_lt in E4. unfold pack4.
    rewrite skipn_app, firstn_app, skipn_length, H0.
    replace (8 * b - 32) with 0 by lia.
    replace (8 - (32 - 8 * b)) with 0 by lia.
    simpl. rewrite app_nil_r. reflexivity.
  - apply Nat.ltb_ge in E4.
    destruct (b <? 8) eqn:E8.
    + apply Nat.ltb_lt in E8.
      replace (8 * b) with (8 * (b - 4) + 32) by lia.
      rewrite <- skipn_skipn, skipn_pack4_32 by assumption.
      rewrite skipn_app, firstn_app, skipn_length, H1.
      replace (8 - (32 - 8 * (b - 4))) with 0 by lia.
      simpl. rewrite app_nil_r. reflexivity.
    + apply Nat.ltb_ge in E8.
      destruct (b <? 12) eqn:E12.
      * apply Nat.ltb_lt in E12.
        replace (8 * b) with (8 * (b - 8) + 64) by lia.
        rewrite <- skipn_skipn, skipn_pack4_64 by assumption.
        rewrite skipn_app, firstn_app, skipn_length, H2.
        replace (8 - (32 - 8 * (b - 8))) with 0 by lia.
        simpl. rewrite app_nil_r. reflexivity.
      * apply Nat.ltb_ge in E12.
        replace (8 * b) with (8 * (b - 12) + 96) by lia.
        rewrite <- skipn_skipn, skipn_pack4_96 by assumption.
        reflexivity.
Qed.

Lemma w32_split4 : forall w, wf32 w ->
  w = firstn 8 (skipn 0 w) ++ firstn 8 (skipn 8 w) ++
      firstn 8 (skipn 16 w) ++ firstn 8 (skipn 24 w).
Proof.
  intros w Hw.
  apply (nth_ext bool _ _ false).
  - rewrite !app_length, !firstn_length, !skipn_length, Hw. lia.
  - intros n Hn. rewrite Hw in Hn.
    assert (Hlen : forall k, k <= 24 -> length (firstn 8 (skipn k w)) = 8).
    { intros k Hk. rewrite firstn_length, skipn_length, Hw. lia. }
    destruct (Nat.ltb n 8) eqn:E1.
    + apply Nat.ltb_lt in E1. rewrite app_nth1 by (rewrite Hlen by lia; lia).
      rewrite nth_firstn by lia. rewrite nth_skipn. reflexivity.
    + apply Nat.ltb_ge in E1. rewrite app_nth2 by (rewrite Hlen by lia; lia).
      rewrite Hlen by lia.
      destruct (Nat.ltb (n - 8) 8) eqn:E2.
      * apply Nat.ltb_lt in E2. rewrite app_nth1 by (rewrite Hlen by lia; lia).
        rewrite nth_firstn by lia. rewrite nth_skipn. f_equal; lia.
      * apply Nat.ltb_ge in E2. rewrite app_nth2 by (rewrite Hlen by lia; lia).
        rewrite Hlen by lia.
        destruct (Nat.ltb (n - 8 - 8) 8) eqn:E3.
        -- apply Nat.ltb_lt in E3. rewrite app_nth1 by (rewrite Hlen by lia; lia).
           rewrite nth_firstn by lia. rewrite nth_skipn. f_equal; lia.
        -- apply Nat.ltb_ge in E3. rewrite app_nth2 by (rewrite Hlen by lia; lia).
           rewrite Hlen by lia.
           rewrite nth_firstn by lia. rewrite nth_skipn. f_equal; lia.
Qed.

Lemma w32_rotl16_bytes : forall w, wf32 w ->
  w32_rotl 16 w =
    firstn 8 (skipn 16 w) ++ firstn 8 (skipn 24 w) ++
    firstn 8 (skipn 0 w) ++ firstn 8 (skipn 8 w).
Proof.
  intros w Hw. unfold w32_rotl. simpl (32 - 16).
  apply (nth_ext bool _ _ false).
  - rewrite !app_length, !firstn_length, !skipn_length, Hw. lia.
  - intros n Hn. rewrite app_length, skipn_length, firstn_length, Hw in Hn.
    assert (Hlen : forall k, k <= 24 -> length (firstn 8 (skipn k w)) = 8).
    { intros k Hk. rewrite firstn_length, skipn_length, Hw. lia. }
    destruct (Nat.ltb n 16) eqn:E16.
    + apply Nat.ltb_lt in E16.
      rewrite app_nth1 by (rewrite skipn_length, Hw; lia).
      rewrite nth_skipn.
      destruct (Nat.ltb n 8) eqn:E8.
      * apply Nat.ltb_lt in E8. rewrite app_nth1 by (rewrite Hlen by lia; lia).
        rewrite nth_firstn by lia. rewrite nth_skipn. reflexivity.
      * apply Nat.ltb_ge in E8. rewrite app_nth2 by (rewrite Hlen by lia; lia).
        rewrite Hlen by lia.
        rewrite app_nth1 by (rewrite Hlen by lia; lia).
        rewrite nth_firstn by lia. rewrite nth_skipn. f_equal; lia.
    + apply Nat.ltb_ge in E16.
      rewrite app_nth2 by (rewrite skipn_length, Hw; lia).
      rewrite skipn_length, Hw. simpl (32 - 16).
      rewrite nth_firstn by lia.
      rewrite app_nth2 by (rewrite Hlen by lia; lia). rewrite Hlen by lia.
      rewrite app_nth2 by (rewrite Hlen by lia; lia). rewrite Hlen by lia.
      destruct (Nat.ltb (n - 16) 8) eqn:E8.
      * apply Nat.ltb_lt in E8.
        rewrite app_nth1 by (rewrite Hlen by lia; lia).
        rewrite nth_firstn by lia. rewrite nth_skipn. f_equal; lia.
      * apply Nat.ltb_ge in E8.
        rewrite app_nth2 by (rewrite Hlen by lia; lia). rewrite Hlen by lia.
        rewrite nth_firstn by lia. rewrite nth_skipn. f_equal; lia.
Qed.

Lemma w32_rotl8_bytes : forall w, wf32 w ->
  w32_rotl 8 w =
    firstn 8 (skipn 24 w) ++ firstn 8 (skipn 0 w) ++
    firstn 8 (skipn 8 w) ++ firstn 8 (skipn 16 w).
Proof.
  intros w Hw. unfold w32_rotl. simpl (32 - 8).
  apply (nth_ext bool _ _ false).
  - rewrite !app_length, !firstn_length, !skipn_length, Hw. lia.
  - intros n Hn. rewrite app_length, skipn_length, firstn_length, Hw in Hn.
    assert (Hlen : forall k, k <= 24 -> length (firstn 8 (skipn k w)) = 8).
    { intros k Hk. rewrite firstn_length, skipn_length, Hw. lia. }
    destruct (Nat.ltb n 8) eqn:E8.
    + apply Nat.ltb_lt in E8.
      rewrite app_nth1 by (rewrite skipn_length, Hw; lia).
      rewrite nth_skipn.
      rewrite app_nth1 by (rewrite Hlen by lia; lia).
      rewrite nth_firstn by lia. rewrite nth_skipn. reflexivity.
    + apply Nat.ltb_ge in E8.
      rewrite app_nth2 by (rewrite skipn_length, Hw; lia).
      rewrite skipn_length, Hw. simpl (32 - 24).
      rewrite nth_firstn by lia.
      rewrite app_nth2 by (rewrite Hlen by lia; lia). rewrite Hlen by lia.
      destruct (Nat.ltb (n - 8) 8) eqn:E16.
      * apply Nat.ltb_lt in E16.
        rewrite app_nth1 by (rewrite Hlen by lia; lia).
        rewrite nth_firstn by lia. rewrite nth_skipn. f_equal; lia.
      * apply Nat.ltb_ge in E16.
        rewrite app_nth2 by (rewrite Hlen by lia; lia). rewrite Hlen by lia.
        destruct (Nat.ltb (n - 8 - 8) 8) eqn:E24.
        -- apply Nat.ltb_lt in E24.
           rewrite app_nth1 by (rewrite Hlen by lia; lia).
           rewrite nth_firstn by lia. rewrite nth_skipn. f_equal; lia.
        -- apply Nat.ltb_ge in E24.
           rewrite app_nth2 by (rewrite Hlen by lia; lia). rewrite Hlen by lia.
           rewrite nth_firstn by lia. rewrite nth_skipn. f_equal; lia.
Qed.

Lemma byte_at_pack4_dup : forall w0 w1 w2 w3 b,
  wf32 w0 -> wf32 w1 -> wf32 w2 -> wf32 w3 -> b < 16 ->
  byte_at b (pack4 w0 w1 w2 w3 ++ pack4 w0 w1 w2 w3) =
  firstn 8 (skipn (8 * b) (pack4 w0 w1 w2 w3)).
Proof.
  intros w0 w1 w2 w3 b H0 H1 H2 H3 Hb.
  unfold byte_at.
  pose proof (pack4_length w0 w1 w2 w3 H0 H1 H2 H3) as Hlen.
  rewrite skipn_app, firstn_app, skipn_length, Hlen.
  replace (8 - (128 - 8 * b)) with 0 by lia.
  simpl. rewrite app_nil_r. reflexivity.
Qed.

Lemma v_shuffle_rotl16 : forall w0 w1 w2 w3,
  wf32 w0 -> wf32 w1 -> wf32 w2 -> wf32 w3 ->
  v_shuffle sh_rotl32_16 (pack4 w0 w1 w2 w3) (pack4 w0 w1 w2 w3) =
  pack4 (w32_rotl 16 w0) (w32_rotl 16 w1) (w32_rotl 16 w2) (w32_rotl 16 w3).
Proof.
  intros w0 w1 w2 w3 H0 H1 H2 H3.
  unfold v_shuffle, sh_rotl32_16. cbn [map concat].
  repeat (rewrite byte_at_pack4_dup by (assumption || lia);
          rewrite byte_of_pack4 by (assumption || lia); simpl).
  unfold pack4.
  rewrite (w32_rotl16_bytes w0 H0), (w32_rotl16_bytes w1 H1),
          (w32_rotl16_bytes w2 H2), (w32_rotl16_bytes w3 H3).
  rewrite !app_assoc, app_nil_r. reflexivity.
Qed.

Lemma v_shuffle_rotl8 : forall w0 w1 w2 w3,
  wf32 w0 -> wf32 w1 -> wf32 w2 -> wf32 w3 ->
  v_shuffle sh_rotl32_8 (pack4 w0 w1 w2 w3) (pack4 w0 w1 w2 w3) =
  pack4 (w32_rotl 8 w0) (w32_rotl 8 w1) (w32_rotl 8 w2) (w32_rotl 8 w3).
Proof.
  intros w0 w1 w2 w3 H0 H1 H2 H3.
  unfold v_shuffle, sh_rotl32_8. cbn [map concat].
  repeat (rewrite byte_at_pack4_dup by (assumption || lia);
          rewrite byte_of_pack4 by (assumption || lia); simpl).
  unfold pack4.
  rewrite (w32_rotl8_bytes w0 H0), (w32_rotl8_bytes w1 H1),
          (w32_rotl8_bytes w2 H2), (w32_rotl8_bytes w3 H3).
  rewrite !app_assoc, app_nil_r. reflexivity.
Qed.

Lemma v_shuffle_rot_words1 : forall w0 w1 w2 w3,
  wf32 w0 -> wf32 w1 -> wf32 w2 -> wf32 w3 ->
  v_shuffle sh_rot_words1 (pack4 w0 w1 w2 w3) (pack4 w0 w1 w2 w3) =
  pack4 w1 w2 w3 w0.
Proof.
  intros w0 w1 w2 w3 H0 H1 H2 H3.
  unfold v_shuffle, sh_rot_words1. cbn [map concat].
  repeat (rewrite byte_at_pack4_dup by (assumption || lia);
          rewrite byte_of_pack4 by (assumption || lia);
          cbn [Nat.ltb Nat.leb Nat.sub Nat.mul Nat.add]).
  unfold pack4.
  transitivity (
    (firstn 8 (skipn 0 w1) ++ firstn 8 (skipn 8 w1) ++ firstn 8 (skipn 16 w1) ++ firstn 8 (skipn 24 w1)) ++
    (firstn 8 (skipn 0 w2) ++ firstn 8 (skipn 8 w2) ++ firstn 8 (skipn 16 w2) ++ firstn 8 (skipn 24 w2)) ++
    (firstn 8 (skipn 0 w3) ++ firstn 8 (skipn 8 w3) ++ firstn 8 (skipn 16 w3) ++ firstn 8 (skipn 24 w3)) ++
    (firstn 8 (skipn 0 w0) ++ firstn 8 (skipn 8 w0) ++ firstn 8 (skipn 16 w0) ++ firstn 8 (skipn 24 w0)));
  [ rewrite app_nil_r; repeat rewrite <- app_assoc; reflexivity
  | rewrite <- (w32_split4 w1 H1), <- (w32_split4 w2 H2),
            <- (w32_split4 w3 H3), <- (w32_split4 w0 H0); reflexivity ].
Qed.

Lemma v_shuffle_rot_words2 : forall w0 w1 w2 w3,
  wf32 w0 -> wf32 w1 -> wf32 w2 -> wf32 w3 ->
  v_shuffle sh_rot_words2 (pack4 w0 w1 w2 w3) (pack4 w0 w1 w2 w3) =
  pack4 w2 w3 w0 w1.
Proof.
  intros w0 w1 w2 w3 H0 H1 H2 H3.
  unfold v_shuffle, sh_rot_words2. cbn [map concat].
  repeat (rewrite byte_at_pack4_dup by (assumption || lia);
          rewrite byte_of_pack4 by (assumption || lia);
          cbn [Nat.ltb Nat.leb Nat.sub Nat.mul Nat.add]).
  unfold pack4.
  transitivity (
    (firstn 8 (skipn 0 w2) ++ firstn 8 (skipn 8 w2) ++ firstn 8 (skipn 16 w2) ++ firstn 8 (skipn 24 w2)) ++
    (firstn 8 (skipn 0 w3) ++ firstn 8 (skipn 8 w3) ++ firstn 8 (skipn 16 w3) ++ firstn 8 (skipn 24 w3)) ++
    (firstn 8 (skipn 0 w0) ++ firstn 8 (skipn 8 w0) ++ firstn 8 (skipn 16 w0) ++ firstn 8 (skipn 24 w0)) ++
    (firstn 8 (skipn 0 w1) ++ firstn 8 (skipn 8 w1) ++ firstn 8 (skipn 16 w1) ++ firstn 8 (skipn 24 w1)));
  [ rewrite app_nil_r; repeat rewrite <- app_assoc; reflexivity
  | rewrite <- (w32_split4 w2 H2), <- (w32_split4 w3 H3),
            <- (w32_split4 w0 H0), <- (w32_split4 w1 H1); reflexivity ].
Qed.

Lemma v_shuffle_rot_words3 : forall w0 w1 w2 w3,
  wf32 w0 -> wf32 w1 -> wf32 w2 -> wf32 w3 ->
  v_shuffle sh_rot_words3 (pack4 w0 w1 w2 w3) (pack4 w0 w1 w2 w3) =
  pack4 w3 w0 w1 w2.
Proof.
  intros w0 w1 w2 w3 H0 H1 H2 H3.
  unfold v_shuffle, sh_rot_words3. cbn [map concat].
  repeat (rewrite byte_at_pack4_dup by (assumption || lia);
          rewrite byte_of_pack4 by (assumption || lia);
          cbn [Nat.ltb Nat.leb Nat.sub Nat.mul Nat.add]).
  unfold pack4.
  transitivity (
    (firstn 8 (skipn 0 w3) ++ firstn 8 (skipn 8 w3) ++ firstn 8 (skipn 16 w3) ++ firstn 8 (skipn 24 w3)) ++
    (firstn 8 (skipn 0 w0) ++ firstn 8 (skipn 8 w0) ++ firstn 8 (skipn 16 w0) ++ firstn 8 (skipn 24 w0)) ++
    (firstn 8 (skipn 0 w1) ++ firstn 8 (skipn 8 w1) ++ firstn 8 (skipn 16 w1) ++ firstn 8 (skipn 24 w1)) ++
    (firstn 8 (skipn 0 w2) ++ firstn 8 (skipn 8 w2) ++ firstn 8 (skipn 16 w2) ++ firstn 8 (skipn 24 w2)));
  [ rewrite app_nil_r; repeat rewrite <- app_assoc; reflexivity
  | rewrite <- (w32_split4 w3 H3), <- (w32_split4 w0 H0),
            <- (w32_split4 w1 H1), <- (w32_split4 w2 H2); reflexivity ].
Qed.

(** ** 4. Register-file bridge and main soundness theorem *)

Definition row0 (st : chacha_state) : Vec128 := pack4 (s0 st) (s1 st) (s2 st) (s3 st).
Definition row1 (st : chacha_state) : Vec128 := pack4 (s4 st) (s5 st) (s6 st) (s7 st).
Definition row2 (st : chacha_state) : Vec128 := pack4 (s8 st) (s9 st) (s10 st) (s11 st).
Definition row3 (st : chacha_state) : Vec128 := pack4 (s12 st) (s13 st) (s14 st) (s15 st).

Definition cc_regs (cur init : chacha_state) (r8 r9 : Vec128) : list Vec128 :=
  [ row0 cur; row1 cur; row2 cur; row3 cur;
    row0 init; row1 init; row2 init; row3 init;
    r8; r9 ].

Lemma qr_spec_wf : forall a b c d,
  wf32 a -> wf32 b -> wf32 c -> wf32 d ->
  let '(a', b', c', d') := qr_spec a b c d in
  wf32 a' /\ wf32 b' /\ wf32 c' /\ wf32 d'.
Proof.
  intros a b c d Ha Hb Hc Hd. unfold qr_spec.
  repeat split;
    repeat (apply w32_add_wf || (apply w32_rotl_wf; [lia|]) || apply w32_xor_wf);
    assumption.
Qed.

Lemma col_round_wf : forall st, wf_cc st -> wf_cc (col_round_spec st).
Proof.
  intros st H. destruct H as [H0 [H1 [H2 [H3 [H4 [H5 [H6 [H7 [H8 [H9 [H10 [H11 [H12 [H13 [H14 H15]]]]]]]]]]]]]]].
  unfold col_round_spec, wf_cc.
  pose proof (qr_spec_wf _ _ _ _ H0 H4 H8 H12) as Q0.
  pose proof (qr_spec_wf _ _ _ _ H1 H5 H9 H13) as Q1.
  pose proof (qr_spec_wf _ _ _ _ H2 H6 H10 H14) as Q2.
  pose proof (qr_spec_wf _ _ _ _ H3 H7 H11 H15) as Q3.
  destruct (qr_spec (s0 st) (s4 st) (s8 st) (s12 st)) as [[[a0 b0] c0] d0].
  destruct (qr_spec (s1 st) (s5 st) (s9 st) (s13 st)) as [[[a1 b1] c1] d1].
  destruct (qr_spec (s2 st) (s6 st) (s10 st) (s14 st)) as [[[a2 b2] c2] d2].
  destruct (qr_spec (s3 st) (s7 st) (s11 st) (s15 st)) as [[[a3 b3] c3] d3].
  simpl. tauto.
Qed.

Lemma diag_round_wf : forall st, wf_cc st -> wf_cc (diag_round_spec st).
Proof.
  intros st H. destruct H as [H0 [H1 [H2 [H3 [H4 [H5 [H6 [H7 [H8 [H9 [H10 [H11 [H12 [H13 [H14 H15]]]]]]]]]]]]]]].
  unfold diag_round_spec, wf_cc.
  pose proof (qr_spec_wf _ _ _ _ H0 H5 H10 H15) as Q0.
  pose proof (qr_spec_wf _ _ _ _ H1 H6 H11 H12) as Q1.
  pose proof (qr_spec_wf _ _ _ _ H2 H7 H8 H13) as Q2.
  pose proof (qr_spec_wf _ _ _ _ H3 H4 H9 H14) as Q3.
  destruct (qr_spec (s0 st) (s5 st) (s10 st) (s15 st)) as [[[a0 b1] c2] d3].
  destruct (qr_spec (s1 st) (s6 st) (s11 st) (s12 st)) as [[[a1 b2] c3] d0].
  destruct (qr_spec (s2 st) (s7 st) (s8 st) (s13 st)) as [[[a2 b3] c0] d1].
  destruct (qr_spec (s3 st) (s4 st) (s9 st) (s14 st)) as [[[a3 b0] c1] d2].
  simpl. tauto.
Qed.

Lemma double_round_wf : forall st, wf_cc st -> wf_cc (double_round_spec st).
Proof. intros st H. apply diag_round_wf, col_round_wf, H. Qed.

Lemma iter_dr_wf : forall n st, wf_cc st -> wf_cc (iter_dr n st).
Proof.
  induction n as [|n IH]; intros st H; simpl; auto.
  apply IH, double_round_wf, H.
Qed.

Lemma prog_of_list_app : forall l1 l2 st,
  run (prog_of_list (l1 ++ l2)) st = run (prog_of_list l2) (run (prog_of_list l1) st).
Proof.
  induction l1 as [|i l1 IH]; intros l2 st; simpl.
  - reflexivity.
  - apply IH.
Qed.

Lemma run_qr_part1 : forall a0 a1 a2 a3 b0 b1 b2 b3 c0 c1 c2 c3 d0 d1 d2 d3
    r4 r5 r6 r7 r8 r9 mem,
  wf32 a0 -> wf32 a1 -> wf32 a2 -> wf32 a3 ->
  wf32 b0 -> wf32 b1 -> wf32 b2 -> wf32 b3 ->
  wf32 c0 -> wf32 c1 -> wf32 c2 -> wf32 c3 ->
  wf32 d0 -> wf32 d1 -> wf32 d2 -> wf32 d3 ->
  run (prog_of_list [ IA 0 Oadd32 [0; 1]; IA 3 Oxor [3; 0]; IA 3 (Oshuffle sh_rotl32_16) [3; 3] ])
      (mkState [ pack4 a0 a1 a2 a3; pack4 b0 b1 b2 b3;
                 pack4 c0 c1 c2 c3; pack4 d0 d1 d2 d3;
                 r4; r5; r6; r7; r8; r9 ] mem) =
  mkState [ pack4 (w32_add a0 b0) (w32_add a1 b1) (w32_add a2 b2) (w32_add a3 b3);
            pack4 b0 b1 b2 b3;
            pack4 c0 c1 c2 c3;
            pack4 (w32_rotl 16 (w32_xor d0 (w32_add a0 b0)))
                  (w32_rotl 16 (w32_xor d1 (w32_add a1 b1)))
                  (w32_rotl 16 (w32_xor d2 (w32_add a2 b2)))
                  (w32_rotl 16 (w32_xor d3 (w32_add a3 b3)));
            r4; r5; r6; r7; r8; r9 ] mem.
Proof.
  intros. cbn [prog_of_list run run_idx step_idx get_reg set_reg regs arena nth set_nth map op_sem_idx].
  rewrite v_add32_pack4 by assumption.
  rewrite v_xor_pack4 by (apply w32_add_wf || assumption).
  rewrite v_shuffle_rotl16 by (apply w32_xor_wf; [assumption | apply w32_add_wf]).
  reflexivity.
Qed.

Lemma run_qr_part3 : forall a0 a1 a2 a3 b0 b1 b2 b3 c0 c1 c2 c3 d0 d1 d2 d3
    r4 r5 r6 r7 r8 r9 mem,
  wf32 a0 -> wf32 a1 -> wf32 a2 -> wf32 a3 ->
  wf32 b0 -> wf32 b1 -> wf32 b2 -> wf32 b3 ->
  wf32 c0 -> wf32 c1 -> wf32 c2 -> wf32 c3 ->
  wf32 d0 -> wf32 d1 -> wf32 d2 -> wf32 d3 ->
  run (prog_of_list [ IA 0 Oadd32 [0; 1]; IA 3 Oxor [3; 0]; IA 3 (Oshuffle sh_rotl32_8) [3; 3] ])
      (mkState [ pack4 a0 a1 a2 a3; pack4 b0 b1 b2 b3;
                 pack4 c0 c1 c2 c3; pack4 d0 d1 d2 d3;
                 r4; r5; r6; r7; r8; r9 ] mem) =
  mkState [ pack4 (w32_add a0 b0) (w32_add a1 b1) (w32_add a2 b2) (w32_add a3 b3);
            pack4 b0 b1 b2 b3;
            pack4 c0 c1 c2 c3;
            pack4 (w32_rotl 8 (w32_xor d0 (w32_add a0 b0)))
                  (w32_rotl 8 (w32_xor d1 (w32_add a1 b1)))
                  (w32_rotl 8 (w32_xor d2 (w32_add a2 b2)))
                  (w32_rotl 8 (w32_xor d3 (w32_add a3 b3)));
            r4; r5; r6; r7; r8; r9 ] mem.
Proof.
  intros. cbn [prog_of_list run run_idx step_idx get_reg set_reg regs arena nth set_nth map op_sem_idx].
  rewrite v_add32_pack4 by assumption.
  rewrite v_xor_pack4 by (apply w32_add_wf || assumption).
  rewrite v_shuffle_rotl8 by (apply w32_xor_wf; [assumption | apply w32_add_wf]).
  reflexivity.
Qed.

Lemma run_qr_part_rot : forall k a0 a1 a2 a3 b0 b1 b2 b3 c0 c1 c2 c3 d0 d1 d2 d3
    r4 r5 r6 r7 r8 r9 mem,
  k <= 32 ->
  wf32 a0 -> wf32 a1 -> wf32 a2 -> wf32 a3 ->
  wf32 b0 -> wf32 b1 -> wf32 b2 -> wf32 b3 ->
  wf32 c0 -> wf32 c1 -> wf32 c2 -> wf32 c3 ->
  wf32 d0 -> wf32 d1 -> wf32 d2 -> wf32 d3 ->
  exists t8 t9,
    run (prog_of_list [ IA 2 Oadd32 [2; 3]; IA 1 Oxor [1; 2];
                        IA 8 (Oshl32 k) [1]; IA 9 (Oshr32 (32 - k)) [1]; IA 1 Oor [8; 9] ])
        (mkState [ pack4 a0 a1 a2 a3; pack4 b0 b1 b2 b3;
                   pack4 c0 c1 c2 c3; pack4 d0 d1 d2 d3;
                   r4; r5; r6; r7; r8; r9 ] mem) =
    mkState [ pack4 a0 a1 a2 a3;
              pack4 (w32_rotl k (w32_xor b0 (w32_add c0 d0)))
                    (w32_rotl k (w32_xor b1 (w32_add c1 d1)))
                    (w32_rotl k (w32_xor b2 (w32_add c2 d2)))
                    (w32_rotl k (w32_xor b3 (w32_add c3 d3)));
              pack4 (w32_add c0 d0) (w32_add c1 d1) (w32_add c2 d2) (w32_add c3 d3);
              pack4 d0 d1 d2 d3;
              r4; r5; r6; r7; t8; t9 ] mem.
Proof.
  intros. cbn [prog_of_list run run_idx step_idx get_reg set_reg regs arena nth set_nth map op_sem_idx].
  rewrite v_add32_pack4 by assumption.
  rewrite v_xor_pack4 by (apply w32_add_wf || assumption).
  rewrite (v_rotl32_shift_pack4 k) by (lia || (apply w32_xor_wf; [assumption | apply w32_add_wf])).
  eexists. eexists. reflexivity.
Qed.

Lemma run_qr_step : forall a0 a1 a2 a3 b0 b1 b2 b3 c0 c1 c2 c3 d0 d1 d2 d3
    r4 r5 r6 r7 r8 r9 mem,
  wf32 a0 -> wf32 a1 -> wf32 a2 -> wf32 a3 ->
  wf32 b0 -> wf32 b1 -> wf32 b2 -> wf32 b3 ->
  wf32 c0 -> wf32 c1 -> wf32 c2 -> wf32 c3 ->
  wf32 d0 -> wf32 d1 -> wf32 d2 -> wf32 d3 ->
  let '(a0', b0', c0', d0') := qr_spec a0 b0 c0 d0 in
  let '(a1', b1', c1', d1') := qr_spec a1 b1 c1 d1 in
  let '(a2', b2', c2', d2') := qr_spec a2 b2 c2 d2 in
  let '(a3', b3', c3', d3') := qr_spec a3 b3 c3 d3 in
  exists t8 t9,
    run (prog_of_list chacha_qr_instrs)
        (mkState [ pack4 a0 a1 a2 a3; pack4 b0 b1 b2 b3;
                   pack4 c0 c1 c2 c3; pack4 d0 d1 d2 d3;
                   r4; r5; r6; r7; r8; r9 ] mem) =
    mkState [ pack4 a0' a1' a2' a3'; pack4 b0' b1' b2' b3';
              pack4 c0' c1' c2' c3'; pack4 d0' d1' d2' d3';
              r4; r5; r6; r7; t8; t9 ] mem.
Proof.
  intros a0 a1 a2 a3 b0 b1 b2 b3 c0 c1 c2 c3 d0 d1 d2 d3
         r4 r5 r6 r7 r8 r9 mem
         Ha0 Ha1 Ha2 Ha3 Hb0 Hb1 Hb2 Hb3 Hc0 Hc1 Hc2 Hc3 Hd0 Hd1 Hd2 Hd3.
  unfold qr_spec.
  change chacha_qr_instrs with (
    [ IA 0 Oadd32 [0; 1]; IA 3 Oxor [3; 0]; IA 3 (Oshuffle sh_rotl32_16) [3; 3] ] ++
    [ IA 2 Oadd32 [2; 3]; IA 1 Oxor [1; 2]; IA 8 (Oshl32 12) [1]; IA 9 (Oshr32 (32 - 12)) [1]; IA 1 Oor [8; 9] ] ++
    [ IA 0 Oadd32 [0; 1]; IA 3 Oxor [3; 0]; IA 3 (Oshuffle sh_rotl32_8) [3; 3] ] ++
    [ IA 2 Oadd32 [2; 3]; IA 1 Oxor [1; 2]; IA 8 (Oshl32 7) [1]; IA 9 (Oshr32 (32 - 7)) [1]; IA 1 Oor [8; 9] ]).
  rewrite !prog_of_list_app.
  rewrite run_qr_part1 by assumption.
  set (a1_0 := w32_add a0 b0). set (a1_1 := w32_add a1 b1).
  set (a1_2 := w32_add a2 b2). set (a1_3 := w32_add a3 b3).
  set (d1_0 := w32_rotl 16 (w32_xor d0 a1_0)). set (d1_1 := w32_rotl 16 (w32_xor d1 a1_1)).
  set (d1_2 := w32_rotl 16 (w32_xor d2 a1_2)). set (d1_3 := w32_rotl 16 (w32_xor d3 a1_3)).
  assert (Ha1_0 : wf32 a1_0) by apply w32_add_wf.
  assert (Ha1_1 : wf32 a1_1) by apply w32_add_wf.
  assert (Ha1_2 : wf32 a1_2) by apply w32_add_wf.
  assert (Ha1_3 : wf32 a1_3) by apply w32_add_wf.
  assert (Hd1_0 : wf32 d1_0) by (apply w32_rotl_wf; [lia | apply w32_xor_wf; assumption]).
  assert (Hd1_1 : wf32 d1_1) by (apply w32_rotl_wf; [lia | apply w32_xor_wf; assumption]).
  assert (Hd1_2 : wf32 d1_2) by (apply w32_rotl_wf; [lia | apply w32_xor_wf; assumption]).
  assert (Hd1_3 : wf32 d1_3) by (apply w32_rotl_wf; [lia | apply w32_xor_wf; assumption]).
  destruct (run_qr_part_rot 12 a1_0 a1_1 a1_2 a1_3 b0 b1 b2 b3 c0 c1 c2 c3 d1_0 d1_1 d1_2 d1_3
              r4 r5 r6 r7 r8 r9 mem ltac:(lia)
              Ha1_0 Ha1_1 Ha1_2 Ha1_3 Hb0 Hb1 Hb2 Hb3 Hc0 Hc1 Hc2 Hc3 Hd1_0 Hd1_1 Hd1_2 Hd1_3)
    as [u8 [u9 H2]].
  rewrite H2.
  set (c1_0 := w32_add c0 d1_0). set (c1_1 := w32_add c1 d1_1).
  set (c1_2 := w32_add c2 d1_2). set (c1_3 := w32_add c3 d1_3).
  set (b1_0 := w32_rotl 12 (w32_xor b0 c1_0)). set (b1_1 := w32_rotl 12 (w32_xor b1 c1_1)).
  set (b1_2 := w32_rotl 12 (w32_xor b2 c1_2)). set (b1_3 := w32_rotl 12 (w32_xor b3 c1_3)).
  assert (Hc1_0 : wf32 c1_0) by apply w32_add_wf.
  assert (Hc1_1 : wf32 c1_1) by apply w32_add_wf.
  assert (Hc1_2 : wf32 c1_2) by apply w32_add_wf.
  assert (Hc1_3 : wf32 c1_3) by apply w32_add_wf.
  assert (Hb1_0 : wf32 b1_0) by (apply w32_rotl_wf; [lia | apply w32_xor_wf; assumption]).
  assert (Hb1_1 : wf32 b1_1) by (apply w32_rotl_wf; [lia | apply w32_xor_wf; assumption]).
  assert (Hb1_2 : wf32 b1_2) by (apply w32_rotl_wf; [lia | apply w32_xor_wf; assumption]).
  assert (Hb1_3 : wf32 b1_3) by (apply w32_rotl_wf; [lia | apply w32_xor_wf; assumption]).
  rewrite run_qr_part3 by assumption.
  set (a2_0 := w32_add a1_0 b1_0). set (a2_1 := w32_add a1_1 b1_1).
  set (a2_2 := w32_add a1_2 b1_2). set (a2_3 := w32_add a1_3 b1_3).
  set (d2_0 := w32_rotl 8 (w32_xor d1_0 a2_0)). set (d2_1 := w32_rotl 8 (w32_xor d1_1 a2_1)).
  set (d2_2 := w32_rotl 8 (w32_xor d1_2 a2_2)). set (d2_3 := w32_rotl 8 (w32_xor d1_3 a2_3)).
  assert (Ha2_0 : wf32 a2_0) by apply w32_add_wf.
  assert (Ha2_1 : wf32 a2_1) by apply w32_add_wf.
  assert (Ha2_2 : wf32 a2_2) by apply w32_add_wf.
  assert (Ha2_3 : wf32 a2_3) by apply w32_add_wf.
  assert (Hd2_0 : wf32 d2_0) by (apply w32_rotl_wf; [lia | apply w32_xor_wf; assumption]).
  assert (Hd2_1 : wf32 d2_1) by (apply w32_rotl_wf; [lia | apply w32_xor_wf; assumption]).
  assert (Hd2_2 : wf32 d2_2) by (apply w32_rotl_wf; [lia | apply w32_xor_wf; assumption]).
  assert (Hd2_3 : wf32 d2_3) by (apply w32_rotl_wf; [lia | apply w32_xor_wf; assumption]).
  apply (run_qr_part_rot 7 a2_0 a2_1 a2_2 a2_3 b1_0 b1_1 b1_2 b1_3 c1_0 c1_1 c1_2 c1_3 d2_0 d2_1 d2_2 d2_3
           r4 r5 r6 r7 u8 u9 mem ltac:(lia)
           Ha2_0 Ha2_1 Ha2_2 Ha2_3 Hb1_0 Hb1_1 Hb1_2 Hb1_3 Hc1_0 Hc1_1 Hc1_2 Hc1_3 Hd2_0 Hd2_1 Hd2_2 Hd2_3).
Qed.

Lemma run_rot_align : forall a0 a1 a2 a3 b0 b1 b2 b3 c0 c1 c2 c3 d0 d1 d2 d3
    r4 r5 r6 r7 r8 r9 mem,
  wf32 b0 -> wf32 b1 -> wf32 b2 -> wf32 b3 ->
  wf32 c0 -> wf32 c1 -> wf32 c2 -> wf32 c3 ->
  wf32 d0 -> wf32 d1 -> wf32 d2 -> wf32 d3 ->
  run (prog_of_list
         [ IA 1 (Oshuffle sh_rot_words1) [1; 1];
           IA 2 (Oshuffle sh_rot_words2) [2; 2];
           IA 3 (Oshuffle sh_rot_words3) [3; 3] ])
      (mkState [ pack4 a0 a1 a2 a3; pack4 b0 b1 b2 b3;
                 pack4 c0 c1 c2 c3; pack4 d0 d1 d2 d3;
                 r4; r5; r6; r7; r8; r9 ] mem) =
  mkState [ pack4 a0 a1 a2 a3; pack4 b1 b2 b3 b0;
            pack4 c2 c3 c0 c1; pack4 d3 d0 d1 d2;
            r4; r5; r6; r7; r8; r9 ] mem.
Proof.
  intros. cbn [prog_of_list run run_idx step_idx get_reg set_reg regs arena nth set_nth map op_sem_idx].
  rewrite v_shuffle_rot_words1 by assumption.
  rewrite v_shuffle_rot_words2 by assumption.
  rewrite v_shuffle_rot_words3 by assumption.
  reflexivity.
Qed.

Lemma run_rot_unalign : forall a0 a1 a2 a3 b0 b1 b2 b3 c0 c1 c2 c3 d0 d1 d2 d3
    r4 r5 r6 r7 r8 r9 mem,
  wf32 b0 -> wf32 b1 -> wf32 b2 -> wf32 b3 ->
  wf32 c0 -> wf32 c1 -> wf32 c2 -> wf32 c3 ->
  wf32 d0 -> wf32 d1 -> wf32 d2 -> wf32 d3 ->
  run (prog_of_list
         [ IA 1 (Oshuffle sh_rot_words3) [1; 1];
           IA 2 (Oshuffle sh_rot_words2) [2; 2];
           IA 3 (Oshuffle sh_rot_words1) [3; 3] ])
      (mkState [ pack4 a0 a1 a2 a3; pack4 b1 b2 b3 b0;
                 pack4 c2 c3 c0 c1; pack4 d3 d0 d1 d2;
                 r4; r5; r6; r7; r8; r9 ] mem) =
  mkState [ pack4 a0 a1 a2 a3; pack4 b0 b1 b2 b3;
            pack4 c0 c1 c2 c3; pack4 d0 d1 d2 d3;
            r4; r5; r6; r7; r8; r9 ] mem.
Proof.
  intros. cbn [prog_of_list run run_idx step_idx get_reg set_reg regs arena nth set_nth map op_sem_idx].
  rewrite v_shuffle_rot_words3 by assumption.
  rewrite v_shuffle_rot_words2 by assumption.
  rewrite v_shuffle_rot_words1 by assumption.
  reflexivity.
Qed.

Lemma run_double_round : forall cur init r8 r9 mem,
  wf_cc cur ->
  exists r8' r9',
    run chacha_double_round_prog (mkState (cc_regs cur init r8 r9) mem) =
    mkState (cc_regs (double_round_spec cur) init r8' r9') mem.
Proof.
  intros cur init r8 r9 mem Hcur.
  destruct Hcur as [H0 [H1 [H2 [H3 [H4 [H5 [H6 [H7 [H8 [H9 [H10 [H11 [H12 [H13 [H14 H15]]]]]]]]]]]]]]].
  unfold chacha_double_round_prog, cc_regs, row0, row1, row2, row3.
  rewrite !prog_of_list_app.
  pose proof (run_qr_step (s0 cur) (s1 cur) (s2 cur) (s3 cur)
                          (s4 cur) (s5 cur) (s6 cur) (s7 cur)
                          (s8 cur) (s9 cur) (s10 cur) (s11 cur)
                          (s12 cur) (s13 cur) (s14 cur) (s15 cur)
                          (pack4 (s0 init) (s1 init) (s2 init) (s3 init))
                          (pack4 (s4 init) (s5 init) (s6 init) (s7 init))
                          (pack4 (s8 init) (s9 init) (s10 init) (s11 init))
                          (pack4 (s12 init) (s13 init) (s14 init) (s15 init))
                          r8 r9 mem
                          H0 H1 H2 H3 H4 H5 H6 H7 H8 H9 H10 H11 H12 H13 H14 H15) as Hcol.
  pose proof (qr_spec_wf _ _ _ _ H0 H4 H8 H12) as Q0.
  pose proof (qr_spec_wf _ _ _ _ H1 H5 H9 H13) as Q1.
  pose proof (qr_spec_wf _ _ _ _ H2 H6 H10 H14) as Q2.
  pose proof (qr_spec_wf _ _ _ _ H3 H7 H11 H15) as Q3.
  unfold double_round_spec, col_round_spec.
  destruct (qr_spec (s0 cur) (s4 cur) (s8 cur) (s12 cur)) as [[[a0 b0] c0] d0].
  destruct (qr_spec (s1 cur) (s5 cur) (s9 cur) (s13 cur)) as [[[a1 b1] c1] d1].
  destruct (qr_spec (s2 cur) (s6 cur) (s10 cur) (s14 cur)) as [[[a2 b2] c2] d2].
  destruct (qr_spec (s3 cur) (s7 cur) (s11 cur) (s15 cur)) as [[[a3 b3] c3] d3].
  destruct Hcol as [t8 [t9 Hcol]]. rewrite Hcol.
  destruct Q0 as [Qa0 [Qb0 [Qc0 Qd0]]].
  destruct Q1 as [Qa1 [Qb1 [Qc1 Qd1]]].
  destruct Q2 as [Qa2 [Qb2 [Qc2 Qd2]]].
  destruct Q3 as [Qa3 [Qb3 [Qc3 Qd3]]].
  rewrite run_rot_align by assumption.
  pose proof (run_qr_step a0 a1 a2 a3 b1 b2 b3 b0 c2 c3 c0 c1 d3 d0 d1 d2
                          (pack4 (s0 init) (s1 init) (s2 init) (s3 init))
                          (pack4 (s4 init) (s5 init) (s6 init) (s7 init))
                          (pack4 (s8 init) (s9 init) (s10 init) (s11 init))
                          (pack4 (s12 init) (s13 init) (s14 init) (s15 init))
                          t8 t9 mem
                          Qa0 Qa1 Qa2 Qa3 Qb1 Qb2 Qb3 Qb0 Qc2 Qc3 Qc0 Qc1 Qd3 Qd0 Qd1 Qd2) as Hdiag.
  pose proof (qr_spec_wf _ _ _ _ Qa0 Qb1 Qc2 Qd3) as R0.
  pose proof (qr_spec_wf _ _ _ _ Qa1 Qb2 Qc3 Qd0) as R1.
  pose proof (qr_spec_wf _ _ _ _ Qa2 Qb3 Qc0 Qd1) as R2.
  pose proof (qr_spec_wf _ _ _ _ Qa3 Qb0 Qc1 Qd2) as R3.
  unfold diag_round_spec. cbn [s0 s1 s2 s3 s4 s5 s6 s7 s8 s9 s10 s11 s12 s13 s14 s15].
  destruct (qr_spec a0 b1 c2 d3) as [[[e0 f1] g2] h3].
  destruct (qr_spec a1 b2 c3 d0) as [[[e1 f2] g3] h0].
  destruct (qr_spec a2 b3 c0 d1) as [[[e2 f3] g0] h1].
  destruct (qr_spec a3 b0 c1 d2) as [[[e3 f0] g1] h2].
  destruct Hdiag as [u8 [u9 Hdiag]]. rewrite Hdiag.
  destruct R0 as [Re0 [Rf1 [Rg2 Rh3]]].
  destruct R1 as [Re1 [Rf2 [Rg3 Rh0]]].
  destruct R2 as [Re2 [Rf3 [Rg0 Rh1]]].
  destruct R3 as [Re3 [Rf0 [Rg1 Rh2]]].
  rewrite run_rot_unalign by assumption.
  eexists. eexists. reflexivity.
Qed.

Lemma run_repeat_dr : forall n cur init r8 r9 mem,
  wf_cc cur ->
  exists r8' r9',
    run (prepeat n chacha_double_round_prog) (mkState (cc_regs cur init r8 r9) mem) =
    mkState (cc_regs (iter_dr n cur) init r8' r9') mem.
Proof.
  induction n as [|n IH]; intros cur init r8 r9 mem Hcur.
  - simpl. eexists; eexists; reflexivity.
  - cbn [run run_idx iter_dr].
    change (run_idx 0 chacha_double_round_prog) with (run chacha_double_round_prog).
    destruct (run_double_round cur init r8 r9 mem Hcur) as [r8a [r9a Hstep]].
    rewrite Hstep.
    change (run_idx 0 (prepeat n chacha_double_round_prog))
      with (run (prepeat n chacha_double_round_prog)).
    apply IH, double_round_wf, Hcur.
Qed.

Lemma run_pseq : forall p1 p2 st, run (pseq p1 p2) st = run p2 (run p1 st).
Proof. intros p1 p2 st. reflexivity. Qed.

Theorem chacha20_block_prog_correct : forall init mem,
  wf_cc init ->
  let out := run chacha20_block_prog (mkState (cc_regs init init v_zero v_zero) mem) in
  let want := chacha20_block_spec init in
  get_reg 0 out = row0 want /\
  get_reg 1 out = row1 want /\
  get_reg 2 out = row2 want /\
  get_reg 3 out = row3 want.
Proof.
  intros init mem Hinit.
  cbv zeta. unfold chacha20_block_prog, chacha20_block_spec.
  rewrite run_pseq.
  destruct (run_repeat_dr 10 init init v_zero v_zero mem Hinit) as [r8' [r9' Hrep]].
  rewrite Hrep.
  pose proof (iter_dr_wf 10 init Hinit) as H10.
  destruct Hinit as [I0 [I1 [I2 [I3 [I4 [I5 [I6 [I7 [I8 [I9 [I10 [I11 [I12 [I13 [I14 I15]]]]]]]]]]]]]]].
  destruct H10 as [F0 [F1 [F2 [F3 [F4 [F5 [F6 [F7 [F8 [F9 [F10 [F11 [F12 [F13 [F14 F15]]]]]]]]]]]]]]].
  unfold cc_regs, row0, row1, row2, row3, add_state_spec.
  cbn [prog_of_list run run_idx step_idx get_reg set_reg regs arena nth set_nth map op_sem_idx].
  rewrite !v_add32_pack4 by assumption.
  repeat split; reflexivity.
Qed.

Print Assumptions chacha20_block_prog_correct.
