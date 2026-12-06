(** * NmS2b — byte_transpose, reassemble_blocks, and slices_to_blocks correctness.

    Part of P20 (docs/KERNELGEN.md).  Proves:
    - [byte_transpose_prog_correct]: the 24-shuffle [byte_transpose_prog]
      places byte [2*k + i/8] of input slice [i mod 8] into byte [i] of output
      register [k] (for [k < 8, i < 16]).
    - [reassemble_blocks_prog_correct]: the 32-shuffle [reassemble_blocks_prog]
      places byte [8*(p mod 2) + j] of input register [p/2] into byte [p] of
      output block [j] (for [j < 8, p < 16]).
    - [slices_to_blocks_correct]: composing [byte_transpose_prog], eight calls
      to [transpose8_prog] (proved in [NmTp8]), and [reassemble_blocks_prog]
      implements the exact bit-level un-bitslicing specification:
      bit [8*p + b] of output block [j] equals bit [8*p + j] of input slice [b].

    Proof-only theory: built by the Coq gate, not extracted. *)

From Coq Require Import List Bool PeanoNat Lia.
Import ListNotations.
Require Import NmGen.
Require Import NmSimd.
Require Import NmTp8.

(** ** 1. Basic byte and shuffle lemmas *)

Lemma length_byte_at : forall i v,
  length v = 128 -> i < 16 -> length (byte_at i v) = 8.
Proof.
  intros i v Hv Hi. unfold byte_at.
  rewrite firstn_length, skipn_length, Hv. lia.
Qed.

Lemma nth_byte_at : forall p b v,
  length v = 128 -> p < 16 -> b < 8 ->
  nth b (byte_at p v) false = nth (8 * p + b) v false.
Proof.
  intros p b v Hv Hp Hb. unfold byte_at.
  rewrite nth_firstn by exact Hb.
  rewrite NmGen.nth_skipn. reflexivity.
Qed.

Lemma length_concat_const : forall (A : Type) (k : nat) (bs : list (list A)),
  (forall b, In b bs -> length b = k) ->
  length (concat bs) = k * length bs.
Proof.
  intros A k bs. induction bs as [|b bs IH]; intros H; simpl.
  - lia.
  - rewrite app_length, H by (left; reflexivity).
    rewrite IH by (intros b' Hin; apply H; right; exact Hin). lia.
Qed.

Lemma byte_at_concat : forall (bs : list (list bool)) i,
  (forall b, In b bs -> length b = 8) ->
  i < length bs ->
  byte_at i (concat bs) = nth i bs [].
Proof.
  intros bs. induction bs as [|b bs IH]; intros i Hlen Hi; [simpl in Hi; lia|].
  unfold byte_at in *.
  destruct i as [|i'].
  - rewrite Nat.mul_0_r. cbn [concat skipn nth].
    apply firstn_app_len. apply Hlen; left; reflexivity.
  - cbn [concat nth].
    assert (Hb : length b = 8) by (apply Hlen; left; reflexivity).
    replace (8 * S i') with (length b + 8 * i') by lia.
    rewrite skipn_app, skipn_all2, app_nil_l by lia.
    replace (length b + 8 * i' - length b) with (8 * i') by lia.
    apply IH.
    + intros b' Hin. apply Hlen. right. exact Hin.
    + simpl in Hi. lia.
Qed.

Lemma byte_at_app_l2 : forall p a b,
  length a = 128 -> p < 16 -> byte_at p (a ++ b) = byte_at p a.
Proof.
  intros p a b Ha Hp. unfold byte_at.
  rewrite skipn_app, firstn_app.
  assert (H1 : 8 * p - length a = 0) by lia.
  assert (H2 : 8 - length (skipn (8 * p) a) = 0)
    by (rewrite skipn_length, Ha; lia).
  rewrite H2, firstn_O, app_nil_r. reflexivity.
Qed.

Lemma byte_at_app_r2 : forall p a b,
  length a = 128 -> 16 <= p -> byte_at p (a ++ b) = byte_at (p - 16) b.
Proof.
  intros p a b Ha Hp. unfold byte_at.
  rewrite skipn_app.
  assert (H1 : skipn (8 * p) a = []).
  { apply skipn_all2. lia. }
  rewrite H1, app_nil_l.
  replace (8 * p - length a) with (8 * (p - 16)) by lia.
  reflexivity.
Qed.

Lemma length_v_shuffle : forall perm a b,
  length perm = 16 -> length a = 128 -> length b = 128 ->
  (forall p, In p perm -> p < 32) ->
  length (v_shuffle perm a b) = 128.
Proof.
  intros perm a b Hperm Ha Hb Hp. unfold v_shuffle.
  rewrite (length_concat_const _ 8).
  - rewrite map_length, Hperm. reflexivity.
  - intros x Hin. apply in_map_iff in Hin. destruct Hin as [p [<- Hin]].
    specialize (Hp p Hin).
    destruct (p <? 16) eqn:E.
    + apply Nat.ltb_lt in E. rewrite byte_at_app_l2 by lia.
      apply length_byte_at; lia.
    + apply Nat.ltb_ge in E. rewrite byte_at_app_r2 by lia.
      apply length_byte_at; lia.
Qed.

Lemma byte_at_v_shuffle : forall perm a b i,
  length perm = 16 -> length a = 128 -> length b = 128 ->
  (forall p, In p perm -> p < 32) ->
  i < 16 ->
  byte_at i (v_shuffle perm a b) =
    let p := nth i perm 0 in
    if p <? 16 then byte_at p a else byte_at (p - 16) b.
Proof.
  intros perm a b i Hperm Ha Hb Hp Hi. unfold v_shuffle.
  rewrite byte_at_concat.
  - rewrite nth_map_lt with (d := 0) by lia.
    set (p := nth i perm 0).
    assert (Hpin : In p perm) by (unfold p; apply nth_In; lia).
    specialize (Hp p Hpin).
    destruct (p <? 16) eqn:E.
    + apply Nat.ltb_lt in E. apply byte_at_app_l2; lia.
    + apply Nat.ltb_ge in E. apply byte_at_app_r2; lia.
  - intros x Hin. apply in_map_iff in Hin. destruct Hin as [p [<- Hin]].
    specialize (Hp p Hin).
    destruct (p <? 16) eqn:E.
    + apply Nat.ltb_lt in E. rewrite byte_at_app_l2 by lia. apply length_byte_at; lia.
    + apply Nat.ltb_ge in E. rewrite byte_at_app_r2 by lia. apply length_byte_at; lia.
  - rewrite map_length, Hperm. exact Hi.
Qed.

(** ** 2. Symbolic byte-provenance evaluator for shuffle networks *)

Definition sym_state := list (list (nat * nat)).

Definition sym_init (n : nat) : sym_state :=
  map (fun r => map (fun i => (r, i)) (seq 0 16)) (seq 0 n).

Definition sym_step (i : instr) (ss : sym_state) : sym_state :=
  match i with
  | IA dst (Oshuffle perm) [sa; sb] =>
      let a := nth sa ss [] in
      let b := nth sb ss [] in
      set_nth dst
        (map (fun p => if p <? 16 then nth p a (0, 0) else nth (p - 16) b (0, 0))
             perm)
        ss
  | _ => ss
  end.

Fixpoint sym_run (l : list instr) (ss : sym_state) : sym_state :=
  match l with
  | [] => ss
  | i :: tl => sym_run tl (sym_step i ss)
  end.

Definition instr_is_shuffle (n : nat) (i : instr) : bool :=
  match i with
  | IA dst (Oshuffle perm) [sa; sb] =>
      (dst <? n) && (sa <? n) && (sb <? n) &&
      (length perm =? 16) && forallb (fun p => p <? 32) perm
  | _ => false
  end.

Definition shuffles_wf (n : nat) (l : list instr) : bool :=
  forallb (instr_is_shuffle n) l.

Definition state_matches (n : nat) (st0 st : state) (ss : sym_state) : Prop :=
  length (regs st) = n /\
  length ss = n /\
  (forall r, r < n ->
    length (get_reg r st) = 128 /\
    length (nth r ss []) = 16 /\
    forall i, i < 16 ->
      byte_at i (get_reg r st) =
      byte_at (snd (nth i (nth r ss []) (0, 0)))
              (get_reg (fst (nth i (nth r ss []) (0, 0))) st0)).

Lemma nth_set_nth_eq : forall (A : Type) (n : nat) (x d : A) (l : list A),
  n < length l -> nth n (set_nth n x l) d = x.
Proof.
  intros A n. induction n as [|n IH]; intros x d [|y ys] H; simpl in *; try lia.
  - reflexivity.
  - apply IH. lia.
Qed.

Lemma nth_set_nth_neq : forall (A : Type) (n m : nat) (x d : A) (l : list A),
  n <> m -> nth m (set_nth n x l) d = nth m l d.
Proof.
  intros A n. induction n as [|n IH]; intros m x d [|y ys] H; simpl in *.
  - reflexivity.
  - destruct m; [contradiction | reflexivity].
  - reflexivity.
  - destruct m; [reflexivity | apply IH; lia].
Qed.

Lemma state_matches_init : forall n st0,
  length (regs st0) = n ->
  (forall r, r < n -> length (get_reg r st0) = 128) ->
  state_matches n st0 st0 (sym_init n).
Proof.
  intros n st0 Hlen Hwf.
  split; [exact Hlen | split; [unfold sym_init; rewrite map_length, seq_length; reflexivity | ]].
  intros r Hr.
  assert (Hss : nth r (sym_init n) [] = map (fun i => (r, i)) (seq 0 16)).
  { unfold sym_init. rewrite nth_map_lt with (d := 0) by (rewrite seq_length; exact Hr).
    rewrite nth_seq by exact Hr. reflexivity. }
  repeat split.
  - apply Hwf; exact Hr.
  - rewrite Hss, map_length, seq_length. reflexivity.
  - intros i Hi. rewrite Hss.
    rewrite nth_map_lt with (d := 0) by (rewrite seq_length; exact Hi).
    rewrite nth_seq by exact Hi. simpl. reflexivity.
Qed.

Lemma sym_step_sound : forall n st0 st ss i,
  instr_is_shuffle n i = true ->
  state_matches n st0 st ss ->
  state_matches n st0 (step i st) (sym_step i ss).
Proof.
  intros n st0 st ss i Hwf [Hlen_st [Hlen_ss Hm]].
  destruct i as [dst o srcs | off src]; [| discriminate].
  destruct o; try discriminate.
  destruct srcs as [|sa [|sb [|? ?]]]; try discriminate.
  simpl in Hwf.
  repeat rewrite andb_true_iff in Hwf.
  destruct Hwf as [[[[Hdst Hsa] Hsb] Hplen] Hpin].
  apply Nat.ltb_lt in Hdst.
  apply Nat.ltb_lt in Hsa.
  apply Nat.ltb_lt in Hsb.
  apply Nat.eqb_eq in Hplen.
  rewrite forallb_forall in Hpin.
  assert (Hpin' : forall p, In p perm -> p < 32).
  { intros p Hin. apply Nat.ltb_lt. apply Hpin. exact Hin. }
  destruct (Hm sa Hsa) as [Hla [Hssa Hma]].
  destruct (Hm sb Hsb) as [Hlb [Hssb Hmb]].
  unfold state_matches, step, step_idx, set_reg, sym_step. cbn [regs op_sem_idx map].
  split; [rewrite set_nth_length; exact Hlen_st |].
  split; [rewrite set_nth_length; exact Hlen_ss |].
  intros r Hr. destruct (Nat.eq_dec r dst) as [-> | Hneq].
  - unfold get_reg. cbn [regs].
    rewrite nth_set_nth_eq by lia.
    rewrite nth_set_nth_eq by lia.
    split; [apply length_v_shuffle; assumption |].
    split; [rewrite map_length; exact Hplen |].
    intros k Hk.
    rewrite byte_at_v_shuffle by assumption.
    rewrite nth_map_lt with (d := 0) by lia.
    set (p := nth k perm 0).
    assert (Hp32 : p < 32) by (apply Hpin', nth_In; lia).
    cbv zeta. destruct (p <? 16) eqn:Ep.
    + apply Nat.ltb_lt in Ep. apply Hma. exact Ep.
    + apply Nat.ltb_ge in Ep. apply Hmb. lia.
  - unfold get_reg. cbn [regs].
    rewrite nth_set_nth_neq by lia.
    rewrite nth_set_nth_neq by lia.
    apply Hm. exact Hr.
Qed.

Lemma sym_run_sound : forall n l st0 st ss,
  shuffles_wf n l = true ->
  state_matches n st0 st ss ->
  state_matches n st0 (run (prog_of_list l) st) (sym_run l ss).
Proof.
  intros n l. induction l as [|i tl IH]; intros st0 st ss Hwf Hm; simpl in *.
  - exact Hm.
  - apply andb_true_iff in Hwf. destruct Hwf as [Hi Htl].
    apply IH; [exact Htl | apply sym_step_sound; assumption].
Qed.

(** ** 3. Byte transpose correctness *)

Lemma byte_transpose_wf : shuffles_wf 24 byte_transpose_instrs = true.
Proof. vm_compute. reflexivity. Qed.

Definition byte_transpose_expected : list (list (nat * nat)) :=
  map (fun k => map (fun i => (i mod 8, 2 * k + i / 8)) (seq 0 16)) (seq 0 8).

Lemma byte_transpose_sym_eq :
  firstn 8 (sym_run byte_transpose_instrs (sym_init 24)) = byte_transpose_expected.
Proof. vm_compute. reflexivity. Qed.

Theorem byte_transpose_prog_correct : forall st k i,
  length (regs st) = 24 ->
  (forall r, r < 24 -> length (get_reg r st) = 128) ->
  k < 8 -> i < 16 ->
  byte_at i (get_reg k (run byte_transpose_prog st)) =
  byte_at (2 * k + i / 8) (get_reg (i mod 8) st).
Proof.
  intros st k i Hlen Hwf Hk Hi.
  pose proof (sym_run_sound 24 byte_transpose_instrs st st (sym_init 24)
                byte_transpose_wf (state_matches_init 24 st Hlen Hwf)) as Hs.
  destruct Hs as [_ [_ Hm]].
  destruct (Hm k ltac:(lia)) as [_ [_ Hbyte]].
  specialize (Hbyte i Hi).
  unfold byte_transpose_prog. rewrite Hbyte.
  assert (Hnth : nth k (sym_run byte_transpose_instrs (sym_init 24)) [] =
                 nth k byte_transpose_expected []).
  { rewrite <- byte_transpose_sym_eq, nth_firstn by exact Hk. reflexivity. }
  rewrite Hnth. unfold byte_transpose_expected.
  rewrite nth_map_lt with (d := 0) by (rewrite seq_length; exact Hk).
  rewrite nth_seq by exact Hk.
  rewrite nth_map_lt with (d := 0) by (rewrite seq_length; exact Hi).
  rewrite nth_seq by exact Hi.
  simpl. reflexivity.
Qed.

Lemma byte_transpose_prog_length : forall st k,
  length (regs st) = 24 ->
  (forall r, r < 24 -> length (get_reg r st) = 128) ->
  k < 8 ->
  length (get_reg k (run byte_transpose_prog st)) = 128.
Proof.
  intros st k Hlen Hwf Hk.
  pose proof (sym_run_sound 24 byte_transpose_instrs st st (sym_init 24)
                byte_transpose_wf (state_matches_init 24 st Hlen Hwf)) as [_ [_ Hm]].
  destruct (Hm k ltac:(lia)) as [Hl _]. exact Hl.
Qed.

(** ** 4. Reassemble blocks correctness *)

Lemma reassemble_blocks_wf : shuffles_wf 24 reassemble_blocks_instrs = true.
Proof. vm_compute. reflexivity. Qed.

Definition reassemble_blocks_expected : list (list (nat * nat)) :=
  map (fun j => map (fun p => (p / 2, 8 * (p mod 2) + j)) (seq 0 16)) (seq 0 8).

Lemma reassemble_blocks_sym_eq :
  firstn 8 (sym_run reassemble_blocks_instrs (sym_init 24)) = reassemble_blocks_expected.
Proof. vm_compute. reflexivity. Qed.

Theorem reassemble_blocks_prog_correct : forall st j p,
  length (regs st) = 24 ->
  (forall r, r < 24 -> length (get_reg r st) = 128) ->
  j < 8 -> p < 16 ->
  byte_at p (get_reg j (run reassemble_blocks_prog st)) =
  byte_at (8 * (p mod 2) + j) (get_reg (p / 2) st).
Proof.
  intros st j p Hlen Hwf Hj Hp.
  pose proof (sym_run_sound 24 reassemble_blocks_instrs st st (sym_init 24)
                reassemble_blocks_wf (state_matches_init 24 st Hlen Hwf)) as [_ [_ Hm]].
  destruct (Hm j ltac:(lia)) as [_ [_ Hbyte]].
  specialize (Hbyte p Hp).
  unfold reassemble_blocks_prog. rewrite Hbyte.
  assert (Hnth : nth j (sym_run reassemble_blocks_instrs (sym_init 24)) [] =
                 nth j reassemble_blocks_expected []).
  { rewrite <- reassemble_blocks_sym_eq, nth_firstn by exact Hj. reflexivity. }
  rewrite Hnth. unfold reassemble_blocks_expected.
  rewrite nth_map_lt with (d := 0) by (rewrite seq_length; exact Hj).
  rewrite nth_seq by exact Hj.
  rewrite nth_map_lt with (d := 0) by (rewrite seq_length; exact Hp).
  rewrite nth_seq by exact Hp.
  simpl. reflexivity.
Qed.

Lemma reassemble_blocks_prog_length : forall st j,
  length (regs st) = 24 ->
  (forall r, r < 24 -> length (get_reg r st) = 128) ->
  j < 8 ->
  length (get_reg j (run reassemble_blocks_prog st)) = 128.
Proof.
  intros st j Hlen Hwf Hj.
  pose proof (sym_run_sound 24 reassemble_blocks_instrs st st (sym_init 24)
                reassemble_blocks_wf (state_matches_init 24 st Hlen Hwf)) as [_ [_ Hm]].
  destruct (Hm j ltac:(lia)) as [Hl _]. exact Hl.
Qed.

(** ** 5. End-to-end [slices_to_blocks] correctness *)

Definition init24 (vs : list Vec128) : state :=
  mkState (firstn 8 vs ++ repeat v_zero 16) (fun _ => 0).

Definition slices_to_blocks_run (vs : list Vec128) : list Vec128 :=
  let st1 := run byte_transpose_prog (init24 vs) in
  let u := map (fun k => run_prog transpose8_prog (NmGen.init1 (get_reg k st1)))
               (seq 0 8) in
  let st2 := run reassemble_blocks_prog (init24 u) in
  map (fun j => get_reg j st2) (seq 0 8).

Lemma length_v_tp8x2 : forall v, length v = 128 -> length (v_tp8x2 v) = 128.
Proof.
  intros v Hv. unfold v_tp8x2.
  rewrite app_length, !v_transpose8_length. reflexivity.
Qed.

Lemma nth_v_tp8x2 : forall v lane j b,
  length v = 128 -> lane < 2 -> j < 8 -> b < 8 ->
  nth (64 * lane + 8 * j + b) (v_tp8x2 v) false =
  nth (64 * lane + 8 * b + j) v false.
Proof.
  intros v lane j b Hv Hlane Hj Hb.
  unfold v_tp8x2.
  assert (Hf : length (firstn 64 v) = 64) by (rewrite firstn_length, Hv; lia).
  assert (Hs : length (skipn 64 v) = 64) by (rewrite skipn_length, Hv; lia).
  destruct lane as [|[|?]]; [| | lia].
  - replace (64 * 0 + 8 * j + b) with (8 * j + b) by lia.
    replace (64 * 0 + 8 * b + j) with (8 * b + j) by lia.
    rewrite app_nth1 by (rewrite v_transpose8_length; lia).
    rewrite v_transpose8_nth by (try exact Hf; lia).
    unfold tp8.
    replace ((8 * j + b) / 8) with j by (apply (Nat.div_unique (8 * j + b) 8 j b); lia).
    replace ((8 * j + b) mod 8) with b by (apply (Nat.mod_unique (8 * j + b) 8 j b); lia).
    rewrite nth_firstn by lia. reflexivity.
  - rewrite app_nth2 by (rewrite v_transpose8_length; lia).
    rewrite v_transpose8_length.
    replace (64 * 1 + 8 * j + b - 64) with (8 * j + b) by lia.
    rewrite v_transpose8_nth by (try exact Hs; lia).
    unfold tp8.
    replace ((8 * j + b) / 8) with j by (apply (Nat.div_unique (8 * j + b) 8 j b); lia).
    replace ((8 * j + b) mod 8) with b by (apply (Nat.mod_unique (8 * j + b) 8 j b); lia).
    rewrite NmGen.nth_skipn. replace (64 + (8 * b + j)) with (64 * 1 + 8 * b + j) by lia.
    reflexivity.
Qed.

Lemma init24_len : forall vs, length vs = 8 -> length (regs (init24 vs)) = 24.
Proof.
  intros vs Hlen. unfold init24. cbn [regs].
  rewrite app_length, firstn_length, repeat_length, Hlen. reflexivity.
Qed.

Lemma init24_get : forall vs r, length vs = 8 -> r < 8 ->
  get_reg r (init24 vs) = nth r vs v_zero.
Proof.
  intros vs r Hlen Hr. unfold init24, get_reg. cbn [regs].
  rewrite app_nth1 by (rewrite firstn_length, Hlen; lia).
  rewrite nth_firstn by lia. reflexivity.
Qed.

Lemma init24_wf : forall vs,
  length vs = 8 ->
  (forall r, r < 8 -> length (nth r vs v_zero) = 128) ->
  forall r, r < 24 -> length (get_reg r (init24 vs)) = 128.
Proof.
  intros vs Hlen Hwf r Hr. unfold init24, get_reg. cbn [regs].
  destruct (r <? 8) eqn:E.
  - apply Nat.ltb_lt in E.
    rewrite app_nth1 by (rewrite firstn_length, Hlen; lia).
    rewrite nth_firstn by lia. apply Hwf; exact E.
  - apply Nat.ltb_ge in E.
    rewrite app_nth2 by (rewrite firstn_length, Hlen; lia).
    rewrite nth_repeat. apply length_v_zero.
Qed.

Theorem slices_to_blocks_correct : forall vs j p b,
  length vs = 8 ->
  (forall r, r < 8 -> length (nth r vs v_zero) = 128) ->
  j < 8 -> p < 16 -> b < 8 ->
  nth (8 * p + b) (nth j (slices_to_blocks_run vs) v_zero) false =
  nth (8 * p + j) (nth b vs v_zero) false.
Proof.
  intros vs j p b Hlen Hwf Hj Hp Hb.
  unfold slices_to_blocks_run.
  set (st1 := run byte_transpose_prog (init24 vs)).
  set (u := map (fun k => run_prog transpose8_prog (NmGen.init1 (get_reg k st1))) (seq 0 8)).
  set (st2 := run reassemble_blocks_prog (init24 u)).
  assert (Hlen1 : length (regs (init24 vs)) = 24) by (apply init24_len; exact Hlen).
  assert (Hwf1 : forall r, r < 24 -> length (get_reg r (init24 vs)) = 128)
    by (apply init24_wf; assumption).
  assert (Hst1_wf : forall k, k < 8 -> length (get_reg k st1) = 128).
  { intros k Hk. apply byte_transpose_prog_length; assumption. }
  assert (Hu_len : length u = 8) by (unfold u; rewrite map_length, seq_length; reflexivity).
  assert (Hu_wf : forall k, k < 8 -> length (nth k u v_zero) = 128).
  { intros k Hk. unfold u.
    rewrite nth_map_lt with (d := 0) by (rewrite seq_length; exact Hk).
    rewrite nth_seq by exact Hk.
    rewrite transpose8_prog_correct by (apply Hst1_wf; exact Hk).
    apply length_v_tp8x2, Hst1_wf; exact Hk. }
  assert (Hlen2 : length (regs (init24 u)) = 24) by (apply init24_len; exact Hu_len).
  assert (Hwf2 : forall r, r < 24 -> length (get_reg r (init24 u)) = 128)
    by (apply init24_wf; assumption).
  rewrite nth_map_lt with (d := 0) by (rewrite seq_length; exact Hj).
  rewrite nth_seq by exact Hj. rewrite Nat.add_0_l.
  rewrite <- nth_byte_at by (try exact Hp; try exact Hb; apply reassemble_blocks_prog_length; assumption).
  unfold st2.
  rewrite reassemble_blocks_prog_correct by assumption.
  assert (Hp2 : p / 2 < 8) by (apply Nat.Div0.div_lt_upper_bound; lia).
  assert (Hpm : p mod 2 < 2) by (apply Nat.mod_upper_bound; lia).
  rewrite init24_get by assumption.
  rewrite nth_byte_at by (try (apply Hu_wf; exact Hp2); lia).
  unfold u.
  rewrite nth_map_lt with (d := 0) by (rewrite seq_length; exact Hp2).
  rewrite nth_seq by exact Hp2. rewrite Nat.add_0_l.
  rewrite transpose8_prog_correct by (apply Hst1_wf; exact Hp2).
  replace (8 * (8 * (p mod 2) + j) + b) with (64 * (p mod 2) + 8 * j + b) by lia.
  rewrite nth_v_tp8x2 by (try (apply Hst1_wf; exact Hp2); lia).
  replace (64 * (p mod 2) + 8 * b + j) with (8 * (8 * (p mod 2) + b) + j) by lia.
  rewrite <- nth_byte_at by (try (apply Hst1_wf; exact Hp2); lia).
  unfold st1.
  rewrite byte_transpose_prog_correct by (try assumption; lia).
  assert (Hdiv : (8 * (p mod 2) + b) / 8 = p mod 2).
  { symmetry. apply (Nat.div_unique (8 * (p mod 2) + b) 8 (p mod 2) b); lia. }
  assert (Hmod : (8 * (p mod 2) + b) mod 8 = b).
  { symmetry. apply (Nat.mod_unique (8 * (p mod 2) + b) 8 (p mod 2) b); lia. }
  rewrite Hdiv, Hmod.
  assert (Hp_eq : 2 * (p / 2) + p mod 2 = p).
  { pose proof (Nat.div_mod_eq p 2). lia. }
  rewrite Hp_eq.
  rewrite init24_get by assumption.
  apply nth_byte_at; [apply Hwf; exact Hb | exact Hp | exact Hj].
Qed.

Print Assumptions byte_transpose_prog_correct.
Print Assumptions reassemble_blocks_prog_correct.
Print Assumptions slices_to_blocks_correct.
