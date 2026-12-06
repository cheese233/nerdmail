(** * NmTp8 — the 8x8 bit-matrix transpose SWAR program equals the permutation.

    Part of P20 (docs/KERNELGEN.md).  The shipped kernel's [transpose8] is a
    three-stage SWAR bit transpose: each stage, with a shift [k] and a mask
    [M], computes [v' = v xor ((v xor (v >> k)) & M) xor (((v xor (v >> k)) & M) << k)].
    [NmSimd.v] proves the *specification* [v_transpose8] (bit [8i+j] of the
    result is bit [8j+i] of the input) and its involution, but explicitly
    leaves the SWAR sequence's equality with that permutation unproved.

    This theory closes that gap.  It models one 64-bit lane ([Vec64]) and proves
    each stage is a *bit permutation* with a computable permutation function
    [sperm k M], then that the three stages composed ([swar64]) equal
    [v_transpose8].  The proof is a finite computation: every stage is reduced,
    for each of the 64 output bits, to a small boolean formula over the few
    input bits it touches, discharged by [btauto]; the composition of the three
    permutation functions is checked by [vm_compute].  No extra assumptions, no unfinished
    goals; [Print Assumptions swar64_eq] reports *Closed under the global
    context*.  Proof-only theory: built by the Coq gate, not extracted. *)

From Coq Require Import List Bool PeanoNat Lia.
Require Import Coq.btauto.Btauto.
Import ListNotations.
Require Import NmGen.
Require Import NmSimd.

Definition M1v : Vec64 := [false; true; false; true; false; true; false; true; false; false; false; false; false; false; false; false; false; true; false; true; false; true; false; true; false; false; false; false; false; false; false; false; false; true; false; true; false; true; false; true; false; false; false; false; false; false; false; false; false; true; false; true; false; true; false; true; false; false; false; false; false; false; false; false].
Definition M2v : Vec64 := [false; false; true; true; false; false; true; true; false; false; true; true; false; false; true; true; false; false; false; false; false; false; false; false; false; false; false; false; false; false; false; false; false; false; true; true; false; false; true; true; false; false; true; true; false; false; true; true; false; false; false; false; false; false; false; false; false; false; false; false; false; false; false; false].
Definition M3v : Vec64 := [false; false; false; false; true; true; true; true; false; false; false; false; true; true; true; true; false; false; false; false; true; true; true; true; false; false; false; false; true; true; true; true; false; false; false; false; false; false; false; false; false; false; false; false; false; false; false; false; false; false; false; false; false; false; false; false; false; false; false; false; false; false; false; false].

Definition shl64 (k : nat) (x : Vec64) : Vec64 := repeat false k ++ firstn (64 - k) x.
Definition shr64 (k : nat) (x : Vec64) : Vec64 := skipn k x ++ repeat false k.

Definition tk (k : nat) (M y : Vec64) : Vec64 := v_and (v_xor y (shr64 k y)) M.
Definition stage (k : nat) (M y : Vec64) : Vec64 :=
  v_xor (v_xor y (tk k M y)) (shl64 k (tk k M y)).

Definition swar64 (x : Vec64) : Vec64 :=
  stage 28 M3v (stage 14 M2v (stage 7 M1v x)).

Definition Mp (M : Vec64) (p : nat) : bool := nth p M false.
Definition sperm (k : nat) (M : Vec64) (p : nat) : nat :=
  if Mp M p then p + k
  else if andb (Nat.leb k p) (Mp M (p - k)) then p - k
  else p.

Lemma length_shl64 : forall k x, length x = 64 -> k <= 64 -> length (shl64 k x) = 64.
Proof.
  intros k x Hx Hk. unfold shl64. rewrite app_length, repeat_length, firstn_length, Hx.
  rewrite Nat.min_l by lia. lia.
Qed.
Lemma length_shr64 : forall k x, length x = 64 -> k <= 64 -> length (shr64 k x) = 64.
Proof.
  intros k x Hx Hk. unfold shr64. rewrite app_length, skipn_length, repeat_length, Hx. lia.
Qed.
Lemma length_v_xor64 : forall a b, length a = 64 -> length b = 64 -> length (v_xor a b) = 64.
Proof.
  intros a b Ha Hb. unfold v_xor. rewrite zip_bb_length, Ha, Hb. rewrite Nat.min_id. reflexivity.
Qed.
Lemma length_v_and64 : forall a b, length a = 64 -> length b = 64 -> length (v_and a b) = 64.
Proof.
  intros a b Ha Hb. unfold v_and. rewrite zip_bb_length, Ha, Hb. rewrite Nat.min_id. reflexivity.
Qed.

Ltac len64 :=
  first [ apply length_v_xor64; [len64 | len64]
        | apply length_v_and64; [len64 | len64]
        | apply length_shl64; [len64 | lia]
        | apply length_shr64; [len64 | lia]
        | assumption
        | reflexivity ].

Lemma length_stage : forall k M y, k <= 64 -> length M = 64 -> length y = 64 -> length (stage k M y) = 64.
Proof. intros k M y Hk HM Hy. unfold stage, tk. len64. Qed.

Lemma nth_v_xor64 : forall a b j, length a = 64 -> length b = 64 -> j < 64 ->
  nth j (v_xor a b) false = xorb (nth j a false) (nth j b false).
Proof. intros a b j Ha Hb Hj. unfold v_xor. rewrite nth_zip_bb by lia. reflexivity. Qed.
Lemma nth_v_and64 : forall a b j, length a = 64 -> length b = 64 -> j < 64 ->
  nth j (v_and a b) false = andb (nth j a false) (nth j b false).
Proof. intros a b j Ha Hb Hj. unfold v_and. rewrite nth_zip_bb by lia. reflexivity. Qed.
Lemma nth_shl64 : forall k j x, j < 64 -> k <= 64 ->
  nth j (shl64 k x) false = if j <? k then false else nth (j - k) x false.
Proof.
  intros k j x Hj Hk. unfold shl64.
  destruct (j <? k) eqn:E.
  - apply Nat.ltb_lt in E.
    rewrite app_nth1 by (rewrite repeat_length; lia). rewrite nth_repeat. reflexivity.
  - apply Nat.ltb_ge in E.
    rewrite app_nth2 by (rewrite repeat_length; lia). rewrite repeat_length.
    rewrite nth_firstn by lia. reflexivity.
Qed.
Lemma nth_shr64 : forall k j x, length x = 64 -> j < 64 ->
  nth j (shr64 k x) false = if j <? (64 - k) then nth (j + k) x false else false.
Proof.
  intros k j x Hx Hj. unfold shr64.
  destruct (j <? (64 - k)) eqn:E.
  - apply Nat.ltb_lt in E.
    rewrite app_nth1 by (rewrite skipn_length, Hx; lia). rewrite nth_skipn.
    rewrite Nat.add_comm. reflexivity.
  - apply Nat.ltb_ge in E.
    rewrite app_nth2 by (rewrite skipn_length, Hx; lia). rewrite nth_repeat. reflexivity.
Qed.

Ltac rednth :=
  repeat first
    [ rewrite nth_v_xor64 by first [len64 | lia]
    | rewrite nth_v_and64 by first [len64 | lia]
    | rewrite nth_shl64 by lia
    | rewrite nth_shr64 by first [len64 | lia] ].

Lemma lt64_cases : forall j, j < 64 -> j = 0 \/ j = 1 \/ j = 2 \/ j = 3 \/ j = 4 \/ j = 5 \/ j = 6 \/ j = 7 \/ j = 8 \/ j = 9 \/ j = 10 \/ j = 11 \/ j = 12 \/ j = 13 \/ j = 14 \/ j = 15 \/ j = 16 \/ j = 17 \/ j = 18 \/ j = 19 \/ j = 20 \/ j = 21 \/ j = 22 \/ j = 23 \/ j = 24 \/ j = 25 \/ j = 26 \/ j = 27 \/ j = 28 \/ j = 29 \/ j = 30 \/ j = 31 \/ j = 32 \/ j = 33 \/ j = 34 \/ j = 35 \/ j = 36 \/ j = 37 \/ j = 38 \/ j = 39 \/ j = 40 \/ j = 41 \/ j = 42 \/ j = 43 \/ j = 44 \/ j = 45 \/ j = 46 \/ j = 47 \/ j = 48 \/ j = 49 \/ j = 50 \/ j = 51 \/ j = 52 \/ j = 53 \/ j = 54 \/ j = 55 \/ j = 56 \/ j = 57 \/ j = 58 \/ j = 59 \/ j = 60 \/ j = 61 \/ j = 62 \/ j = 63.
Proof. intros j Hj. lia. Qed.

Ltac enum_bits :=
  match goal with
  | H : ?j < 64 |- _ =>
    let jj := j in
    pose proof (lt64_cases jj H) as C;
    repeat match goal with
    | C : _ \/ _ |- _ => destruct C as [C | C]
    | C : jj = _ |- _ =>
        subst jj;
        first [ unfold stage, tk; rednth; cbn; btauto
              | vm_compute ]
    end
  end.

Lemma stage7_nth : forall y p, length y = 64 -> p < 64 ->
  nth p (stage 7 M1v y) false = nth (sperm 7 M1v p) y false.
Proof. intros y p Hy Hp. enum_bits. Qed.
Lemma stage14_nth : forall y p, length y = 64 -> p < 64 ->
  nth p (stage 14 M2v y) false = nth (sperm 14 M2v p) y false.
Proof. intros y p Hy Hp. enum_bits. Qed.
Lemma stage28_nth : forall y p, length y = 64 -> p < 64 ->
  nth p (stage 28 M3v y) false = nth (sperm 28 M3v p) y false.
Proof. intros y p Hy Hp. enum_bits. Qed.

Lemma sperm7_lt : forall q, q < 64 -> sperm 7 M1v q < 64.
Proof.
  intros q Hq. pose proof (lt64_cases q Hq) as C.
  let jj := q in
  repeat match goal with
  | C : _ \/ _ |- _ => destruct C as [C | C]
  | C : jj = _ |- _ => subst jj; vm_compute; try lia
  end.
Qed.
Lemma sperm14_lt : forall q, q < 64 -> sperm 14 M2v q < 64.
Proof.
  intros q Hq. pose proof (lt64_cases q Hq) as C.
  let jj := q in
  repeat match goal with
  | C : _ \/ _ |- _ => destruct C as [C | C]
  | C : jj = _ |- _ => subst jj; vm_compute; try lia
  end.
Qed.
Lemma sperm28_lt : forall q, q < 64 -> sperm 28 M3v q < 64.
Proof.
  intros q Hq. pose proof (lt64_cases q Hq) as C.
  let jj := q in
  repeat match goal with
  | C : _ \/ _ |- _ => destruct C as [C | C]
  | C : jj = _ |- _ => subst jj; vm_compute; try lia
  end.
Qed.
Lemma sperm_comp : forall p, p < 64 ->
  sperm 7 M1v (sperm 14 M2v (sperm 28 M3v p)) = tp8 p.
Proof.
  intros p Hp.
  pose proof (lt64_cases p Hp) as C.
  let jj := p in
  repeat match goal with
  | C : _ \/ _ |- _ => destruct C as [C | C]
  | C : jj = _ |- _ => subst jj; vm_compute; try reflexivity
  end.
Qed.

Lemma swar64_length : forall x, length x = 64 -> length (swar64 x) = 64.
Proof. intros x Hx. unfold swar64. apply length_stage; [lia|reflexivity|].
  apply length_stage; [lia|reflexivity|].
  apply length_stage; [lia|reflexivity|exact Hx]. Qed.

Ltac stage_len := first [ apply length_stage; [lia | reflexivity | stage_len] | assumption ].

Lemma swar64_eq : forall x, length x = 64 -> swar64 x = v_transpose8 x.
Proof.
  intros x Hx. apply nth_ext with (d := false).
  - rewrite swar64_length by exact Hx. rewrite v_transpose8_length. reflexivity.
  - intros p Hp. rewrite swar64_length in Hp by exact Hx.
    unfold swar64.
    rewrite stage28_nth by (stage_len || lia).
    rewrite stage14_nth by first [ stage_len | apply sperm28_lt; exact Hp | lia ].
    rewrite stage7_nth by first [ stage_len | apply sperm14_lt; apply sperm28_lt; exact Hp | lia ].
    rewrite v_transpose8_nth by (try exact Hx; try exact Hp).
    f_equal. apply sperm_comp. exact Hp.
Qed.

(** * The emitted transpose8 program equals the two-lane permutation.

    [NmGen.transpose8_prog] is the three-stage SWAR butterfly in the IR; the C
    kernel used to hand-write exactly this sequence.  [swar64_eq] above pins one
    64-bit lane to [v_transpose8].  Here we lift it to the [v128]: the program
    runs the butterfly on both lanes at once (per-lane [Oshl64]/[Oshr64]), and
    its interpretation equals [v_tp8x2] — the 8x8 transpose applied to each
    64-bit lane — which is what the CTR counter gather and the slice->block
    unpacker use. *)

(** ** Distribution of the [v128] primitives over concatenated halves *)

Lemma zip_bb_app : forall f (a1 a2 b1 b2 : list bool),
  length a1 = length b1 ->
  zip_bb f (a1 ++ a2) (b1 ++ b2) = zip_bb f a1 b1 ++ zip_bb f a2 b2.
Proof.
  intros f a1. induction a1 as [|x xs IH]; intros a2 b1 b2 H.
  - destruct b1 as [|y ys]; simpl in H; [simpl; reflexivity | discriminate].
  - destruct b1 as [|y ys]; simpl in H; [discriminate |].
    simpl. rewrite IH by (simpl in H; lia). reflexivity.
Qed.

Lemma v_xor_app : forall a1 a2 b1 b2,
  length a1 = length b1 ->
  v_xor (a1 ++ a2) (b1 ++ b2) = v_xor a1 b1 ++ v_xor a2 b2.
Proof. intros. unfold v_xor. apply zip_bb_app. exact H. Qed.

Lemma v_and_app : forall a1 a2 b1 b2,
  length a1 = length b1 ->
  v_and (a1 ++ a2) (b1 ++ b2) = v_and a1 b1 ++ v_and a2 b2.
Proof. intros. unfold v_and. apply zip_bb_app. exact H. Qed.

Lemma firstn_app_len : forall n (a1 a2 : list bool),
  length a1 = n -> firstn n (a1 ++ a2) = a1.
Proof.
  intros n. induction n as [|n IH]; intros a1 a2 H.
  - destruct a1; [reflexivity | simpl in H; discriminate].
  - destruct a1 as [|x xs]; [simpl in H; discriminate |].
    simpl. f_equal. apply IH. simpl in H. lia.
Qed.

Lemma skipn_app_len : forall n (a1 a2 : list bool),
  length a1 = n -> skipn n (a1 ++ a2) = a2.
Proof.
  intros n. induction n as [|n IH]; intros a1 a2 H.
  - destruct a1; [reflexivity | simpl in H; discriminate].
  - destruct a1 as [|x xs]; [simpl in H; discriminate |].
    simpl. apply IH. simpl in H. lia.
Qed.

Lemma firstn_self : forall (l : list bool), firstn (length l) l = l.
Proof. intro l. induction l as [|x xs IH]; simpl; [reflexivity | rewrite IH; reflexivity]. Qed.

Lemma v_shl64_app : forall k a1 a2, length a1 = 64 -> length a2 = 64 ->
  v_shl64 k (a1 ++ a2) = shl64 k a1 ++ shl64 k a2.
Proof.
  intros k a1 a2 H1 H2. unfold v_shl64, shl64.
  rewrite firstn_app_len by exact H1.
  rewrite skipn_app_len by exact H1.
  assert (Hfa : firstn 64 a2 = a2) by (apply firstn_all2; lia).
  rewrite Hfa. reflexivity.
Qed.

Lemma v_shr64_app : forall k a1 a2, length a1 = 64 -> length a2 = 64 ->
  v_shr64 k (a1 ++ a2) = shr64 k a1 ++ shr64 k a2.
Proof.
  intros k a1 a2 H1 H2. unfold v_shr64, shr64.
  rewrite firstn_app_len by exact H1.
  rewrite skipn_app_len by exact H1.
  assert (Hfa : firstn 64 a2 = a2) by (apply firstn_all2; lia).
  rewrite Hfa. reflexivity.
Qed.

Lemma length_v_shr64 : forall k v, length v = 128 -> k <= 64 -> length (v_shr64 k v) = 128.
Proof.
  intros k v Hv Hk. unfold v_shr64.
  repeat rewrite app_length.
  repeat rewrite skipn_length.
  repeat rewrite firstn_length.
  repeat rewrite skipn_length.
  repeat rewrite repeat_length.
  rewrite Hv.
  rewrite !Nat.min_l by lia. lia.
Qed.

Lemma length_v_shl64 : forall k v, length v = 128 -> k <= 64 -> length (v_shl64 k v) = 128.
Proof.
  intros k v Hv Hk. unfold v_shl64.
  repeat rewrite app_length.
  repeat rewrite firstn_length.
  repeat rewrite skipn_length.
  repeat rewrite repeat_length.
  rewrite Hv.
  rewrite !Nat.min_l by lia. lia.
Qed.

(** ** The two-lane butterfly and its split *)

Definition stage128 (k : nat) (M : Vec128) (y : Vec128) : Vec128 :=
  let t := v_and (v_xor y (v_shr64 k y)) M in
  v_xor (v_xor y t) (v_shl64 k t).

Definition v_tp8x2 (v : Vec128) : Vec128 :=
  v_transpose8 (firstn 64 v) ++ v_transpose8 (skipn 64 v).

Lemma stage128_len : forall k M y, k <= 64 -> length M = 128 -> length y = 128 ->
  length (stage128 k M y) = 128.
Proof.
  intros k M y Hk HM Hy. unfold stage128. cbn zeta.
  apply length_v_xor.
  - apply length_v_xor.
    + exact Hy.
    + apply length_v_and.
      * apply length_v_xor.
        -- exact Hy.
        -- apply length_v_shr64; [ exact Hy | lia ].
      * exact HM.
  - apply length_v_shl64.
    + apply length_v_and.
      * apply length_v_xor.
        -- exact Hy.
        -- apply length_v_shr64; [ exact Hy | lia ].
      * exact HM.
    + lia.
Qed.


Lemma stage128_split : forall k M a1 a2,
  k <= 64 -> length M = 64 -> length a1 = 64 -> length a2 = 64 ->
  stage128 k (M ++ M) (a1 ++ a2) = stage k M a1 ++ stage k M a2.
Proof.
  intros k M a1 a2 Hk HM H1 H2.
  unfold stage128, stage, tk. cbn zeta.
  assert (Hshr : v_shr64 k (a1 ++ a2) = shr64 k a1 ++ shr64 k a2)
    by (apply v_shr64_app; auto).
  assert (Hx1 : v_xor (a1 ++ a2) (v_shr64 k (a1 ++ a2))
                = v_xor a1 (shr64 k a1) ++ v_xor a2 (shr64 k a2)).
  { rewrite Hshr. apply v_xor_app.
    rewrite H1. symmetry. apply length_shr64; [ exact H1 | lia ]. }
  assert (Ht : v_and (v_xor (a1 ++ a2) (v_shr64 k (a1 ++ a2))) (M ++ M)
                = v_and (v_xor a1 (shr64 k a1)) M
                  ++ v_and (v_xor a2 (shr64 k a2)) M).
  { rewrite Hx1. apply v_and_app.
    rewrite length_v_xor64; [ | exact H1 | apply length_shr64; [ exact H1 | lia ] ].
    rewrite HM. reflexivity. }
  assert (Hshl : v_shl64 k (v_and (v_xor (a1 ++ a2) (v_shr64 k (a1 ++ a2))) (M ++ M))
                 = shl64 k (v_and (v_xor a1 (shr64 k a1)) M)
                   ++ shl64 k (v_and (v_xor a2 (shr64 k a2)) M)).
  { rewrite Ht. apply v_shl64_app.
    - apply length_v_and64.
      + apply length_v_xor64; [ exact H1 | apply length_shr64; [ exact H1 | lia ] ].
      + exact HM.
    - apply length_v_and64.
      + apply length_v_xor64; [ exact H2 | apply length_shr64; [ exact H2 | lia ] ].
      + exact HM. }
  rewrite Hshl, Ht.
  assert (HX : v_xor (a1 ++ a2)
                 (v_and (v_xor a1 (shr64 k a1)) M
                  ++ v_and (v_xor a2 (shr64 k a2)) M)
               = v_xor a1 (v_and (v_xor a1 (shr64 k a1)) M)
                 ++ v_xor a2 (v_and (v_xor a2 (shr64 k a2)) M)).
  { apply v_xor_app.
    transitivity 64.
    - exact H1.
    - symmetry. apply length_v_and64.
      + apply length_v_xor64; [ exact H1 | apply length_shr64; [ exact H1 | lia ] ].
      + exact HM. }
  rewrite HX.
  assert (Hlen2 : length (v_xor a1 (v_and (v_xor a1 (shr64 k a1)) M))
                  = length (shl64 k (v_and (v_xor a1 (shr64 k a1)) M))).
  { transitivity 64.
    - apply length_v_xor64.
      + exact H1.
      + apply length_v_and64.
        * apply length_v_xor64; [ exact H1 | apply length_shr64; [ exact H1 | lia ] ].
        * exact HM.
    - symmetry. apply length_shl64.
      + apply length_v_and64.
        * apply length_v_xor64; [ exact H1 | apply length_shr64; [ exact H1 | lia ] ].
        * exact HM.
      + lia. }
  rewrite (v_xor_app (v_xor a1 (v_and (v_xor a1 (shr64 k a1)) M))
                     (v_xor a2 (v_and (v_xor a2 (shr64 k a2)) M))
                     (shl64 k (v_and (v_xor a1 (shr64 k a1)) M))
                     (shl64 k (v_and (v_xor a2 (shr64 k a2)) M)))
    by exact Hlen2.
  reflexivity.
Qed.

(** ** Running a list program *)

Lemma length_regs_step : forall i st, length (regs (step i st)) = length (regs st).
Proof.
  intros [d o srcs | off r] st; simpl.
  - apply set_nth_length.
  - reflexivity.
Qed.

Lemma run_list_length_regs : forall l st,
  length (regs (run (prog_of_list l) st)) = length (regs st).
Proof.
  intros l. induction l as [|i t IH]; intros st; simpl.
  - reflexivity.
  - change (length (regs (run (prog_of_list t) (step i st))) = length (regs st)).
    rewrite IH. apply length_regs_step.
Qed.

Lemma run_prog_of_list_app : forall l1 l2 st,
  run (prog_of_list (l1 ++ l2)) st =
  run (prog_of_list l2) (run (prog_of_list l1) st).
Proof. intros. apply NmGen.run_prog_of_list_app. Qed.

Lemma init1_len : forall v, length (regs (init1 v)) = 16.
Proof. intros v. unfold init1. cbn. reflexivity. Qed.

Lemma init1_get0 : forall v, get_reg 0 (init1 v) = v.
Proof. intros v. unfold init1, get_reg. simpl. reflexivity. Qed.

(** ** One stage of the program, from an explicit register file *)

Lemma stage_run : forall k M st,
  k <= 64 -> length M = 128 ->
  length (regs st) = 16 -> length (get_reg 0 st) = 128 ->
  length (regs (run (prog_of_list (tp8_instrs k M)) st)) = 16 /\
  length (get_reg 0 (run (prog_of_list (tp8_instrs k M)) st)) = 128 /\
  get_reg 0 (run (prog_of_list (tp8_instrs k M)) st) = stage128 k M (get_reg 0 st).
Proof.
  intros k M st Hk HM Hlen H0.
  destruct st as [l ar]. cbn in *.
  destruct l as [|r0 l]; [cbn in Hlen; lia|].
  destruct l as [|r1 l]; [cbn in Hlen; lia|].
  destruct l as [|r2 l]; [cbn in Hlen; lia|].
  destruct l as [|r3 l]; [cbn in Hlen; lia|].
  destruct l as [|r4 l]; [cbn in Hlen; lia|].
  cbn in Hlen. cbn in H0.
  unfold tp8_instrs, prog_of_list, stage128.
  cbn [run step set_reg get_reg op_sem].
  repeat split.
  - cbn. lia.
  - apply length_v_xor.
    + apply length_v_xor.
      * exact H0.
      * apply length_v_and.
        -- apply length_v_xor.
           ++ exact H0.
           ++ apply length_v_shr64; [ exact H0 | lia ].
        -- exact HM.
    + apply length_v_shl64.
      * apply length_v_and.
        -- apply length_v_xor.
           ++ exact H0.
           ++ apply length_v_shr64; [ exact H0 | lia ].
        -- exact HM.
      * lia.
Qed.

(** ** The new program equals the two-lane permutation *)

Lemma length_tp8_M1 : length tp8_M1 = 128. Proof. reflexivity. Qed.
Lemma length_tp8_M2 : length tp8_M2 = 128. Proof. reflexivity. Qed.
Lemma length_tp8_M3 : length tp8_M3 = 128. Proof. reflexivity. Qed.

Lemma M1v_len : length M1v = 64. Proof. reflexivity. Qed.
Lemma M2v_len : length M2v = 64. Proof. reflexivity. Qed.
Lemma M3v_len : length M3v = 64. Proof. reflexivity. Qed.

Lemma tp8_M1_eq : tp8_M1 = M1v ++ M1v. Proof. reflexivity. Qed.
Lemma tp8_M2_eq : tp8_M2 = M2v ++ M2v. Proof. reflexivity. Qed.
Lemma tp8_M3_eq : tp8_M3 = M3v ++ M3v. Proof. reflexivity. Qed.

Lemma run_transpose8_split : forall a1 a2, length a1 = 64 -> length a2 = 64 ->
  run_prog transpose8_prog (init1 (a1 ++ a2)) = swar64 a1 ++ swar64 a2.
Proof.
  intros a1 a2 H1 H2.
  unfold run_prog, transpose8_prog.
  rewrite run_prog_of_list_app.
  rewrite run_prog_of_list_app.
  assert (Hr0 : length (regs (init1 (a1 ++ a2))) = 16) by apply init1_len.
  assert (Hg0 : length (get_reg 0 (init1 (a1 ++ a2))) = 128).
  { rewrite init1_get0, app_length, H1, H2. reflexivity. }
  destruct (stage_run 7 tp8_M1 (init1 (a1 ++ a2)) ltac:(lia) length_tp8_M1 Hr0 Hg0)
    as [R1 [G1 E1]].
  destruct (stage_run 14 tp8_M2
              (run (prog_of_list (tp8_instrs 7 tp8_M1)) (init1 (a1 ++ a2)))
              ltac:(lia) length_tp8_M2 R1 G1) as [R2 [G2 E2]].
  destruct (stage_run 28 tp8_M3
              (run (prog_of_list (tp8_instrs 14 tp8_M2))
                   (run (prog_of_list (tp8_instrs 7 tp8_M1)) (init1 (a1 ++ a2))))
              ltac:(lia) length_tp8_M3 R2 G2) as [R3 [G3 E3]].
  rewrite E3, E2, E1, init1_get0.
  rewrite tp8_M1_eq.
  rewrite (stage128_split 7 M1v a1 a2 ltac:(lia) M1v_len H1 H2).
  rewrite tp8_M2_eq.
  rewrite (stage128_split 14 M2v (stage 7 M1v a1) (stage 7 M1v a2)
             ltac:(lia) M2v_len
             (length_stage 7 M1v a1 ltac:(lia) M1v_len H1)
             (length_stage 7 M1v a2 ltac:(lia) M1v_len H2)).
  rewrite tp8_M3_eq.
  rewrite (stage128_split 28 M3v
             (stage 14 M2v (stage 7 M1v a1))
             (stage 14 M2v (stage 7 M1v a2))
             ltac:(lia) M3v_len
             (length_stage 14 M2v (stage 7 M1v a1) ltac:(lia) M2v_len
                (length_stage 7 M1v a1 ltac:(lia) M1v_len H1))
             (length_stage 14 M2v (stage 7 M1v a2) ltac:(lia) M2v_len
                (length_stage 7 M1v a2 ltac:(lia) M1v_len H2))).
  unfold swar64. reflexivity.
Qed.

Theorem transpose8_prog_correct : forall v, length v = 128 ->
  run_prog transpose8_prog (init1 v) = v_tp8x2 v.
Proof.
  intros v Hv.
  assert (E : v = firstn 64 v ++ skipn 64 v) by (symmetry; apply firstn_skipn).
  rewrite E at 1.
  unfold v_tp8x2.
  transitivity (swar64 (firstn 64 v) ++ swar64 (skipn 64 v)).
  - apply run_transpose8_split.
    + rewrite firstn_length, Hv. rewrite Nat.min_l by lia. reflexivity.
    + rewrite skipn_length, Hv. reflexivity.
  - rewrite swar64_eq.
    + rewrite swar64_eq.
      * reflexivity.
      * rewrite skipn_length, Hv. reflexivity.
    + rewrite firstn_length, Hv. rewrite Nat.min_l by lia. reflexivity.
Qed.


