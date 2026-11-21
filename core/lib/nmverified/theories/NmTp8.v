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
