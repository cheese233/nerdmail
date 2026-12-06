(** * NmRev — the generated v128 byte-reversal equals its index spec.

    [NmGen.reverse16_prog] is one [i8x16.shuffle] (permutation [15;14;…;0]) over
    a single register.  Here we prove its interpretation equals
    [v_byte_reverse], the independent *index-arithmetic* specification "byte
    [i] of the result is byte [15-i] of the input".  No axioms, no admitted
    goals; [Print Assumptions] reports *Closed under the global context*.

    This theory is proof-only: it is built by the Coq gate but not extracted
    (NmExtract.v does not list it). *)

Require Import Coq.Lists.List.
Require Import Coq.Bool.Bool.
Require Import Coq.Arith.PeanoNat.
Require Import Coq.micromega.Lia.
Import ListNotations.
Require Import NmGen.

(** The independent spec: byte [i] of the output is byte [15-i] of the input. *)
Definition v_byte_reverse (v : Vec128) : Vec128 :=
  concat (map (fun i => byte_at (15 - i) v) (seq 0 16)).

(** A state with the input in register 0 and zeros elsewhere. *)
Definition init1 (v : Vec128) : state :=
  mkState (v :: repeat v_zero 15) (fun _ => 0).

(** Byte [p] of the input does not depend on the second copy in [v ++ v]. *)
Lemma byte_at_app_l : forall v p, wf128 v -> p < 16 ->
  byte_at p (v ++ v) = byte_at p v.
Proof.
  intros v p Hv Hp. unfold byte_at.
  assert (Hlen : length v = 128) by (apply wf128_length; exact Hv).
  rewrite skipn_app by (rewrite Hlen; lia).
  assert (Hlen2 : 8 <= length (skipn (8 * p) v)).
  { rewrite skipn_length, Hlen. lia. }
  rewrite firstn_app.
  assert (Hz : 8 - length (skipn (8 * p) v) = 0).
  { rewrite skipn_length, Hlen. lia. }
  rewrite Hz, firstn_O, app_nil_r. reflexivity.
Qed.

(** Running a single "read reg 0 twice, write reg 0" instruction. *)
Lemma run_prog_nonempty : forall o st,
  regs st <> [] ->
  run_prog (pcons (IA 0 o [0; 0]) pnil) st =
    op_sem o [get_reg 0 st; get_reg 0 st] (arena st).
Proof.
  intros o st Hne. destruct st as [l ar]. destruct l as [|r rs]; [contradiction|].
  unfold run_prog, run, step, set_reg, get_reg. cbn. reflexivity.
Qed.

Lemma get_reg0_init1 : forall v, get_reg 0 (init1 v) = v.
Proof. intros v. unfold init1, get_reg. cbn. reflexivity. Qed.

Lemma init1_ne : forall v, regs (init1 v) <> [].
Proof. intros v. unfold init1. cbn. discriminate. Qed.

Lemma rev_all : forall p, In p rev_perm -> p < 16.
Proof.
  intros p H. unfold rev_perm in H.
  repeat (destruct H as [<- | H]; [lia | ]). contradiction.
Qed.

Lemma rev_perm_map : forall v,
  map (fun p => byte_at p v) rev_perm =
  map (fun i => byte_at (15 - i) v) (seq 0 16).
Proof. intros v. vm_compute. reflexivity. Qed.

Theorem reverse16_prog_correct : forall v, wf128 v ->
  run_prog reverse16_prog (init1 v) = v_byte_reverse v.
Proof.
  intros v Hv.
  unfold reverse16_prog.
  rewrite run_prog_nonempty by apply init1_ne.
  rewrite get_reg0_init1.
  cbn [op_sem op_sem_idx].
  unfold v_shuffle, v_byte_reverse.
  erewrite map_ext_in
    with (f := fun p => byte_at p (v ++ v)) (g := fun p => byte_at p v).
  - rewrite rev_perm_map. reflexivity.
  - intros p Hin. apply byte_at_app_l; auto. apply rev_all; auto.
Qed.

Print Assumptions reverse16_prog_correct.
