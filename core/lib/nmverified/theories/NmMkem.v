(** * NmMkem — mMLKEM768-X25519 recipient groups (spec §3.7.2, §3.7.3, §7.1).

    Spec §3.7.1 fixes the mKEM public key to

      pk = 0xFF01 ‖ Encode12(t̂) ‖ pk_x             (2 + 1152 + 32 = 1186 B)

    where [Encode12] is FIPS 203 [?]ByteEncode_12: 768 coefficients in
    [0, 3329), packed little-endian into 1152 bytes (12 bits each).  §3.7.2
    requires every encapsulation group to satisfy

      1 ≤ N ≤ N_MAX = 64, public keys pairwise distinct, every key well formed,

    and §7.1 groups recipients by their access class [access(x)] so that one
    mKEM call covers exactly the recipients that must receive the same
    plaintext.  This file models those checks and the grouping itself:

    - [pk_ok] — length/prefix/byte/coefficient well-formedness, with the
      12-bit little-endian unpacking ([coeff_at]) proved to stay below 4096;
    - [group_ok] — the §3.7.2 group precondition, with a full reflection
      theorem ([group_ok_spec]);
    - [access_of] — the 4-bit §7.1 access mask, with ARCH = all four;
    - [partition_by_access] / [split_groups] — the grouping and the
      [N_MAX]-sized split, with union/non-emptiness/class/size theorems;
    - [grouping_spec] — the composite statement that feeds the §7.1 encap
      loop a legal N for every group.

    Modelling notes: a public key is a [list nat] of byte values (the OCaml
    strings are converted at the ABI boundary, phase P10); the access class is
    carried as the [nat] mask that §7.1 computes from the recipient's
    permissions. *)

Require Import Coq.Arith.PeanoNat.
Require Import Coq.Lists.List.
Require Import Coq.micromega.Lia.
Require Import NmTime.

Import List.ListNotations.
Open Scope list_scope.

(** ** Constants of spec §3.7.1/§3.7.2 *)

Definition bytes := list nat.

Definition PK_LEN : nat := 1186.
Definition PK_PREFIX_0 : nat := 255.          (* 0xFF *)
Definition PK_PREFIX_1 : nat := 1.            (* 0x01 *)
Definition T_HAT_BYTES : nat := 1152.         (* 768 * 12 / 8 *)
Definition COEFF_COUNT : nat := 768.
Definition Q : nat := 3329.                   (* ML-KEM-768 modulus *)

Definition N_MIN : nat := 1.
Definition N_MAX : nat := 64.

(** ** Bytes and the 12-bit little-endian coefficient unpacking *)

Definition byte_ok (b : nat) : Prop := b < 256.

Definition bytes_ok (p : bytes) : Prop := forall x, In x p -> byte_ok x.

Definition bytes_okb (p : bytes) : bool := forallb (fun x => x <? 256) p.

Lemma bytes_okb_spec : forall p, bytes_okb p = true <-> bytes_ok p.
Proof.
  intros p. unfold bytes_okb, bytes_ok, byte_ok.
  rewrite forallb_forall. split.
  - intros H x Hx. apply Nat.ltb_lt. apply H; exact Hx.
  - intros H x Hx. apply Nat.ltb_lt. apply H; exact Hx.
Qed.

(** [byte_at] is a total byte accessor (out-of-range reads are [0]); every key
    check below stays within the 1186-byte key, so it is only a convenience
    for the model. *)

Fixpoint byte_at (p : bytes) (i : nat) : nat :=
  match p, i with
  | [], _ => 0
  | x :: _, 0 => x
  | _ :: xs, S i' => byte_at xs i'
  end.

Lemma byte_at_ok : forall p i, bytes_ok p -> byte_at p i < 256.
Proof.
  intros p i H. revert i. induction p as [|x xs IH]; intros i.
  - simpl. lia.
  - destruct i as [|i'].
    + simpl. apply H. left; reflexivity.
    + simpl. apply IH. intros y Hy. apply H. right; exact Hy.
Qed.

(** Coefficient [j] of [t̂] starts at bit [12 j] of the 1152-byte field, which
    is byte [3j/2] with bit offset [12j mod 8 = 4 (j mod 2)].  Each coefficient
    therefore spans two bytes: the low [(8-r)] bits of the first and the low
    [(4+r)] bits of the second, which is exactly the little-endian packing of
    FIPS 203. *)

Definition coeff_at (p : bytes) (j : nat) : nat :=
  let q := (3 * j) / 2 in
  let r := 4 * (j mod 2) in
  let b0 := byte_at p (2 + q) in
  let b1 := byte_at p (2 + q + 1) in
  (b0 / pow2 r) + (b1 mod pow2 (4 + r)) * pow2 (8 - r).

(** A 12-bit field is always below [2^12] — this is what makes the
    [coeff < q] test meaningful (otherwise the test could never fail for the
    wrong reason). *)

Lemma coeff_at_bound : forall p j, bytes_ok p -> coeff_at p j < 4096.
Proof.
  intros p j Hok.
  assert (Hb0 : byte_at p (2 + (3 * j) / 2) < 256) by (apply byte_at_ok; exact Hok).
  assert (Hb1 : byte_at p (2 + (3 * j) / 2 + 1) < 256) by (apply byte_at_ok; exact Hok).
  pose proof (Nat.mod_upper_bound j 2 ltac:(lia)) as Hj2.
  assert (Hr : j mod 2 = 0 \/ j mod 2 = 1) by lia.
  destruct Hr as [Hr | Hr].
  - (* r = 0: b0 + (b1 mod 16) * 256 *)
    unfold coeff_at. rewrite Hr.
    assert (Hp1 : pow2 (4 * 0) = 1) by reflexivity.
    assert (Hp2 : pow2 (4 + 4 * 0) = 16) by reflexivity.
    assert (Hp3 : pow2 (8 - 4 * 0) = 256) by reflexivity.
    rewrite Hp1, Hp2, Hp3, Nat.div_1_r.
    assert (Hm : byte_at p (2 + (3 * j) / 2 + 1) mod 16 < 16)
      by (apply Nat.mod_upper_bound; lia).
    nia.
  - (* r = 4: b0 / 16 + (b1 mod 256) * 16 *)
    unfold coeff_at. rewrite Hr.
    assert (Hp1 : pow2 (4 * 1) = 16) by reflexivity.
    assert (Hp2 : pow2 (4 + 4 * 1) = 256) by reflexivity.
    assert (Hp3 : pow2 (8 - 4 * 1) = 16) by reflexivity.
    rewrite Hp1, Hp2, Hp3.
    assert (Hdiv : byte_at p (2 + (3 * j) / 2) / 16 < 16)
      by (apply Nat.div_lt_upper_bound; lia).
    assert (Hm : byte_at p (2 + (3 * j) / 2 + 1) mod 256 < 256)
      by (apply Nat.mod_upper_bound; lia).
    nia.
Qed.

(** ** The §3.7.1 public-key predicate *)

Definition prefix_ok (p : bytes) : Prop :=
  exists rest, p = PK_PREFIX_0 :: PK_PREFIX_1 :: rest.

Definition prefix_okb (p : bytes) : bool :=
  match p with
  | a :: b :: _ => (a =? PK_PREFIX_0) && (b =? PK_PREFIX_1)
  | _ => false
  end.

Lemma prefix_ok_spec : forall p, prefix_okb p = true <-> prefix_ok p.
Proof.
  intros p. destruct p as [|a p'].
  - simpl. split; [discriminate | intros [r H]; discriminate H].
  - destruct p' as [|b p''].
    + simpl. split; [discriminate | intros [r H]; discriminate H].
    + unfold prefix_okb, prefix_ok.
      rewrite Bool.andb_true_iff, Nat.eqb_eq, Nat.eqb_eq.
      split.
      * intros [H1 H2]. exists p''. subst a b. reflexivity.
      * intros [r H]. injection H as H1 H2. subst a b. split; reflexivity.
Qed.

Definition t_hat_ok (p : bytes) : Prop :=
  forall j, j < COEFF_COUNT -> coeff_at p j < Q.

Definition t_hat_coeffs_ok (p : bytes) : bool :=
  forallb (fun j => coeff_at p j <? Q) (seq 0 COEFF_COUNT).

Lemma t_hat_coeffs_ok_spec : forall p,
  t_hat_coeffs_ok p = true <-> t_hat_ok p.
Proof.
  intros p. unfold t_hat_coeffs_ok, t_hat_ok.
  rewrite forallb_forall. split.
  - intros H j Hj. apply Nat.ltb_lt. apply H. apply in_seq. lia.
  - intros H j Hj. apply Nat.ltb_lt. apply H. apply in_seq in Hj. lia.
Qed.

Definition pk_ok (p : bytes) : bool :=
  (length p =? PK_LEN) && prefix_okb p && bytes_okb p && t_hat_coeffs_ok p.

Lemma pk_ok_spec : forall p,
  pk_ok p = true <->
  length p = PK_LEN /\ prefix_ok p /\ bytes_ok p /\ t_hat_ok p.
Proof.
  intros p. unfold pk_ok.
  rewrite !Bool.andb_true_iff.
  rewrite Nat.eqb_eq, prefix_ok_spec, bytes_okb_spec, t_hat_coeffs_ok_spec.
  tauto.
Qed.

(** ** Distinctness *)

Fixpoint bytes_eqb (a b : bytes) : bool :=
  match a, b with
  | [], [] => true
  | x :: xs, y :: ys => (x =? y) && bytes_eqb xs ys
  | _, _ => false
  end.

Lemma bytes_eqb_eq : forall a b, bytes_eqb a b = true <-> a = b.
Proof.
  intros a. induction a as [|x xs IH]; intros b.
  - destruct b; simpl. split; [reflexivity | reflexivity].
    split; [discriminate | intros H; discriminate H].
  - destruct b as [|y ys].
    + simpl. split; [discriminate | intros H; discriminate H].
    + simpl. rewrite Bool.andb_true_iff, Nat.eqb_eq, IH. split.
      * intros [H1 H2]. subst. reflexivity.
      * intros H. injection H as H1 H2. subst. split; reflexivity.
Qed.

(** [nodupb] is pairwise distinctness by a linear scan, with the usual list
    membership. *)

Fixpoint nodupb (l : list bytes) : bool :=
  match l with
  | [] => true
  | x :: xs => if existsb (bytes_eqb x) xs then false else nodupb xs
  end.

Lemma existsb_bytes_eqb : forall x l,
  existsb (bytes_eqb x) l = true <-> In x l.
Proof.
  intros x l. rewrite existsb_exists. split.
  - intros [y [Hiny Hy]]. apply bytes_eqb_eq in Hy. subst y. exact Hiny.
  - intros H. exists x. split; [exact H | apply bytes_eqb_eq; reflexivity].
Qed.

Lemma nodupb_NoDup : forall l, nodupb l = true <-> NoDup l.
Proof.
  intros l. induction l as [|x xs IH].
  - simpl. split; [constructor | intros _; reflexivity].
  - simpl. destruct (existsb (bytes_eqb x) xs) eqn:E.
    + split.
      * discriminate.
      * intro Hnd. apply NoDup_cons_iff in Hnd. destruct Hnd as [Hnotin _].
        apply existsb_bytes_eqb in E. contradiction.
    + assert (Hnotin : ~ In x xs).
      { intro Hin. apply existsb_bytes_eqb in Hin. rewrite Hin in E. discriminate. }
      rewrite IH, NoDup_cons_iff. split.
      * intros Hnd. split; assumption.
      * intros [_ Hnd]. exact Hnd.
Qed.

(** ** The §3.7.2 group precondition *)

Definition group_ok (pks : list bytes) : bool :=
  (N_MIN <=? length pks) && (length pks <=? N_MAX) &&
  nodupb pks && forallb pk_ok pks.

Theorem group_ok_spec : forall pks, group_ok pks = true <->
  (N_MIN <= length pks /\ length pks <= N_MAX /\ NoDup pks /\
   forall p, In p pks ->
     length p = PK_LEN /\ prefix_ok p /\ bytes_ok p /\ t_hat_ok p).
Proof.
  intros pks. unfold group_ok.
  rewrite !Bool.andb_true_iff.
  rewrite Nat.leb_le, Nat.leb_le.
  rewrite nodupb_NoDup, forallb_forall.
  split.
  - intros [[[HA HB] HC] HD].
    split.
    { exact HA. }
    { split.
      { exact HB. }
      { split.
        { exact HC. }
        { intros p Hp.
          pose proof (HD p Hp) as Hk.
          apply (proj1 (pk_ok_spec p)) in Hk. exact Hk. } } }
  - intros [HA [HB [HC HD]]].
    split.
    { split.
      { split.
        { exact HA. }
        { exact HB. } }
      { exact HC. } }
    { intros p Hp. apply (proj2 (pk_ok_spec p)). apply HD; exact Hp. }
Qed.

(** ** The §7.1 access classes *)

Definition ACC_META : nat := 1.
Definition ACC_EV : nat := 2.
Definition ACC_BODY : nat := 4.
Definition ACC_IDX : nat := 8.

Definition access_of (can_body can_search : bool) : nat :=
  ACC_META + ACC_EV + (if can_body then ACC_BODY else 0) +
  (if can_search then ACC_IDX else 0).

(** ARCH sees everything (spec §7.1: "ARCH 视为全部"), a metadata-only
    recipient sees [{meta, ev}] only. *)

Definition arch_access : nat := access_of true true.
Definition metadata_access : nat := access_of false false.

Lemma arch_access_full : arch_access = 15.
Proof. reflexivity. Qed.

Lemma metadata_access_meta_ev : metadata_access = 3.
Proof. reflexivity. Qed.

Lemma access_of_range : forall b s, access_of b s = 3 \/ access_of b s = 7 \/
  access_of b s = 11 \/ access_of b s = 15.
Proof.
  intros b s. destruct b; destruct s; vm_compute; auto.
Qed.

(** ** Grouping by access class (§7.1)

    The input is a list of [(access_class, recipient)] pairs; the grouping is a
    left-to-right fold so that groups appear in order of first appearance and
    recipients keep their relative order inside a group (the requirement of
    "preserve first-seen class order"). *)

Definition class_pair := (nat * bytes)%type.

Fixpoint add_to_group (c : nat) (r : bytes)
    (gs : list (nat * list bytes)) : list (nat * list bytes) :=
  match gs with
  | [] => [(c, [r])]
  | (c', rs) :: gs' =>
      if c =? c' then (c', rs ++ [r]) :: gs'
      else (c', rs) :: add_to_group c r gs'
  end.

Fixpoint part_acc (l : list class_pair) (gs : list (nat * list bytes))
    : list (nat * list bytes) :=
  match l with
  | [] => gs
  | (c, r) :: l' => part_acc l' (add_to_group c r gs)
  end.

Definition partition_by_access (l : list class_pair) : list (nat * list bytes) :=
  part_acc l [].

Fixpoint flatten_groups (gs : list (nat * list bytes)) : list bytes :=
  match gs with
  | [] => []
  | (_, rs) :: gs' => rs ++ flatten_groups gs'
  end.

Fixpoint recipients_of (l : list class_pair) : list bytes :=
  match l with
  | [] => []
  | (_, r) :: l' => r :: recipients_of l'
  end.

(** A recipient [r] whose class is [c] may only appear in the group of class
    [c]; the predicate below says that every recipient already collected in
    [gs] really came from the input with its group's class. *)

Definition group_sound (gs : list (nat * list bytes))
    (l0 : list class_pair) : Prop :=
  forall g, In g gs -> forall r, In r (snd g) -> In (fst g, r) l0.

Definition groups_nonempty (gs : list (nat * list bytes)) : Prop :=
  forall g, In g gs -> 0 < length (snd g).

(** ** Counting occurrences (the "union" statements are count equalities) *)

Fixpoint count_bytes (x : bytes) (l : list bytes) : nat :=
  match l with
  | [] => 0
  | y :: ys => if bytes_eqb x y then S (count_bytes x ys) else count_bytes x ys
  end.

Lemma count_app : forall x l1 l2,
  count_bytes x (l1 ++ l2) = count_bytes x l1 + count_bytes x l2.
Proof.
  intros x l1. induction l1 as [|y ys IH]; intros l2; simpl.
  - reflexivity.
  - destruct (bytes_eqb x y); simpl; [rewrite IH | rewrite IH]; reflexivity.
Qed.

(** ** Membership / counting properties of the grouping *)

Lemma add_to_group_sound : forall gs c r l0,
  group_sound gs l0 -> In (c, r) l0 ->
  group_sound (add_to_group c r gs) l0.
Proof.
  intros gs. induction gs as [|g gs IH]; intros c r l0 Hinv Hin.
  - simpl. intros g0 Hg r' Hr'.
    simpl in Hg. destruct Hg as [Heq | Hf].
    + subst g0. simpl in Hr'.
      destruct Hr' as [Heq' | Hf'].
      { subst r'. exact Hin. }
      { destruct Hf'. }
    + destruct Hf.
  - destruct g as [c' rs]. simpl. destruct (c =? c') eqn:E.
    + intros g0 Hg r' Hr'.
      simpl in Hg. destruct Hg as [Heq | Hing].
      * subst g0. simpl in Hr'.
        apply in_app_or in Hr'. destruct Hr' as [Hinrs | Hinr].
        -- exact (Hinv (c', rs) (or_introl eq_refl) r' Hinrs).
        -- simpl in Hinr.
           destruct Hinr as [Heq2 | Hf2].
           { subst r'. apply Nat.eqb_eq in E. subst c'. exact Hin. }
           { destruct Hf2. }
      * exact (Hinv g0 (or_intror Hing) r' Hr').
    + intros g0 Hg r' Hr'.
      simpl in Hg. destruct Hg as [Heq | Hing].
      * subst g0. exact (Hinv (c', rs) (or_introl eq_refl) r' Hr').
      * exact ((IH c r l0
                 (fun g1 Hg1 r0 Hr0 => Hinv g1 (or_intror Hg1) r0 Hr0)
                 Hin) g0 Hing r' Hr').
Qed.
Lemma part_acc_sound : forall l gs l0,
  group_sound gs l0 ->
  (forall c r, In (c, r) l -> In (c, r) l0) ->
  group_sound (part_acc l gs) l0.
Proof.
  intros l. induction l as [|p l' IH]; intros gs l0 Hinv Hsub; [exact Hinv|].
  destruct p as [c r]. simpl.
  apply IH.
  - apply add_to_group_sound; [exact Hinv | apply Hsub; left; reflexivity].
  - intros c' r' H. apply Hsub. right; exact H.
Qed.

Lemma add_to_group_count : forall gs c r x,
  count_bytes x (flatten_groups (add_to_group c r gs)) =
  count_bytes x (flatten_groups gs) +
  (if bytes_eqb x r then 1 else 0).
Proof.
  intros gs. induction gs as [|g gs IH]; intros c r x.
  - simpl. destruct (bytes_eqb x r); simpl; lia.
  - destruct g as [c' rs]. simpl. destruct (c =? c') eqn:E.
    + simpl. rewrite !count_app. simpl.
      destruct (bytes_eqb x r); lia.
    + simpl. rewrite !count_app. rewrite IH. lia.
Qed.
Lemma part_acc_count : forall l gs x,
  count_bytes x (flatten_groups (part_acc l gs)) =
  count_bytes x (recipients_of l) + count_bytes x (flatten_groups gs).
Proof.
  intros l. induction l as [|p l' IH]; intros gs x; [reflexivity|].
  destruct p as [c r]. simpl.
  rewrite IH. rewrite add_to_group_count.
  destruct (bytes_eqb x r); simpl; lia.
Qed.
Theorem partition_flatten : forall l x,
  count_bytes x (flatten_groups (partition_by_access l)) =
  count_bytes x (recipients_of l).
Proof.
  intros l x. unfold partition_by_access.
  rewrite part_acc_count. simpl. lia.
Qed.

(** Groups never mix access classes. *)

Theorem partition_same_class : forall l c r g,
  (forall c c' r, In (c, r) l -> In (c', r) l -> c = c') ->
  In (c, r) l -> In g (partition_by_access l) -> In r (snd g) -> fst g = c.
Proof.
  intros l c r g Hcons Hin Hg Hir.
  unfold partition_by_access in Hg.
  assert (Hsub : forall c0 r0, In (c0, r0) l -> In (c0, r0) l)
    by (intros; assumption).
  assert (Hsound : group_sound (part_acc l []) l).
  { apply part_acc_sound with (l0 := l); [| exact Hsub].
    intros g0 Hg0. simpl in Hg0. destruct Hg0. }
  assert (Hin' : In (fst g, r) l) by (apply Hsound; [exact Hg | exact Hir]).
  apply (Hcons (fst g) c r Hin' Hin).
Qed.

(** Keys of the output groups are pairwise distinct. *)

Definition keys_of (gs : list (nat * list bytes)) : list nat := map fst gs.

Lemma add_to_group_keys_in : forall gs c r,
  In c (keys_of gs) -> keys_of (add_to_group c r gs) = keys_of gs.
Proof.
  intros gs. induction gs as [|g gs IH]; intros c r Hin.
  - simpl in Hin. destruct Hin.
  - destruct g as [c' rs]. simpl in Hin. simpl.
    destruct (c =? c') eqn:E.
    + reflexivity.
    + simpl. f_equal. apply IH.
      destruct Hin as [Heq | Hins].
      * apply Nat.eqb_neq in E. exfalso. apply E. symmetry. exact Heq.
      * exact Hins.
Qed.

Lemma add_to_group_keys_notin : forall gs c r,
  ~ In c (keys_of gs) -> keys_of (add_to_group c r gs) = keys_of gs ++ [c].
Proof.
  intros gs. induction gs as [|g gs IH]; intros c r Hnin.
  - reflexivity.
  - destruct g as [c' rs]. simpl in Hnin. simpl.
    destruct (c =? c') eqn:E.
    + apply Nat.eqb_eq in E. exfalso. apply Hnin. left. symmetry. exact E.
    + simpl. f_equal. apply IH. intros H. apply Hnin. right. exact H.
Qed.

Lemma nodup_app : forall (A : Type) (l1 l2 : list A),
  NoDup l1 -> NoDup l2 ->
  (forall x, In x l1 -> In x l2 -> False) ->
  NoDup (l1 ++ l2).
Proof.
  intros A l1. induction l1 as [|x xs IH]; intros l2 H1 H2 Hdis.
  - simpl. exact H2.
  - simpl. apply NoDup_cons_iff in H1. destruct H1 as [Hnotin H1].
    apply NoDup_cons_iff. split.
    + intros Hin. apply in_app_or in Hin. destruct Hin as [Hin | Hin].
      * apply Hnotin; exact Hin.
      * apply (Hdis x); [left; reflexivity | exact Hin].
    + apply IH; auto. intros y Hy1 Hy2. apply (Hdis y); [right; exact Hy1 | exact Hy2].
Qed.

Lemma add_to_group_keys_nodup : forall gs c r,
  NoDup (keys_of gs) -> NoDup (keys_of (add_to_group c r gs)).
Proof.
  intros gs c r Hnd.
  destruct (in_dec Nat.eq_dec c (keys_of gs)) as [Hin | Hnin].
  - rewrite (add_to_group_keys_in gs c r Hin). exact Hnd.
  - rewrite (add_to_group_keys_notin gs c r Hnin).
    apply nodup_app.
    + exact Hnd.
    + constructor.
      { intros H; destruct H. }
      { constructor. }
    + intros x Hx1 Hx2. simpl in Hx2. destruct Hx2 as [Heq | Hf].
      { subst x. exact (Hnin Hx1). }
      { destruct Hf. }
Qed.
Lemma part_acc_keys_nodup : forall l gs,
  NoDup (keys_of gs) -> NoDup (keys_of (part_acc l gs)).
Proof.
  intros l. induction l as [|p l' IH]; intros gs Hnd; [exact Hnd|].
  destruct p as [c r]. simpl. apply IH. apply add_to_group_keys_nodup. exact Hnd.
Qed.

Theorem partition_keys_nodup : forall l,
  NoDup (keys_of (partition_by_access l)).
Proof.
  intros l. unfold partition_by_access.
  apply part_acc_keys_nodup. simpl. constructor.
Qed.

(** Output groups are never empty. *)

Lemma add_to_group_nonempty : forall gs c r,
  groups_nonempty gs -> groups_nonempty (add_to_group c r gs).
Proof.
  intros gs. induction gs as [|g gs IH]; intros c r Hne.
  - simpl. intros g Hg. simpl in Hg. destruct Hg as [Heq | Hf].
    + subst g. simpl. lia.
    + destruct Hf.
  - destruct g as [c' rs]. simpl. destruct (c =? c') eqn:E.
    + intros g Hg. simpl in Hg. destruct Hg as [Heq | Hing].
      * subst g. simpl. rewrite app_length. simpl. lia.
      * apply Hne. right; exact Hing.
    + intros g Hg. simpl in Hg. destruct Hg as [Heq | Hing].
      * subst g. apply Hne. left; reflexivity.
      * exact ((IH c r (fun g0 Hg0 => Hne g0 (or_intror Hg0))) g Hing).
Qed.

Lemma part_acc_nonempty : forall l gs,
  groups_nonempty gs -> groups_nonempty (part_acc l gs).
Proof.
  intros l. induction l as [|p l' IH]; intros gs Hne; [exact Hne|].
  destruct p as [c r]. simpl. apply IH. apply add_to_group_nonempty. exact Hne.
Qed.

Theorem partition_groups_nonempty : forall l g,
  In g (partition_by_access l) -> 0 < length (snd g).
Proof.
  intros l g Hg. unfold partition_by_access in Hg.
  apply part_acc_nonempty with (gs := []) in Hg.
  - apply Hg.
  - intros g0 H0. simpl in H0. destruct H0.
Qed.

(** ** Splitting groups into N_MAX-sized chunks

    §7.1: "每组 ≤ N_MAX = 64，超出则拆组" — one mKEM encapsulation per output
    group, so every group must carry 1..64 recipients. *)

Fixpoint take_bytes (n : nat) (l : list bytes) : list bytes :=
  match n, l with
  | 0, _ => []
  | S n', [] => []
  | S n', x :: l' => x :: take_bytes n' l'
  end.

Fixpoint drop_bytes (n : nat) (l : list bytes) : list bytes :=
  match n, l with
  | 0, _ => l
  | S n', [] => []
  | S n', _ :: l' => drop_bytes n' l'
  end.

Lemma take_drop : forall n l, take_bytes n l ++ drop_bytes n l = l.
Proof.
  intros n. induction n as [|n IH]; intros l; [reflexivity|].
  destruct l as [|x xs]; simpl; [reflexivity|].
  rewrite IH. reflexivity.
Qed.

Lemma take_length : forall n l, length (take_bytes n l) <= n.
Proof.
  intros n. induction n as [|n IH]; intros l; [simpl; lia|].
  destruct l as [|x xs]; simpl; [lia|].
  specialize (IH xs). lia.
Qed.

Lemma take_pos : forall n l, 0 < n -> l <> [] -> 0 < length (take_bytes n l).
Proof.
  intros n l Hn Hl. destruct n as [|n]; [lia|].
  destruct l as [|x xs]; [contradiction|]. simpl. lia.
Qed.

Lemma drop_length : forall n l, length (drop_bytes n l) = length l - n.
Proof.
  intros n. induction n as [|n IH]; intros l; [simpl; rewrite Nat.sub_0_r; reflexivity|].
  destruct l as [|x xs]; simpl.
  - lia.
  - rewrite IH. simpl. lia.
Qed.

Fixpoint split_list_fuel (fuel : nat) (l : list bytes) : list (list bytes) :=
  match fuel with
  | 0 => []
  | S f =>
      match l with
      | [] => []
      | _ => take_bytes N_MAX l :: split_list_fuel f (drop_bytes N_MAX l)
      end
  end.

Definition split_list (l : list bytes) : list (list bytes) :=
  split_list_fuel (length l) l.

Fixpoint concat_list (ll : list (list bytes)) : list bytes :=
  match ll with
  | [] => []
  | l :: ls => l ++ concat_list ls
  end.

Lemma split_list_fuel_flatten : forall fuel l,
  length l <= fuel -> concat_list (split_list_fuel fuel l) = l.
Proof.
  intros fuel. induction fuel as [|f IH]; intros l Hlen.
  - destruct l; [reflexivity|]. simpl in Hlen. lia.
  - destruct l as [|x xs].
    + reflexivity.
    + cbn [split_list_fuel concat_list].
      rewrite IH.
      * rewrite take_drop. reflexivity.
      * rewrite drop_length. unfold N_MAX in *. lia.
Qed.
Lemma split_list_flatten : forall l, concat_list (split_list l) = l.
Proof.
  intros l. unfold split_list. apply split_list_fuel_flatten. lia.
Qed.

Lemma split_list_fuel_sizes : forall fuel l,
  length l <= fuel ->
  forall ch, In ch (split_list_fuel fuel l) ->
    0 < length ch /\ length ch <= N_MAX.
Proof.
  intros fuel. induction fuel as [|f IH]; intros l Hlen ch Hin.
  - simpl in Hin. destruct Hin.
  - destruct l as [|x xs].
    + simpl in Hin. destruct Hin.
    + cbn [split_list_fuel] in Hin.
      destruct Hin as [Heq | Hin].
      * subst ch. split.
        -- apply take_pos; [unfold N_MAX; lia | discriminate].
        -- apply take_length.
      * apply (IH (drop_bytes N_MAX (x :: xs))).
        -- rewrite drop_length. unfold N_MAX in *. lia.
        -- exact Hin.
Qed.
Fixpoint add_class_chunks (c : nat) (chunks : list (list bytes))
    : list (nat * list bytes) :=
  match chunks with
  | [] => []
  | ch :: chs => (c, ch) :: add_class_chunks c chs
  end.

Definition split_group (g : nat * list bytes) : list (nat * list bytes) :=
  add_class_chunks (fst g) (split_list (snd g)).

Fixpoint split_groups (gs : list (nat * list bytes)) : list (nat * list bytes) :=
  match gs with
  | [] => []
  | g :: gs' => split_group g ++ split_groups gs'
  end.

Lemma flatten_groups_app : forall gs1 gs2,
  flatten_groups (gs1 ++ gs2) = flatten_groups gs1 ++ flatten_groups gs2.
Proof.
  intros gs1. induction gs1 as [|g gs1 IH]; intros gs2.
  - reflexivity.
  - destruct g as [c rs]. simpl. rewrite IH, app_assoc. reflexivity.
Qed.

Lemma flatten_groups_cons : forall (c : nat) (rs : list bytes) gs,
  flatten_groups ((c, rs) :: gs) = rs ++ flatten_groups gs.
Proof. reflexivity. Qed.

Lemma flatten_add_class_chunks : forall c chunks,
  flatten_groups (add_class_chunks c chunks) = concat_list chunks.
Proof.
  intros c chunks. induction chunks as [|ch chs IH]; simpl.
  - reflexivity.
  - rewrite IH. reflexivity.
Qed.

Theorem split_groups_flatten : forall gs x,
  count_bytes x (flatten_groups (split_groups gs)) =
  count_bytes x (flatten_groups gs).
Proof.
  intros gs. induction gs as [|g gs IH]; intros x.
  - reflexivity.
  - destruct g as [c rs]. cbn [split_groups].
    rewrite flatten_groups_app, count_app.
    rewrite IH.
    unfold split_group.
    rewrite flatten_add_class_chunks, split_list_flatten.
    rewrite flatten_groups_cons, count_app.
    reflexivity.
Qed.
Lemma in_add_class_chunks : forall (c : nat) (chunks : list (list bytes)) g,
  In g (add_class_chunks c chunks) -> exists ch, In ch chunks /\ g = (c, ch).
Proof.
  intros c chunks. induction chunks as [|ch chs IH]; intros g Hin.
  - simpl in Hin. destruct Hin.
  - simpl in Hin. destruct Hin as [Heq | Hin].
    + subst g. exists ch. split; [left; reflexivity | reflexivity].
    + destruct (IH g Hin) as [ch' [Hin' Heq]].
      exists ch'. split; [right; exact Hin' | exact Heq].
Qed.

Lemma split_list_chunks_size : forall l ch,
  In ch (split_list l) -> 0 < length ch /\ length ch <= N_MAX.
Proof.
  intros l ch Hin. unfold split_list in Hin.
  apply (split_list_fuel_sizes (length l) l); [lia | exact Hin].
Qed.

Theorem split_groups_size : forall gs g,
  In g (split_groups gs) ->
  0 < length (snd g) /\ length (snd g) <= N_MAX.
Proof.
  intros gs. induction gs as [|g0 gs IH]; intros g Hin.
  - simpl in Hin. destruct Hin.
  - simpl in Hin. apply in_app_or in Hin. destruct Hin as [Hin | Hin].
    + unfold split_group in Hin.
      destruct (in_add_class_chunks (fst g0) (split_list (snd g0)) g Hin)
        as [ch [Hinch Heq]].
      subst g. simpl. exact (split_list_chunks_size (snd g0) ch Hinch).
    + apply IH. exact Hin.
Qed.

Lemma in_concat_list : forall ll ch,
  In ch ll -> forall r, In r ch -> In r (concat_list ll).
Proof.
  intros ll. induction ll as [|l ls IH]; intros ch Hin r Hr.
  - simpl in Hin. destruct Hin.
  - simpl in Hin. destruct Hin as [Heq | Hin].
    + subst ch. apply in_or_app. left. exact Hr.
    + apply in_or_app. right. apply (IH ch Hin r Hr).
Qed.

(** Every output group keeps its class and its recipients come from the input
    group of that class. *)

Theorem split_groups_same_class : forall gs g r,
  In g (split_groups gs) -> In r (snd g) ->
  exists g0, In g0 gs /\ fst g = fst g0 /\ In r (snd g0).
Proof.
  intros gs. induction gs as [|g0 gs IH]; intros g r Hg Hir.
  - simpl in Hg. destruct Hg.
  - simpl in Hg. apply in_app_or in Hg. destruct Hg as [Hg | Hg].
    + destruct g0 as [c rs]. unfold split_group in Hg.
      destruct (in_add_class_chunks c (split_list rs) g Hg) as [ch [Hinch Heq]].
      subst g. simpl in *.
      assert (Hr' : In r rs).
      { rewrite <- (split_list_flatten rs).
        exact (in_concat_list (split_list rs) ch Hinch r Hir). }
      exists (c, rs). split; [left; reflexivity | split; [reflexivity | exact Hr']].
    + destruct (IH g r Hg Hir) as [g1 [Hin1 [Heq Hir1]]].
      exists g1. split; [right; exact Hin1 | split; [exact Heq | exact Hir1]].
Qed.

(** The composite statement the §7.1 encap loop relies on. *)

Theorem grouping_spec : forall (l : list class_pair),
  (forall x,
     count_bytes x (flatten_groups (split_groups (partition_by_access l))) =
     count_bytes x (recipients_of l)) /\
  (forall g, In g (split_groups (partition_by_access l)) ->
     0 < length (snd g) /\ length (snd g) <= N_MAX) /\
  (forall c r g,
     (forall c c' r, In (c, r) l -> In (c', r) l -> c = c') ->
     In (c, r) l -> In g (split_groups (partition_by_access l)) ->
     In r (snd g) -> fst g = c).
Proof.
  intros l. split.
  - intros x. rewrite split_groups_flatten. apply partition_flatten.
  - split.
    + intros g Hg. exact (split_groups_size (partition_by_access l) g Hg).
    + intros c r g Hcons Hin Hg Hir.
      destruct (split_groups_same_class (partition_by_access l) g r Hg Hir)
        as [g0 [Hg0 [Heq Hinr]]].
      rewrite Heq.
      exact (partition_same_class l c r g0 Hcons Hin Hg0 Hinr).
Qed.
