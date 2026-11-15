(** * NmPerms — the permission lattice of NerdMail Crypto Core v3.

    Spec §5.2 (presets) and §6.3 R6/R10 (subset rule and the Agent negative
    rule).  [subset p q] is the executable "p is a subset of q" test; it is
    *not* a symmetric set order: several fields carry bounds or history limits
    with a direction of their own, spelled out below and proved in the
    [subset_fieldwise*] lemmas.

    Direction of every field (child [p] ⊆ parent [q]):
    - the ten boolean rights can only go from true to false;
    - [delegate]: the child may not delegate more than the parent
      ([p.delegate <= q.delegate]);
    - [hist_from_e] / [since_s] are *lower bounds*: they can only grow.  [None]
      means "no bound" and is therefore the most permissive value; a child may
      drop to [None] only if the parent is [None] too.  With [Some a] (child)
      and [Some b] (parent) the requirement is [b <= a]. *)

Require Import Coq.Arith.PeanoNat.
Require Import Coq.Bool.Bool.
Require Import Coq.micromega.Lia.

(** ** The [Perms] record (spec §6.1).

    Field order matches spec §6.1 / the §5.2 preset table, with the two
    optional history bounds last. *)

Record Perms := mkPerms {
  read_inbound : bool;
  read_body : bool;
  vault : bool;
  search : bool;
  send : bool;
  state_write : bool;
  draft : bool;
  ingest : bool;
  dns : bool;
  admin : bool;
  delegate : nat;                  (* delegation budget, spec §6.3 R3 *)
  hist_from_e : option nat;        (* first vault epoch the holder may read *)
  since_s : option nat            (* "objects since" lower bound, §6.3 R6 *)
}.

(** ** Option lower bounds. *)

(* Executable form of "child bound p is no earlier than parent bound q",
   with [None] as the most permissive value. *)
Definition lower_bound_sub (p q : option nat) : bool :=
  match q with
  | None => true
  | Some b => match p with None => false | Some a => Nat.leb b a end
  end.

(* Declarative meaning of [lower_bound_sub p q]. *)
Definition lower_bound_included (p q : option nat) : Prop :=
  match q with
  | None => True
  | Some b => exists a, p = Some a /\ b <= a
  end.

Lemma lower_bound_sub_spec : forall p q,
  lower_bound_sub p q = true <-> lower_bound_included p q.
Proof.
  intros p q. destruct p as [a|], q as [b|]; simpl.
  - split.
    + intros H. exists a. split; [reflexivity | apply Nat.leb_le; exact H].
    + intros [x [Hx Hb]]. inversion Hx. subst. apply Nat.leb_le. exact Hb.
  - (* p = Some a, q = None *) tauto.
  - (* p = None, q = Some b *)
    split; [intro H; discriminate H | intros [x [Hx _]]; discriminate Hx].
  - (* p = None, q = None *) tauto.
Qed.

Lemma lower_bound_sub_trans : forall p q r,
  lower_bound_sub p q = true ->
  lower_bound_sub q r = true ->
  lower_bound_sub p r = true.
Proof.
  intros p q r H1 H2.
  destruct r as [c|].
  2: { simpl. reflexivity. }
  destruct q as [b|].
  2: { simpl in H2. discriminate H2. }
  destruct p as [a|].
  2: { simpl in H1. discriminate H1. }
  simpl in *.
  apply Nat.leb_le.
  apply Nat.le_trans with (m := b);
    [ apply Nat.leb_le; exact H2 | apply Nat.leb_le; exact H1 ].
Qed.

Lemma option_Some_inv : forall (A : Type) (a a' : A), Some a = Some a' -> a = a'.
Proof. intros A a a' H. inversion H. reflexivity. Qed.

Lemma lower_bound_sub_antisym : forall p q,
  lower_bound_sub p q = true ->
  lower_bound_sub q p = true ->
  p = q.
Proof.
  intros p q H1 H2.
  apply lower_bound_sub_spec in H1.
  apply lower_bound_sub_spec in H2.
  destruct p as [a|], q as [b|]; simpl in *.
  - destruct H1 as (a' & Ea & Hb). destruct H2 as (b' & Eb & Ha).
    apply option_Some_inv in Ea. apply option_Some_inv in Eb.
    subst a' b'.
    assert (a = b) by lia. subst. reflexivity.
  - (* p = Some a, q = None: H2 is the impossible inclusion None <= Some a *)
    destruct H2 as (b' & Eb & _). discriminate Eb.
  - (* p = None, q = Some b: H1 is the impossible inclusion None <= Some b *)
    destruct H1 as (a' & Ea & _). discriminate Ea.
  - reflexivity.
Qed.

(** ** The subset test (spec §6.3 R6). *)

Definition subset (p q : Perms) : bool :=
  implb p.(read_inbound) q.(read_inbound) &&
  implb p.(read_body) q.(read_body) &&
  implb p.(vault) q.(vault) &&
  implb p.(search) q.(search) &&
  implb p.(send) q.(send) &&
  implb p.(state_write) q.(state_write) &&
  implb p.(draft) q.(draft) &&
  implb p.(ingest) q.(ingest) &&
  implb p.(dns) q.(dns) &&
  implb p.(admin) q.(admin) &&
  Nat.leb p.(delegate) q.(delegate) &&
  lower_bound_sub p.(hist_from_e) q.(hist_from_e) &&
  lower_bound_sub p.(since_s) q.(since_s).

(* The full specification of [subset], in field order. *)
Lemma subset_spec : forall p q,
  subset p q = true <->
  (implb p.(read_inbound) q.(read_inbound) = true /\
   implb p.(read_body) q.(read_body) = true /\
   implb p.(vault) q.(vault) = true /\
   implb p.(search) q.(search) = true /\
   implb p.(send) q.(send) = true /\
   implb p.(state_write) q.(state_write) = true /\
   implb p.(draft) q.(draft) = true /\
   implb p.(ingest) q.(ingest) = true /\
   implb p.(dns) q.(dns) = true /\
   implb p.(admin) q.(admin) = true /\
   Nat.leb p.(delegate) q.(delegate) = true /\
   lower_bound_sub p.(hist_from_e) q.(hist_from_e) = true /\
   lower_bound_sub p.(since_s) q.(since_s) = true).
Proof.
  intros p q. unfold subset.
  repeat rewrite Bool.andb_true_iff.
  tauto.
Qed.

(** Deliberate deviation from [subset_spec]: the lemma below uses projection
    functions so that the proofs stay independent of the record syntax. *)

Lemma implb_diag : forall b, implb b b = true.
Proof. destruct b; reflexivity. Qed.

Lemma leb_diag : forall n, Nat.leb n n = true.
Proof. intro n. apply Nat.leb_le. lia. Qed.

Lemma lower_bound_sub_diag : forall o, lower_bound_sub o o = true.
Proof.
  intro o. destruct o as [a|]; simpl.
  - apply leb_diag.
  - reflexivity.
Qed.

(** ** The subset relation is a partial order. *)

Lemma subset_refl : forall p, subset p p = true.
Proof.
  intro p. unfold subset.
  rewrite !implb_diag, !leb_diag, !lower_bound_sub_diag.
  reflexivity.
Qed.

Lemma implb_trans : forall a b c,
  implb a b = true -> implb b c = true -> implb a c = true.
Proof.
  intros a b c H1 H2.
  rewrite implb_true_iff in H1.
  rewrite implb_true_iff in H2.
  apply implb_true_iff. intros Ha. apply H2, H1, Ha.
Qed.

Lemma subset_trans : forall a b c,
  subset a b = true -> subset b c = true -> subset a c = true.
Proof.
  intros a b c Hab Hbc.
  apply subset_spec in Hab.
  apply subset_spec in Hbc.
  destruct Hab as (h1 & h2 & h3 & h4 & h5 & h6 & h7 & h8 & h9 & h10 & h11 & h12 & h13).
  destruct Hbc as (g1 & g2 & g3 & g4 & g5 & g6 & g7 & g8 & g9 & g10 & g11 & g12 & g13).
  apply subset_spec.
  repeat split.
  - exact (implb_trans _ _ _ h1 g1).
  - exact (implb_trans _ _ _ h2 g2).
  - exact (implb_trans _ _ _ h3 g3).
  - exact (implb_trans _ _ _ h4 g4).
  - exact (implb_trans _ _ _ h5 g5).
  - exact (implb_trans _ _ _ h6 g6).
  - exact (implb_trans _ _ _ h7 g7).
  - exact (implb_trans _ _ _ h8 g8).
  - exact (implb_trans _ _ _ h9 g9).
  - exact (implb_trans _ _ _ h10 g10).
  - apply Nat.leb_le. apply Nat.leb_le in h11. apply Nat.leb_le in g11.
    apply Nat.le_trans with (m := b.(delegate)); assumption.
  - exact (lower_bound_sub_trans _ _ _ h12 g12).
  - exact (lower_bound_sub_trans _ _ _ h13 g13).
Qed.

Lemma implb_antisym : forall a b,
  implb a b = true -> implb b a = true -> a = b.
Proof.
  intros a b H1 H2.
  destruct a, b; simpl in *.
  - reflexivity.
  - discriminate H1.
  - discriminate H2.
  - reflexivity.
Qed.

Lemma subset_antisym : forall a b,
  subset a b && subset b a = true -> a = b.
Proof.
  intros a b H.
  apply Bool.andb_true_iff in H. destruct H as (Hab & Hba).
  apply subset_spec in Hab.
  apply subset_spec in Hba.
  destruct Hab as (h1 & h2 & h3 & h4 & h5 & h6 & h7 & h8 & h9 & h10 & h11 & h12 & h13).
  destruct Hba as (g1 & g2 & g3 & g4 & g5 & g6 & g7 & g8 & g9 & g10 & g11 & g12 & g13).
  repeat rewrite Nat.leb_le in *.
  destruct a as [ri1 rb1 v1 se1 sn1 sw1 dr1 ig1 dn1 ad1 de1 hf1 ss1].
  destruct b as [ri2 rb2 v2 se2 sn2 sw2 dr2 ig2 dn2 ad2 de2 hf2 ss2].
  simpl in *.
  assert (E1 : ri1 = ri2) by (apply implb_antisym; assumption).
  assert (E2 : rb1 = rb2) by (apply implb_antisym; assumption).
  assert (E3 : v1 = v2) by (apply implb_antisym; assumption).
  assert (E4 : se1 = se2) by (apply implb_antisym; assumption).
  assert (E5 : sn1 = sn2) by (apply implb_antisym; assumption).
  assert (E6 : sw1 = sw2) by (apply implb_antisym; assumption).
  assert (E7 : dr1 = dr2) by (apply implb_antisym; assumption).
  assert (E8 : ig1 = ig2) by (apply implb_antisym; assumption).
  assert (E9 : dn1 = dn2) by (apply implb_antisym; assumption).
  assert (E10 : ad1 = ad2) by (apply implb_antisym; assumption).
  assert (E11 : de1 = de2) by (apply Nat.le_antisymm; assumption).
  assert (E12 : hf1 = hf2) by (apply lower_bound_sub_antisym; assumption).
  assert (E13 : ss1 = ss2) by (apply lower_bound_sub_antisym; assumption).
  subst. reflexivity.
Qed.

(** ** Field-wise implications.

    These are the usable form of R6: they say exactly what [subset p q]
    grants, one field at a time. *)

Lemma subset_read_inbound : forall p q,
  subset p q = true -> p.(read_inbound) = true -> q.(read_inbound) = true.
Proof.
  intros p q H Hp. apply subset_spec in H. destruct H as (H1 & _).
  rewrite implb_true_iff in H1. auto.
Qed.

Lemma subset_read_body : forall p q,
  subset p q = true -> p.(read_body) = true -> q.(read_body) = true.
Proof.
  intros p q H Hp. apply subset_spec in H. destruct H as (_ & H1 & _).
  rewrite implb_true_iff in H1. auto.
Qed.

Lemma subset_vault : forall p q,
  subset p q = true -> p.(vault) = true -> q.(vault) = true.
Proof.
  intros p q H Hp. apply subset_spec in H. destruct H as (_ & _ & H1 & _).
  rewrite implb_true_iff in H1. auto.
Qed.

Lemma subset_search : forall p q,
  subset p q = true -> p.(search) = true -> q.(search) = true.
Proof.
  intros p q H Hp. apply subset_spec in H. destruct H as (_ & _ & _ & H1 & _).
  rewrite implb_true_iff in H1. auto.
Qed.

Lemma subset_send : forall p q,
  subset p q = true -> p.(send) = true -> q.(send) = true.
Proof.
  intros p q H Hp. apply subset_spec in H. destruct H as (_ & _ & _ & _ & H1 & _).
  rewrite implb_true_iff in H1. auto.
Qed.

Lemma subset_state_write : forall p q,
  subset p q = true -> p.(state_write) = true -> q.(state_write) = true.
Proof.
  intros p q H Hp.
  apply subset_spec in H. destruct H as (_ & _ & _ & _ & _ & H1 & _).
  rewrite implb_true_iff in H1. auto.
Qed.

Lemma subset_draft : forall p q,
  subset p q = true -> p.(draft) = true -> q.(draft) = true.
Proof.
  intros p q H Hp.
  apply subset_spec in H. destruct H as (_ & _ & _ & _ & _ & _ & H1 & _).
  rewrite implb_true_iff in H1. auto.
Qed.

Lemma subset_ingest : forall p q,
  subset p q = true -> p.(ingest) = true -> q.(ingest) = true.
Proof.
  intros p q H Hp.
  apply subset_spec in H. destruct H as (_ & _ & _ & _ & _ & _ & _ & H1 & _).
  rewrite implb_true_iff in H1. auto.
Qed.

Lemma subset_dns : forall p q,
  subset p q = true -> p.(dns) = true -> q.(dns) = true.
Proof.
  intros p q H Hp.
  apply subset_spec in H. destruct H as (_ & _ & _ & _ & _ & _ & _ & _ & H1 & _).
  rewrite implb_true_iff in H1. auto.
Qed.

Lemma subset_admin : forall p q,
  subset p q = true -> p.(admin) = true -> q.(admin) = true.
Proof.
  intros p q H Hp.
  apply subset_spec in H.
  destruct H as (_ & _ & _ & _ & _ & _ & _ & _ & _ & H1 & _).
  rewrite implb_true_iff in H1. auto.
Qed.

Lemma subset_delegate : forall p q,
  subset p q = true -> p.(delegate) <= q.(delegate).
Proof.
  intros p q H. apply subset_spec in H.
  destruct H as (_ & _ & _ & _ & _ & _ & _ & _ & _ & _ & H1 & _).
  apply Nat.leb_le. exact H1.
Qed.

Lemma subset_hist_from_e : forall p q,
  subset p q = true -> lower_bound_included p.(hist_from_e) q.(hist_from_e).
Proof.
  intros p q H. apply subset_spec in H.
  destruct H as (_ & _ & _ & _ & _ & _ & _ & _ & _ & _ & _ & H1 & _).
  apply lower_bound_sub_spec. exact H1.
Qed.

Lemma subset_since_s : forall p q,
  subset p q = true -> lower_bound_included p.(since_s) q.(since_s).
Proof.
  intros p q H. apply subset_spec in H.
  destruct H as (_ & _ & _ & _ & _ & _ & _ & _ & _ & _ & _ & _ & H1).
  apply lower_bound_sub_spec. exact H1.
Qed.

(** ** Agent permission rule (spec §6.3 R10, negative part).

    An Agent certificate may read inbound objects and bodies but may never
    hold vault / search / send / ingest / dns / admin / state_write, and its
    delegation budget must be zero (agents do not sign further certificates). *)

Definition agent_perms_ok (p : Perms) : bool :=
  negb p.(vault) && negb p.(search) && negb p.(send) && negb p.(ingest) &&
  negb p.(dns) && negb p.(admin) && negb p.(state_write) &&
  Nat.eqb p.(delegate) 0.

(* Declarative form of R10's negative clause. *)
Definition agent_perms_ok_spec (p : Perms) : Prop :=
  p.(vault) = false /\ p.(search) = false /\ p.(send) = false /\
  p.(ingest) = false /\ p.(dns) = false /\ p.(admin) = false /\
  p.(state_write) = false /\ p.(delegate) = 0.

Lemma agent_perms_ok_iff : forall p,
  agent_perms_ok p = true <-> agent_perms_ok_spec p.
Proof.
  intros p. unfold agent_perms_ok, agent_perms_ok_spec.
  repeat rewrite Bool.andb_true_iff.
  repeat rewrite Bool.negb_true_iff.
  rewrite Nat.eqb_eq.
  tauto.
Qed.

(** ** Ingest permissions (spec §6.3 R11 / §9.1).

    An ingest certificate holds exactly [ingest] and nothing else. *)

Definition ingest_perms : Perms :=
  mkPerms false false false false false false false true false false 0 None None.

Definition is_none {A : Type} (o : option A) : bool :=
  match o with None => true | Some _ => false end.

Lemma is_none_true : forall (A : Type) (o : option A),
  is_none o = true <-> o = None.
Proof.
  intros A o. destruct o as [a|]; simpl; split; intros H;
    try reflexivity; discriminate H.
Qed.

Definition ingest_only (p : Perms) : bool :=
  p.(ingest) && negb p.(read_inbound) && negb p.(read_body) &&
  negb p.(vault) && negb p.(search) && negb p.(send) &&
  negb p.(state_write) && negb p.(draft) && negb p.(dns) &&
  negb p.(admin) && Nat.eqb p.(delegate) 0 &&
  is_none p.(hist_from_e) && is_none p.(since_s).

Lemma ingest_only_iff : forall p, ingest_only p = true <-> p = ingest_perms.
Proof.
  intros p. destruct p as [ri rb v se sn sw dr ig dn ad de hf ss].
  unfold ingest_only, ingest_perms. simpl.
  repeat rewrite Bool.andb_true_iff.
  repeat rewrite Bool.negb_true_iff.
  rewrite Nat.eqb_eq.
  rewrite is_none_true, is_none_true.
  split.
  - intros H.
    (* [&&] is left-associative, so the rewritten conjunction is left-nested *)
    destruct H as
      ((((((((((((E1 & E2) & E3) & E4) & E5) & E6) & E7) & E8) & E9) &
                 E10) & E11) & E12) & E13).
    subst. reflexivity.
  - intro H. inversion H. subst. repeat split; reflexivity.
Qed.

(** ** Spec §5.2 permission presets.

    "只读近期" (recently-readable) is [readonly_perms] with [hist_from_e] set by
    the caller, so it is not a constant. *)

Definition full_perms : Perms :=
  mkPerms true true true true true true true true true true 1 None None.

Definition readonly_perms : Perms :=
  mkPerms true true true true false false false false false false 0 None None.

Definition metadata_perms : Perms :=
  mkPerms true false false false false false false false false false 0 None None.

(* Sanity: an Agent may use the read-only and metadata presets, never the full
   one (it grants vault/send/...).  These are concrete checks of R10. *)

(* A typical Agent grant: read inbound objects and bodies, draft, nothing else.
   §5.2 presets are device presets: "只读" keeps vault and search, which an
   Agent may never hold (R10). *)
Definition agent_read_perms : Perms :=
  mkPerms true true false false false false true false false false 0 None None.

Example metadata_is_agent_ok : agent_perms_ok metadata_perms = true.
Proof. vm_compute. reflexivity. Qed.

Example agent_read_is_agent_ok : agent_perms_ok agent_read_perms = true.
Proof. vm_compute. reflexivity. Qed.

(* The device "只读" preset holds vault and search, so an Agent cannot take it. *)
Example readonly_is_not_agent_ok : agent_perms_ok readonly_perms = false.
Proof. vm_compute. reflexivity. Qed.

Example full_is_not_agent_ok : agent_perms_ok full_perms = false.
Proof. vm_compute. reflexivity. Qed.

(* Read-only is a subset of full (R6 sanity). *)
Example readonly_subset_full : subset readonly_perms full_perms = true.
Proof. vm_compute. reflexivity. Qed.

(* The ingest permission set is exactly [ingest_perms]. *)
Example ingest_only_spec : ingest_only ingest_perms = true.
Proof. vm_compute. reflexivity. Qed.
