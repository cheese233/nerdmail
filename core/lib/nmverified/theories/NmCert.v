(** * NmCert — certificate structure and validation rules of spec §6.

    The certificate is the only authorisation object of Crypto Core v3.  A
    certificate [c] signed by [p] is admissible when [spec_ok p c] holds; the
    executable [check p c] decides exactly that predicate (proved in
    [check_spec]).  Runtime validity is [valid_at c s revoked].

    Modelling decisions (see docs/VERIFICATION.md for the full list):

    - R1 (parent hash) and R2 (signature) are *inputs*: hashing and signature
      verification are cryptographic primitives, so the model carries the
      decision bits [parent_ok] and [sig_ok].  The rules below compose them.
    - The virtual Root certificate (spec §6.1: k = ∞, start = 0, not_after = ∞,
      all permissions, delegate = 255) is represented by [root], a value with
      [is_root = true] and k = 32 (2^32 slots ≈ 1600 years): large enough that
      every concrete child satisfies R4/R5, small enough for OCaml's int.
    - R8 (LC freshness of the anchor) depends on the light client and the log;
      it is *not* part of this state predicate (deferred, see VERIFICATION.md).
    - Revocation closure (spec §6.5) is a property of the append-only log, not
      of a single certificate, so [valid_at] takes a [revoked] flag.
    - R3 is asymmetric by role: an ordinary child must leave the parent's
      delegation right alone ([1 <= p.delegate /\ c.delegate < p.delegate]);
      an ingest certificate instead requires the parent to hold [ingest]
      (spec §6.3: "ingest 证书改为要求 p.perms.ingest"). *)

Require Import Coq.Arith.PeanoNat.
Require Import Coq.Bool.Bool.
Require Import Coq.Strings.String.
Require Import Coq.micromega.Lia.
Require Import NmTime NmPerms.

(** ** Roles (spec §6.1). *)

Inductive Role := Device | Agent | Ingest.

(* Boolean equality on roles: extraction of a hand-written match keeps the
   generated code free of the polymorphic structural equality. *)
Definition role_eqb (a b : Role) : bool :=
  match a, b with
  | Device, Device => true
  | Agent, Agent => true
  | Ingest, Ingest => true
  | _, _ => false
  end.

Lemma role_eqb_spec : forall a b, role_eqb a b = true <-> a = b.
Proof.
  intros a b. destruct a, b; simpl; split; intros H; try reflexivity;
    discriminate H.
Qed.

(** ** Certificate structure (spec §6.1).

    [v] and the wire encoding live in [nmproto]; this record is the abstract
    model: only the fields the rules constrain. *)

Record Cert := mkCert {
  role : Role;
  is_root : bool;                 (* R9: the distinguished virtual Root cert *)
  parent_hash : string;           (* R1: H("cert", parent), or ik_pub for Root *)
  parent_ok : bool;               (* R1: the caller decided parent_hash = H(parent) *)
  sig_ok : bool;                  (* R2: VerifyStrict(signer(parent), "cert", c) *)
  grant_hash : option string;     (* agent: H("grant", grant), else null *)
  grant_ok : bool;                (* R10: grant valid / holder matches / issuer ok *)
  grant_not_after : option nat;   (* R10: grant deadline, needed for containment *)
  holder_sig : string;
  holder_kem : string;
  k : nat;
  w_first : nat;
  w_last : nat;
  anchor_slot : nat;              (* R7: LC-proven beacon slot of the anchor *)
  perms : Perms;
  pk_root : option string         (* MTH of the window keys; null for ingest *)
}.

(** Derived window boundaries (spec §6.1: start = w_first << k,
    not_after = (w_last + 1) << k). *)

Definition start (c : Cert) : nat := NmTime.start_of (k c) (w_first c).
Definition not_after (c : Cert) : nat := NmTime.not_after_of (k c) (w_last c).
Definition lifetime (c : Cert) : nat := not_after c - start c.

(** ** Runtime validity (spec §6.3, last bullet).

    [valid(c, s) <=> start(c) <= s < not_after(c) /\ ¬revoked(c)].
    The "grant is still valid" conjunct is folded into the caller's [revoked]
    flag for the model; see [agent_never_outlives_grant] for the part that the
    certificate itself can guarantee. *)

Definition valid_at (c : Cert) (s : nat) (revoked : bool) : bool :=
  Nat.leb (start c) s && Nat.ltb s (not_after c) && negb revoked.

Lemma valid_at_iff : forall c s revoked,
  valid_at c s revoked = true <->
  start c <= s /\ s < not_after c /\ revoked = false.
Proof.
  intros c s r. unfold valid_at.
  repeat rewrite Bool.andb_true_iff.
  rewrite Nat.leb_le. rewrite Nat.ltb_lt. rewrite Bool.negb_true_iff.
  tauto.
Qed.

(** ** The Root certificate (spec §6.1).

    k = ∞ is modelled as k = 32: every concrete certificate has k ∈ {6, 11}, so
    R4 (k c <= k p) holds, and 2^32 slots (~1600 years) is beyond any deadline
    a user can pick. *)

Definition ROOT_K : nat := 32.

(* Root permissions (spec §6.1): every right, delegate = 255. *)
Definition root_perms : Perms :=
  mkPerms true true true true true true true true true true 255 None None.

Definition root : Cert :=
  mkCert Device true "ik_pub" true true None true None "" ""
         ROOT_K 0 0 0 root_perms None.

(** ** Declarative rules R1-R11 (spec §6.3). *)

(* R3, split by child role. *)
Definition delegate_rule (p c : Cert) : Prop :=
  match role c with
  | Ingest => ingest (perms p) = true
  | _ => 1 <= delegate (perms p) /\ delegate (perms c) < delegate (perms p)
  end.

(* R4. *)
Definition window_rules (p c : Cert) : Prop :=
  k c <= k p /\ w_first c <= w_last c.

(* R5: the child window is contained in the parent window. *)
Definition containment_rules (p c : Cert) : Prop :=
  start p <= start c /\ not_after c <= not_after p.

(* R6. *)
Definition subset_rule (p c : Cert) : Prop :=
  NmPerms.subset (perms c) (perms p) = true.

(* R7: anchor ordering plus "the certificate cannot start before its anchor". *)
Definition anchor_rules (p c : Cert) : Prop :=
  anchor_slot p <= anchor_slot c /\
  NmTime.align_down (anchor_slot c) (k c) <= start c.

(* R9. *)
Definition device_rule (p c : Cert) : Prop :=
  is_root p = true /\ k c = K_DEV /\ lifetime c <= MAX_DEV.

(* R10. *)
Definition agent_span_ok (c : Cert) : Prop :=
  w_last c - w_first c + 1 <= AGENT_SPAN.

Definition grant_deadline_rule (c : Cert) : Prop :=
  match grant_not_after c with
  | Some g => not_after c <= g
  | None => False
  end.

Definition agent_rule (p c : Cert) : Prop :=
  role p = Device /\ is_root p = false /\
  k c = K_AGENT /\ agent_span_ok c /\
  grant_ok c = true /\ grant_deadline_rule c /\
  NmPerms.agent_perms_ok_spec (perms c).

(* R11. *)
Definition ingest_rule (c : Cert) : Prop :=
  k c = K_DEV /\ lifetime c <= MAX_INGEST /\
  perms c = NmPerms.ingest_perms /\ pk_root c = None.

Definition role_rule (p c : Cert) : Prop :=
  match role c with
  | Device => device_rule p c
  | Agent => agent_rule p c
  | Ingest => ingest_rule c
  end.

(** The whole rule set.  R1/R2 are the input bits; R3-R7 are the chain rules;
    R9-R11 are the role rules.  (R8 is deferred, see the header.) *)

Definition spec_ok (p c : Cert) : Prop :=
  parent_ok c = true /\
  sig_ok c = true /\
  delegate_rule p c /\
  window_rules p c /\
  containment_rules p c /\
  subset_rule p c /\
  anchor_rules p c /\
  role_rule p c.

(** ** Executable checker. *)

Definition delegate_rule_b (p c : Cert) : bool :=
  match role c with
  | Ingest => ingest (perms p)
  | _ => Nat.leb 1 (delegate (perms p)) &&
         Nat.ltb (delegate (perms c)) (delegate (perms p))
  end.

Definition window_rules_b (p c : Cert) : bool :=
  Nat.leb (k c) (k p) && Nat.leb (w_first c) (w_last c).

Definition containment_rules_b (p c : Cert) : bool :=
  Nat.leb (start p) (start c) && Nat.leb (not_after c) (not_after p).

Definition subset_rule_b (p c : Cert) : bool := NmPerms.subset (perms c) (perms p).

Definition anchor_rules_b (p c : Cert) : bool :=
  Nat.leb (anchor_slot p) (anchor_slot c) &&
  Nat.leb (NmTime.align_down (anchor_slot c) (k c)) (start c).

Definition device_rule_b (p c : Cert) : bool :=
  is_root p && Nat.eqb (k c) K_DEV && Nat.leb (lifetime c) MAX_DEV.

Definition agent_span_ok_b (c : Cert) : bool :=
  Nat.leb (w_last c - w_first c + 1) AGENT_SPAN.

Definition grant_deadline_rule_b (c : Cert) : bool :=
  match grant_not_after c with
  | Some g => Nat.leb (not_after c) g
  | None => false
  end.

Definition agent_rule_b (p c : Cert) : bool :=
  role_eqb (role p) Device && negb (is_root p) && Nat.eqb (k c) K_AGENT &&
  agent_span_ok_b c && grant_ok c && grant_deadline_rule_b c &&
  NmPerms.agent_perms_ok (perms c).

Definition ingest_rule_b (c : Cert) : bool :=
  Nat.eqb (k c) K_DEV && Nat.leb (lifetime c) MAX_INGEST &&
  NmPerms.ingest_only (perms c) && NmPerms.is_none (pk_root c).

Definition role_rule_b (p c : Cert) : bool :=
  match role c with
  | Device => device_rule_b p c
  | Agent => agent_rule_b p c
  | Ingest => ingest_rule_b c
  end.

Definition check (p c : Cert) : bool :=
  parent_ok c && sig_ok c &&
  delegate_rule_b p c && window_rules_b p c &&
  containment_rules_b p c && subset_rule_b p c &&
  anchor_rules_b p c && role_rule_b p c.

(** ** Reflection: [check] decides [spec_ok]. *)

Lemma delegate_rule_iff : forall p c,
  delegate_rule p c <-> delegate_rule_b p c = true.
Proof.
  intros p c. unfold delegate_rule, delegate_rule_b.
  destruct (role c); cbn iota.
  - repeat rewrite Bool.andb_true_iff.
    rewrite Nat.leb_le, Nat.ltb_lt. tauto.
  - repeat rewrite Bool.andb_true_iff.
    rewrite Nat.leb_le, Nat.ltb_lt. tauto.
  - tauto.
Qed.

Lemma window_rules_iff : forall p c,
  window_rules p c <-> window_rules_b p c = true.
Proof.
  intros p c. unfold window_rules, window_rules_b.
  repeat rewrite Bool.andb_true_iff.
  repeat rewrite Nat.leb_le. tauto.
Qed.

Lemma containment_rules_iff : forall p c,
  containment_rules p c <-> containment_rules_b p c = true.
Proof.
  intros p c. unfold containment_rules, containment_rules_b.
  repeat rewrite Bool.andb_true_iff.
  repeat rewrite Nat.leb_le. tauto.
Qed.

Lemma subset_rule_iff : forall p c,
  subset_rule p c <-> subset_rule_b p c = true.
Proof. intros p c. unfold subset_rule, subset_rule_b. tauto. Qed.

Lemma anchor_rules_iff : forall p c,
  anchor_rules p c <-> anchor_rules_b p c = true.
Proof.
  intros p c. unfold anchor_rules, anchor_rules_b.
  repeat rewrite Bool.andb_true_iff.
  repeat rewrite Nat.leb_le. tauto.
Qed.

Lemma device_rule_iff : forall p c,
  device_rule p c <-> device_rule_b p c = true.
Proof.
  intros p c. unfold device_rule, device_rule_b.
  repeat rewrite Bool.andb_true_iff.
  rewrite Nat.eqb_eq, Nat.leb_le. tauto.
Qed.

Lemma agent_span_ok_iff : forall c,
  agent_span_ok c <-> agent_span_ok_b c = true.
Proof.
  intros c. unfold agent_span_ok, agent_span_ok_b. rewrite Nat.leb_le. tauto.
Qed.

Lemma grant_deadline_rule_iff : forall c,
  grant_deadline_rule c <-> grant_deadline_rule_b c = true.
Proof.
  intros c. unfold grant_deadline_rule, grant_deadline_rule_b.
  destruct (grant_not_after c) as [g|]; simpl.
  - rewrite Nat.leb_le. tauto.
  - split; [contradiction | intro H; discriminate H].
Qed.

Lemma agent_rule_iff : forall p c,
  agent_rule p c <-> agent_rule_b p c = true.
Proof.
  intros p c. unfold agent_rule, agent_rule_b.
  repeat rewrite Bool.andb_true_iff.
  rewrite role_eqb_spec.
  rewrite Nat.eqb_eq.
  rewrite Bool.negb_true_iff.
  rewrite <- agent_span_ok_iff.
  rewrite <- grant_deadline_rule_iff.
  rewrite <- NmPerms.agent_perms_ok_iff.
  tauto.
Qed.

Lemma ingest_rule_iff : forall c,
  ingest_rule c <-> ingest_rule_b c = true.
Proof.
  intros c. unfold ingest_rule, ingest_rule_b.
  repeat rewrite Bool.andb_true_iff.
  rewrite Nat.eqb_eq, Nat.leb_le.
  rewrite <- NmPerms.ingest_only_iff.
  rewrite <- NmPerms.is_none_true.
  tauto.
Qed.

Lemma role_rule_iff : forall p c,
  role_rule p c <-> role_rule_b p c = true.
Proof.
  intros p c. unfold role_rule, role_rule_b.
  destruct (role c); cbn iota.
  - apply device_rule_iff.
  - apply agent_rule_iff.
  - apply ingest_rule_iff.
Qed.

Lemma check_spec : forall p c, check p c = true <-> spec_ok p c.
Proof.
  intros p c. split.
  - intro H. unfold check in H.
    repeat rewrite Bool.andb_true_iff in H.
    destruct H as (((((((H1 & H2) & H3) & H4) & H5) & H6) & H7) & H8).
    unfold spec_ok.
    split; [ exact H1 | ].
    split; [ exact H2 | ].
    split; [ apply delegate_rule_iff; exact H3 | ].
    split; [ apply window_rules_iff; exact H4 | ].
    split; [ apply containment_rules_iff; exact H5 | ].
    split; [ apply subset_rule_iff; exact H6 | ].
    split; [ apply anchor_rules_iff; exact H7 | ].
    apply role_rule_iff; exact H8.
  - intro H. unfold spec_ok in H.
    destruct H as (H1 & H2 & H3 & H4 & H5 & H6 & H7 & H8).
    unfold check.
    repeat rewrite Bool.andb_true_iff.
    repeat split.
    + exact H1.
    + exact H2.
    + apply delegate_rule_iff. exact H3.
    + apply window_rules_iff. exact H4.
    + apply containment_rules_iff. exact H5.
    + apply subset_rule_iff. exact H6.
    + apply anchor_rules_iff. exact H7.
    + apply role_rule_iff. exact H8.
Qed.

Theorem check_sound : forall p c, check p c = true -> spec_ok p c.
Proof. intros p c H. apply check_spec. exact H. Qed.

Theorem check_complete : forall p c, spec_ok p c -> check p c = true.
Proof. intros p c H. apply check_spec. exact H. Qed.

(** ** Inheritance: a child cannot be valid outside its parent's window.

    R5 gives [start p <= start c] and [not_after c <= not_after p], i.e. the
    child's validity interval is contained in the parent's.  Hence a valid
    child forces the parent's window to contain [s]
    ([valid_child_implies_parent_window]), and if the parent is not revoked it
    is itself valid ([inherit_valid_at]).  The converse does *not* hold: a
    valid parent does not make the child valid at [s], because the child may
    have started later or expired earlier (that direction needs the child's own
    [start c <= s] and [s < not_after c]; see VERIFICATION.md). *)

Theorem valid_child_implies_parent_window : forall p c s r,
  spec_ok p c ->
  valid_at c s r = true ->
  start p <= s /\ s < not_after p.
Proof.
  intros p c s r Hok Hv.
  apply valid_at_iff in Hv.
  destruct Hv as (Hcs & Hcn & _).
  destruct Hok as (_ & _ & _ & _ & Hcont & _ & _ & _).
  destruct Hcont as (Hsp & Hnp).
  split; lia.
Qed.

(* Child validity at [s] implies parent validity at [s], provided the parent is
   not revoked.  This is the inheritance direction that R5 supports. *)
Theorem inherit_valid_at : forall p c s rp rc,
  spec_ok p c ->
  valid_at c s rc = true ->
  rp = false ->
  valid_at p s rp = true.
Proof.
  intros p c s rp rc Hok Hvc Hrp.
  apply valid_at_iff in Hvc.
  destruct Hvc as (Hcs & Hcn & _).
  destruct Hok as (_ & _ & _ & _ & Hcont & _ & _ & _).
  destruct Hcont as (Hsp & Hnp).
  apply valid_at_iff.
  split; [| split].
  - lia.
  - lia.
  - exact Hrp.
Qed.

(* Once the parent expires, every child is expired too. *)
Theorem parent_expiry_expires_child : forall p c s rc,
  spec_ok p c ->
  not_after p <= s ->
  valid_at c s rc = false.
Proof.
  intros p c s rc Hok Hnp.
  destruct (valid_at c s rc) eqn:E; [| reflexivity].
  apply valid_at_iff in E.
  destruct E as (_ & Hcn & _).
  destruct Hok as (_ & _ & _ & _ & Hcont & _ & _ & _).
  destruct Hcont as (_ & Hn).
  lia.
Qed.

(** ** An Agent certificate never outlives its grant (spec §6.3 R10). *)

Theorem agent_never_outlives_grant : forall p c g s,
  spec_ok p c ->
  role c = Agent ->
  grant_not_after c = Some g ->
  s < not_after c ->
  s < g.
Proof.
  intros p c g s Hok Hrole Hgrant Hs.
  unfold spec_ok in Hok.
  destruct Hok as (_ & _ & _ & _ & _ & _ & _ & Hrole_rule).
  unfold role_rule in Hrole_rule. rewrite Hrole in Hrole_rule.
  unfold agent_rule in Hrole_rule.
  destruct Hrole_rule as (_ & _ & _ & _ & _ & Hdl & _).
  unfold grant_deadline_rule in Hdl.
  rewrite Hgrant in Hdl. simpl in Hdl.
  apply Nat.lt_le_trans with (m := not_after c); assumption.
Qed.

(** ** Device lifetime (R9) and ingest lifetime (R11), stated on [lifetime]. *)

Theorem device_lifetime_bound : forall p c,
  spec_ok p c -> role c = Device -> lifetime c <= MAX_DEV.
Proof.
  intros p c Hok Hrole.
  unfold spec_ok in Hok.
  destruct Hok as (_ & _ & _ & _ & _ & _ & _ & Hrole_rule).
  unfold role_rule in Hrole_rule. rewrite Hrole in Hrole_rule.
  unfold device_rule in Hrole_rule.
  destruct Hrole_rule as (_ & _ & H).
  exact H.
Qed.

Theorem ingest_lifetime_bound : forall p c,
  spec_ok p c -> role c = Ingest -> lifetime c <= MAX_INGEST.
Proof.
  intros p c Hok Hrole.
  unfold spec_ok in Hok.
  destruct Hok as (_ & _ & _ & _ & _ & _ & _ & Hrole_rule).
  unfold role_rule in Hrole_rule. rewrite Hrole in Hrole_rule.
  unfold ingest_rule in Hrole_rule.
  destruct Hrole_rule as (_ & H & _).
  exact H.
Qed.
