(** * NmLog — append-only signed log invariants (spec §16.2).

    Spec §16.2:

      entry = { prev: H("log", 上一条), s, type, body } ; sig = SIG(signer, "log", entry)

    with the time requirement [entry.s ≥ prev.s] and the anti-rollback rule
    ("每个客户端持久化见过的最大 (gen, seq, 日志长度, log_head)").  A history
    is modelled **newest-first**: the head is the latest entry, and each entry
    stores the hash of the one before it.  So for [e1 :: e2 :: rest] the
    conditions are [prev e1 = h e2] and [s e2 <= s e1].

    The hash itself is an opaque string: collision resistance is a property of
    the hash function, not of this arithmetic layer, and is documented as out
    of scope (docs/VERIFICATION.md §4).  [append] therefore never *proves* that
    the new entry links to the old head; it *checks* the link with
    [linkable] and the invariant carries it forward. *)

Require Import Coq.Arith.PeanoNat.
Require Import Coq.Strings.String.
Require Import Coq.Lists.List.
Require Import Coq.micromega.Lia.

Import List.ListNotations.
Open Scope list_scope.
Open Scope bool_scope.

(** ** Entries *)

Record entry : Type := mk_entry {
  prev : string;
  s : nat;
  etype : nat;
  h : string
}.

(** ** Well-formedness: the chain of [prev]/[h] links and non-increasing times.

    [wf] is recursive on the list, so it is quadratic-free and extracts to a
    simple fixpoint. *)

(** One link: the newer entry's [prev] is the older entry's hash, and the older
    entry's slot is not later (spec §16.2: [entry.s ≥ prev.s]). *)

Definition link_ok (e1 e2 : entry) : bool :=
  (String.eqb (prev e1) (h e2)) && (Nat.leb (s e2) (s e1)).

Fixpoint wf (l : list entry) : bool :=
  match l with
  | [] => true
  | e1 :: l' =>
      match l' with
      | [] => true
      | e2 :: rest => link_ok e1 e2 && wf l'
      end
  end.

(** [linkable e l] is the single link an append has to satisfy: the new entry's
    [prev] is the old head's hash, and the old head's slot is not later. *)

Definition linkable (e : entry) (l : list entry) : bool :=
  match l with
  | [] => true
  | e' :: _ => link_ok e e'
  end.

Definition append (e : entry) (l : list entry) : list entry := e :: l.

Definition head (l : list entry) : option entry :=
  match l with
  | [] => None
  | e :: _ => Some e
  end.

Definition head_hash (l : list entry) : option string :=
  match l with
  | [] => None
  | e :: _ => Some (h e)
  end.

Fixpoint max_slot (l : list entry) : nat :=
  match l with
  | [] => 0
  | e :: rest => Nat.max (s e) (max_slot rest)
  end.

(** ** The invariant, recursively *)

Fixpoint sorted_times (l : list entry) : Prop :=
  match l with
  | [] => True
  | e1 :: l' =>
      match l' with
      | [] => True
      | e2 :: rest => s e2 <= s e1 /\ sorted_times l'
      end
  end.

Fixpoint linked (l : list entry) : Prop :=
  match l with
  | [] => True
  | e1 :: l' =>
      match l' with
      | [] => True
      | e2 :: rest => prev e1 = h e2 /\ linked l'
      end
  end.

(** ** Basic facts *)

Lemma wf_nil : wf [] = true.
Proof. reflexivity. Qed.

Lemma wf_single : forall e, wf [e] = true.
Proof. intros e. reflexivity. Qed.

Lemma append_length : forall e l, length (append e l) = S (length l).
Proof. intros e l. reflexivity. Qed.

Lemma head_after_append : forall e l, head (append e l) = Some e.
Proof. intros e l. reflexivity. Qed.

Lemma head_hash_after_append : forall e l, head_hash (append e l) = Some (h e).
Proof. intros e l. reflexivity. Qed.

Lemma max_slot_append : forall e l,
  max_slot (append e l) = Nat.max (s e) (max_slot l).
Proof. intros e l. reflexivity. Qed.

(** Appending a properly linked entry preserves well-formedness. *)

Lemma wf_step : forall e1 e2 rest,
  wf (e1 :: e2 :: rest) = (link_ok e1 e2 && wf (e2 :: rest)).
Proof. reflexivity. Qed.

Theorem wf_append : forall e l,
  wf l = true -> linkable e l = true -> wf (append e l) = true.
Proof.
  intros e l Hwf Hlink.
  destruct l as [|e' l'].
  - reflexivity.
  - unfold append. rewrite wf_step.
    unfold linkable in Hlink. cbn in Hlink.
    rewrite Hlink, Hwf. reflexivity.
Qed.

(** Conversely, a well-formed history with a new head gives the link. *)

Lemma wf_linkable : forall e l, wf (e :: l) = true -> linkable e l = true.
Proof.
  intros e l H.
  destruct l as [|e' l'].
  - reflexivity.
  - simpl in H. apply Bool.andb_true_iff in H. destruct H as [H12 _].
    exact H12.
Qed.

(** The times are non-increasing from the head to the tail. *)

Theorem wf_sorted : forall l, wf l = true -> sorted_times l.
Proof.
  induction l as [|e1 l' IH]; intro H.
  - exact I.
  - destruct l' as [|e2 rest].
    + exact I.
    + rewrite wf_step in H. apply Bool.andb_true_iff in H. destruct H as [H12 Hwf].
      apply Bool.andb_true_iff in H12. destruct H12 as [_ Hs].
      apply Nat.leb_le in Hs.
      cbn [sorted_times]. split; [exact Hs | apply IH; exact Hwf].
Qed.

(** The strong form used by clients: the head is a maximum of the history. *)

Theorem wf_head_max : forall e l,
  wf (e :: l) = true -> forall x, In x l -> s x <= s e.
Proof.
  intros e l. revert e. induction l as [|e0 l' IH]; intros e Hwf x Hin.
  - destruct Hin.
  - destruct Hin as [Heq | Hin].
    + subst x.
      rewrite wf_step in Hwf. apply Bool.andb_true_iff in Hwf.
      destruct Hwf as [H12 _].
      apply Bool.andb_true_iff in H12. destruct H12 as [_ Hs].
      apply Nat.leb_le in Hs. exact Hs.
    + rewrite wf_step in Hwf. apply Bool.andb_true_iff in Hwf.
      destruct Hwf as [H12 Hwf'].
      apply Bool.andb_true_iff in H12. destruct H12 as [_ Hs].
      apply Nat.leb_le in Hs.
      assert (Hsx : s x <= s e0) by (apply (IH e0); [exact Hwf' | exact Hin]).
      lia.
Qed.

(** The hash chain: every entry carries the previous entry's hash. *)

Theorem wf_prev_chain : forall l, wf l = true -> linked l.
Proof.
  induction l as [|e1 l' IH]; intro H.
  - exact I.
  - destruct l' as [|e2 rest].
    + exact I.
    + rewrite wf_step in H. apply Bool.andb_true_iff in H. destruct H as [H12 Hwf].
      apply Bool.andb_true_iff in H12. destruct H12 as [Heq _].
      apply String.eqb_eq in Heq.
      cbn [linked]. split; [exact Heq | apply IH; exact Hwf].
Qed.

(** ** No rollback

    A suffix of a history is never longer, and an appended history is never a
    suffix of the older one — the anti-rollback rule of §16.2. *)

Definition suffix_of (l l' : list entry) : Prop := exists p, l' = p ++ l.

Theorem suffix_length_le : forall l l',
  suffix_of l l' -> length l <= length l'.
Proof.
  intros l l' [p Heq]. subst l'. rewrite app_length. lia.
Qed.

Theorem no_rollback : forall e l, ~ suffix_of (append e l) l.
Proof.
  intros e l H.
  pose proof (suffix_length_le (append e l) l H) as Hle.
  rewrite append_length in Hle. lia.
Qed.

Theorem strict_suffix_shorter : forall l l',
  suffix_of l l' -> l <> l' -> length l < length l'.
Proof.
  intros l l' [p Heq] Hne.
  destruct p as [|x p'].
  - simpl in Heq. exfalso. apply Hne. symmetry. exact Heq.
  - rewrite Heq, app_length. simpl. lia.
Qed.

(** ** The recorded maximum only grows

    Clients persist [max (gen, seq, length, log_head)] (§16.2).  The hash and
    the generation are opaque, so the monotone components are the maximum slot,
    the length and the head entry; the head hash becomes the new entry's hash
    (a rollback would have to present an older head, which [no_rollback]
    excludes). *)

Theorem log_append_preserves_max : forall e l,
  wf l = true -> wf (append e l) = true ->
  max_slot l <= max_slot (append e l) /\
  length l < length (append e l) /\
  head (append e l) = Some e /\
  head_hash (append e l) = Some (h e) /\
  (forall x, In x l -> s x <= s e).
Proof.
  intros e l Hwf Hwf'.
  split; [| split; [| split; [| split]]].
  - rewrite max_slot_append. apply Nat.le_max_r.
  - rewrite append_length. lia.
  - apply head_after_append.
  - apply head_hash_after_append.
  - apply wf_head_max. exact Hwf'.
Qed.

(** A two-entry history is well formed exactly when the link holds. *)

Theorem wf_two : forall e1 e2,
  wf (e1 :: e2 :: []) = true <-> link_ok e1 e2 = true.
Proof.
  intros e1 e2. rewrite wf_step, wf_single. rewrite Bool.andb_true_iff.
  tauto.
Qed.