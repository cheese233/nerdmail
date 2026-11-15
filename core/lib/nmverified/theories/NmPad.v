(** * NmPad — Padmé length classes and the NMC3 plaintext frame (spec §8.1).

    Spec §8.1: the NMC3 payload is chunked and every chunk is AEAD-sealed; the
    plaintext of the concatenated chunks is first padded with the "padme"
    scheme (header field [9 pad "padme"]).  Padmé rounds a length up to a
    multiple of [2^last], where [last = E - S], [E = floor(log2 n)] and
    [S = floors(log2 E) + 1]; the number of distinct padded sizes is therefore
    logarithmic in [n] instead of linear, and the exact plaintext length is not
    exposed by the ciphertext length.

    The frame itself is [u32be(true_length) || payload] (4 + n bytes); the true
    length lives *inside* the AEAD, so a receiver can validate the length field
    against the padded frame (byte-level consistency is [nmproto]'s job, phase
    P8).  This file models the **lengths**, which is where the interesting
    arithmetic lives:

    - [pow2] and the arithmetic laws are inherited from [NmTime] (P1);
    - [nlog2] is a small recursive logarithm defined here rather than Coq's
      [Nat.log2], so that the extracted OCaml needs nothing outside the
      standard library (see docs/VERIFICATION.md §4);
    - [padme_len], [padded_frame_len], [frame_ok] and [unpadded_len] are the
      extracted surface.

    Note on [Nat.log2]: the lemmas proved below are stated about [nlog2]; a
    bridge theorem [nlog2_eq_log2] shows it coincides with Coq's [Nat.log2], so
    the model is the textbook function and the *proofs* still use the standard
    library's logarithm facts where convenient. *)

Require Import Coq.Arith.PeanoNat.
Require Import Coq.micromega.Lia.
Require Import NmTime.


(** ** A logarithm that extracts cleanly.

    [Nat.log2] is a [fix] over a division-style recursion that extraction maps
    to a separate [PeanoNat] module (see docs/VERIFICATION.md).  [nlog2] is the
    same function written with an explicit fuel argument: it stops after
    [log2 n] iterations, and the extraction only needs [pow2], [Nat.ltb] and
    arithmetic, all of which are already mapped. *)

Fixpoint nlog2_iter (n k fuel : nat) : nat :=
  match fuel with
  | 0 => k
  | S f => if n <? pow2 (S k) then k else nlog2_iter n (S k) f
  end.

Definition nlog2 (n : nat) : nat := nlog2_iter n 0 n.

Lemma nlog2_iter_spec : forall n k f,
  pow2 k <= n ->
  n < pow2 (k + f + 1) ->
  pow2 (nlog2_iter n k f) <= n /\
  n < pow2 (S (nlog2_iter n k f)) /\
  k <= nlog2_iter n k f.
Proof.
  intros n k f. revert k. induction f as [|f IH]; intros k Hle Hlt.
  - cbn [nlog2_iter]. assert (Heq : k + 0 + 1 = S k) by lia.
    rewrite Heq in Hlt. repeat split; [exact Hle | exact Hlt | lia].
  - cbn [nlog2_iter].
    destruct (n <? pow2 (S k)) eqn:E.
    + apply Nat.ltb_lt in E. repeat split; [exact Hle | exact E | lia].
    + apply Nat.ltb_ge in E.
      assert (Hlt' : n < pow2 (S k + f + 1))
        by (replace (S k + f + 1) with (k + S f + 1) by lia; exact Hlt).
      destruct (IH (S k) E Hlt') as [A [B C]].
      repeat split; [exact A | exact B | lia].
Qed.

Lemma nlog2_spec : forall n, 0 < n ->
  pow2 (nlog2 n) <= n /\ n < pow2 (S (nlog2 n)).
Proof.
  intros n Hn. unfold nlog2.
  assert (Hle : pow2 0 <= n) by (simpl; lia).
  assert (Hlt : n < pow2 (0 + n + 1)).
  { replace (0 + n + 1) with (S n) by lia. apply pow2_gt_succ. }
  destruct (nlog2_iter_spec n 0 n Hle Hlt) as [A [B C]]. split; assumption.
Qed.

Lemma nlog2_0 : nlog2 0 = 0.
Proof. reflexivity. Qed.

Lemma nlog2_1 : nlog2 1 = 0.
Proof. reflexivity. Qed.

Lemma nlog2_mono : forall a b, a <= b -> nlog2 a <= nlog2 b.
Proof.
  intros a b Hab.
  destruct a as [|a].
  - rewrite nlog2_0. lia.
  - destruct b as [|b]; [lia|].
    assert (HA : pow2 (nlog2 (S a)) <= S a) by (apply nlog2_spec; lia).
    assert (HB : S b < pow2 (S (nlog2 (S b)))) by (apply nlog2_spec; lia).
    destruct (Nat.lt_ge_cases (nlog2 (S b)) (nlog2 (S a))) as [Hlt | Hge].
    + exfalso.
      assert (Hmono : pow2 (S (nlog2 (S b))) <= pow2 (nlog2 (S a)))
        by (apply pow2_mono; lia).
      lia.
    + lia.
Qed.

Lemma nlog2_unique : forall a b,
  pow2 b <= a -> a < pow2 (S b) -> nlog2 a = b.
Proof.
  intros a b Hlo Hhi.
  destruct a as [|a].
  - exfalso. pose proof (pow2_pos b). lia.
  - destruct (nlog2_spec (S a) ltac:(lia)) as [A B].
    assert (H1 : b <= nlog2 (S a)).
    { destruct (Nat.lt_ge_cases (nlog2 (S a)) b) as [Hlt | Hge]; [| exact Hge].
      exfalso.
      assert (pow2 (S (nlog2 (S a))) <= pow2 b) by (apply pow2_mono; lia).
      lia. }
    assert (H2 : nlog2 (S a) <= b).
    { destruct (Nat.lt_ge_cases b (nlog2 (S a))) as [Hlt | Hge]; [| exact Hge].
      exfalso.
      assert (pow2 (S b) <= pow2 (nlog2 (S a))) by (apply pow2_mono; lia).
      lia. }
    lia.
Qed.

Lemma nlog2_lt_lin : forall n, 0 < n -> nlog2 n < n.
Proof.
  intros n Hn. destruct (nlog2_spec n Hn) as [A B].
  destruct (Nat.lt_ge_cases (nlog2 n) n) as [Hlt | Hge]; [exact Hlt |].
  exfalso.
  assert (pow2 n <= pow2 (nlog2 n)) by (apply pow2_mono; lia).
  pose proof (pow2_gt n). lia.
Qed.

Lemma nlog2_ge_1 : forall n, 2 <= n -> 1 <= nlog2 n.
Proof.
  intros n Hn. destruct (nlog2_spec n ltac:(lia)) as [A B].
  destruct (nlog2 n) as [|k]; [| lia].
  simpl in B. lia.
Qed.

Lemma nlog2_lt_class : forall n, n < pow2 (nlog2 n + 1).
Proof.
  intros n. destruct n as [|[|n]].
  - rewrite nlog2_0. simpl. lia.
  - rewrite nlog2_1. simpl. lia.
  - destruct (nlog2_spec (S (S n)) ltac:(lia)) as [A B].
    assert (H : nlog2 (S (S n)) + 1 = S (nlog2 (S (S n)))) by lia.
    rewrite H. exact B.
Qed.

Lemma nlog2_lower : forall n, 0 < n -> pow2 (nlog2 n) <= n.
Proof. intros n Hn. apply (proj1 (nlog2_spec n Hn)). Qed.

Lemma nlog2_upper : forall n, 0 < n -> n < pow2 (S (nlog2 n)).
Proof. intros n Hn. apply (proj2 (nlog2_spec n Hn)). Qed.

Lemma nlog2_le_of_pow2_le : forall a b, 0 < b -> pow2 a <= b -> a <= nlog2 b.
Proof.
  intros a b Hb H.
  destruct (nlog2_spec b Hb) as [A B].
  destruct (Nat.lt_ge_cases (nlog2 b) a) as [Hlt | Hge]; [| exact Hge].
  exfalso.
  assert (pow2 (S (nlog2 b)) <= pow2 a) by (apply pow2_mono; lia).
  lia.
Qed.

Lemma nlog2_lt_of_lt_pow2 : forall a b, 0 < a -> b < pow2 a -> nlog2 b < a.
Proof.
  intros a b Ha H.
  destruct b as [|b].
  - rewrite nlog2_0. lia.
  - destruct (nlog2_spec (S b) ltac:(lia)) as [A B].
    destruct (Nat.lt_ge_cases (nlog2 (S b)) a) as [Hlt | Hge]; [exact Hlt |].
    exfalso.
    assert (pow2 a <= pow2 (nlog2 (S b))) by (apply pow2_mono; lia).
    lia.
Qed.

(** Bridge to the standard library's logarithm (not used by the extracted
    code; this is the lemma that makes the model "the textbook log2"). *)

Lemma nlog2_eq_log2 : forall n, nlog2 n = Nat.log2 n.
Proof.
  intros n. destruct n as [|n].
  - reflexivity.
  - symmetry. apply Nat.log2_unique.
    + lia.
    + destruct (nlog2_spec (S n) ltac:(lia)) as [A B]. split.
      * rewrite <- pow2_eq. exact A.
      * rewrite <- pow2_eq. exact B.
Qed.

(** ** Padmé length classes (spec §8.1). *)

Definition padme_E (n : nat) : nat := nlog2 n.
Definition padme_S (n : nat) : nat := nlog2 (nlog2 n) + 1.
Definition padme_last (n : nat) : nat := nlog2 n - (nlog2 (nlog2 n) + 1).

Definition padme_size (n : nat) : nat := pow2 (padme_last n).
Definition padme_mask (n : nat) : nat := padme_size n - 1.

Definition padme_padded (n : nat) : nat :=
  ((n + padme_mask n) / padme_size n) * padme_size n.

(** The specification's case split ([0] and [1] stay as they are).  The general
    formula already gives the same values, which is proved by reflexion
    ([padme_len_eq_padded]); the split is kept so the extracted code matches the
    written definition. *)

Definition padme_len (n : nat) : nat :=
  match n with
  | 0 => 0
  | 1 => 1
  | _ => padme_padded n
  end.

Lemma padme_size_pos : forall n, 0 < padme_size n.
Proof. intros n. unfold padme_size. apply pow2_pos. Qed.

Lemma padme_size_neq_0 : forall n, padme_size n <> 0.
Proof. intros n. pose proof (padme_size_pos n). lia. Qed.

Lemma padme_len_eq_padded : forall n, padme_len n = padme_padded n.
Proof.
  intros n. destruct n as [|[|n]]; reflexivity.
Qed.

(** The truncating [n + mask] arithmetic: [padmé_len n] is the smallest
    multiple of [padme_size n] that is at least [n]. *)

Lemma padme_padded_ge : forall n, n <= padme_padded n.
Proof.
  intros n. unfold padme_padded, padme_mask.
  set (m := padme_size n).
  assert (Hm : 0 < m) by (subst m; apply padme_size_pos).
  assert (Hmne : m <> 0) by lia.
  pose proof (Nat.div_mod (n + (m - 1)) m Hmne) as Hdm.
  pose proof (Nat.mod_upper_bound (n + (m - 1)) m Hmne) as Hmod.
  nia.
Qed.

Lemma padme_padded_lt : forall n, padme_padded n < n + padme_size n.
Proof.
  intros n. unfold padme_padded, padme_mask.
  set (m := padme_size n).
  assert (Hm : 0 < m) by (subst m; apply padme_size_pos).
  assert (Hmne : m <> 0) by lia.
  pose proof (Nat.div_mod (n + (m - 1)) m Hmne) as Hdm.
  pose proof (Nat.mod_upper_bound (n + (m - 1)) m Hmne) as Hmod.
  nia.
Qed.

Lemma padme_padded_low_bits : forall n,
  padme_padded n = (padme_padded n / padme_size n) * padme_size n.
Proof.
  intros n. unfold padme_padded, padme_mask.
  rewrite Nat.div_mul; [reflexivity | apply padme_size_neq_0].
Qed.

(** A multiple of [m] that is smaller than [C + m] is at most [C], provided [C]
    is a multiple of [m]. *)

Lemma div_of_add_mul : forall C m, 0 < m -> C = (C / m) * m ->
  (C + m - 1) / m = C / m.
Proof.
  intros C m Hm HC.
  assert (H : C + m - 1 = (m - 1) + (C / m) * m) by lia.
  rewrite H, Nat.div_add; [| lia].
  rewrite Nat.div_small; [lia | lia].
Qed.

Lemma div_add_mul_self : forall p m, 0 < m -> p = (p / m) * m ->
  (p + (m - 1)) / m = p / m.
Proof.
  intros p m Hm Hp.
  assert (H : p + (m - 1) = (m - 1) + (p / m) * m) by lia.
  rewrite H, Nat.div_add; [| lia].
  rewrite Nat.div_small; [lia | lia].
Qed.

Lemma next_multiple_le : forall C m p,
  0 < m -> C = (C / m) * m -> p = (p / m) * m -> p < C + m -> p <= C.
Proof.
  intros C m p Hm HC Hp Hlt.
  assert (Hle : p <= C + m - 1) by lia.
  assert (Hdiv : p / m <= (C + m - 1) / m) by (apply Nat.div_le_mono; lia).
  rewrite (div_of_add_mul C m Hm HC) in Hdiv.
  rewrite Hp. rewrite HC. apply Nat.mul_le_mono_r. exact Hdiv.
Qed.

Lemma pow2_div_mul : forall a b, a <= b -> pow2 b = (pow2 b / pow2 a) * pow2 a.
Proof.
  intros a b Hle.
  assert (H : pow2 b = pow2 a * pow2 (b - a)).
  { rewrite <- pow2_add. f_equal. lia. }
  rewrite H.
  assert (H' : (pow2 a * pow2 (b - a)) / pow2 a = pow2 (b - a)).
  { rewrite Nat.mul_comm. apply Nat.div_mul. apply pow2_neq_0. }
  rewrite H'. rewrite Nat.mul_comm. reflexivity.
Qed.

(** [n = 0] and [n = 1] belong to class size 1, so the upper bound below holds
    for every [n]. *)

Lemma padme_padded_le_class : forall n, padme_padded n <= pow2 (nlog2 n + 1).
Proof.
  intros n.
  set (E := nlog2 n).
  set (last := E - (nlog2 E + 1)).
  set (m := pow2 last).
  set (C := pow2 (E + 1)).
  assert (Hm : 0 < m) by (subst m; apply pow2_pos).
  assert (HC : C = (C / m) * m).
  { subst C. subst m. subst last. apply pow2_div_mul. lia. }
  assert (Hn : n < C).
  { subst C. subst E. apply nlog2_lt_class. }
  assert (Hsize : padme_size n = m).
  { subst m. subst last. subst E. reflexivity. }
  assert (Hlt : padme_padded n < C + m).
  { pose proof (padme_padded_lt n). rewrite Hsize in H. lia. }
  assert (Hp : padme_padded n = (padme_padded n / m) * m).
  { rewrite <- Hsize. apply padme_padded_low_bits. }
  pose proof (next_multiple_le C m (padme_padded n) Hm HC Hp Hlt).
  subst C. subst E. exact H.
Qed.

(** ** Padmé: the required statements. *)

Lemma padme_len_ge : forall n, n <= padme_len n.
Proof. intros n. rewrite padme_len_eq_padded. apply padme_padded_ge. Qed.

Lemma padme_len_overhead : forall n, padme_len n - n < padme_size n.
Proof.
  intros n. rewrite padme_len_eq_padded. unfold padme_padded, padme_mask.
  set (m := padme_size n).
  assert (Hm : 0 < m) by (subst m; apply padme_size_pos).
  assert (Hmne : m <> 0) by lia.
  pose proof (Nat.div_mod (n + (m - 1)) m Hmne) as Hdm.
  pose proof (Nat.mod_upper_bound (n + (m - 1)) m Hmne) as Hmod.
  nia.
Qed.

Lemma padme_len_low_bits_zero : forall n,
  padme_len n = (padme_len n / padme_size n) * padme_size n.
Proof.
  intros n. rewrite padme_len_eq_padded. apply padme_padded_low_bits.
Qed.

(** The padded length never exceeds the next power of two above the input, and
    that is what makes the class function monotone across class boundaries. *)

Lemma padme_len_le_class : forall n, padme_len n <= pow2 (nlog2 n + 1).
Proof.
  intros n. rewrite padme_len_eq_padded. apply padme_padded_le_class.
Qed.

Lemma padme_len_mono : forall n n', n <= n' -> padme_len n <= padme_len n'.
Proof.
  intros n n' Hnn'.
  rewrite !padme_len_eq_padded.
  destruct (Nat.lt_ge_cases (nlog2 n) (nlog2 n')) as [Hlt | Hge].
  - (* the class grew: the smaller input is bounded by the next power of two *)
    assert (Hn' : 0 < n') by (destruct n' as [|k]; [| lia]; exfalso; rewrite nlog2_0 in Hlt; lia).
    pose proof (nlog2_lower n' Hn') as H3.
    assert (H1 : padme_padded n <= pow2 (nlog2 n + 1)) by apply padme_padded_le_class.
    assert (H2 : pow2 (nlog2 n + 1) <= pow2 (nlog2 n')) by (apply pow2_mono; lia).
    assert (H4 : n' <= padme_padded n') by apply padme_padded_ge.
    lia.
  - (* same class: both are rounded with the same modulus *)
    assert (Hle : nlog2 n <= nlog2 n') by (apply nlog2_mono; exact Hnn').
    assert (HE : nlog2 n = nlog2 n') by lia.
    assert (Hm : padme_size n = padme_size n') by (unfold padme_size, padme_last; rewrite HE; reflexivity).
    unfold padme_padded, padme_mask.
    rewrite Hm.
    apply Nat.mul_le_mono_r.
    apply Nat.div_le_mono; [apply padme_size_neq_0 | lia].
Qed.

(** ** Idempotence.

    [padme_len] rounds to a multiple of its own class size.  Re-padding the
    result either stays in the same class (same modulus, and the value is
    already a multiple) or lands exactly on the next power of two, which every
    class modulus divides. *)

Lemma padme_padded_fixed : forall p,
  p = (p / padme_size p) * padme_size p -> padme_padded p = p.
Proof.
  intros p Hp.
  unfold padme_padded, padme_mask.
  assert (Hdiv : (p + (padme_size p - 1)) / padme_size p = p / padme_size p).
  { apply div_add_mul_self; [apply padme_size_pos | exact Hp]. }
  rewrite Hdiv. symmetry. exact Hp.
Qed.

Lemma padme_padded_idem : forall n, padme_padded (padme_padded n) = padme_padded n.
Proof.
  intros n.
  destruct n as [|[|n]].
  - reflexivity.
  - reflexivity.
  - set (E := nlog2 (S (S n))).
    set (p := padme_padded (S (S n))).
    set (C := pow2 (E + 1)).
    assert (Hp_ge : S (S n) <= p) by (subst p; apply padme_padded_ge).
    assert (Hp_le : p <= C) by (subst p; subst C; subst E; apply padme_padded_le_class).
    assert (Hn_lt : S (S n) < C) by (subst C; subst E; apply nlog2_lt_class).
    assert (Hlower : pow2 E <= S (S n)) by (subst E; apply nlog2_lower; lia).
    assert (HE_le : E <= nlog2 p) by (apply nlog2_le_of_pow2_le; [lia | lia]).
    assert (HCC : C < pow2 (E + 2)).
    { subst C.
      assert (H2 : pow2 (E + 2) = 2 * pow2 (E + 1)).
      { replace (E + 2) with (S (E + 1)) by lia. simpl. reflexivity. }
      rewrite H2. pose proof (pow2_pos (E + 1)). lia. }
    assert (HE_lt : nlog2 p < E + 2) by (apply nlog2_lt_of_lt_pow2; lia).
    assert (HE_cases : nlog2 p = E \/ nlog2 p = E + 1) by lia.
    assert (Hmult : p = (p / padme_size p) * padme_size p).
    { destruct HE_cases as [HEq | HEq].
      - assert (Hsize : padme_size p = padme_size (S (S n))).
        { unfold padme_size, padme_last. subst E. rewrite HEq. reflexivity. }
        rewrite Hsize. subst p. apply padme_padded_low_bits.
      - assert (Hp_eq : p = C).
        { assert (Hlow : C <= p).
          { subst C. rewrite <- HEq. apply nlog2_lower. lia. }
          lia. }
        assert (Hsize : padme_size p = pow2 ((E + 1) - (nlog2 (E + 1) + 1))).
        { unfold padme_size, padme_last. rewrite HEq. reflexivity. }
        rewrite Hsize. rewrite Hp_eq. apply pow2_div_mul. lia. }
    exact (padme_padded_fixed p Hmult).
Qed.

Lemma padme_len_idem : forall n, padme_len (padme_len n) = padme_len n.
Proof.
  intros n.
  assert (H : padme_len n = padme_padded n) by apply padme_len_eq_padded.
  rewrite H.
  rewrite padme_len_eq_padded.
  apply padme_padded_idem.
Qed.

(** ** The NMC3 plaintext frame: [u32be(true_length) || payload].

    The frame length is [4 + n]; padding is applied to the frame, so the
    padded ciphertext length is [padme_len (4 + n)].  Over lengths the
    recoverable information is the padded length; the *exact* [n] is carried by
    the four-byte length field inside the plaintext, which is why
    [unpadded_len] below recovers the class representative and [frame_ok]
    validates a declared length against the padded frame. *)

Definition frame_len (n : nat) : nat := 4 + n.

Definition padded_frame_len (n : nat) : nat := padme_len (frame_len n).

(** A declared plaintext length [n] is consistent with a padded frame length
    [pf] when the frame has room, the padded length is exactly the class of
    [4 + n], and the padding slack is bounded by the class.  The last two
    conditions are consequences of the middle one ([frame_ok_spec]). *)

Definition frame_ok (n pf : nat) : bool :=
  (frame_len n <=? pf) &&
  (pf =? padme_len (frame_len n)) &&
  (pf - frame_len n <? padme_size (frame_len n)).

Definition unpadded_len (pf : nat) : option nat :=
  if pf <? 4 then None
  else
    let n := pf - 4 in
    if frame_ok n pf then Some n else None.

Lemma frame_ok_spec : forall n pf,
  frame_ok n pf = true <-> pf = padme_len (frame_len n).
Proof.
  intros n pf. unfold frame_ok.
  rewrite Bool.andb_true_iff, Bool.andb_true_iff.
  split.
  - intros [[Hle Heq] Hslack]. apply Nat.eqb_eq in Heq. exact Heq.
  - intro H. subst pf. split; [split|].
    + apply Nat.leb_le. apply padme_len_ge.
    + apply Nat.eqb_eq. reflexivity.
    + apply Nat.ltb_lt.
      fold (frame_len n). apply padme_len_overhead.
Qed.

Lemma padded_frame_len_ge : forall n, n <= padded_frame_len n.
Proof.
  intros n. unfold padded_frame_len, frame_len.
  pose proof (padme_len_ge (4 + n)). lia.
Qed.

Lemma padded_frame_len_mono : forall n n', n <= n' ->
  padded_frame_len n <= padded_frame_len n'.
Proof.
  intros n n' H. unfold padded_frame_len, frame_len.
  apply padme_len_mono. lia.
Qed.

Lemma padded_frame_len_class : forall n,
  padded_frame_len n <= pow2 (nlog2 (frame_len n) + 1).
Proof.
  intros n. unfold padded_frame_len. apply padme_len_le_class.
Qed.

(** Round trip, declared-length direction: every length validates against its
    own padded frame. *)

Lemma frame_ok_frame : forall n, frame_ok n (padded_frame_len n) = true.
Proof.
  intros n. apply (proj2 (frame_ok_spec n (padded_frame_len n))).
  unfold padded_frame_len. reflexivity.
Qed.

(** The class representative recovered by [unpadded_len] is the *largest*
    length that validates against a given padded frame. *)

Lemma unpadded_len_frame : forall n,
  unpadded_len (padded_frame_len n) = Some (padded_frame_len n - 4).
Proof.
  intros n.
  assert (Hge : 4 <= padded_frame_len n).
  { unfold padded_frame_len, frame_len. pose proof (padme_len_ge (4 + n)). lia. }
  assert (Hok : frame_ok (padded_frame_len n - 4) (padded_frame_len n) = true).
  { apply (proj2 (frame_ok_spec (padded_frame_len n - 4) (padded_frame_len n))).
    unfold frame_len.
    assert (H : 4 + (padded_frame_len n - 4) = padded_frame_len n) by lia.
    rewrite H. unfold padded_frame_len.
    rewrite padme_len_idem. reflexivity. }
  unfold unpadded_len.
  destruct (padded_frame_len n <? 4) eqn:E.
  - apply Nat.ltb_lt in E. lia.
  - rewrite Hok. reflexivity.
Qed.

Lemma unpadded_len_sound : forall pf n,
  unpadded_len pf = Some n -> frame_ok n pf = true /\ n = pf - 4.
Proof.
  intros pf n H. unfold unpadded_len in H.
  destruct (pf <? 4) eqn:E.
  - discriminate.
  - destruct (frame_ok (pf - 4) pf) eqn:E2.
    + injection H as Hn. subst n. split; [exact E2 | reflexivity].
    + discriminate.
Qed.

Lemma unpadded_len_unique : forall pf n n',
  unpadded_len pf = Some n -> unpadded_len pf = Some n' -> n = n'.
Proof. intros pf n n' H1 H2. rewrite H1 in H2. injection H2 as H. exact H. Qed.

Lemma unpadded_len_maximal : forall pf n,
  frame_ok n pf = true ->
  exists n', unpadded_len pf = Some n' /\ n <= n'.
Proof.
  intros pf n Hok.
  assert (Hpf : 4 <= pf).
  { pose proof (proj1 (frame_ok_spec n pf) Hok) as Heq.
    pose proof (padme_len_ge (frame_len n)). unfold frame_len in *. lia. }
  assert (Hok' : frame_ok (pf - 4) pf = true).
  { apply (proj2 (frame_ok_spec (pf - 4) pf)).
    unfold frame_len.
    assert (H : 4 + (pf - 4) = pf) by lia.
    rewrite H.
    pose proof (proj1 (frame_ok_spec n pf) Hok) as Heq.
    rewrite Heq. rewrite padme_len_idem. reflexivity. }
  exists (pf - 4). split.
  - unfold unpadded_len. destruct (pf <? 4) eqn:E.
    + apply Nat.ltb_lt in E. lia.
    + rewrite Hok'. reflexivity.
  - pose proof (proj1 (frame_ok_spec n pf) Hok) as Heq.
    pose proof (padme_len_ge (frame_len n)). unfold frame_len in *. lia.
Qed.

(** Two different declared lengths can validate against the same padded frame
    (they are in the same Padmé class).  The exact length therefore comes from
    the four-byte field, never from the padded length; this is stated as the
    theorem rather than pretended away. *)

Lemma frame_ok_class : forall pf n n',
  frame_ok n pf = true -> frame_ok n' pf = true ->
  padme_len (frame_len n) = padme_len (frame_len n').
Proof.
  intros pf n n' H1 H2.
  apply (proj1 (frame_ok_spec n pf)) in H1.
  apply (proj1 (frame_ok_spec n' pf)) in H2.
  rewrite <- H1. rewrite <- H2. reflexivity.
Qed.

Lemma frame_ok_range : forall pf n, frame_ok n pf = true -> n <= pf - 4.
Proof.
  intros pf n H. pose proof (padme_len_ge (frame_len n)).
  apply (proj1 (frame_ok_spec n pf)) in H. unfold frame_len in *. lia.
Qed.

(** ** Concrete values of spec §8.1's length classes.

    Every [Example] below is the number Coq itself computes
    ([Eval vm_compute in ...]); the comments give the class arithmetic. *)

(** [padme_len] of the sizes that occur in the NMC3 tests: the payload sizes
    [0, 1, 2, 100, 1000, 65536, 1 000 000] and their frames.  The values are
    read off Coq's own VM computation (see docs/VERIFICATION.md §4). *)

Example example_padme_len_0 : padme_len 0 = 0.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.

Example example_padme_len_1 : padme_len 1 = 1.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.

Example example_padme_len_2 : padme_len 2 = 2.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.

Example example_padme_len_100 : padme_len 100 = 104.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.

Example example_padme_len_1000 : padme_len 1000 = 1024.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.

Example example_padme_len_65536 : padme_len 65536 = 65536.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.

Example example_padme_len_1000000 : padme_len 1000000 = 1015808.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.

Example example_padme_size_1000 : padme_size 1000 = 32.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.

Example example_padme_size_1000000 : padme_size 1000000 = 16384.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.

Example example_padded_frame_len_0 : padded_frame_len 0 = 4.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.

Example example_padded_frame_len_1000 : padded_frame_len 1000 = 1024.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.

Example example_padded_frame_len_65532 : padded_frame_len 65532 = 65536.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.

Example example_padded_frame_len_999996 : padded_frame_len 999996 = 1015808.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.

(** The same padded length covers a whole class, so the padded length alone does
    not determine the plaintext length: both 1 000 and 1 020 fit in the 1 024
    byte padded frame.  The exact length is the four-byte field inside the
    plaintext ([frame_ok] checks it). *)

Example example_frame_class_not_injective :
  padded_frame_len 1000 = padded_frame_len 1020.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.