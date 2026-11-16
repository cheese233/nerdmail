(** * NmTime — slot / window / expiry algebra of NerdMail Crypto Core v3.

    This file is the machine-checked version of spec §2 (CRYPTO-CORE.md).  Every
    function is total over [nat]; the extracted OCaml (see Extraction.v) uses
    [int] and therefore must stay inside OCaml's 63-bit integers.  All current
    values are below 2^31 (spec §2: "slot 本身在 2^31 内约 800 年"), so the
    translation is safe; this is part of the trusted base documented in
    docs/VERIFICATION.md.

    Conventions:
    - [win s k] is [s >> k] as an integer division by [pow2 k];
    - [align_down t k] rounds *down* to a multiple of [pow2 k] (spec §2: the
      user-chosen deadline is aligned down so a certificate never outlives the
      user's choice);
    - [expired s not_after] is the single comparison [not_after <= s];
    - nat subtraction is truncated in Coq, and the extraction maps [Nat.sub] to
      the equivalent truncating OCaml function, so the semantics agree. *)

Require Import Coq.Arith.PeanoNat.
Require Import Coq.micromega.Lia.

(** ** Powers of two.

    [2 ^ k] is written [pow2 k] everywhere so that the extracted code does not
    depend on Coq's [Nat.pow] (which is not part of the extraction mapping). *)

Fixpoint pow2 (k : nat) : nat :=
  match k with
  | 0 => 1
  | S k' => 2 * pow2 k'
  end.

Lemma pow2_eq : forall k, pow2 k = 2 ^ k.
Proof.
  induction k as [|k IH]; simpl.
  - reflexivity.
  - rewrite IH. reflexivity.
Qed.

Lemma pow2_pos : forall k, 0 < pow2 k.
Proof. induction k; simpl; lia. Qed.

Lemma pow2_neq_0 : forall k, pow2 k <> 0.
Proof. intros k; pose proof (pow2_pos k); lia. Qed.

(** ** Laws of [pow2] (added by P2; the padding and nonce models need them).

    [pow2_add] is the multiplicativity law, [pow2_mono] monotonicity,
    [pow2_gt]/[pow2_gt_succ] the fact that the powers of two dominate the
    exponent. *)

Lemma pow2_add : forall a b, pow2 (a + b) = pow2 a * pow2 b.
Proof.
  intros a. induction a as [|a IH]; intros b.
  - simpl. nia.
  - simpl. rewrite IH. nia.
Qed.

Lemma pow2_mono : forall a b, a <= b -> pow2 a <= pow2 b.
Proof.
  intros a b H. induction H.
  - lia.
  - simpl. lia.
Qed.

Lemma pow2_gt : forall k, k < pow2 k.
Proof.
  induction k as [|k IH].
  - simpl. lia.
  - simpl. pose proof (pow2_pos k). lia.
Qed.

Lemma pow2_gt_succ : forall k, k < pow2 (S k).
Proof.
  intros k. pose proof (pow2_gt k). pose proof (pow2_pos k). simpl. lia.
Qed.

(** ** Constants of spec §2.

    Note on notation: Coq stores numerals above 5000 as [Nat.of_num_uint]
    applications rather than unary [nat] values; the extraction of such a
    numeral would pull Coq's decimal-number modules into the generated code.
    The genesis timestamp is therefore written in base-10 Horner form (all
    digits below 10), which extracts to one small integer expression; the other
    large constants are powers of two.  The comments give the decimal value
    required by spec §2. *)

Definition GENESIS_TIME : nat :=
  (* 1606824023 = 1,6,0,6,8,2,4,0,2,3 *)
  ((((((((1 * 10 + 6) * 10 + 0) * 10 + 6) * 10 + 8) * 10 + 2) * 10 + 4)
      * 10 + 0) * 10 + 2) * 10 + 3.
Definition SECONDS_PER_SLOT : nat := 12.
Definition SLOTS_PER_EPOCH : nat := 32.
Definition K_AGENT : nat := 6.                 (* agent window: 2^6 slots *)
Definition AGENT_SPAN : nat := 2.              (* max windows per agent cert *)
Definition K_DEV : nat := 11.                  (* device / ingest window *)
Definition K_VAULT : nat := 16.                (* vault epoch window *)
Definition MAX_DEV : nat := pow2 18.           (* 262144, device lifetime bound *)
Definition MAX_INGEST : nat := pow2 13.        (* 8192, ingest lifetime bound *)
Definition G_REV : nat := pow2 16.             (* 65536, revoke -> DKIM blanking *)
Definition G_PUB : nat := pow2 16.             (* 65536, blanking -> pubkey *)
Definition DELTA : nat := 32.                  (* allowed clock / propagation skew *)

(** ** Functions of spec §2. *)

(* floor((unix - GENESIS_TIME) / 12) *)
Definition slot_at (unix : nat) : nat := (unix - GENESIS_TIME) / SECONDS_PER_SLOT.

(* s >> k *)
Definition win (s k : nat) : nat := s / pow2 k.

(* the one expiry comparison *)
Definition expired (s not_after : nat) : bool := Nat.leb not_after s.

(* round a slot down to a multiple of 2^k *)
Definition align_down (t k : nat) : nat := (t / pow2 k) * pow2 k.

(* number of windows covered by [s, not_after) *)
Definition window_count (k s not_after : nat) : nat :=
  win (not_after - 1) k - win s k + 1.

(* first slot of window w *)
Definition start_of (k w : nat) : nat := w * pow2 k.

(* first slot after window w *)
Definition not_after_of (k w : nat) : nat := (w + 1) * pow2 k.

(* lifetime check: [not_after - start <= max_lifetime], in slots *)
Definition lifetime_ok (max_lifetime k w_first w_last : nat) : bool :=
  Nat.leb (not_after_of k w_last - start_of k w_first) max_lifetime.

(** ** Alignment. *)

Lemma align_down_le : forall t k, align_down t k <= t.
Proof.
  intros t k. unfold align_down.
  pose proof (Nat.mul_div_le t (pow2 k) (pow2_neq_0 k)) as H.
  rewrite Nat.mul_comm in H. exact H.
Qed.

Lemma align_down_multiple : forall t k, exists q, align_down t k = q * pow2 k.
Proof. intros t k. exists (t / pow2 k). reflexivity. Qed.

Lemma align_down_next : forall t k, t < align_down t k + pow2 k.
Proof.
  intros t k. unfold align_down.
  set (p := pow2 k).
  assert (Hp : p <> 0) by (subst p; apply pow2_neq_0).
  assert (Hmod : t mod p < p) by (apply Nat.mod_upper_bound; exact Hp).
  assert (E : t - (t / p) * p = t mod p).
  { rewrite (Nat.mod_eq t p Hp). rewrite (Nat.mul_comm p (t / p)). reflexivity. }
  apply Nat.lt_sub_lt_add_l.
  rewrite E.
  exact Hmod.
Qed.

Lemma align_down_mono : forall t t' k, t <= t' -> align_down t k <= align_down t' k.
Proof.
  intros t t' k H. unfold align_down.
  apply Nat.mul_le_mono_r.
  apply Nat.div_le_mono; [apply pow2_neq_0 | exact H].
Qed.

Lemma align_down_idem : forall t k, align_down (align_down t k) k = align_down t k.
Proof.
  intros t k. unfold align_down.
  rewrite Nat.div_mul; [reflexivity | apply pow2_neq_0].
Qed.

(** ** Expiry. *)

Lemma expired_iff : forall s not_after, expired s not_after = true <-> not_after <= s.
Proof. intros s n. unfold expired. apply Nat.leb_le. Qed.

(** ** Windows. *)

Lemma win_mono : forall s s' k, s <= s' -> win s k <= win s' k.
Proof.
  intros s s' k H. unfold win.
  apply Nat.div_le_mono; [apply pow2_neq_0 | exact H].
Qed.

(* The last window before [not_after_of k w] is exactly [w].  This bridges
   "number of windows" and "window indices" in [window_count_formula]. *)
Lemma win_not_after : forall k w, win (not_after_of k w - 1) k = w.
Proof.
  intros k w. unfold win, not_after_of.
  set (p := pow2 k).
  assert (Hp : 0 < p) by (subst p; apply pow2_pos).
  assert (Hp1 : 1 <= p) by lia.
  assert (Hpne : p <> 0) by lia.
  symmetry. apply Nat.div_unique with (r := p - 1).
  - apply Nat.sub_lt; [exact Hp | lia].
  - rewrite (Nat.mul_add_distr_r w 1 p).
    rewrite Nat.mul_1_l.
    rewrite <- (Nat.add_sub_assoc (w * p) p 1 Hp1).
    rewrite (Nat.mul_comm p w).
    reflexivity.
Qed.

(* [s] lies in window [w] (witness form used to recover [win s k = w]). *)
Lemma win_of_start : forall k w s,
  start_of k w <= s -> s < start_of k (w + 1) -> win s k = w.
Proof.
  intros k w s Hlo Hhi. unfold win, start_of in *.
  set (p := pow2 k) in *.
  assert (Hp : 0 < p) by (subst p; apply pow2_pos).
  assert (Hpne : p <> 0) by lia.
  symmetry. apply Nat.div_unique with (r := s - w * p).
  - assert (Heq : (w + 1) * p = w * p + p).
    { rewrite (Nat.mul_add_distr_r w 1 p). rewrite Nat.mul_1_l. reflexivity. }
    rewrite Heq in Hhi. lia.
  - rewrite (Nat.mul_comm p w). lia.
Qed.

(** ** Count and lifetime formulas. *)

(* Spec §2: with not_after = (w_last + 1) * 2^k and w_first <= w_last, the
   certificate covers w_last - w_first + 1 windows.  The hypothesis
   [win s k = w_first] is required: "start <= s" alone does *not* pin down the
   first window (see window_count_formula_bounded for the slot-interval form). *)
Lemma window_count_formula : forall k s w_first w_last not_after,
  not_after = not_after_of k w_last ->
  w_first <= w_last ->
  win s k = w_first ->
  window_count k s not_after = w_last - w_first + 1.
Proof.
  intros k s wf wl na Hna Hle Hwin.
  subst na. unfold window_count.
  rewrite win_not_after.
  rewrite Hwin.
  reflexivity.
Qed.

(* Slot-interval form: [s] is inside window [w_first], spelled with [start_of]. *)
Lemma window_count_formula_bounded : forall k s w_first w_last,
  w_first <= w_last ->
  start_of k w_first <= s ->
  s < start_of k (w_first + 1) ->
  window_count k s (not_after_of k w_last) = w_last - w_first + 1.
Proof.
  intros k s wf wl Hle Hlo Hhi.
  apply window_count_formula; auto.
  apply win_of_start; auto.
Qed.

Lemma start_le_not_after : forall k w, start_of k w <= not_after_of k w.
Proof.
  intros k w. unfold start_of, not_after_of.
  apply Nat.mul_le_mono_r. lia.
Qed.

Lemma lifetime_ok_iff : forall max_lifetime k w_first w_last,
  w_first <= w_last ->
  (lifetime_ok max_lifetime k w_first w_last = true <->
   (w_last - w_first + 1) * pow2 k <= max_lifetime).
Proof.
  intros m k wf wl Hle. unfold lifetime_ok, not_after_of, start_of.
  rewrite Nat.leb_le.
  assert (Heq : (wl + 1) * pow2 k - wf * pow2 k = (wl - wf + 1) * pow2 k).
  { rewrite <- Nat.mul_sub_distr_r. f_equal. lia. }
  rewrite Heq. reflexivity.
Qed.

(** ** The three worked examples of spec §2.

    Input: 2026-11-08 08:18:35 UTC, unix 1794125915, s = 15,608,491.

    They are checked with [vm_compute] on the reflected boolean identity
    [Nat.eqb a b = true].  [Nat.eqb_eq] transports that to the spec-level
    equality.  (The reflection is deliberate: the kernel's conversion check
    between a computed multi-million-constructor [nat] and the decimal literal
    would need a huge stack, while the VM decides the boolean directly.)

    Device, user picks a deadline 14 days out:
      target    = s + 14 * 7200   = 15,709,291
      not_after = align_down target 11 = 15,708,160
      w_first   = win s 11 = 7,621 ; w_last = 7,669 ; 49 windows *)

Example example_align_down_device : align_down 15709291 11 = 15708160.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.

Example example_win_device_first : win 15608491 11 = 7621.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.

Example example_win_device_last : win 15708160 11 = 7670.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.

Example example_window_count_device :
  window_count 11 15608491 15708160 = 49.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.

(* Agent grant, user picks a deadline 24 hours out:
     not_after_grant = align_down (s + 7200) 6 = 15,615,680
   Agent certificate now: w_first = win s 6 = 243,882, w_last = 243,883,
   not_after = 243,884 * 64 = 15,608,576. *)

Example example_align_down_agent_grant : align_down 15615691 6 = 15615680.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.

Example example_win_agent_first : win 15608491 6 = 243882.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.

Example example_agent_not_after : not_after_of 6 243883 = 15608576.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.

(* The expiry comparison: 15,608,491 < 15,608,576, and equality expires. *)

Example example_not_expired : expired 15608491 15608576 = false.
Proof. vm_compute. reflexivity. Qed.

Example example_expired : expired 15608576 15608576 = true.
Proof. vm_compute. reflexivity. Qed.

(* Device lifetime: 49 windows * 2048 slots = 100,352 <= MAX_DEV (262,144). *)

Example example_device_lifetime_ok : lifetime_ok MAX_DEV 11 7621 7669 = true.
Proof. vm_compute. reflexivity. Qed.

(** ** Anchor freshness: F(k) and the R8 bound (spec §2, §6.3 R8).

    §2 defines the certificate anchor freshness window

      [F(k) = clamp(2^(k+2), 2^8, 2^15)]

    and §6.3 R8 requires, on the *first* registration of a certificate c at
    anchor slot h, that

      [first_seen(c) - h <= F(c.k)]   and   [h <= first_seen(c)]

    The second condition is a separate predicate because nat subtraction is
    truncated: without it [first_seen - h] is 0 for every future anchor h and
    R8 would accept an anchor the observing client cannot have seen yet.

    This is the arithmetic the OCaml [Lc_fresh] module applies (P10).  The
    light-client proof that [anchor.root] is the canonical block root at slot h,
    and the [first_seen(c)] observation itself, are supplied by the caller and
    are documented as out of scope (§15.2).

    [clamp] is spelled with [Nat.leb] rather than [Nat.min]/[Nat.max] so the
    three cases stay visible to the proofs and extract as a plain if/then/else. *)

Definition clamp (lo hi x : nat) : nat :=
  if Nat.leb x lo then lo else if Nat.leb x hi then x else hi.

Definition anchor_fresh_bound (k : nat) : nat :=
  clamp (pow2 8) (pow2 15) (pow2 (k + 2)).

(* first_seen(c) - h, truncated at 0; the [anchor_fresh_b] conjunction rules
   out the truncated case. *)
Definition anchor_delta (first_seen anchor_slot : nat) : nat :=
  first_seen - anchor_slot.

(* §6.3 R8: fresh anchor and not in the future. *)
Definition anchor_fresh_b (k first_seen anchor_slot : nat) : bool :=
  Nat.leb (anchor_delta first_seen anchor_slot) (anchor_fresh_bound k) &&
  Nat.leb anchor_slot first_seen.

Definition anchor_not_future_b (first_seen anchor_slot : nat) : bool :=
  Nat.leb anchor_slot first_seen.

(** In the open interval [6, 13] the clamp is inactive, so [F(k) = 2^(k+2)];
    below and above it the floor / ceiling applies. *)

Lemma clamp_eq_mid : forall lo hi x, lo <= x -> x <= hi -> clamp lo hi x = x.
Proof.
  intros lo hi x Hlo Hhi. unfold clamp.
  destruct (Nat.leb x lo) eqn:E.
  - apply Nat.leb_le in E. assert (x = lo) by lia. subst x. reflexivity.
  - destruct (Nat.leb x hi) eqn:E2.
    + reflexivity.
    + apply Nat.leb_gt in E2; lia.
Qed.

Lemma anchor_fresh_bound_open : forall k,
  6 <= k -> k <= 13 -> anchor_fresh_bound k = pow2 (k + 2).
Proof.
  intros k H6 H13. unfold anchor_fresh_bound.
  apply clamp_eq_mid.
  - apply pow2_mono. lia.
  - apply pow2_mono. lia.
Qed.

Lemma anchor_fresh_b_iff : forall k fs h,
  anchor_fresh_b k fs h = true <->
  fs - h <= anchor_fresh_bound k /\ h <= fs.
Proof.
  intros k fs h. unfold anchor_fresh_b, anchor_delta.
  rewrite Bool.andb_true_iff, Nat.leb_le, Nat.leb_le. tauto.
Qed.

Lemma anchor_not_future_b_iff : forall fs h,
  anchor_not_future_b fs h = true <-> h <= fs.
Proof. intros fs h. unfold anchor_not_future_b. apply Nat.leb_le. Qed.

(* A future anchor is never fresh, whatever the bound. *)
Lemma anchor_fresh_b_future : forall k fs h,
  fs < h -> anchor_fresh_b k fs h = false.
Proof.
  intros k fs h H. destruct (anchor_fresh_b k fs h) eqn:E; [| reflexivity].
  apply anchor_fresh_b_iff in E. lia.
Qed.

(* The clamp is monotone in its argument.  This is what makes F monotone in k. *)
Lemma clamp_mono : forall lo hi x x',
  lo <= hi -> x <= x' -> clamp lo hi x <= clamp lo hi x'.
Proof.
  intros lo hi x x' Hlh Hxx. unfold clamp.
  destruct (Nat.leb x lo) eqn:E1;
  destruct (Nat.leb x hi) eqn:E2;
  destruct (Nat.leb x' lo) eqn:E3;
  destruct (Nat.leb x' hi) eqn:E4.
  all: try apply Nat.leb_le in E1; try apply Nat.leb_gt in E1;
       try apply Nat.leb_le in E2; try apply Nat.leb_gt in E2;
       try apply Nat.leb_le in E3; try apply Nat.leb_gt in E3;
       try apply Nat.leb_le in E4; try apply Nat.leb_gt in E4.
  all: try reflexivity; lia.
Qed.

(* F is non-decreasing in k, so a narrower certificate window can never buy a
   longer acceptance horizon than a wider one. *)
Lemma anchor_fresh_bound_mono : forall k k',
  k <= k' -> anchor_fresh_bound k <= anchor_fresh_bound k'.
Proof.
  intros k k' H. unfold anchor_fresh_bound.
  apply clamp_mono.
  - apply pow2_mono. lia.
  - apply pow2_mono. lia.
Qed.

(** ** The §2 clamp values and the R8 boundaries.

    k = 6 (agent), k = 11 (device / ingest), k = 16 (vault) and both ends of
    the clamp: [F(0) = F(6) = 2^8 = 256], [F(13) = 2^15 = 32768],
    [F(14) = F(16) = 2^15 = 32768]. *)

Example example_F_k0 : anchor_fresh_bound 0 = 256.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.

Example example_F_k6 : anchor_fresh_bound 6 = 256.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.

Example example_F_k11 : anchor_fresh_bound 11 = 8192.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.

Example example_F_k13 : anchor_fresh_bound 13 = 32768.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.

Example example_F_k14 : anchor_fresh_bound 14 = 32768.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.

Example example_F_k16 : anchor_fresh_bound 16 = 32768.
Proof. apply Nat.eqb_eq. vm_compute. reflexivity. Qed.

(* R8 at k = 6: the boundary 256 slots is fresh, 257 is not. *)
Example example_R8_k6_fresh : anchor_fresh_b 6 1000 744 = true.
Proof. vm_compute. reflexivity. Qed.

Example example_R8_k6_stale : anchor_fresh_b 6 1000 743 = false.
Proof. vm_compute. reflexivity. Qed.

(* R8 rejects an anchor later than the observation. *)
Example example_R8_future : anchor_fresh_b 6 1000 1001 = false.
Proof. vm_compute. reflexivity. Qed.
