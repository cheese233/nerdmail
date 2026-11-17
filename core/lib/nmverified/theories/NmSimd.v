(** * NmSimd — the 128-bit SIMD primitives of NerdMail Crypto Core v3.

    This file is the machine-checked model behind the [nmsimd] library
    (lib/nmsimd).  NerdMail needs the *operations* of a 128-bit SIMD register
    (the OxCaml [Simd.Int64x2] / [Simd.Int32x4] / [Simd.Int8x16] surface) but
    not the register itself: the Workers artifact cannot contain [v128]
    instructions (docs/SIMD.md), so the same API is served by two backends,
    and this file is the reference one.

    The model has **two views** of the same 128 bits.

    - [Vec128 := list bool], a bit list of length 128, least significant bit
      first.  Every boolean identity, shift law and permutation lemma below is
      proved on this view, because a bit list makes the proofs pointwise.
    - the *lane* views [to_ws k] / [of_ws k] for k = 8 and 32: the same 128
      bits cut into [128/k] lanes of k bits, each lane a [nat].  That is what
      the extracted OCaml ([Nmsimd_ref]) runs on, and it is what gives the
      lane semantics the library documents.

    The two views are related by [to_ws_of_ws] / [of_ws_to_ws].  The only
    structural assumption the bitsliced AES kernel makes about its layout is
    the packing bijection of §10: 16 blocks x 16 bytes rearranged as 4 rows x
    8 bit-planes is a permutation of the 2048 bits of a 16-block batch.

    Trusted boundary (recorded in docs/NMSIMD.md §5): Coq's [nat] extracts to
    OCaml's 63-bit [int], so the extracted reference is sound for lanes of at
    most 32 bits.  The 64-bit lane *arithmetic* of [Simd.Int64x2] is therefore
    implemented with OCaml [Int64] in the scalar backend; every 64-bit lane
    *boolean* operation, shuffle and whole-vector shift is this file's. *)

Require Import Coq.Lists.List.
Require Import Coq.Bool.Bool.
Require Import Coq.Arith.PeanoNat.
Require Import Coq.Arith.Compare_dec.
Require Import Coq.micromega.Lia.
Import ListNotations.

(** ** 1. The 128-bit vector *)

Definition word := nat.

Definition Vec128 := list bool.

Definition n128 : nat := 128.

Definition wf128 (v : Vec128) : Prop := length v = n128.

Lemma wf128_length : forall v, wf128 v -> length v = 128.
Proof. intros v H. unfold wf128, n128 in H. exact H. Qed.

(** ** 2. Boolean combination of two bit lists *)

Fixpoint zip_bb (f : bool -> bool -> bool) (a b : list bool) {struct a}
  : list bool :=
  match a, b with
  | [], _ => []
  | _ :: _, [] => []
  | x :: xs, y :: ys => f x y :: zip_bb f xs ys
  end.

Lemma zip_bb_length :
  forall f (a b : list bool), length (zip_bb f a b) = min (length a) (length b).
Proof.
  intros f a. induction a as [|x xs IH]; intros [|y ys]; simpl.
  - reflexivity.
  - reflexivity.
  - reflexivity.
  - rewrite IH. reflexivity.
Qed.

Lemma zip_bb_comm :
  forall f (a b : list bool), (forall x y, f x y = f y x) ->
    length a = length b -> zip_bb f a b = zip_bb f b a.
Proof.
  intros f a. induction a as [|x xs IH]; intros [|y ys] Hc Hlen; simpl in *.
  all: try reflexivity.
  all: try lia.
  rewrite Hc. f_equal. apply IH; [ exact Hc | lia ].
Qed.

Lemma zip_bb_assoc :
  forall f (a b c : list bool), (forall x y z, f (f x y) z = f x (f y z)) ->
    length a = length b -> length b = length c ->
    zip_bb f (zip_bb f a b) c = zip_bb f a (zip_bb f b c).
Proof.
  intros f a. induction a as [|x xs IH]; intros [|y ys] [|z zs] Hc H1 H2;
    simpl in *.
  all: try reflexivity.
  all: try lia.
  rewrite Hc. f_equal. apply IH; [ exact Hc | lia | lia ].
Qed.

Lemma nth_zip_bb :
  forall f (a b : list bool) d n,
    n < length a -> n < length b ->
    nth n (zip_bb f a b) d = f (nth n a d) (nth n b d).
Proof.
  intros f a. induction a as [|x xs IH]; intros [|y ys] d n Ha Hb; simpl in *;
    try lia.
  destruct n as [|n]; simpl; auto. apply IH; lia.
Qed.

(** Extensionality on [nth] — used for the lane-level identities. *)

Lemma nth_ext :
  forall (A : Type) (l1 l2 : list A) (d : A),
    length l1 = length l2 ->
    (forall n, n < length l1 -> nth n l1 d = nth n l2 d) ->
    l1 = l2.
Proof.
  intros A l1. induction l1 as [|x xs IH]; intros [|y ys] d Hlen Hn; simpl in *.
  - reflexivity.
  - lia.
  - lia.
  - assert (x = y) as Heq.
    { specialize (Hn 0). simpl in Hn. apply Hn. lia. }
    rewrite Heq. f_equal.
    apply (IH ys d); [lia|].
    intros n Hlt. specialize (Hn (S n)). simpl in Hn. apply Hn. lia.
Qed.

Lemma nth_map_lt :
  forall (A B : Type) (f : A -> B) (l : list A) (n : nat) (d : A) (e : B),
    n < length l -> nth n (map f l) e = f (nth n l d).
Proof.
  intros A B f l. induction l as [|x xs IH]; intros n d e Hn; [exfalso; cbn in Hn; lia|].
  destruct n as [|n]; simpl.
  - reflexivity.
  - apply IH. simpl in Hn. lia.
Qed.

Lemma nth_seq : forall s k n, n < k -> nth n (seq s k) 0 = s + n.
Proof.
  intros s k. revert s. induction k as [|k IH]; intros s n Hn.
  - exfalso; cbn in Hn; lia.
  - destruct n as [|n]; simpl.
    + rewrite Nat.add_0_r. reflexivity.
    + rewrite IH by lia. lia.
Qed.

Lemma nth_firstn :
  forall (A : Type) (n m : nat) (l : list A) (d : A),
    m < n -> nth m (firstn n l) d = nth m l d.
Proof.
  intros A n. induction n as [|n IH]; intros m l d Hm; [lia|].
  destruct l as [|x xs]; simpl.
  - destruct m; reflexivity.
  - destruct m; simpl; auto. apply IH. lia.
Qed.

(** ** 3. The primitives on the bit view *)

Definition v_and (a b : Vec128) : Vec128 := zip_bb andb a b.
Definition v_or (a b : Vec128) : Vec128 := zip_bb orb a b.
Definition v_xor (a b : Vec128) : Vec128 := zip_bb xorb a b.
Definition v_not (a : Vec128) : Vec128 := map negb a.
Definition v_andnot (a b : Vec128) : Vec128 := v_and a (v_not b).

Definition v_zero : Vec128 := repeat false n128.
Definition v_ones : Vec128 := repeat true n128.

Fixpoint zip3_bb (f : bool -> bool -> bool -> bool)
  (c a b : list bool) {struct c} : list bool :=
  match c, a, b with
  | [], _, _ => []
  | _ :: _, [], _ => []
  | _ :: _, _ :: _, [] => []
  | x :: xs, y :: ys, z :: zs => f x y z :: zip3_bb f xs ys zs
  end.

(** [v_bitselect c a b] is WebAssembly [v128.bitselect]: bit [i] of the result
    is bit [i] of [a] when bit [i] of [c] is set, and of [b] otherwise. *)
Definition v_bitselect (c a b : Vec128) : Vec128 :=
  zip3_bb (fun ci ai bi => if ci then ai else bi) c a b.

Lemma zip3_bb_length :
  forall f (c a b : list bool),
    length (zip3_bb f c a b) = min (length c) (min (length a) (length b)).
Proof.
  intros f c. induction c as [|x xs IH]; intros [|y ys] [|z zs]; simpl.
  all: try reflexivity.
  rewrite IH. reflexivity.
Qed.

(** ** 4. Laws *)

Lemma map_negb_zip_and :
  forall a b, map negb (zip_bb andb a b) = zip_bb orb (map negb a) (map negb b).
Proof.
  intros a. induction a as [|x xs IH]; intros [|y ys]; simpl; auto.
  rewrite negb_andb. rewrite IH. reflexivity.
Qed.

Lemma map_negb_zip_or :
  forall a b, map negb (zip_bb orb a b) = zip_bb andb (map negb a) (map negb b).
Proof.
  intros a. induction a as [|x xs IH]; intros [|y ys]; simpl; auto.
  rewrite negb_orb. rewrite IH. reflexivity.
Qed.

Lemma zip3_bb_bitselect :
  forall c a b,
    zip3_bb (fun ci ai bi => if ci then ai else bi) c a b
    = zip_bb orb (zip_bb andb c a) (zip_bb andb (map negb c) b).
Proof.
  intros c. induction c as [|x xs IH]; intros [|y ys] [|z zs]; simpl.
  all: try reflexivity.
  destruct x, y, z; simpl; try reflexivity; rewrite IH; reflexivity.
Qed.

Lemma v_and_comm :
  forall a b, wf128 a -> wf128 b -> v_and a b = v_and b a.
Proof.
  intros a b Ha Hb. unfold v_and. apply zip_bb_comm.
  - intros x y. apply andb_comm.
  - rewrite (wf128_length a Ha), (wf128_length b Hb). reflexivity.
Qed.

Lemma v_or_comm :
  forall a b, wf128 a -> wf128 b -> v_or a b = v_or b a.
Proof.
  intros a b Ha Hb. unfold v_or. apply zip_bb_comm.
  - intros x y. apply orb_comm.
  - rewrite (wf128_length a Ha), (wf128_length b Hb). reflexivity.
Qed.

Lemma v_xor_comm :
  forall a b, wf128 a -> wf128 b -> v_xor a b = v_xor b a.
Proof.
  intros a b Ha Hb. unfold v_xor. apply zip_bb_comm.
  - intros x y. apply xorb_comm.
  - rewrite (wf128_length a Ha), (wf128_length b Hb). reflexivity.
Qed.

Lemma v_and_assoc :
  forall a b c, wf128 a -> wf128 b -> wf128 c ->
    v_and (v_and a b) c = v_and a (v_and b c).
Proof.
  intros a b c Ha Hb Hc. unfold v_and. apply zip_bb_assoc.
  - intros x y z. symmetry. apply andb_assoc.
  - rewrite (wf128_length a Ha), (wf128_length b Hb). reflexivity.
  - rewrite (wf128_length b Hb), (wf128_length c Hc). reflexivity.
Qed.

Lemma v_or_assoc :
  forall a b c, wf128 a -> wf128 b -> wf128 c ->
    v_or (v_or a b) c = v_or a (v_or b c).
Proof.
  intros a b c Ha Hb Hc. unfold v_or. apply zip_bb_assoc.
  - intros x y z. symmetry. apply orb_assoc.
  - rewrite (wf128_length a Ha), (wf128_length b Hb). reflexivity.
  - rewrite (wf128_length b Hb), (wf128_length c Hc). reflexivity.
Qed.

Lemma v_xor_assoc :
  forall a b c, wf128 a -> wf128 b -> wf128 c ->
    v_xor (v_xor a b) c = v_xor a (v_xor b c).
Proof.
  intros a b c Ha Hb Hc. unfold v_xor. apply zip_bb_assoc.
  - intros x y z. apply xorb_assoc.
  - rewrite (wf128_length a Ha), (wf128_length b Hb). reflexivity.
  - rewrite (wf128_length b Hb), (wf128_length c Hc). reflexivity.
Qed.

Lemma zip_bb_xor_self : forall a, zip_bb xorb a a = repeat false (length a).
Proof.
  induction a as [|x xs IH]; simpl.
  - reflexivity.
  - rewrite xorb_nilpotent. f_equal. exact IH.
Qed.

(** [v_xor] is its own inverse. *)
Lemma v_xor_self : forall a, wf128 a -> v_xor a a = v_zero.
Proof.
  intros a Ha. unfold v_xor, v_zero. rewrite zip_bb_xor_self.
  rewrite (wf128_length a Ha). reflexivity.
Qed.

Lemma v_not_invol : forall a, v_not (v_not a) = a.
Proof.
  intros a. unfold v_not. rewrite map_map.
  induction a as [|x xs IH]; simpl; [reflexivity|].
  rewrite negb_involutive. f_equal. exact IH.
Qed.

Lemma v_not_and :
  forall a b, wf128 a -> wf128 b ->
    v_not (v_and a b) = v_or (v_not a) (v_not b).
Proof.
  intros a b Ha Hb. unfold v_not, v_and, v_or. apply map_negb_zip_and.
Qed.

Lemma v_not_or :
  forall a b, wf128 a -> wf128 b ->
    v_not (v_or a b) = v_and (v_not a) (v_not b).
Proof.
  intros a b Ha Hb. unfold v_not, v_and, v_or. apply map_negb_zip_or.
Qed.

(** [v_andnot] is [a & ~b], exactly as the API names it. *)
Lemma v_andnot_spec :
  forall a b, wf128 a -> wf128 b -> v_andnot a b = v_and a (v_not b).
Proof. intros. reflexivity. Qed.

Lemma v_bitselect_sel :
  forall c a b, wf128 c -> wf128 a -> wf128 b ->
    v_bitselect c a b = v_or (v_and c a) (v_and (v_not c) b).
Proof.
  intros c a b Hc Ha Hb. unfold v_bitselect, v_or, v_and, v_not.
  apply zip3_bb_bitselect.
Qed.

(** ** 5. Logical shifts of the whole 128-bit vector.

    These are *whole-vector* shifts: bit [i] of [v_shr k v] is bit [i + k] of
    [v] and the top [k] bits are zero-filled.  This is the 128-bit shift that
    GHASH's reflected multiplication needs; it is not WebAssembly's per-lane
    [i32x4.shl] ([v_shl32] in §8). *)

Definition v_shl (k : nat) (v : Vec128) : Vec128 :=
  repeat false k ++ firstn (n128 - k) v.

Definition v_shr (k : nat) (v : Vec128) : Vec128 :=
  skipn k v ++ repeat false k.

Lemma length_v_shl :
  forall k v, wf128 v -> k <= 128 -> length (v_shl k v) = 128.
Proof.
  intros k v Hv Hk. unfold v_shl, n128. rewrite app_length, repeat_length,
    firstn_length, (wf128_length v Hv).
  assert (Hmin : min (128 - k) 128 = 128 - k).
  { apply Nat.min_l. apply Nat.le_sub_l. }
  rewrite Hmin. rewrite Nat.add_comm. apply Nat.sub_add. lia.
Qed.

Lemma length_v_shr :
  forall k v, wf128 v -> k <= 128 -> length (v_shr k v) = 128.
Proof.
  intros k v Hv Hk. unfold v_shr, n128. rewrite app_length, skipn_length,
    repeat_length, (wf128_length v Hv).
  apply Nat.sub_add. lia.
Qed.

Lemma nth_shl_lo : forall k v n, n < k -> nth n (v_shl k v) false = false.
Proof.
  intros k v n Hn. unfold v_shl.
  rewrite app_nth1 by (rewrite repeat_length; lia).
  rewrite nth_repeat. reflexivity.
Qed.

Lemma nth_shl_hi :
  forall k v n, k <= n -> n < n128 ->
    nth n (v_shl k v) false = nth (n - k) v false.
Proof.
  intros k v n Hn Hn128. unfold v_shl.
  rewrite app_nth2 by (rewrite repeat_length; lia).
  rewrite repeat_length. rewrite nth_firstn by lia. reflexivity.
Qed.

Lemma nth_cons_0 :
  forall (A : Type) (a : A) (l : list A) (d : A), nth 0 (a :: l) d = a.
Proof. reflexivity. Qed.

Lemma nth_cons_succ :
  forall (A : Type) (a : A) (l : list A) (n : nat) (d : A),
    nth (S n) (a :: l) d = nth n l d.
Proof. reflexivity. Qed.

Lemma nth_skipn :
  forall (A : Type) (k n : nat) (v : list A) (d : A),
    nth n (skipn k v) d = nth (n + k) v d.
Proof.
  intros A k. induction k as [|k IH]; intros n v d; simpl.
  - rewrite Nat.add_0_r. reflexivity.
  - destruct v as [|x xs]; simpl.
    + destruct n; reflexivity.
    + rewrite IH. replace (n + S k) with (S (n + k)) by lia. cbn.
      reflexivity.
Qed.

Lemma nth_shr_lo :
  forall k v n, wf128 v -> k <= n128 -> n < 128 - k ->
    nth n (v_shr k v) false = nth (n + k) v false.
Proof.
  intros k v n Hv Hk Hn. unfold v_shr, n128.
  rewrite app_nth1 by (rewrite skipn_length, (wf128_length v Hv); lia).
  apply nth_skipn.
Qed.

Lemma nth_shr_hi :
  forall k v n, wf128 v -> k <= n128 -> 128 - k <= n ->
    nth n (v_shr k v) false = false.
Proof.
  intros k v n Hv Hk Hn. unfold v_shr, n128.
  rewrite app_nth2 by (rewrite skipn_length, (wf128_length v Hv); lia).
  rewrite skipn_length, (wf128_length v Hv), nth_repeat. reflexivity.
Qed.

Lemma v_shl_zero_fill : forall k v n, n < k -> nth n (v_shl k v) false = false.
Proof. intros; apply nth_shl_lo; exact H. Qed.

Lemma v_shr_zero_fill :
  forall k v n, wf128 v -> k <= n128 -> 128 - k <= n -> n < 128 ->
    nth n (v_shr k v) false = false.
Proof. intros; apply nth_shr_hi; auto. Qed.

Lemma v_shl_shl :
  forall i j v, wf128 v -> i + j <= 128 ->
    v_shl j (v_shl i v) = v_shl (i + j) v.
Proof.
  intros i j v Hv Hij. unfold v_shl, n128 in *.
  rewrite firstn_app.
  rewrite repeat_length.
  assert (Hfa : firstn (128 - j) (repeat false i) = repeat false i).
  { apply firstn_all2. rewrite repeat_length. lia. }
  rewrite Hfa.
  rewrite app_assoc.
  rewrite <- repeat_app.
  replace (j + i) with (i + j) by lia.
  rewrite firstn_firstn.
  rewrite Nat.min_l by lia.
  replace (128 - j - i) with (128 - (i + j)) by lia.
  reflexivity.
Qed.

Lemma v_shr_shr :
  forall i j v, wf128 v -> i + j <= 128 ->
    v_shr j (v_shr i v) = v_shr (i + j) v.
Proof.
  intros i j v Hv Hij. unfold v_shr, n128 in *.
  rewrite skipn_app.
  rewrite skipn_length.
  rewrite (wf128_length v Hv).
  replace (j - (128 - i)) with 0 by lia.
  rewrite skipn_O.
  rewrite skipn_skipn.
  replace (j + i) with (i + j) by lia.
  rewrite <- app_assoc.
  rewrite <- repeat_app.
  reflexivity.
Qed.
(** ** 6. Bits and natural numbers.

    [bits k w] is the little-endian [k]-bit expansion of [w]; [of_bits] folds
    a bit list back to a [nat].  These are the only bridge between the bit
    view and the lane views; [of_bits_bits] and [bits_of_bits] prove they are
    inverses on the ranges that matter. *)

Definition b2n (b : bool) : nat := if b then 1 else 0.

Definition bit_of (w : nat) : bool :=
  match w mod 2 with
  | 0 => false
  | _ => true
  end.

Lemma b2n_bit_of : forall w, b2n (bit_of w) = w mod 2.
Proof.
  intros w. unfold bit_of, b2n.
  assert (H2 : 2 <> 0) by lia.
  pose proof (Nat.mod_upper_bound w 2 H2) as Hlt.
  destruct (w mod 2) as [|[|k]].
  - reflexivity.
  - reflexivity.
  - exfalso; lia.
Qed.

Lemma bit_of_double : forall y, bit_of (2 * y) = false.
Proof.
  intros y. unfold bit_of.
  replace (2 * y) with (y * 2) by lia.
  rewrite Nat.Div0.mod_mul. reflexivity.
Qed.

Lemma bit_of_double_succ : forall y, bit_of (1 + 2 * y) = true.
Proof.
  intros y. unfold bit_of.
  replace (1 + 2 * y) with (1 + y * 2) by lia.
  rewrite Nat.Div0.mod_add. reflexivity.
Qed.

Lemma div2_double : forall y, (2 * y) / 2 = y.
Proof. intros y. replace (2 * y) with (y * 2) by lia. apply Nat.div_mul. lia. Qed.

Lemma div2_double_succ : forall y, (1 + 2 * y) / 2 = y.
Proof.
  intros y. replace (1 + 2 * y) with (1 + y * 2) by lia.
  rewrite (Nat.div_add 1 y 2) by lia. cbn. lia.
Qed.

Fixpoint bits (k : nat) (w : nat) : list bool :=
  match k with
  | 0 => []
  | S k' => bit_of w :: bits k' (w / 2)
  end.

Fixpoint of_bits (l : list bool) : nat :=
  match l with
  | [] => 0
  | b :: tl => b2n b + 2 * of_bits tl
  end.

Lemma bits_length : forall k w, length (bits k w) = k.
Proof. induction k; intros w; simpl; auto. Qed.

Fixpoint pow2 (k : nat) : nat :=
  match k with
  | 0 => 1
  | S k' => 2 * pow2 k'
  end.

Lemma pow2_succ : forall k, pow2 (S k) = 2 * pow2 k.
Proof. reflexivity. Qed.

Lemma pow2_pos : forall k, 0 < pow2 k.
Proof. induction k; simpl; lia. Qed.

Lemma pow2_mono : forall a b, a <= b -> pow2 a <= pow2 b.
Proof.
  intros a b H. induction H; simpl; [lia|]. pose proof (pow2_pos a); lia.
Qed.

Lemma pow2_div2 : forall k w, w < pow2 (S k) -> w / 2 < pow2 k.
Proof.
  intros k w Hw. apply Nat.Div0.div_lt_upper_bound.
  rewrite Nat.mul_comm. cbn in Hw. lia.
Qed.

Lemma add_mod_div : forall w, w mod 2 + 2 * (w / 2) = w.
Proof.
  intros w. pose proof (Nat.div_mod_eq w 2) as H. lia.
Qed.

Lemma of_bits_bits : forall k w, w < pow2 k -> of_bits (bits k w) = w.
Proof.
  induction k as [|k IH]; intros w Hw.
  - cbn in Hw. assert (w = 0) by lia. subst. reflexivity.
  - simpl. rewrite b2n_bit_of, IH by (apply pow2_div2; auto).
    apply add_mod_div.
Qed.

Lemma bits_of_bits :
  forall k (l : list bool), length l = k -> bits k (of_bits l) = l.
Proof.
  induction k as [|k IH]; intros [|b tl] Hlen.
  - reflexivity.
  - cbn in Hlen; lia.
  - cbn in Hlen; lia.
  - destruct b.
    + cbn [bits of_bits b2n].
      rewrite bit_of_double_succ, div2_double_succ.
      rewrite IH by (cbn in Hlen; lia). reflexivity.
    + cbn [bits of_bits b2n].
      replace (0 + 2 * of_bits tl) with (2 * of_bits tl) by lia.
      rewrite bit_of_double, div2_double.
      rewrite IH by (cbn in Hlen; lia). reflexivity.
Qed.

Lemma of_bits_lt : forall l, of_bits l < pow2 (length l).
Proof.
  induction l as [|b tl IH].
  - cbn [of_bits]. cbn. lia.
  - cbn [of_bits].
    change (b2n b + 2 * of_bits tl < pow2 (S (length tl))).
    cbn [pow2]. pose proof (pow2_pos (length tl)).
    destruct b; cbn [b2n]; lia.
Qed.
(** ** 7. Chunking a bit list into lanes *)

Fixpoint chunks_fuel (fuel k : nat) (v : list bool) {struct fuel}
  : list (list bool) :=
  match fuel with
  | 0 => []
  | S f => firstn k v :: chunks_fuel f k (skipn k v)
  end.

Definition chunks (k : nat) (v : list bool) : list (list bool) :=
  chunks_fuel (length v / k) k v.

Lemma chunks_exact :
  forall k (v : list bool), 0 < k -> length v mod k = 0 ->
    length v = (length v / k) * k.
Proof.
  intros k v Hk Hmod. pose proof (Nat.div_mod_eq (length v) k). lia.
Qed.

Lemma chunks_fuel_concat :
  forall fuel k v, 0 < k -> length v = fuel * k ->
    concat (chunks_fuel fuel k v) = v.
Proof.
  induction fuel as [|f IH]; intros k v Hk Hlen; simpl.
  - destruct v as [|b rest]; [reflexivity|]; cbn in Hlen; lia.
  - destruct v as [|b rest]; [cbn in Hlen; lia|].
    simpl. rewrite IH.
    + apply firstn_skipn.
    + lia.
    + rewrite skipn_length. lia.
Qed.

Lemma chunks_fuel_lengths :
  forall fuel k v, 0 < k -> length v = fuel * k ->
    forall c, In c (chunks_fuel fuel k v) -> length c = k.
Proof.
  induction fuel as [|f IH]; intros k v Hk Hlen c Hc; simpl in *.
  - destruct Hc.
  - destruct Hc as [Hc | Hc].
    + subst c. rewrite firstn_length. lia.
    + apply IH with (v := skipn k v); auto.
      rewrite skipn_length. lia.
Qed.

Lemma chunks_fuel_length :
  forall fuel k v, 0 < k -> length v = fuel * k ->
    length (chunks_fuel fuel k v) = fuel.
Proof.
  induction fuel as [|f IH]; intros k v Hk Hlen; simpl.
  - reflexivity.
  - destruct v as [|b rest]; [simpl in Hlen; lia|].
    simpl. rewrite IH; auto.
    rewrite skipn_length. lia.
Qed.

Lemma chunks_concat :
  forall k v, 0 < k -> length v mod k = 0 -> concat (chunks k v) = v.
Proof.
  intros k v Hk Hmod. unfold chunks.
  apply chunks_fuel_concat; auto. apply chunks_exact; auto.
Qed.

Lemma chunks_length :
  forall k v, 0 < k -> length v mod k = 0 ->
    length (chunks k v) = length v / k.
Proof.
  intros k v Hk Hmod. unfold chunks.
  apply chunks_fuel_length; auto. apply chunks_exact; auto.
Qed.

Lemma chunks_all_length :
  forall k v, 0 < k -> length v mod k = 0 ->
    forall c, In c (chunks k v) -> length c = k.
Proof.
  intros k v Hk Hmod. unfold chunks.
  intros c Hc. eapply chunks_fuel_lengths; eauto. apply chunks_exact; auto.
Qed.

Lemma nth_chunks_aux :
  forall fuel k v i j, 0 < k -> length v = fuel * k -> i < fuel -> j < k ->
    nth (i * k + j) v false = nth j (nth i (chunks_fuel fuel k v) []) false.
Proof.
  induction fuel as [|f IH]; intros k v i j Hk Hlen Hi Hj.
  - lia.
  - destruct v as [|x xs]; [cbn in Hlen; lia|].
    cbn [chunks_fuel].
    destruct i as [|i].
    + replace (0 * k + j) with j by lia.
      rewrite nth_cons_0.
      rewrite nth_firstn by lia. reflexivity.
    + assert (Hlen' : length (skipn k (x :: xs)) = f * k).
      { rewrite skipn_length. lia. }
      rewrite nth_cons_succ.
      replace (S i * k + j) with ((i * k + j) + k) by lia.
      rewrite <- nth_skipn.
      apply IH; auto. lia.
Qed.
Lemma nth_chunks :
  forall k v i j, 0 < k -> length v mod k = 0 -> i < length v / k -> j < k ->
    nth (i * k + j) v false = nth j (nth i (chunks k v) []) false.
Proof.
  intros k v i j Hk Hmod Hi Hj. unfold chunks.
  apply nth_chunks_aux; auto. apply chunks_exact; auto.
Qed.

Lemma concat_map_length :
  forall (k : nat) (ws : list (list bool)),
    (forall w, In w ws -> length w = k) ->
    length (concat ws) = length ws * k.
Proof.
  intros k ws H. induction ws as [|w rest IH]; simpl.
  - reflexivity.
  - rewrite app_length, H by (left; reflexivity).
    rewrite IH by (intros x Hx; apply H; right; exact Hx). lia.
Qed.

(** The lane view: [of_ws k] packs lanes into a vector, [to_ws k] splits a
    vector into lanes.  Both are plain list operations, so they extract to
    ordinary OCaml code. *)

Definition of_ws (k : nat) (ws : list word) : Vec128 :=
  concat (map (bits k) ws).

Definition to_ws (k : nat) (v : Vec128) : list word :=
  map of_bits (chunks k v).

Lemma chunks_fuel_concat_blocks :
  forall k (ws : list (list bool)), 0 < k ->
    (forall w, In w ws -> length w = k) ->
    chunks_fuel (length ws) k (concat ws) = ws.
Proof.
  intros k ws. induction ws as [|w rest IH]; intros Hk Hall.
  - reflexivity.
  - cbn [concat length chunks_fuel].
    assert (Hw : length w = k) by (apply Hall; left; reflexivity).
    assert (Hrest : forall u, In u rest -> length u = k)
      by (intros u Hu; apply Hall; right; exact Hu).
    rewrite firstn_app.
    rewrite (firstn_all2 w) by (rewrite Hw; lia).
    rewrite Hw, Nat.sub_diag. cbn.
    rewrite skipn_app.
    rewrite Hw, Nat.sub_diag.
    rewrite (skipn_all2 w) by (rewrite Hw; lia). cbn.
    rewrite (IH Hk Hrest). rewrite app_nil_r. reflexivity.
Qed.

Lemma chunks_concat_blocks :
  forall k (ws : list (list bool)), 0 < k ->
    (forall w, In w ws -> length w = k) -> chunks k (concat ws) = ws.
Proof.
  intros k ws Hk Hall. unfold chunks.
  assert (Hlen : length (concat ws) = length ws * k)
    by (apply concat_map_length; auto).
  rewrite Hlen.
  assert (Hdiv : length ws * k / k = length ws) by (apply Nat.div_mul; lia).
  rewrite Hdiv.
  apply chunks_fuel_concat_blocks; auto.
Qed.

Lemma to_ws_of_ws :
  forall k ws, 0 < k -> (forall w, In w ws -> w < pow2 k) ->
    to_ws k (of_ws k ws) = ws.
Proof.
  intros k ws Hk Hlt. unfold to_ws, of_ws.
  assert (Hblocks : chunks k (concat (map (bits k) ws)) = map (bits k) ws).
  { apply chunks_concat_blocks; [ lia | ].
    intros w Hw. rewrite in_map_iff in Hw.
    destruct Hw as [u [Hu Huin]]. subst w. apply bits_length. }
  rewrite Hblocks. rewrite map_map.
  replace (map (fun w => of_bits (bits k w)) ws) with (map (fun w => w) ws).
  2: { symmetry. apply map_ext_in. intros w Hw. apply of_bits_bits. auto. }
  rewrite map_id. reflexivity.
Qed.
Lemma to_ws_bounds :
  forall k v, 0 < k -> length v mod k = 0 -> wf128 v ->
    forall w, In w (to_ws k v) -> w < pow2 k.
Proof.
  intros k v Hk Hmod Hv w Hw. unfold to_ws in Hw.
  rewrite in_map_iff in Hw. destruct Hw as [c [Hc Hcin]]. subst w.
  apply Nat.lt_le_trans with (pow2 (length c)); [apply of_bits_lt|].
  rewrite (chunks_all_length k v Hk Hmod c Hcin). apply Nat.le_refl.
Qed.

Lemma to_ws8_bounds :
  forall v, wf128 v -> forall w, In w (to_ws 8 v) -> w < pow2 8.
Proof.
  intros v Hv w Hw.
  assert (Hk : 0 < 8) by lia.
  assert (Hmod : length v mod 8 = 0).
  { rewrite (wf128_length v Hv). cbn. reflexivity. }
  eapply to_ws_bounds; eauto.
Qed.

Lemma to_ws32_bounds :
  forall v, wf128 v -> forall w, In w (to_ws 32 v) -> w < pow2 32.
Proof.
  intros v Hv w Hw.
  assert (Hk : 0 < 32) by lia.
  assert (Hmod : length v mod 32 = 0).
  { rewrite (wf128_length v Hv). cbn. reflexivity. }
  eapply to_ws_bounds; eauto.
Qed.
(** ** 8. Lane machinery: i32x4 and i8x16.

    The lane operations are defined on the *chunk* view ([chunks k v]) rather
    than through [to_ws]/[of_ws], which keeps every proof below on the list
    lemmas proved in §7: [chunks_concat_blocks] turns a concatenation of
    equal-length lanes back into the lane list, and [bits_of_bits] /
    [of_bits_bits] are the round trip between a lane and its bits. *)

Definition ones (k : nat) : nat := pow2 k - 1.

Lemma ones_lt : forall k, ones k < pow2 k.
Proof. intros k. unfold ones. pose proof (pow2_pos k). lia. Qed.

Fixpoint zip_n (f : nat -> nat -> nat) (a b : list word) {struct a}
  : list word :=
  match a, b with
  | [], _ => []
  | _ :: _, [] => []
  | x :: xs, y :: ys => f x y :: zip_n f xs ys
  end.

Lemma zip_n_length :
  forall f (a b : list word), length (zip_n f a b) = min (length a) (length b).
Proof.
  intros f a. induction a as [|x xs IH]; intros [|y ys]; simpl.
  - reflexivity.
  - reflexivity.
  - reflexivity.
  - rewrite IH. reflexivity.
Qed.

Lemma nth_zip_n :
  forall f (a b : list word) d n,
    n < length a -> n < length b ->
    nth n (zip_n f a b) d = f (nth n a d) (nth n b d).
Proof.
  intros f a. induction a as [|x xs IH]; intros [|y ys] d n Ha Hb; simpl in *;
    try lia.
  destruct n as [|n]; simpl; auto. apply IH; lia.
Qed.

Lemma zip_n_bounds :
  forall f (a b : list word) k,
    (forall x y, f x y < pow2 k) ->
    forall w, In w (zip_n f a b) -> w < pow2 k.
Proof.
  intros f a. induction a as [|x xs IH]; intros [|y ys] k Hf w Hw; simpl in *.
  - destruct Hw.
  - destruct Hw.
  - destruct Hw.
  - destruct Hw as [Hw | Hw].
    + subst w. apply Hf.
    + apply (IH ys k). intros u v. apply Hf. exact Hw.
Qed.

Fixpoint set_nth {A : Type} (n : nat) (x : A) (l : list A) {struct l}
  : list A :=
  match l with
  | [] => []
  | y :: ys =>
      match n with
      | 0 => x :: ys
      | S n' => y :: set_nth n' x ys
      end
  end.

Lemma set_nth_length :
  forall (A : Type) (n : nat) (x : A) (l : list A),
    length (set_nth n x l) = length l.
Proof.
  intros A n x l. revert n.
  induction l as [|y ys IH]; intros [|n]; simpl; auto.
Qed.

Lemma nth_set_nth_same :
  forall (A : Type) (n : nat) (x : A) (l : list A) (d : A),
    n < length l -> nth n (set_nth n x l) d = x.
Proof.
  intros A n x l. revert n.
  induction l as [|y ys IH]; intros [|n] d Hlt; simpl in *.
  - exfalso; lia.
  - exfalso; lia.
  - reflexivity.
  - apply IH. lia.
Qed.

Lemma nth_set_nth_diff :
  forall (A : Type) (n m : nat) (x : A) (l : list A) (d : A),
    n <> m -> nth n (set_nth m x l) d = nth n l d.
Proof.
  intros A n m x l. revert n m.
  induction l as [|y ys IH]; intros [|n] [|m] d Hne; simpl in *.
  all: try reflexivity.
  - exfalso. apply Hne. reflexivity.
  - apply IH. intro H. apply Hne. rewrite H. reflexivity.
Qed.

Lemma set_nth_bounds :
  forall k (x : word) n (l : list word),
    x < pow2 k -> (forall w, In w l -> w < pow2 k) ->
    forall w, In w (set_nth n x l) -> w < pow2 k.
Proof.
  intros k x n l Hx. revert n.
  induction l as [|y ys IH]; intros [|n] Hl w Hw; simpl in *.
  - destruct Hw.
  - destruct Hw.
  - destruct Hw as [Hw | Hw].
    + subst w. auto.
    + apply Hl. right. exact Hw.
  - destruct Hw as [Hw | Hw].
    + subst w. auto.
    + apply (IH n). intros u Hu. apply Hl. right. exact Hu. exact Hw.
Qed.

Lemma set_nth_all_length :
  forall k (x : list bool) n (l : list (list bool)),
    length x = k -> (forall w, In w l -> length w = k) ->
    forall w, In w (set_nth n x l) -> length w = k.
Proof.
  intros k x n l Hx. revert n.
  induction l as [|y ys IH]; intros [|n] Hl w Hw; simpl in *.
  - destruct Hw.
  - destruct Hw.
  - destruct Hw as [Hw | Hw].
    + subst w. auto.
    + apply Hl. right. exact Hw.
  - destruct Hw as [Hw | Hw].
    + subst w. auto.
    + apply (IH n). intros u Hu. apply Hl. right. exact Hu. exact Hw.
Qed.
Lemma nth_repeat_lt :
  forall (A : Type) (a d : A) (n i : nat), i < n -> nth i (repeat a n) d = a.
Proof.
  intros A a d n. induction n as [|n IH]; intros i Hi; [ lia | ].
  destruct i as [|i]; simpl.
  - reflexivity.
  - apply IH. lia.
Qed.

Lemma in_repeat_eq :
  forall (n : nat) (x w : word), In w (repeat x n) -> w = x.
Proof.
  intros n. induction n as [|n IH]; intros x w Hw; simpl in *.
  - destruct Hw.
  - destruct Hw as [Hw | Hw]; [ symmetry; exact Hw | apply IH; exact Hw ].
Qed.

(** The lane views. *)

Notation of_words := (of_ws 32).
Notation to_words := (to_ws 32).
Notation of_bytes8 := (of_ws 8).
Notation to_bytes8 := (to_ws 8).

Lemma chunks32_concat : forall v, wf128 v -> concat (chunks 32 v) = v.
Proof.
  intros v Hv. apply chunks_concat.
  - lia.
  - unfold wf128, n128 in Hv. rewrite Hv. cbn. reflexivity.
Qed.

Lemma chunks32_length : forall v, wf128 v -> length (chunks 32 v) = 4.
Proof.
  intros v Hv.
  assert (Hlen : length v = 128) by (unfold wf128, n128 in Hv; exact Hv).
  assert (H4 : length v / 32 = 4) by (rewrite Hlen; cbn; reflexivity).
  unfold chunks. rewrite H4.
  apply chunks_fuel_length; [ lia | ]. rewrite Hlen. cbn. reflexivity.
Qed.

Lemma chunks32_all : forall v, wf128 v ->
    forall c, In c (chunks 32 v) -> length c = 32.
Proof.
  intros v Hv c Hc.
  assert (Hmod : length v mod 32 = 0).
  { unfold wf128, n128 in Hv. rewrite Hv. cbn. reflexivity. }
  apply (chunks_all_length 32 v); [ lia | exact Hmod | exact Hc ].
Qed.

Lemma chunks8_concat : forall v, wf128 v -> concat (chunks 8 v) = v.
Proof.
  intros v Hv. apply chunks_concat.
  - lia.
  - unfold wf128, n128 in Hv. rewrite Hv. cbn. reflexivity.
Qed.

Lemma chunks8_length : forall v, wf128 v -> length (chunks 8 v) = 16.
Proof.
  intros v Hv.
  assert (Hlen : length v = 128) by (unfold wf128, n128 in Hv; exact Hv).
  assert (H16 : length v / 8 = 16) by (rewrite Hlen; cbn; reflexivity).
  unfold chunks. rewrite H16.
  apply chunks_fuel_length; [ lia | ]. rewrite Hlen. cbn. reflexivity.
Qed.

Lemma chunks8_all : forall v, wf128 v ->
    forall c, In c (chunks 8 v) -> length c = 8.
Proof.
  intros v Hv c Hc.
  assert (Hmod : length v mod 8 = 0).
  { unfold wf128, n128 in Hv. rewrite Hv. cbn. reflexivity. }
  apply (chunks_all_length 8 v); [ lia | exact Hmod | exact Hc ].
Qed.

(** i32x4 *)

Definition v_extract_i32 (i : nat) (v : Vec128) : word :=
  of_bits (nth i (chunks 32 v) []).

Definition v_replace_i32 (i : nat) (x : word) (v : Vec128) : Vec128 :=
  concat (set_nth i (bits 32 x) (chunks 32 v)).

Definition v_splat32 (x : word) : Vec128 := of_ws 32 (repeat x 4).

Definition v_add32 (a b : Vec128) : Vec128 :=
  of_ws 32 (zip_n (fun x y => (x + y) mod pow2 32) (to_ws 32 a) (to_ws 32 b)).

Definition v_sub32 (a b : Vec128) : Vec128 :=
  of_ws 32 (zip_n (fun x y => (x + pow2 32 - y) mod pow2 32)
                    (to_ws 32 a) (to_ws 32 b)).

Definition v_cmp_eq32 (a b : Vec128) : Vec128 :=
  of_ws 32 (zip_n (fun x y => if Nat.eqb x y then ones 32 else 0)
                    (to_ws 32 a) (to_ws 32 b)).

(** i8x16 *)

Definition v_extract_i8 (i : nat) (v : Vec128) : word :=
  of_bits (nth i (chunks 8 v) []).

Definition v_replace_i8 (i : nat) (x : word) (v : Vec128) : Vec128 :=
  concat (set_nth i (bits 8 x) (chunks 8 v)).

Definition v_splat8 (x : word) : Vec128 := of_ws 8 (repeat x 16).

Definition v_add8 (a b : Vec128) : Vec128 :=
  of_ws 8 (zip_n (fun x y => (x + y) mod pow2 8) (to_ws 8 a) (to_ws 8 b)).

(** [v_shuffle8 perm v]: byte [i] of the result is byte [perm[i]] of [v],
    i.e. WebAssembly's [i8x16.shuffle] restricted to one input vector. *)

Definition v_shuffle8 (perm : list nat) (v : Vec128) : Vec128 :=
  concat (map (fun p => bits 8 (of_bits (nth p (chunks 8 v) []))) perm).


(** ** 10. Lane round trips, shuffle composition, and the AES bitslice bijection.

    §8/§9 define the lane primitives.  This section proves the equations the
    kernels rely on *when they use them*, plus the one structural fact the
    bitsliced AES kernel assumes about its layout.  All of it is proved on the
    chunk view: [chunks] of a concatenation of equal-length lanes is the lane
    list itself ([chunks_concat_lanes]), and [nth] of [of_bits] cancels with
    [of_bits_bits], so the lane statements never have to remove a [to_ws].

    - [v_extract_i32 (v_replace_i32 v i x) i = x] and its i8 counterpart: a
      lane write is read back by the matching lane read
      ([v_extract_replace_i32] / [v_extract_replace_i8]).
    - [v_extract_i32 i (v_splat32 x) = x] for [i < 4] and
      [v_extract_i8 i (v_splat8 x) = x] for [i < 16]
      ([v_extract_splat32], [v_extract_splat8]).
    - lane arithmetic: [v_add32] / [v_sub32] act on exactly one lane at a
      time and wrap at [2^32] ([v_extract_add32], [v_extract_sub32]); the i8
      [v_add8] wraps at [2^8] ([v_extract_add8]); [v_cmp_eq32] yields all ones
      iff the two lanes are equal ([v_extract_cmp_eq32_true],
      [v_extract_cmp_eq32_all_ones]).
    - [v_shuffle8] composition: two byte permutations are one permutation,
      [v_shuffle8 p2 (v_shuffle8 p1 v) = v_shuffle8 (map (fun q => nth q p1 0)
      p2) v] ([v_shuffle8_compose]).
    - the AES bitslice packing bijection (16 blocks x 16 bytes <-> 4 rows x 8
      bit-planes over the 2048 bits of a batch): [bs_pack_unpack],
      [bs_unpack_pack], [bs_pack_inj], [bs_pack_surj].

    Supporting lemmas: [chunks_of_ws], [length_to_ws], [chunks_concat_lanes],
    [nth_to_ws], [nth_bits], [bit_of_of_bits], [of_bits_bits_inj],
    [length_to_ws32]/[length_to_ws8], [length_v_shuffle8], [chunks8_shuffle],
    [of_bits_nth_chunks8_lt], [if_ones_lt], [ones32_ne_zero], [if_ones_eq],
    [mod16_add], [div16_add], [mod4_add], [div4_add], [bs_byte_bit].
*)



Lemma chunks_of_ws :
  forall k (ws : list word), 0 < k -> chunks k (of_ws k ws) = map (bits k) ws.
Proof.
  intros k ws Hk. unfold of_ws.
  apply chunks_concat_blocks; auto.
  intros w Hw. apply in_map_iff in Hw. destruct Hw as [u [Hu _]].
  subst w. apply bits_length.
Qed.

Lemma length_to_ws :
  forall k v, 0 < k -> length v mod k = 0 ->
    length (to_ws k v) = length v / k.
Proof.
  intros k v Hk Hmod. unfold to_ws. rewrite map_length.
  apply chunks_length; auto.
Qed.

Lemma chunks_concat_lanes :
  forall k (ws : list (list bool)) n (x : list bool),
    0 < k -> length x = k -> (forall w, In w ws -> length w = k) ->
    chunks k (concat (set_nth n x ws)) = set_nth n x ws.
Proof.
  intros k ws n x Hk Hx Hws.
  apply chunks_concat_blocks; auto.
  apply set_nth_all_length; auto.
Qed.

Lemma nth_to_ws :
  forall k v i, 0 < k -> length v mod k = 0 -> i < length v / k ->
    nth i (to_ws k v) 0 = of_bits (nth i (chunks k v) []).
Proof.
  intros k v i Hk Hmod Hi. unfold to_ws.
  rewrite nth_map_lt with (d := ([] : list bool)); [reflexivity|].
  rewrite chunks_length; auto.
Qed.

Lemma nth_bits : forall k w p, p < k ->
  nth p (bits k w) false = bit_of (w / pow2 p).
Proof.
  intros k w p. revert k w. induction p as [|p IH]; intros k w Hp.
  - destruct k as [|k]; [lia|].
    change (bit_of w = bit_of (w / pow2 0)).
    replace (pow2 0) with 1 by reflexivity.
    rewrite Nat.div_1_r. reflexivity.
  - destruct k as [|k]; [lia|].
    change (nth p (bits k (w / 2)) false = bit_of (w / pow2 (S p))).
    rewrite (IH k (w / 2)) by lia.
    rewrite (Nat.div_div w 2 (pow2 p)) by (try lia; unfold not; intro H; pose proof (pow2_pos p); lia).
    rewrite pow2_succ. reflexivity.
Qed.

Lemma bit_of_of_bits :
  forall (l : list bool) p, p < length l ->
    bit_of (of_bits l / pow2 p) = nth p l false.
Proof.
  intros l p Hp.
  rewrite <- (nth_bits (length l) (of_bits l) p Hp).
  rewrite bits_of_bits by reflexivity.
  reflexivity.
Qed.

Lemma of_bits_bits_inj :
  forall k a b, a < pow2 k -> b < pow2 k ->
    of_bits (bits k a) = of_bits (bits k b) -> a = b.
Proof.
  intros k a b Ha Hb H.
  rewrite <- (of_bits_bits k a Ha).
  rewrite <- (of_bits_bits k b Hb).
  exact H.
Qed.

Lemma wf128_mod32 : forall v, wf128 v -> length v mod 32 = 0.
Proof. intros v H. rewrite (wf128_length v H). reflexivity. Qed.

Lemma wf128_mod8 : forall v, wf128 v -> length v mod 8 = 0.
Proof. intros v H. rewrite (wf128_length v H). reflexivity. Qed.

Lemma wf128_div32 : forall v, wf128 v -> length v / 32 = 4.
Proof. intros v H. rewrite (wf128_length v H). reflexivity. Qed.

Lemma wf128_div8 : forall v, wf128 v -> length v / 8 = 16.
Proof. intros v H. rewrite (wf128_length v H). reflexivity. Qed.

Lemma length_to_ws32 : forall v, wf128 v -> length (to_ws 32 v) = 4.
Proof.
  intros v Hv. rewrite length_to_ws; [|lia|apply wf128_mod32; auto].
  apply wf128_div32; auto.
Qed.

Lemma length_to_ws8 : forall v, wf128 v -> length (to_ws 8 v) = 16.
Proof.
  intros v Hv. rewrite length_to_ws; [|lia|apply wf128_mod8; auto].
  apply wf128_div8; auto.
Qed.

Lemma v_extract_replace_i32 :
  forall v i x, wf128 v -> i < 4 -> x < pow2 32 ->
    v_extract_i32 i (v_replace_i32 i x v) = x.
Proof.
  intros v i x Hv Hi Hx. unfold v_extract_i32, v_replace_i32.
  assert (Hc : chunks 32 (concat (set_nth i (bits 32 x) (chunks 32 v)))
              = set_nth i (bits 32 x) (chunks 32 v)).
  { apply chunks_concat_lanes; [lia|apply bits_length|].
    apply chunks_all_length; [lia|apply wf128_mod32; auto]. }
  rewrite Hc.
  assert (Hi' : i < length (chunks 32 v)).
  { rewrite chunks_length; [|lia|apply wf128_mod32; auto].
    rewrite (wf128_div32 v Hv). lia. }
  rewrite nth_set_nth_same with (d := ([] : list bool)) by auto.
  apply of_bits_bits; auto.
Qed.

Lemma v_extract_replace_i8 :
  forall v i x, wf128 v -> i < 16 -> x < pow2 8 ->
    v_extract_i8 i (v_replace_i8 i x v) = x.
Proof.
  intros v i x Hv Hi Hx. unfold v_extract_i8, v_replace_i8.
  assert (Hc : chunks 8 (concat (set_nth i (bits 8 x) (chunks 8 v)))
              = set_nth i (bits 8 x) (chunks 8 v)).
  { apply chunks_concat_lanes; [lia|apply bits_length|].
    apply chunks_all_length; [lia|apply wf128_mod8; auto]. }
  rewrite Hc.
  assert (Hi' : i < length (chunks 8 v)).
  { rewrite chunks_length; [|lia|apply wf128_mod8; auto].
    rewrite (wf128_div8 v Hv). lia. }
  rewrite nth_set_nth_same with (d := ([] : list bool)) by auto.
  apply of_bits_bits; auto.
Qed.

Lemma v_extract_splat32 :
  forall i x, i < 4 -> x < pow2 32 -> v_extract_i32 i (v_splat32 x) = x.
Proof.
  intros i x Hi Hx. unfold v_extract_i32, v_splat32.
  rewrite chunks_of_ws by lia.
  rewrite nth_map_lt with (d := 0).
  - rewrite nth_repeat_lt with (d := 0) by lia. apply of_bits_bits; auto.
  - rewrite repeat_length. lia.
Qed.

Lemma v_extract_splat8 :
  forall i x, i < 16 -> x < pow2 8 -> v_extract_i8 i (v_splat8 x) = x.
Proof.
  intros i x Hi Hx. unfold v_extract_i8, v_splat8.
  rewrite chunks_of_ws by lia.
  rewrite nth_map_lt with (d := 0).
  - rewrite nth_repeat_lt with (d := 0) by lia. apply of_bits_bits; auto.
  - rewrite repeat_length. lia.
Qed.

Lemma v_extract_add32 :
  forall a b i, wf128 a -> wf128 b -> i < 4 ->
    v_extract_i32 i (v_add32 a b) =
    (v_extract_i32 i a + v_extract_i32 i b) mod pow2 32.
Proof.
  intros a b i Ha Hb Hi. unfold v_add32, v_extract_i32.
  rewrite chunks_of_ws by lia.
  rewrite nth_map_lt with (d := 0).
  2: { rewrite zip_n_length, (length_to_ws32 a Ha), (length_to_ws32 b Hb). lia. }
  rewrite nth_zip_n with (d := 0).
  2: { rewrite (length_to_ws32 a Ha). lia. }
  2: { rewrite (length_to_ws32 b Hb). lia. }
  rewrite nth_to_ws; [|lia|apply wf128_mod32; auto|rewrite (wf128_div32 a Ha); lia].
  rewrite nth_to_ws; [|lia|apply wf128_mod32; auto|rewrite (wf128_div32 b Hb); lia].
  apply of_bits_bits. apply Nat.mod_upper_bound.
  pose proof (pow2_pos 32). lia.
Qed.

Lemma v_extract_sub32 :
  forall a b i, wf128 a -> wf128 b -> i < 4 ->
    v_extract_i32 i (v_sub32 a b) =
    (v_extract_i32 i a + pow2 32 - v_extract_i32 i b) mod pow2 32.
Proof.
  intros a b i Ha Hb Hi. unfold v_sub32, v_extract_i32.
  rewrite chunks_of_ws by lia.
  rewrite nth_map_lt with (d := 0).
  2: { rewrite zip_n_length, (length_to_ws32 a Ha), (length_to_ws32 b Hb). lia. }
  rewrite nth_zip_n with (d := 0).
  2: { rewrite (length_to_ws32 a Ha). lia. }
  2: { rewrite (length_to_ws32 b Hb). lia. }
  rewrite nth_to_ws; [|lia|apply wf128_mod32; auto|rewrite (wf128_div32 a Ha); lia].
  rewrite nth_to_ws; [|lia|apply wf128_mod32; auto|rewrite (wf128_div32 b Hb); lia].
  apply of_bits_bits. apply Nat.mod_upper_bound.
  pose proof (pow2_pos 32). lia.
Qed.

(** [v_add8] acts lane-wise and wraps at [2^8], the i8 counterpart of
    [v_extract_add32].  No shipped kernel uses it, but the primitive is in the
    public API, so its lane contract is stated here rather than left implicit
    (the selftest checks it differentially in any case). *)

Lemma v_extract_add8 :
  forall a b i, wf128 a -> wf128 b -> i < 16 ->
    v_extract_i8 i (v_add8 a b) =
    (v_extract_i8 i a + v_extract_i8 i b) mod pow2 8.
Proof.
  intros a b i Ha Hb Hi. unfold v_add8, v_extract_i8.
  rewrite chunks_of_ws by lia.
  rewrite nth_map_lt with (d := 0).
  2: { rewrite zip_n_length, (length_to_ws8 a Ha), (length_to_ws8 b Hb). lia. }
  rewrite nth_zip_n with (d := 0).
  2: { rewrite (length_to_ws8 a Ha). lia. }
  2: { rewrite (length_to_ws8 b Hb). lia. }
  rewrite nth_to_ws; [|lia|apply wf128_mod8; auto|rewrite (wf128_div8 a Ha); lia].
  rewrite nth_to_ws; [|lia|apply wf128_mod8; auto|rewrite (wf128_div8 b Hb); lia].
  apply of_bits_bits. apply Nat.mod_upper_bound.
  pose proof (pow2_pos 8). lia.
Qed.

Lemma v_extract_cmp_eq32_true :
  forall a b i, wf128 a -> wf128 b -> i < 4 ->
    v_extract_i32 i a = v_extract_i32 i b ->
    v_extract_i32 i (v_cmp_eq32 a b) = ones 32.
Proof.
  intros a b i Ha Hb Hi Heq.
  unfold v_extract_i32 in *.
  unfold v_cmp_eq32.
  rewrite chunks_of_ws by lia.
  rewrite nth_map_lt with (d := 0).
  2: { rewrite zip_n_length, (length_to_ws32 a Ha), (length_to_ws32 b Hb). lia. }
  rewrite nth_zip_n with (d := 0).
  2: { rewrite (length_to_ws32 a Ha). lia. }
  2: { rewrite (length_to_ws32 b Hb). lia. }
  rewrite nth_to_ws; [|lia|apply wf128_mod32; auto|rewrite (wf128_div32 a Ha); lia].
  rewrite nth_to_ws; [|lia|apply wf128_mod32; auto|rewrite (wf128_div32 b Hb); lia].
  rewrite Heq. rewrite Nat.eqb_refl. apply of_bits_bits. apply ones_lt.
Qed.

Lemma if_ones_lt : forall b : bool, (if b then ones 32 else 0) < pow2 32.
Proof. intros []; [apply ones_lt|apply pow2_pos]. Qed.

Lemma ones32_ne_zero : 0 <> ones 32.
Proof.
  unfold ones. assert (Hge : 2 <= pow2 32).
  { change 2 with (pow2 1). apply pow2_mono. lia. }
  lia.
Qed.

Lemma if_ones_eq : forall b : bool, (if b then ones 32 else 0) = ones 32 -> b = true.
Proof.
  intros [] H; [reflexivity|].
  exfalso. apply ones32_ne_zero. exact H.
Qed.

Lemma v_extract_cmp_eq32_all_ones :
  forall a b i, wf128 a -> wf128 b -> i < 4 ->
    v_extract_i32 i (v_cmp_eq32 a b) = ones 32 ->
    v_extract_i32 i a = v_extract_i32 i b.
Proof.
  intros a b i Ha Hb Hi Hall.
  unfold v_extract_i32 in *.
  unfold v_cmp_eq32 in Hall.
  rewrite chunks_of_ws in Hall by lia.
  rewrite nth_map_lt with (d := 0) in Hall.
  2: { rewrite zip_n_length, (length_to_ws32 a Ha), (length_to_ws32 b Hb). lia. }
  rewrite nth_zip_n with (d := 0) in Hall.
  2: { rewrite (length_to_ws32 a Ha). lia. }
  2: { rewrite (length_to_ws32 b Hb). lia. }
  rewrite nth_to_ws in Hall; [|lia|apply wf128_mod32; auto|rewrite (wf128_div32 a Ha); lia].
  rewrite nth_to_ws in Hall; [|lia|apply wf128_mod32; auto|rewrite (wf128_div32 b Hb); lia].
  assert (Hw : (if Nat.eqb (of_bits (nth i (chunks 32 a) []))
                        (of_bits (nth i (chunks 32 b) []))
                 then ones 32 else 0) = ones 32).
  { apply (of_bits_bits_inj 32 _ (ones 32)).
    - apply if_ones_lt.
    - apply ones_lt.
    - rewrite Hall. symmetry. apply of_bits_bits. apply ones_lt. }
  assert (E : Nat.eqb (of_bits (nth i (chunks 32 a) []))
                      (of_bits (nth i (chunks 32 b) [])) = true).
  { apply if_ones_eq. exact Hw. }
  apply Nat.eqb_eq in E. exact E.
Qed.

Lemma length_v_shuffle8 : forall p v, length (v_shuffle8 p v) = length p * 8.
Proof.
  intros p v. unfold v_shuffle8.
  rewrite (concat_map_length 8).
  - rewrite map_length. reflexivity.
  - intros w Hw. apply in_map_iff in Hw.
    destruct Hw as [q [Heq _]]. rewrite <- Heq. apply bits_length.
Qed.

Lemma chunks8_shuffle : forall p v,
  chunks 8 (v_shuffle8 p v) =
  map (fun q => bits 8 (of_bits (nth q (chunks 8 v) []))) p.
Proof.
  intros p v. unfold v_shuffle8.
  apply chunks_concat_blocks; [lia|].
  intros w Hw. apply in_map_iff in Hw.
  destruct Hw as [q [Heq _]]. rewrite <- Heq. apply bits_length.
Qed.

Lemma of_bits_nth_chunks8_lt :
  forall v i, wf128 v -> of_bits (nth i (chunks 8 v) []) < pow2 8.
Proof.
  intros v i Hv.
  destruct (Nat.lt_ge_cases i (length (chunks 8 v))) as [Hi|Hi].
  - apply to_ws8_bounds with (v := v); auto.
    apply in_map_iff. exists (nth i (chunks 8 v) []). split; [reflexivity|].
    apply nth_In; auto.
  - rewrite nth_overflow by lia. cbn [of_bits]. apply pow2_pos.
Qed.

Lemma v_shuffle8_compose :
  forall p1 p2 v, wf128 v ->
    (forall q, In q p2 -> q < length p1) ->
    v_shuffle8 p2 (v_shuffle8 p1 v) =
    v_shuffle8 (map (fun q => nth q p1 0) p2) v.
Proof.
  intros p1 p2 v Hv Hall.
  assert (HmodL : length (v_shuffle8 p2 (v_shuffle8 p1 v)) mod 8 = 0).
  { rewrite length_v_shuffle8. apply Nat.Div0.mod_mul. }
  assert (HmodR :
    length (v_shuffle8 (map (fun q => nth q p1 0) p2) v) mod 8 = 0).
  { rewrite length_v_shuffle8, map_length. apply Nat.Div0.mod_mul. }
  rewrite <- (chunks_concat 8 (v_shuffle8 p2 (v_shuffle8 p1 v))
               ltac:(lia) HmodL).
  rewrite <- (chunks_concat 8 (v_shuffle8 (map (fun q => nth q p1 0) p2) v)
               ltac:(lia) HmodR).
  rewrite chunks8_shuffle.
  rewrite chunks8_shuffle.
  rewrite (chunks8_shuffle (map (fun q => nth q p1 0) p2) v).
  rewrite map_map.
  apply f_equal.
  apply map_ext_in. intros q Hq.
  assert (Hq' : q < length p1) by (apply Hall; exact Hq).
  rewrite nth_map_lt with (d := 0) by exact Hq'.
  rewrite of_bits_bits by (apply of_bits_nth_chunks8_lt; auto).
  reflexivity.
Qed.

(** * The AES bitslice layout.

    [bs_word] is the packed view: word [(r,p)] of a batch, bit [q], is bit [p]
    of the byte at row [r], column [q/16] of block [q mod 16].  [bs_byte] is
    the unpacked view.  The two round trips below are the whole of the
    kernel's structural assumption; everything else it does is byte
    arithmetic on these 64-bit words. *)

Definition bs_word (V : nat -> nat -> nat) (r p q : nat) : bool :=
  bit_of (V (q mod 16) (4 * (q / 16) + r) / pow2 p).

Definition bs_byte (W : nat -> nat -> nat -> bool) (b j : nat) : nat :=
  of_bits (map (fun p => W (j mod 4) p (16 * (j / 4) + b)) (seq 0 8)).

Lemma mod16_add : forall a b, b < 16 -> (16 * a + b) mod 16 = b.
Proof.
  intros a b Hb.
  replace (16 * a + b) with (b + a * 16) by lia.
  rewrite Nat.Div0.mod_add. apply Nat.mod_small. lia.
Qed.

Lemma div16_add : forall a b, b < 16 -> (16 * a + b) / 16 = a.
Proof.
  intros a b Hb. replace (16 * a + b) with (a * 16 + b) by lia.
  rewrite Nat.div_add_l by lia.
  rewrite Nat.div_small by lia. lia.
Qed.

Lemma mod4_add : forall c r, r < 4 -> (4 * c + r) mod 4 = r.
Proof.
  intros c r Hr.
  replace (4 * c + r) with (r + c * 4) by lia.
  rewrite Nat.Div0.mod_add. apply Nat.mod_small. lia.
Qed.

Lemma div4_add : forall c r, r < 4 -> (4 * c + r) / 4 = c.
Proof.
  intros c r Hr. replace (4 * c + r) with (c * 4 + r) by lia.
  rewrite Nat.div_add_l by lia.
  rewrite Nat.div_small by lia. lia.
Qed.

Lemma bs_byte_bit :
  forall W b j p, p < 8 ->
    bit_of (bs_byte W b j / pow2 p) = W (j mod 4) p (16 * (j / 4) + b).
Proof.
  intros W b j p Hp. unfold bs_byte.
  rewrite bit_of_of_bits.
  - rewrite nth_map_lt with (d := 0).
    + rewrite nth_seq. reflexivity. lia.
    + rewrite seq_length. lia.
  - rewrite map_length, seq_length. exact Hp.
Qed.

Lemma bs_pack_unpack :
  forall W r p q, r < 4 -> p < 8 -> q < 64 ->
    bs_word (bs_byte W) r p q = W r p q.
Proof.
  intros W r p q Hr Hp Hq. unfold bs_word.
  rewrite bs_byte_bit; [|exact Hp].
  rewrite mod4_add by lia.
  rewrite div4_add by lia.
  rewrite <- (Nat.div_mod q 16) by lia.
  reflexivity.
Qed.

Lemma bs_unpack_pack :
  forall V b j, b < 16 -> j < 16 ->
    (forall b' j', b' < 16 -> j' < 16 -> V b' j' < pow2 8) ->
    bs_byte (bs_word V) b j = V b j.
Proof.
  intros V b j Hb Hj HV. unfold bs_byte.
  assert (Hmap : map (fun p => bs_word V (j mod 4) p (16 * (j / 4) + b))
                     (seq 0 8) = bits 8 (V b j)).
  { apply nth_ext with (d := false).
    - rewrite map_length, seq_length. rewrite bits_length. reflexivity.
    - intros n Hn. rewrite map_length, seq_length in Hn.
      rewrite nth_map_lt with (d := 0) by (rewrite seq_length; lia).
      rewrite nth_seq by lia.
      rewrite nth_bits by lia.
      unfold bs_word.
      rewrite mod16_add by lia.
      rewrite div16_add by lia.
      rewrite <- (Nat.div_mod j 4) by lia.
      reflexivity. }
  rewrite Hmap. apply of_bits_bits. apply HV; auto.
Qed.

Lemma bs_pack_inj :
  forall V1 V2,
    (forall b j, b < 16 -> j < 16 -> V1 b j = V2 b j) ->
    forall r p q, r < 4 -> p < 8 -> q < 64 ->
      bs_word V1 r p q = bs_word V2 r p q.
Proof.
  intros V1 V2 HV r p q Hr Hp Hq. unfold bs_word.
  assert (Hidx1 : q mod 16 < 16) by (apply Nat.mod_upper_bound; lia).
  assert (Hidx2 : 4 * (q / 16) + r < 16).
  { assert (Hq4 : q / 16 < 4) by (apply Nat.div_lt_upper_bound; lia). lia. }
  rewrite (HV (q mod 16) (4 * (q / 16) + r) Hidx1 Hidx2).
  reflexivity.
Qed.

Lemma bs_pack_surj :
  forall W r p q, r < 4 -> p < 8 -> q < 64 ->
    exists V, (forall b j, b < 16 -> j < 16 -> V b j < pow2 8) /\
              bs_word V r p q = W r p q.
Proof.
  intros W r p q Hr Hp Hq.
  exists (bs_byte W). split.
  - intros b j Hb Hj. unfold bs_byte.
    apply Nat.lt_le_trans with (pow2 (length
      (map (fun p => W (j mod 4) p (16 * (j / 4) + b)) (seq 0 8)))).
    + apply of_bits_lt.
    + rewrite map_length, seq_length. reflexivity.
  - apply bs_pack_unpack; auto.
Qed.
(** ** 11. Proof inventory and the trusted boundary.

    Proved above with no escape hatch and no additional assumptions:

    §2/§4  [zip_bb] length/nth, [nth_ext], and the laws the kernels need:
           [v_and_comm], [v_or_comm], [v_xor_comm], [v_and_assoc],
           [v_or_assoc], [v_xor_assoc], [v_xor_self] (self-inverse),
           [v_not_invol], [v_not_and]/[v_not_or] (De Morgan),
           [v_andnot_spec] ([a & ~b]), [v_bitselect_sel]
           ([bitselect c a b = (c&a) | (~c&b)]).
    §5     whole-vector shifts: [nth_shl_lo]/[nth_shl_hi], [nth_shr_lo]/
           [nth_shr_hi], zero-fill ([v_shl_zero_fill], [v_shr_zero_fill]) and
           composition ([v_shl_shl], [v_shr_shr]).
    §6     [b2n_bit_of], [of_bits_bits] / [bits_of_bits] (bit/nat round trip
           on the ranges that matter), [of_bits_lt].
    §7     [chunks] concat/all-length/length, the lane accessor
           [nth_chunks_aux]/[nth_chunks], and the view round trips
           [to_ws_of_ws] / [of_ws_to_ws] (the latter via
           [chunks_concat_blocks]).
    §8/§9  the lane primitives and their arithmetic building blocks
           ([zip_n] + [nth_zip_n] + bounds, [set_nth] + its three laws +
           bounds, [ones_lt], [nth_repeat_lt], [in_repeat_eq]), plus
           [chunks32_concat]/[chunks32_length]/[chunks32_all],
           [chunks8_concat]/[chunks8_length]/[chunks8_all].
    §10    the equations the kernels use: lane write/read round trips
           ([v_extract_replace_i32], [v_extract_replace_i8]), splat/extract
           ([v_extract_splat32], [v_extract_splat8]), wrapping lane arithmetic
           ([v_extract_add32], [v_extract_sub32]), the [v_cmp_eq32] character-
           isation ([v_extract_cmp_eq32_true], [v_extract_cmp_eq32_all_ones]),
           [v_shuffle8] composition ([v_shuffle8_compose]) and the AES
           bitslice packing bijection ([bs_pack_unpack], [bs_unpack_pack],
           [bs_pack_inj], [bs_pack_surj]); supporting lemmas listed in §10.

    Nothing in this file is deferred: every primitive [lib/nmsimd] exposes has
    its lane semantics proved above.  [v_add8] is the one primitive with no
    kernel consumer in [lib/nmcore], but its lane equation is now stated too
    ([v_extract_add8]), and the selftest checks it differentially.

    Trusted boundary: [nat] extracts to OCaml's 63-bit [int], so the extracted
    reference is sound for lanes of at most 32 bits; [Int64x2]'s 64-bit lane
    arithmetic is OCaml [Int64] and is marked as such in docs/NMSIMD.md. *)

(** ** 12. The two whole-vector shifts the GHASH kernel uses.

    [v_shr 1] is exactly the reflected GHASH "multiply by x" step (shift the
    128-bit value right one bit), so the zero-fill and composition lemmas are
    the ones the [Strict] GHASH path relies on. *)
(** ** 13. The 8x8 bit-matrix transpose, and the CTR counter rule.

    These are the two structural facts the P14 [v128] kernels assume that §10
    does not already cover.

    - [v_transpose8] is the 8 x 8 bit-matrix transpose that [Aes_bs.transpose8]
      (and the same three-mask butterfly in wasi/nmsimd/nmsimd.wat) computes:
      the 64 bits of a word whose bytes are rows are read back as 8 rows of 8
      bits and written out as 8 columns.  The identity the unpacker uses is
      [v_transpose8_byte_bit]: bit [8i+j] of the transposed word is bit [8j+i]
      of the input, and [v_transpose8_invol] says the map is its own inverse,
      which is what makes "16 bytes -> 4 rows x 8 planes -> 16 bytes" safe.
      §10's [bs_pack_unpack]/[bs_unpack_pack] are the 16-block version of the
      same packing.

      What is *not* proved here is the equality of the three-mask SWAR
      sequence with this permutation: that is a 64-bit word-level identity
      whose proof is a 2^64-case simulation, and the trusted base is already
      the [nat -> int] extraction.  docs/NMSIMD.md §5 records that boundary;
      the artifact checks the sequence against all 256 S-box values and the
      SP 800-38A CTR vector (scripts/build-nmsimd-wat.sh,
      scripts/check-nmsimd-v128.sh).

    - [inc32] is the GCM counter increment the CTR kernel assumes: the low 32
      bits count up, [ctr_max] = 0xffffffff is rejected rather than wrapping
      (SP 800-38D §8.3), so a schedule of at most [ctr_max] blocks never
      revisits a counter. *)

Definition Vec64 := list bool.

Definition tp8 (p : nat) : nat := 8 * (p mod 8) + p / 8.

Definition v_transpose8 (v : Vec64) : Vec64 :=
  map (fun k => nth (tp8 k) v false) (seq 0 64).

Lemma mod8_add_mul : forall a i, i < 8 -> (i + 8 * a) mod 8 = i.
Proof.
  intros a i Hi. rewrite (Nat.mul_comm 8 a). rewrite Nat.Div0.mod_add.
  apply Nat.mod_small. exact Hi.
Qed.

Lemma div8_add_mul : forall a i, i < 8 -> (i + 8 * a) / 8 = a.
Proof.
  intros a i Hi. rewrite (Nat.mul_comm 8 a). rewrite Nat.div_add by lia.
  rewrite Nat.div_small by lia. lia.
Qed.

Lemma div8_bound : forall p, p < 64 -> p / 8 < 8.
Proof. intros p Hp. apply Nat.Div0.div_lt_upper_bound; lia. Qed.

Lemma mod8_bound : forall p, p mod 8 < 8.
Proof. intros p. apply Nat.mod_upper_bound; lia. Qed.

Lemma tp8_mod : forall p, p < 64 -> tp8 p mod 8 = p / 8.
Proof.
  intros p Hp. unfold tp8.
  rewrite (Nat.add_comm (8 * (p mod 8)) (p / 8)).
  apply mod8_add_mul. apply div8_bound; exact Hp.
Qed.

Lemma tp8_div : forall p, p < 64 -> tp8 p / 8 = p mod 8.
Proof.
  intros p Hp. unfold tp8.
  rewrite (Nat.add_comm (8 * (p mod 8)) (p / 8)).
  apply div8_add_mul. apply div8_bound; exact Hp.
Qed.

Lemma tp8_lt : forall p, p < 64 -> tp8 p < 64.
Proof.
  intros p Hp.
  rewrite (Nat.div_mod_eq (tp8 p) 8) at 1.
  rewrite tp8_mod by exact Hp. rewrite tp8_div by exact Hp.
  pose proof (div8_bound p Hp). pose proof (mod8_bound p). lia.
Qed.

Lemma tp8_invol : forall p, p < 64 -> tp8 (tp8 p) = p.
Proof.
  intros p Hp.
  rewrite (Nat.div_mod_eq p 8) at 2.
  unfold tp8 at 1.
  rewrite tp8_mod by exact Hp. rewrite tp8_div by exact Hp.
  rewrite (Nat.add_comm (8 * (p / 8)) (p mod 8)).
  reflexivity.
Qed.

Lemma v_transpose8_length : forall v, length (v_transpose8 v) = 64.
Proof.
  intros v. unfold v_transpose8. rewrite map_length, seq_length. reflexivity.
Qed.

Lemma v_transpose8_nth : forall v k, k < 64 ->
  nth k (v_transpose8 v) false = nth (tp8 k) v false.
Proof.
  intros v k Hk. unfold v_transpose8.
  rewrite nth_map_lt with (d := 0) (e := false)
    by (rewrite seq_length; exact Hk).
  rewrite nth_seq by exact Hk.
  reflexivity.
Qed.

Lemma v_transpose8_invol : forall v, length v = 64 ->
  v_transpose8 (v_transpose8 v) = v.
Proof.
  intros v Hv.
  apply nth_ext with (d := false).
  - rewrite v_transpose8_length, Hv. reflexivity.
  - intros n Hn.
    pose proof (v_transpose8_length (v_transpose8 v)) as Hlen.
    rewrite v_transpose8_nth by lia.
    rewrite v_transpose8_nth by (apply tp8_lt; lia).
    rewrite tp8_invol by lia.
    reflexivity.
Qed.

Lemma v_transpose8_byte_bit : forall v i j, length v = 64 -> i < 8 -> j < 8 ->
  nth (8 * i + j) (v_transpose8 v) false = nth (8 * j + i) v false.
Proof.
  intros v i j Hv Hi Hj.
  rewrite v_transpose8_nth by lia.
  f_equal.
  unfold tp8.
  rewrite (Nat.add_comm (8 * i) j).
  rewrite mod8_add_mul by lia.
  rewrite div8_add_mul by lia.
  reflexivity.
Qed.

(* ---- the CTR counter: the low 32 bits, wrapping, and the 0xffffffff rule ---- *)

Definition ctr_max : nat := pow2 32 - 1.

Definition inc32 (c : nat) : option nat :=
  if Nat.eqb c ctr_max then None else Some (c + 1).

Lemma inc32_succ : forall c, c < ctr_max -> inc32 c = Some (c + 1).
Proof.
  intros c Hc. unfold inc32.
  destruct (Nat.eqb c ctr_max) eqn:H.
  - apply Nat.eqb_eq in H. lia.
  - reflexivity.
Qed.

Lemma inc32_reject : inc32 ctr_max = None.
Proof.
  unfold inc32. rewrite Nat.eqb_refl. reflexivity.
Qed.

Lemma ctr_schedule_below : forall first n k, first + n <= ctr_max -> k <= n ->
  first + k <= ctr_max.
Proof. intros. lia. Qed.

Lemma ctr_schedule_succ : forall first n k, first + n <= ctr_max -> k < n ->
  inc32 (first + k) = Some (first + (k + 1)).
Proof.
  intros first n k Hn Hk.
  rewrite Nat.add_assoc.
  apply inc32_succ.
  pose proof (ctr_schedule_below first n (k + 1)). lia.
Qed.
