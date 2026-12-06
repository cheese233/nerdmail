(** * NmAes — ShiftRows, MixColumns, and the 14-round AES-256 batch correctness.

    Part of P20 (docs/KERNELGEN.md).  Proves that [NmGen.aes_batch_prog]
    (composed of [add_rk_prog], [sbox_prog], [shiftrows_prog], and
    [mixcolumns_prog] across 14 rounds) computes eight parallel encryptions of
    an independent FIPS 197 AES-256 block cipher specification.

    Proof-only theory: built by the Coq gate, not extracted. *)

From Coq Require Import List Bool PeanoNat Lia.
Require Import Coq.btauto.Btauto.
Import ListNotations.
Require Import NmGen.
Require Import NmSbox.
Require Import NmS2b.

(** ** 1. Bitsliced block view *)

(** Byte [p] of parallel block [j] extracted from bit-planes [r0..r7]. *)
Definition bs_byte (st : state) (j p : nat) : nat :=
  of_bits (map (fun b => nth (8 * p + j) (get_reg b st) false) (seq 0 8)).

Definition bs_block (st : state) (j : nat) : list nat :=
  map (bs_byte st j) (seq 0 16).

Lemma bs_byte_lt256 : forall st j p, bs_byte st j p < 256.
Proof.
  intros st j p. unfold bs_byte.
  pose proof (of_bits_lt (map (fun b => nth (8 * p + j) (get_reg b st) false) (seq 0 8))) as H.
  rewrite map_length, seq_length in H. exact H.
Qed.

Lemma nth_bits_bs_byte : forall st j p b,
  b < 8 ->
  nth b (bits 8 (bs_byte st j p)) false = nth (8 * p + j) (get_reg b st) false.
Proof.
  intros st j p b Hb. unfold bs_byte.
  rewrite bits_of_bits by (rewrite map_length, seq_length; reflexivity).
  rewrite nth_map_lt with (d := 0) by (rewrite seq_length; exact Hb).
  rewrite nth_seq by exact Hb. reflexivity.
Qed.

(** ** 2. Independent FIPS 197 AES-256 specification *)

Definition fips_sr_idx (i : nat) : nat :=
  let c := i / 4 in
  let r := i mod 4 in
  4 * ((c + r) mod 4) + r.

Definition aes_subbytes (blk : list nat) : list nat :=
  map sbox_alg blk.

Definition aes_shiftrows (blk : list nat) : list nat :=
  map (fun i => nth (fips_sr_idx i) blk 0) (seq 0 16).

Definition mc_byte (s0 s1 s2 s3 : nat) : nat :=
  Nat.lxor (Nat.lxor (gf_mul 2 s0) (gf_mul 3 s1)) (Nat.lxor s2 s3).

Definition aes_mixcolumns (blk : list nat) : list nat :=
  map (fun i =>
    let c := i / 4 in
    let r := i mod 4 in
    mc_byte
      (nth (4 * c + r) blk 0)
      (nth (4 * c + (r + 1) mod 4) blk 0)
      (nth (4 * c + (r + 2) mod 4) blk 0)
      (nth (4 * c + (r + 3) mod 4) blk 0))
    (seq 0 16).

Definition aes_addroundkey (blk rk : list nat) : list nat :=
  map (fun i => Nat.lxor (nth i blk 0) (nth i rk 0)) (seq 0 16).

Definition aes_round (rk blk : list nat) : list nat :=
  aes_addroundkey (aes_mixcolumns (aes_shiftrows (aes_subbytes blk))) rk.

Definition aes_final_round (rk blk : list nat) : list nat :=
  aes_addroundkey (aes_shiftrows (aes_subbytes blk)) rk.

Fixpoint aes_rounds (rks : nat -> list nat) (start count : nat) (blk : list nat)
  : list nat :=
  match count with
  | 0 => blk
  | S count' => aes_rounds rks (S start) count' (aes_round (rks start) blk)
  end.

Definition aes256_encrypt (rks : nat -> list nat) (pt : list nat) : list nat :=
  aes_final_round (rks 14)
    (aes_rounds rks 1 13 (aes_addroundkey pt (rks 0))).

(** ** 3. Bitwise helpers for [Nat.lxor], [gf_xtime], and [mc_byte] *)

Lemma bit_of_div_pow2 : forall a k, bit_of (a / pow2 k) = Nat.testbit a k.
Proof.
  intros a k.
  assert (Hpow : pow2 k = 2 ^ k).
  { clear. induction k as [|k IH]; simpl; [reflexivity | rewrite IH; lia]. }
  rewrite Hpow.
  pose proof (Nat.testbit_spec' a k) as H.
  unfold bit_of. rewrite <- H.
  destruct (Nat.testbit a k); reflexivity.
Qed.

Lemma bit_of_lxor : forall a b,
  a < 256 -> b < 256 ->
  forall k, k < 8 ->
    nth k (bits 8 (Nat.lxor a b)) false =
    xorb (nth k (bits 8 a) false) (nth k (bits 8 b) false).
Proof.
  intros a b Ha Hb k Hk.
  rewrite !nth_bits by exact Hk.
  rewrite !bit_of_div_pow2.
  apply Nat.lxor_spec.
Qed.

Lemma forallb_seq_lt : forall f n a,
  forallb f (seq 0 n) = true -> a < n -> f a = true.
Proof.
  intros f n a H Ha. rewrite forallb_forall in H.
  apply H, in_seq. lia.
Qed.

Lemma gf_xtime_lt256 : forall a, a < 256 -> gf_xtime a < 256.
Proof.
  intros a Ha.
  assert (H : forallb (fun x => gf_xtime x <? 256) (seq 0 256) = true) by (vm_compute; reflexivity).
  apply Nat.ltb_lt, (forallb_seq_lt _ 256 a H Ha).
Qed.

Lemma gf_mul2_eq_xtime : forall a, a < 256 -> gf_mul 2 a = gf_xtime a.
Proof.
  intros a Ha.
  assert (H : forallb (fun x => gf_mul 2 x =? gf_xtime x) (seq 0 256) = true) by (vm_compute; reflexivity).
  apply Nat.eqb_eq, (forallb_seq_lt _ 256 a H Ha).
Qed.

Lemma gf_mul3_eq_xtime_xor : forall a, a < 256 ->
  gf_mul 3 a = Nat.lxor (gf_xtime a) a.
Proof.
  intros a Ha.
  assert (H : forallb (fun x => gf_mul 3 x =? Nat.lxor (gf_xtime x) x) (seq 0 256) = true) by (vm_compute; reflexivity).
  apply Nat.eqb_eq, (forallb_seq_lt _ 256 a H Ha).
Qed.

Lemma lxor_lt256 : forall a b, a < 256 -> b < 256 -> Nat.lxor a b < 256.
Proof.
  intros a b Ha Hb.
  destruct (Nat.eq_dec (Nat.lxor a b) 0) as [->|Hne]; [lia|].
  assert (Hla : Nat.log2 a < 8).
  { destruct (Nat.eq_dec a 0) as [->|Hza]; [vm_compute; lia|].
    rewrite <- Nat.log2_lt_pow2 by lia. change (2 ^ 8) with 256. lia. }
  assert (Hlb : Nat.log2 b < 8).
  { destruct (Nat.eq_dec b 0) as [->|Hzb]; [vm_compute; lia|].
    rewrite <- Nat.log2_lt_pow2 by lia. change (2 ^ 8) with 256. lia. }
  pose proof (Nat.log2_lxor a b) as Hlx.
  change 256 with (2 ^ 8).
  rewrite Nat.log2_lt_pow2 by lia. lia.
Qed.

Definition xtime_bit_spec (x k : nat) : bool :=
  match k with
  | 0 => nth 7 (bits 8 x) false
  | 1 => xorb (nth 0 (bits 8 x) false) (nth 7 (bits 8 x) false)
  | 2 => nth 1 (bits 8 x) false
  | 3 => xorb (nth 2 (bits 8 x) false) (nth 7 (bits 8 x) false)
  | 4 => xorb (nth 3 (bits 8 x) false) (nth 7 (bits 8 x) false)
  | 5 => nth 4 (bits 8 x) false
  | 6 => nth 5 (bits 8 x) false
  | _ => nth 6 (bits 8 x) false
  end.

Lemma bits_gf_xtime : forall x k, x < 256 -> k < 8 ->
  nth k (bits 8 (gf_xtime x)) false = xtime_bit_spec x k.
Proof.
  intros x k Hx Hk.
  assert (H : forallb (fun a =>
    forallb (fun j => Bool.eqb (nth j (bits 8 (gf_xtime a)) false) (xtime_bit_spec a j))
            (seq 0 8)) (seq 0 256) = true) by (vm_compute; reflexivity).
  pose proof (forallb_seq_lt _ 256 x H Hx) as H1.
  apply eqb_prop, (forallb_seq_lt _ 8 k H1 Hk).
Qed.

Lemma gf_xtime_xor : forall a b, a < 256 -> b < 256 ->
  forall k, k < 8 ->
    nth k (bits 8 (gf_xtime (Nat.lxor a b))) false =
    xorb (nth k (bits 8 (gf_xtime a)) false) (nth k (bits 8 (gf_xtime b)) false).
Proof.
  intros a b Ha Hb k Hk.
  assert (Hab : Nat.lxor a b < 256) by (apply lxor_lt256; assumption).
  rewrite !bits_gf_xtime by assumption.
  unfold xtime_bit_spec.
  destruct k as [|[|[|[|[|[|[|[|?]]]]]]]]; try lia;
    rewrite !bit_of_lxor by lia; btauto.
Qed.

Lemma bits_mc_byte : forall s0 s1 s2 s3 k,
  s0 < 256 -> s1 < 256 -> s2 < 256 -> s3 < 256 -> k < 8 ->
  let u := Nat.lxor s0 s1 in
  let b0 := nth k (bits 8 s0) false in
  let b1 := nth k (bits 8 s1) false in
  let b2 := nth k (bits 8 s2) false in
  let b3 := nth k (bits 8 s3) false in
  let t  := xorb b0 (xorb (xorb b1 b2) b3) in
  let w  := nth k (bits 8 (gf_xtime u)) false in
  nth k (bits 8 (mc_byte s0 s1 s2 s3)) false = xorb (xorb b0 t) w.
Proof.
  intros s0 s1 s2 s3 k H0 H1 H2 H3 Hk.
  unfold mc_byte.
  rewrite gf_mul2_eq_xtime by exact H0.
  rewrite gf_mul3_eq_xtime_xor by exact H1.
  assert (Hx0 : gf_xtime s0 < 256) by (apply gf_xtime_lt256; exact H0).
  assert (Hx1 : gf_xtime s1 < 256) by (apply gf_xtime_lt256; exact H1).
  assert (H31 : Nat.lxor (gf_xtime s1) s1 < 256) by (apply lxor_lt256; assumption).
  assert (H23 : Nat.lxor s2 s3 < 256) by (apply lxor_lt256; assumption).
  assert (Hl : Nat.lxor (gf_xtime s0) (Nat.lxor (gf_xtime s1) s1) < 256)
    by (apply lxor_lt256; assumption).
  rewrite !bit_of_lxor by assumption.
  rewrite gf_xtime_xor by assumption.
  btauto.
Qed.

(** ** 4. Well-formedness and index-independence of register-only programs *)

Definition wf_aes_state (st : state) : Prop :=
  length (regs st) = 128 /\
  forall r, r < 128 -> length (get_reg r st) = 128.

Definition op_no_idx (o : op) : bool :=
  match o with
  | Oload_rel _ _ => false
  | _ => true
  end.

Fixpoint prog_no_idx (p : prog) : bool :=
  match p with
  | pnil => true
  | pcons (IA _ o _) p' => op_no_idx o && prog_no_idx p'
  | pcons (IStore _ _) p' => prog_no_idx p'
  | prepeat _ body => prog_no_idx body
  | pseq p1 p2 => prog_no_idx p1 && prog_no_idx p2
  | pfor _ _ body => prog_no_idx body
  end.

Lemma op_sem_no_idx : forall idx o args mem,
  op_no_idx o = true -> op_sem_idx idx o args mem = op_sem o args mem.
Proof.
  intros idx o args mem H. destruct o; try reflexivity; discriminate.
Qed.

Lemma run_idx_no_idx : forall idx p st,
  prog_no_idx p = true -> run_idx idx p st = run p st.
Proof.
  intros idx p. induction p as [|i p' IH|n body IH|p1 IH1 p2 IH2|s c body IH];
    intros st H; simpl in *.
  - reflexivity.
  - destruct i as [d o srcs | off r].
    + apply andb_true_iff in H. destruct H as [Ho Hp'].
      unfold run. simpl. unfold step_idx. rewrite op_sem_no_idx by exact Ho.
      apply IH; exact Hp'.
    + unfold run. simpl. apply IH; exact H.
  - unfold run. simpl.
    revert st. induction n as [|n IHn]; intros st; [reflexivity|].
    rewrite IH by exact H. apply IHn.
  - apply andb_true_iff in H. destruct H as [H1 H2].
    unfold run. simpl. rewrite IH1 by exact H1. apply IH2; exact H2.
  - reflexivity.
Qed.

(** ** 5. Stage 1: [sbox_prog] computes [aes_subbytes] on all 8 parallel blocks *)

Definition is_bool_gate (g : reg * op * list reg) : bool :=
  match g with
  | (d, Oxor, [a; b]) => (d <? 128) && (a <? 128) && (b <? 128)
  | (d, Oand, [a; b]) => (d <? 128) && (a <? 128) && (b <? 128)
  | (d, Onot, [a])    => (d <? 128) && (a <? 128)
  | _ => false
  end.

Lemma sbox_gates_wf : forallb is_bool_gate sbox_gates = true.
Proof. vm_compute. reflexivity. Qed.

Lemma sbox_prog_no_idx : prog_no_idx sbox_prog = true.
Proof. vm_compute. reflexivity. Qed.

Lemma sbox_init_wf : forall x, wf_aes_state (sbox_init x).
Proof.
  intros x. unfold wf_aes_state, sbox_init. split.
  - cbn [regs]. rewrite map_length, seq_length. reflexivity.
  - intros r Hr. unfold get_reg. cbn [regs].
    rewrite nth_map_lt with (d := 0) by (rewrite seq_length; exact Hr).
    rewrite nth_seq by exact Hr. rewrite Nat.add_0_l.
    destruct (r <? 8); [destruct (nth r (bits 8 x) false); reflexivity | reflexivity].
Qed.

(** For [sbox_prog], registers 8..118 are written before read.  Track exact bit
    agreement on initialized registers [avail]. *)
Fixpoint gates_init_ok (avail : nat -> bool) (gs : list (reg * op * list reg)) : bool :=
  match gs with
  | [] => true
  | (d, _, srcs) :: tl =>
      forallb avail srcs && gates_init_ok (fun r => (r =? d) || avail r) tl
  end.

Lemma sbox_gates_init_ok : gates_init_ok (fun r => r <? 8) sbox_gates = true.
Proof. vm_compute. reflexivity. Qed.

Lemma bool_gates_run_avail : forall gs avail st1 st2 pos,
  forallb is_bool_gate gs = true ->
  gates_init_ok avail gs = true ->
  pos < 128 ->
  wf_aes_state st1 -> wf_aes_state st2 ->
  (forall r, r < 128 -> avail r = true ->
    nth pos (get_reg r st1) false = nth 0 (get_reg r st2) false) ->
  let st1' := run (trace (build_comp gs)) st1 in
  let st2' := run (trace (build_comp gs)) st2 in
  wf_aes_state st1' /\
  (forall r, r < 128 -> avail r = true ->
    nth pos (get_reg r st1') false = nth 0 (get_reg r st2') false).
Proof.
  intros gs. induction gs as [|[[d o] s] tl IH];
    intros avail st1 st2 pos Hwf Hin Hpos [Hl1 Hw1] [Hl2 Hw2] Heq; simpl in *.
  - split; [split; assumption | exact Heq].
  - apply andb_true_iff in Hwf. destruct Hwf as [Hg Htl].
    apply andb_true_iff in Hin. destruct Hin as [Hsrcs Htl_in].
    assert (Hstep :
      wf_aes_state (step (IA d o s) st1) /\
      wf_aes_state (step (IA d o s) st2) /\
      forall r, r < 128 -> ((r =? d) || avail r) = true ->
        nth pos (get_reg r (step (IA d o s) st1)) false =
        nth 0 (get_reg r (step (IA d o s) st2)) false).
    { destruct o; try discriminate;
        destruct s as [|a [|b [|? ?]]]; try discriminate;
        simpl in Hg, Hsrcs; repeat rewrite andb_true_iff in Hg, Hsrcs.
      - destruct Hg as [[Hd Ha] Hb]. destruct Hsrcs as [Ha_av [Hb_av _]].
        apply Nat.ltb_lt in Hd; apply Nat.ltb_lt in Ha; apply Nat.ltb_lt in Hb.
        unfold wf_aes_state, step, step_idx, set_reg, op_sem_idx, get_reg in *. cbn [regs map].
        repeat split.
        + rewrite set_nth_length. exact Hl1.
        + intros r Hr. destruct (Nat.eq_dec r d) as [->|Hne].
          * rewrite nth_set_nth_eq by lia. apply length_v_xor; [apply Hw1; exact Ha | apply Hw1; exact Hb].
          * rewrite nth_set_nth_neq by lia. apply Hw1; exact Hr.
        + rewrite set_nth_length. exact Hl2.
        + intros r Hr. destruct (Nat.eq_dec r d) as [->|Hne].
          * rewrite nth_set_nth_eq by lia. apply length_v_xor; [apply Hw2; exact Ha | apply Hw2; exact Hb].
          * rewrite nth_set_nth_neq by lia. apply Hw2; exact Hr.
        + intros r Hr Hav. destruct (Nat.eq_dec r d) as [->|Hne].
          * rewrite !nth_set_nth_eq by lia. unfold v_xor.
            rewrite !nth_zip_bb by (try (rewrite (Hw1 a Ha)); try (rewrite (Hw1 b Hb)); try (rewrite (Hw2 a Ha)); try (rewrite (Hw2 b Hb)); lia).
            rewrite !Heq by assumption. reflexivity.
          * rewrite !nth_set_nth_neq by lia.
            apply orb_true_iff in Hav. destruct Hav as [Heqd | Hav].
            -- apply Nat.eqb_eq in Heqd. contradiction.
            -- apply Heq; assumption.
      - destruct Hg as [[Hd Ha] Hb]. destruct Hsrcs as [Ha_av [Hb_av _]].
        apply Nat.ltb_lt in Hd; apply Nat.ltb_lt in Ha; apply Nat.ltb_lt in Hb.
        unfold wf_aes_state, step, step_idx, set_reg, op_sem_idx, get_reg in *. cbn [regs map].
        repeat split.
        + rewrite set_nth_length. exact Hl1.
        + intros r Hr. destruct (Nat.eq_dec r d) as [->|Hne].
          * rewrite nth_set_nth_eq by lia. apply length_v_and; [apply Hw1; exact Ha | apply Hw1; exact Hb].
          * rewrite nth_set_nth_neq by lia. apply Hw1; exact Hr.
        + rewrite set_nth_length. exact Hl2.
        + intros r Hr. destruct (Nat.eq_dec r d) as [->|Hne].
          * rewrite nth_set_nth_eq by lia. apply length_v_and; [apply Hw2; exact Ha | apply Hw2; exact Hb].
          * rewrite nth_set_nth_neq by lia. apply Hw2; exact Hr.
        + intros r Hr Hav. destruct (Nat.eq_dec r d) as [->|Hne].
          * rewrite !nth_set_nth_eq by lia. unfold v_and.
            rewrite !nth_zip_bb by (try (rewrite (Hw1 a Ha)); try (rewrite (Hw1 b Hb)); try (rewrite (Hw2 a Ha)); try (rewrite (Hw2 b Hb)); lia).
            rewrite !Heq by assumption. reflexivity.
          * rewrite !nth_set_nth_neq by lia.
            apply orb_true_iff in Hav. destruct Hav as [Heqd | Hav].
            -- apply Nat.eqb_eq in Heqd. contradiction.
            -- apply Heq; assumption.
      - destruct Hg as [Hd Ha]. destruct Hsrcs as [Ha_av _].
        apply Nat.ltb_lt in Hd; apply Nat.ltb_lt in Ha.
        unfold wf_aes_state, step, step_idx, set_reg, op_sem_idx, get_reg in *. cbn [regs map].
        repeat split.
        + rewrite set_nth_length. exact Hl1.
        + intros r Hr. destruct (Nat.eq_dec r d) as [->|Hne].
          * rewrite nth_set_nth_eq by lia. unfold v_not. rewrite map_length. apply Hw1; exact Ha.
          * rewrite nth_set_nth_neq by lia. apply Hw1; exact Hr.
        + rewrite set_nth_length. exact Hl2.
        + intros r Hr. destruct (Nat.eq_dec r d) as [->|Hne].
          * rewrite nth_set_nth_eq by lia. unfold v_not. rewrite map_length. apply Hw2; exact Ha.
          * rewrite nth_set_nth_neq by lia. apply Hw2; exact Hr.
        + intros r Hr Hav. destruct (Nat.eq_dec r d) as [->|Hne].
          * rewrite !nth_set_nth_eq by lia. unfold v_not.
            rewrite !nth_map_lt with (d := false) by (try (rewrite (Hw1 a Ha)); try (rewrite (Hw1 b Hb)); try (rewrite (Hw2 a Ha)); try (rewrite (Hw2 b Hb)); lia).
            rewrite Heq by assumption. reflexivity.
          * rewrite !nth_set_nth_neq by lia.
            apply orb_true_iff in Hav. destruct Hav as [Heqd | Hav].
            -- apply Nat.eqb_eq in Heqd. contradiction.
            -- apply Heq; assumption. }
    destruct Hstep as [H1' [H2' Heq']].
    pose proof (IH (fun r => (r =? d) || avail r) _ _ pos Htl Htl_in Hpos H1' H2' Heq')
      as [Hwf' Heq''].
    split; [exact Hwf'|].
    intros r Hr Hav. apply Heq''; [exact Hr | rewrite orb_true_iff; right; exact Hav].
Qed.

Theorem sbox_stage_correct : forall st,
  wf_aes_state st ->
  wf_aes_state (run sbox_prog st) /\
  forall j, j < 8 ->
    bs_block (run sbox_prog st) j = aes_subbytes (bs_block st j).
Proof.
  intros st Hwf.
  assert (Hbit : forall j p, j < 8 -> p < 16 ->
    wf_aes_state (run sbox_prog st) /\
    forall b, b < 8 ->
      nth (8 * p + j) (get_reg b (run sbox_prog st)) false =
      nth b (bits 8 (sbox_alg (bs_byte st j p))) false).
  { intros j p Hj Hp.
    set (x := bs_byte st j p).
    assert (Hx : x < 256) by (apply bs_byte_lt256).
    pose proof (bool_gates_run_avail sbox_gates (fun r => r <? 8)
                  st (sbox_init x) (8 * p + j)
                  sbox_gates_wf sbox_gates_init_ok ltac:(lia)
                  Hwf (sbox_init_wf x)) as Hrun.
    assert (Hagree : forall r, r < 128 -> (r <? 8) = true ->
      nth (8 * p + j) (get_reg r st) false = nth 0 (get_reg r (sbox_init x)) false).
    { intros r Hr Hr8. apply Nat.ltb_lt in Hr8.
      unfold sbox_init, get_reg. cbn [regs].
      rewrite nth_map_lt with (d := 0) by (rewrite seq_length; exact Hr).
      rewrite nth_seq by exact Hr. rewrite Nat.add_0_l.
      replace (r <? 8) with true by (symmetry; apply Nat.ltb_lt; exact Hr8).
      unfold x. rewrite nth_bits_bs_byte by exact Hr8.
      unfold get_reg.
      destruct (nth (8 * p + j) (nth r (regs st) v_zero) false); reflexivity. }
    specialize (Hrun Hagree). destruct Hrun as [Hwf' Heq'].
    split; [exact Hwf'|].
    intros b Hb.
    assert (Hb128 : b < 128) by lia.
    assert (Hb8 : (b <? 8) = true) by (apply Nat.ltb_lt; exact Hb).
    specialize (Heq' b Hb128 Hb8).
    unfold sbox_prog, sbox_comp. rewrite Heq'.
    pose proof (sbox_prog_correct x Hx) as Hs.
    unfold run_out8, sbox_expected in Hs.
    assert (Hbth : nth b (map (fun r => get_reg r (run sbox_prog (sbox_init x))) (seq 0 8)) v_zero =
                   nth b (map (fun p0 => v_of_bool (nth p0 (bits 8 (sbox_alg x)) false)) (seq 0 8)) v_zero).
    { rewrite Hs. reflexivity. }
    rewrite !nth_map_lt with (d := 0) in Hbth by (rewrite seq_length; exact Hb).
    rewrite !nth_seq in Hbth by exact Hb. rewrite !Nat.add_0_l in Hbth.
    unfold sbox_prog, sbox_comp in Hbth. rewrite Hbth.
    destruct (nth b (bits 8 (sbox_alg x)) false); reflexivity. }
  split.
  - destruct (Hbit 0 0 ltac:(lia) ltac:(lia)) as [Hwf' _]. exact Hwf'.
  - intros j Hj. unfold bs_block, aes_subbytes.
    rewrite map_map. apply map_ext_in. intros p Hin.
    apply in_seq in Hin. destruct Hin as [_ Hp]. simpl in Hp.
    unfold bs_byte.
    destruct (Hbit j p Hj Hp) as [_ Hb].
    assert (Hmap : map (fun b => nth (8 * p + j) (get_reg b (run sbox_prog st)) false) (seq 0 8) =
                   bits 8 (sbox_alg (bs_byte st j p))).
    { apply nth_ext with (d := false).
      - rewrite map_length, seq_length, bits_length. reflexivity.
      - intros b Hb'. rewrite map_length, seq_length in Hb'.
        rewrite nth_map_lt with (d := 0) by (rewrite seq_length; exact Hb').
        rewrite nth_seq by exact Hb'. apply Hb; exact Hb'. }
    rewrite Hmap. apply of_bits_bits.
    assert (Hsbox_lt : forall y, y < 256 -> sbox_alg y < 256).
    { clear. intros y Hy.
      assert (H : forallb (fun a => sbox_alg a <? 256) (seq 0 256) = true) by (vm_compute; reflexivity).
      apply Nat.ltb_lt, (forallb_seq_lt _ 256 y H Hy). }
    apply Hsbox_lt, bs_byte_lt256.
Qed.

(** ** 6. Stage 2: [shiftrows_prog] computes [aes_shiftrows] *)

Lemma shiftrows_prog_no_idx : prog_no_idx shiftrows_prog = true.
Proof. vm_compute. reflexivity. Qed.

Lemma sh_shr_eq_fips : forall p, p < 16 -> nth p sh_shr 0 = fips_sr_idx p.
Proof.
  intros p Hp.
  do 16 (destruct p as [|p]; [vm_compute; reflexivity | ]).
  exfalso; lia.
Qed.

Lemma shiftrows_wf : shuffles_wf 128 shiftrows_instrs = true.
Proof. vm_compute. reflexivity. Qed.

Lemma shiftrows_sym_eq : forall b p, b < 8 -> p < 16 ->
  nth p (nth b (sym_run shiftrows_instrs (sym_init 128)) []) (0, 0) =
  (b, fips_sr_idx p).
Proof.
  intros b p Hb Hp.
  do 8 (destruct b as [|b];
    [ do 16 (destruct p as [|p]; [vm_compute; reflexivity | ]); exfalso; lia | ]).
  exfalso; lia.
Qed.

Theorem shiftrows_stage_correct : forall st,
  wf_aes_state st ->
  wf_aes_state (run shiftrows_prog st) /\
  forall j, j < 8 ->
    bs_block (run shiftrows_prog st) j = aes_shiftrows (bs_block st j).
Proof.
  intros st [Hlen Hwf].
  pose proof (sym_run_sound 128 shiftrows_instrs st st (sym_init 128)
                shiftrows_wf (state_matches_init 128 st Hlen Hwf)) as [Hlen' [_ Hm]].
  split.
  - split; [exact Hlen' | intros r Hr; destruct (Hm r Hr) as [Hl _]; exact Hl].
  - intros j Hj. unfold bs_block, aes_shiftrows.
    apply map_ext_in. intros p Hin. apply in_seq in Hin.
    destruct Hin as [_ Hp]. simpl in Hp.
    assert (Hsr : fips_sr_idx p < 16).
    { clear -Hp. do 16 (destruct p as [|p]; [vm_compute; lia | ]). exfalso; lia. }
    rewrite nth_map_lt with (d := 0) by (rewrite seq_length; exact Hsr).
    rewrite nth_seq by exact Hsr.
    unfold bs_byte. f_equal. apply map_ext_in.
    intros b Hbin. apply in_seq in Hbin. destruct Hbin as [_ Hb]. simpl in Hb.
    destruct (Hm b ltac:(lia)) as [Hlb [_ Hbyte]].
    rewrite <- nth_byte_at by (try exact Hlb; lia).
    unfold shiftrows_prog. rewrite Hbyte by exact Hp.
    rewrite shiftrows_sym_eq by assumption. simpl.
    apply nth_byte_at; [apply Hwf; lia | exact Hsr | exact Hj].
Qed.

(** ** 7. Stage 3: [mixcolumns_prog] computes [aes_mixcolumns] *)

Lemma mixcolumns_prog_no_idx : prog_no_idx mixcolumns_prog = true.
Proof. vm_compute. reflexivity. Qed.

Lemma sh_rot1_spec : forall p, p < 16 ->
  nth p sh_rot1 0 = 4 * (p / 4) + (p mod 4 + 1) mod 4.
Proof.
  intros p Hp. do 16 (destruct p as [|p]; [vm_compute; reflexivity | ]). exfalso; lia.
Qed.

Lemma sh_rot2_spec : forall p, p < 16 ->
  nth p sh_rot2 0 = 4 * (p / 4) + (p mod 4 + 2) mod 4.
Proof.
  intros p Hp. do 16 (destruct p as [|p]; [vm_compute; reflexivity | ]). exfalso; lia.
Qed.

Lemma sh_rot3_spec : forall p, p < 16 ->
  nth p sh_rot3 0 = 4 * (p / 4) + (p mod 4 + 3) mod 4.
Proof.
  intros p Hp. do 16 (destruct p as [|p]; [vm_compute; reflexivity | ]). exfalso; lia.
Qed.

Lemma mc_rot_bit : forall perm v p j,
  length perm = 16 -> (forall q, In q perm -> q < 16) ->
  length v = 128 -> p < 16 -> j < 8 ->
  nth (8 * p + j) (v_shuffle perm v v) false =
  nth (8 * nth p perm 0 + j) v false.
Proof.
  intros perm v p j Hplen Hpin Hv Hp Hj.
  assert (Hpin32 : forall q, In q perm -> q < 32) by (intros q Hq; specialize (Hpin q Hq); lia).
  rewrite <- nth_byte_at by (try (apply length_v_shuffle; assumption); assumption).
  rewrite byte_at_v_shuffle by assumption. cbv zeta.
  assert (Hq : nth p perm 0 < 16) by (apply Hpin, nth_In; lia).
  replace (nth p perm 0 <? 16) with true by (symmetry; apply Nat.ltb_lt; exact Hq).
  apply nth_byte_at; assumption.
Qed.

Lemma rot_all16 : forall perm,
  (perm = sh_rot1 \/ perm = sh_rot2 \/ perm = sh_rot3) ->
  length perm = 16 /\ (forall q, In q perm -> q < 16).
Proof.
  intros perm [-> | [-> | ->]]; split; try reflexivity;
    intros q Hin; repeat (destruct Hin as [<- | Hin]; [lia|]); contradiction.
Qed.

Ltac simp_regs :=
  repeat match goal with
  | |- context [nth ?m (set_nth ?n _ _) _] =>
      first [ rewrite (nth_set_nth_eq _ n) by (rewrite ?set_nth_length; lia)
            | rewrite (nth_set_nth_neq _ n m) by lia ]
  end.

Lemma step_ia_reg : forall d o srcs s,
  d < length (regs s) ->
  length (regs (step (IA d o srcs) s)) = length (regs s) /\
  get_reg d (step (IA d o srcs) s) = op_sem o (map (fun r => get_reg r s) srcs) (arena s) /\
  (forall r, r <> d -> get_reg r (step (IA d o srcs) s) = get_reg r s).
Proof.
  intros d o srcs s Hd.
  unfold step, step_idx, set_reg, get_reg, op_sem. cbn [regs].
  split; [apply set_nth_length|].
  split; [apply nth_set_nth_eq; exact Hd | intros r Hne; apply nth_set_nth_neq; lia].
Qed.

Lemma mc_slice_step : forall b st,
  b < 8 -> wf_aes_state st ->
  let st' := run (prog_of_list (mc_slice_instrs b)) st in
  wf_aes_state st' /\
  (forall r, r < 8 -> get_reg r st' = get_reg r st) /\
  (forall r, 8 <= r -> r < 8 + b -> get_reg r st' = get_reg r st) /\
  (forall r, 16 <= r -> r < 16 + b -> get_reg r st' = get_reg r st) /\
  (forall p j, p < 16 -> j < 8 ->
    let c := p / 4 in let r := p mod 4 in
    let b0 := nth (8 * (4 * c + r) + j) (get_reg b st) false in
    let b1 := nth (8 * (4 * c + (r + 1) mod 4) + j) (get_reg b st) false in
    let b2 := nth (8 * (4 * c + (r + 2) mod 4) + j) (get_reg b st) false in
    let b3 := nth (8 * (4 * c + (r + 3) mod 4) + j) (get_reg b st) false in
    nth (8 * p + j) (get_reg (8 + b) st') false = xorb b0 (xorb (xorb b1 b2) b3) /\
    nth (8 * p + j) (get_reg (16 + b) st') false = xorb b0 b1).
Proof.
  intros b st Hb [Hlen Hwf] st'.
  assert (Hvb : length (get_reg b st) = 128) by (apply Hwf; lia).
  destruct (rot_all16 sh_rot1 ltac:(left; reflexivity)) as [H1l H1i].
  destruct (rot_all16 sh_rot2 ltac:(right; left; reflexivity)) as [H2l H2i].
  destruct (rot_all16 sh_rot3 ltac:(right; right; reflexivity)) as [H3l H3i].
  assert (Hr1 : length (v_shuffle sh_rot1 (get_reg b st) (get_reg b st)) = 128)
    by (apply length_v_shuffle; try assumption; intros q Hq; specialize (H1i q Hq); lia).
  assert (Hr2 : length (v_shuffle sh_rot2 (get_reg b st) (get_reg b st)) = 128)
    by (apply length_v_shuffle; try assumption; intros q Hq; specialize (H2i q Hq); lia).
  assert (Hr3 : length (v_shuffle sh_rot3 (get_reg b st) (get_reg b st)) = 128)
    by (apply length_v_shuffle; try assumption; intros q Hq; specialize (H3i q Hq); lia).
  unfold st', mc_slice_instrs.
  set (s1 := step (IA 24 (Oshuffle sh_rot1) [b; b]) st).
  set (s2 := step (IA 25 (Oshuffle sh_rot2) [b; b]) s1).
  set (s3 := step (IA 26 (Oshuffle sh_rot3) [b; b]) s2).
  set (s4 := step (IA 27 Oxor [24; 25]) s3).
  set (s5 := step (IA 27 Oxor [27; 26]) s4).
  set (s6 := step (IA (8 + b) Oxor [b; 27]) s5).
  change (run (prog_of_list [
    IA 24 (Oshuffle sh_rot1) [b; b];
    IA 25 (Oshuffle sh_rot2) [b; b];
    IA 26 (Oshuffle sh_rot3) [b; b];
    IA 27 Oxor [24; 25];
    IA 27 Oxor [27; 26];
    IA (8 + b) Oxor [b; 27];
    IA (16 + b) Oxor [b; 24]]) st)
  with (step (IA (16 + b) Oxor [b; 24]) s6).
  pose proof (step_ia_reg 24 (Oshuffle sh_rot1) [b; b] st ltac:(lia)) as [L1 [E1 F1]].
  fold s1 in L1, E1, F1.
  pose proof (step_ia_reg 25 (Oshuffle sh_rot2) [b; b] s1 ltac:(lia)) as [L2 [E2 F2]].
  fold s2 in L2, E2, F2.
  pose proof (step_ia_reg 26 (Oshuffle sh_rot3) [b; b] s2 ltac:(lia)) as [L3 [E3 F3]].
  fold s3 in L3, E3, F3.
  pose proof (step_ia_reg 27 Oxor [24; 25] s3 ltac:(lia)) as [L4 [E4 F4]].
  fold s4 in L4, E4, F4.
  pose proof (step_ia_reg 27 Oxor [27; 26] s4 ltac:(lia)) as [L5 [E5 F5]].
  fold s5 in L5, E5, F5.
  pose proof (step_ia_reg (8 + b) Oxor [b; 27] s5 ltac:(lia)) as [L6 [E6 F6]].
  fold s6 in L6, E6, F6.
  pose proof (step_ia_reg (16 + b) Oxor [b; 24] s6 ltac:(lia)) as [L7 [E7 F7]].
  cbn [map op_sem op_sem_idx] in E1, E2, E3, E4, E5, E6, E7.
  assert (H24 : get_reg 24 s6 = v_shuffle sh_rot1 (get_reg b st) (get_reg b st)).
  { rewrite F6, F5, F4, F3, F2 by lia. exact E1. }
  assert (H25 : get_reg 25 s3 = v_shuffle sh_rot2 (get_reg b st) (get_reg b st)).
  { rewrite F3 by lia. rewrite E2, F1 by lia. reflexivity. }
  assert (H26 : get_reg 26 s4 = v_shuffle sh_rot3 (get_reg b st) (get_reg b st)).
  { rewrite F4 by lia. rewrite E3, F2, F1 by lia. reflexivity. }
  assert (H27 : get_reg 27 s5 =
    v_xor (v_xor (v_shuffle sh_rot1 (get_reg b st) (get_reg b st))
                 (v_shuffle sh_rot2 (get_reg b st) (get_reg b st)))
          (v_shuffle sh_rot3 (get_reg b st) (get_reg b st))).
  { rewrite E5, H26, E4, H25, F3, F2 by lia. rewrite E1. reflexivity. }
  assert (H8b : get_reg (8 + b) (step (IA (16 + b) Oxor [b; 24]) s6) =
    v_xor (get_reg b st)
          (v_xor (v_xor (v_shuffle sh_rot1 (get_reg b st) (get_reg b st))
                        (v_shuffle sh_rot2 (get_reg b st) (get_reg b st)))
                 (v_shuffle sh_rot3 (get_reg b st) (get_reg b st)))).
  { rewrite F7 by lia. rewrite E6, H27, F5, F4, F3, F2, F1 by lia. reflexivity. }
  assert (H16b : get_reg (16 + b) (step (IA (16 + b) Oxor [b; 24]) s6) =
    v_xor (get_reg b st) (v_shuffle sh_rot1 (get_reg b st) (get_reg b st))).
  { rewrite E7, H24, F6, F5, F4, F3, F2, F1 by lia. reflexivity. }
  split; [split|].
  - rewrite L7, L6, L5, L4, L3, L2, L1. exact Hlen.
  - intros r Hr.
    destruct (Nat.eq_dec r (16 + b)) as [->|?]; [rewrite H16b; apply length_v_xor; assumption|].
    destruct (Nat.eq_dec r (8 + b)) as [->|?]; [rewrite H8b; apply length_v_xor; [exact Hvb | apply length_v_xor; [apply length_v_xor; assumption | exact Hr3]]|].
    destruct (Nat.eq_dec r 27) as [->|?]; [rewrite F7, F6 by lia; rewrite H27; apply length_v_xor; [apply length_v_xor; assumption | exact Hr3]|].
    destruct (Nat.eq_dec r 26) as [->|?]; [rewrite F7, F6, F5 by lia; rewrite H26; exact Hr3|].
    destruct (Nat.eq_dec r 25) as [->|?]; [rewrite F7, F6, F5, F4 by lia; rewrite H25; exact Hr2|].
    destruct (Nat.eq_dec r 24) as [->|?]; [rewrite F7 by lia; rewrite H24; exact Hr1|].
    rewrite F7, F6, F5, F4, F3, F2, F1 by lia. apply Hwf; exact Hr.
  - split; [intros r Hr; rewrite F7, F6, F5, F4, F3, F2, F1 by lia; reflexivity|].
    split; [intros r Hr1' Hr2'; rewrite F7, F6, F5, F4, F3, F2, F1 by lia; reflexivity|].
    split; [intros r Hr1' Hr2'; rewrite F7, F6, F5, F4, F3, F2, F1 by lia; reflexivity|].
    intros pos blk Hpos Hblk. split.
    + rewrite H8b. unfold v_xor.
      rewrite !nth_zip_bb by (try (rewrite !zip_bb_length; lia); lia).
      rewrite !mc_rot_bit by assumption.
      rewrite sh_rot1_spec, sh_rot2_spec, sh_rot3_spec by exact Hpos.
      replace (4 * (pos / 4) + pos mod 4) with pos by (pose proof (Nat.div_mod_eq pos 4); lia).
      reflexivity.
    + rewrite H16b. unfold v_xor.
      rewrite nth_zip_bb by lia.
      rewrite mc_rot_bit by assumption.
      rewrite sh_rot1_spec by exact Hpos.
      replace (4 * (pos / 4) + pos mod 4) with pos by (pose proof (Nat.div_mod_eq pos 4); lia).
      reflexivity.
Qed.

Lemma mc_all_slices : forall k st,
  k <= 8 -> wf_aes_state st ->
  let st' := run (prog_of_list (concat (map mc_slice_instrs (seq 0 k)))) st in
  wf_aes_state st' /\
  (forall r, r < 8 -> get_reg r st' = get_reg r st) /\
  (forall b p j, b < k -> p < 16 -> j < 8 ->
    let c := p / 4 in let r := p mod 4 in
    let b0 := nth (8 * (4 * c + r) + j) (get_reg b st) false in
    let b1 := nth (8 * (4 * c + (r + 1) mod 4) + j) (get_reg b st) false in
    let b2 := nth (8 * (4 * c + (r + 2) mod 4) + j) (get_reg b st) false in
    let b3 := nth (8 * (4 * c + (r + 3) mod 4) + j) (get_reg b st) false in
    nth (8 * p + j) (get_reg (8 + b) st') false = xorb b0 (xorb (xorb b1 b2) b3) /\
    nth (8 * p + j) (get_reg (16 + b) st') false = xorb b0 b1).
Proof.
  intros k. induction k as [|k IH]; intros st Hk Hwf.
  - simpl. split; [exact Hwf | split; [reflexivity | intros b ? ? Hb; lia]].
  - rewrite seq_S, map_app, concat_app, run_prog_of_list_app.
    cbn [map concat]. rewrite app_nil_r.
    pose proof (IH st ltac:(lia) Hwf) as [Hwf1 [Hpres1 Htu1]].
    set (s1 := run (prog_of_list (concat (map mc_slice_instrs (seq 0 k)))) st) in *.
    pose proof (mc_slice_step k s1 ltac:(lia) Hwf1) as [Hwf2 [Hp0 [Hp8 [Hp16 Htu2]]]].
    split; [exact Hwf2 |].
    split; [intros r Hr; rewrite Hp0, Hpres1 by exact Hr; reflexivity |].
    intros b p j Hb Hp Hj. split.
    + destruct (Nat.eq_dec b k) as [->|Hne].
      * rewrite Hpres1 in Htu2 by lia. apply Htu2; assumption.
      * rewrite Hp8 by lia. apply Htu1; lia.
    + destruct (Nat.eq_dec b k) as [->|Hne].
      * rewrite Hpres1 in Htu2 by lia. apply Htu2; assumption.
      * rewrite Hp16 by lia. apply Htu1; lia.
Qed.

Lemma step_xor_reg : forall d a b s,
  d < 128 -> a < 128 -> b < 128 -> wf_aes_state s ->
  wf_aes_state (step (IA d Oxor [a; b]) s) /\
  get_reg d (step (IA d Oxor [a; b]) s) = v_xor (get_reg a s) (get_reg b s) /\
  (forall r, r <> d -> get_reg r (step (IA d Oxor [a; b]) s) = get_reg r s).
Proof.
  intros d a b s Hd Ha Hb [Hls Hws].
  unfold wf_aes_state, step, step_idx, set_reg, op_sem_idx, get_reg. cbn [regs map].
  split; [split|].
  - rewrite set_nth_length. exact Hls.
  - intros r Hr. destruct (Nat.eq_dec r d) as [->|Hne].
    + rewrite nth_set_nth_eq by lia. apply length_v_xor; [apply Hws; exact Ha | apply Hws; exact Hb].
    + rewrite nth_set_nth_neq by lia. apply Hws; exact Hr.
  - split.
    + rewrite nth_set_nth_eq by lia. reflexivity.
    + intros r Hne. rewrite nth_set_nth_neq by lia. reflexivity.
Qed.

Lemma run_prog_of_list_cons : forall i l st,
  run (prog_of_list (i :: l)) st = run (prog_of_list l) (step i st).
Proof. reflexivity. Qed.

Lemma run_prog_of_list_nil : forall st,
  run (prog_of_list []) st = st.
Proof. reflexivity. Qed.

Lemma mc_tail_spec : forall s,
  wf_aes_state s ->
  let tail := [
    IA 25 Oxor [16; 23]; IA 27 Oxor [18; 23]; IA 28 Oxor [19; 23];
    IA 0 Oxor [0; 8];  IA 0 Oxor [0; 23];
    IA 1 Oxor [1; 9];  IA 1 Oxor [1; 25];
    IA 2 Oxor [2; 10]; IA 2 Oxor [2; 17];
    IA 3 Oxor [3; 11]; IA 3 Oxor [3; 27];
    IA 4 Oxor [4; 12]; IA 4 Oxor [4; 28];
    IA 5 Oxor [5; 13]; IA 5 Oxor [5; 20];
    IA 6 Oxor [6; 14]; IA 6 Oxor [6; 21];
    IA 7 Oxor [7; 15]; IA 7 Oxor [7; 22]] in
  let sf := run (prog_of_list tail) s in
  wf_aes_state sf /\
  get_reg 0 sf = v_xor (v_xor (get_reg 0 s) (get_reg 8 s)) (get_reg 23 s) /\
  get_reg 1 sf = v_xor (v_xor (get_reg 1 s) (get_reg 9 s)) (v_xor (get_reg 16 s) (get_reg 23 s)) /\
  get_reg 2 sf = v_xor (v_xor (get_reg 2 s) (get_reg 10 s)) (get_reg 17 s) /\
  get_reg 3 sf = v_xor (v_xor (get_reg 3 s) (get_reg 11 s)) (v_xor (get_reg 18 s) (get_reg 23 s)) /\
  get_reg 4 sf = v_xor (v_xor (get_reg 4 s) (get_reg 12 s)) (v_xor (get_reg 19 s) (get_reg 23 s)) /\
  get_reg 5 sf = v_xor (v_xor (get_reg 5 s) (get_reg 13 s)) (get_reg 20 s) /\
  get_reg 6 sf = v_xor (v_xor (get_reg 6 s) (get_reg 14 s)) (get_reg 21 s) /\
  get_reg 7 sf = v_xor (v_xor (get_reg 7 s) (get_reg 15 s)) (get_reg 22 s).
Proof.
  intros s Hs tail sf.
  unfold sf, tail.
  rewrite run_prog_of_list_cons. pose proof (step_xor_reg 25 16 23 s ltac:(lia) ltac:(lia) ltac:(lia) Hs) as [W1 [E1 F1]]. generalize dependent (step (IA 25 Oxor [16; 23]) s); intros s1 W1 E1 F1.
  rewrite run_prog_of_list_cons. pose proof (step_xor_reg 27 18 23 s1 ltac:(lia) ltac:(lia) ltac:(lia) W1) as [W2 [E2 F2]]. generalize dependent (step (IA 27 Oxor [18; 23]) s1); intros s2 W2 E2 F2.
  rewrite run_prog_of_list_cons. pose proof (step_xor_reg 28 19 23 s2 ltac:(lia) ltac:(lia) ltac:(lia) W2) as [W3 [E3 F3]]. generalize dependent (step (IA 28 Oxor [19; 23]) s2); intros s3 W3 E3 F3.
  rewrite run_prog_of_list_cons. pose proof (step_xor_reg 0 0 8 s3 ltac:(lia) ltac:(lia) ltac:(lia) W3) as [W4 [E4 F4]]. generalize dependent (step (IA 0 Oxor [0; 8]) s3); intros s4 W4 E4 F4.
  rewrite run_prog_of_list_cons. pose proof (step_xor_reg 0 0 23 s4 ltac:(lia) ltac:(lia) ltac:(lia) W4) as [W5 [E5 F5]]. generalize dependent (step (IA 0 Oxor [0; 23]) s4); intros s5 W5 E5 F5.
  rewrite run_prog_of_list_cons. pose proof (step_xor_reg 1 1 9 s5 ltac:(lia) ltac:(lia) ltac:(lia) W5) as [W6 [E6 F6]]. generalize dependent (step (IA 1 Oxor [1; 9]) s5); intros s6 W6 E6 F6.
  rewrite run_prog_of_list_cons. pose proof (step_xor_reg 1 1 25 s6 ltac:(lia) ltac:(lia) ltac:(lia) W6) as [W7 [E7 F7]]. generalize dependent (step (IA 1 Oxor [1; 25]) s6); intros s7 W7 E7 F7.
  rewrite run_prog_of_list_cons. pose proof (step_xor_reg 2 2 10 s7 ltac:(lia) ltac:(lia) ltac:(lia) W7) as [W8 [E8 F8]]. generalize dependent (step (IA 2 Oxor [2; 10]) s7); intros s8 W8 E8 F8.
  rewrite run_prog_of_list_cons. pose proof (step_xor_reg 2 2 17 s8 ltac:(lia) ltac:(lia) ltac:(lia) W8) as [W9 [E9 F9]]. generalize dependent (step (IA 2 Oxor [2; 17]) s8); intros s9 W9 E9 F9.
  rewrite run_prog_of_list_cons. pose proof (step_xor_reg 3 3 11 s9 ltac:(lia) ltac:(lia) ltac:(lia) W9) as [W10 [E10 F10]]. generalize dependent (step (IA 3 Oxor [3; 11]) s9); intros s10 W10 E10 F10.
  rewrite run_prog_of_list_cons. pose proof (step_xor_reg 3 3 27 s10 ltac:(lia) ltac:(lia) ltac:(lia) W10) as [W11 [E11 F11]]. generalize dependent (step (IA 3 Oxor [3; 27]) s10); intros s11 W11 E11 F11.
  rewrite run_prog_of_list_cons. pose proof (step_xor_reg 4 4 12 s11 ltac:(lia) ltac:(lia) ltac:(lia) W11) as [W12 [E12 F12]]. generalize dependent (step (IA 4 Oxor [4; 12]) s11); intros s12 W12 E12 F12.
  rewrite run_prog_of_list_cons. pose proof (step_xor_reg 4 4 28 s12 ltac:(lia) ltac:(lia) ltac:(lia) W12) as [W13 [E13 F13]]. generalize dependent (step (IA 4 Oxor [4; 28]) s12); intros s13 W13 E13 F13.
  rewrite run_prog_of_list_cons. pose proof (step_xor_reg 5 5 13 s13 ltac:(lia) ltac:(lia) ltac:(lia) W13) as [W14 [E14 F14]]. generalize dependent (step (IA 5 Oxor [5; 13]) s13); intros s14 W14 E14 F14.
  rewrite run_prog_of_list_cons. pose proof (step_xor_reg 5 5 20 s14 ltac:(lia) ltac:(lia) ltac:(lia) W14) as [W15 [E15 F15]]. generalize dependent (step (IA 5 Oxor [5; 20]) s14); intros s15 W15 E15 F15.
  rewrite run_prog_of_list_cons. pose proof (step_xor_reg 6 6 14 s15 ltac:(lia) ltac:(lia) ltac:(lia) W15) as [W16 [E16 F16]]. generalize dependent (step (IA 6 Oxor [6; 14]) s15); intros s16 W16 E16 F16.
  rewrite run_prog_of_list_cons. pose proof (step_xor_reg 6 6 21 s16 ltac:(lia) ltac:(lia) ltac:(lia) W16) as [W17 [E17 F17]]. generalize dependent (step (IA 6 Oxor [6; 21]) s16); intros s17 W17 E17 F17.
  rewrite run_prog_of_list_cons. pose proof (step_xor_reg 7 7 15 s17 ltac:(lia) ltac:(lia) ltac:(lia) W17) as [W18 [E18 F18]]. generalize dependent (step (IA 7 Oxor [7; 15]) s17); intros s18 W18 E18 F18.
  rewrite run_prog_of_list_cons, run_prog_of_list_nil. pose proof (step_xor_reg 7 7 22 s18 ltac:(lia) ltac:(lia) ltac:(lia) W18) as [W19 [E19 F19]]. generalize dependent (step (IA 7 Oxor [7; 22]) s18); intros s19 W19 E19 F19.
  split; [exact W19|].
  repeat split.
  - rewrite F19, F18, F17, F16, F15, F14, F13, F12, F11, F10, F9, F8, F7, F6 by lia.
    rewrite E5, E4, !F4, !F3, !F2, !F1 by lia. reflexivity.
  - rewrite F19, F18, F17, F16, F15, F14, F13, F12, F11, F10, F9, F8 by lia.
    rewrite E7, E6, !F6, !F5, !F4, !F3, !F2, E1, !F1 by lia. reflexivity.
  - rewrite F19, F18, F17, F16, F15, F14, F13, F12, F11, F10 by lia.
    rewrite E9, E8, !F8, !F7, !F6, !F5, !F4, !F3, !F2, !F1 by lia. reflexivity.
  - rewrite F19, F18, F17, F16, F15, F14, F13, F12 by lia.
    rewrite E11, E10, !F10, !F9, !F8, !F7, !F6, !F5, !F4, !F3, E2, !F2, !F1 by lia. reflexivity.
  - rewrite F19, F18, F17, F16, F15, F14 by lia.
    rewrite E13, E12, !F12, !F11, !F10, !F9, !F8, !F7, !F6, !F5, !F4, E3, !F3, !F2, !F1 by lia. reflexivity.
  - rewrite F19, F18, F17, F16 by lia.
    rewrite E15, E14, !F14, !F13, !F12, !F11, !F10, !F9, !F8, !F7, !F6, !F5, !F4, !F3, !F2, !F1 by lia. reflexivity.
  - rewrite F19, F18 by lia.
    rewrite E17, E16, !F16, !F15, !F14, !F13, !F12, !F11, !F10, !F9, !F8, !F7, !F6, !F5, !F4, !F3, !F2, !F1 by lia. reflexivity.
  - rewrite E19, E18, !F18, !F17, !F16, !F15, !F14, !F13, !F12, !F11, !F10, !F9, !F8, !F7, !F6, !F5, !F4, !F3, !F2, !F1 by lia. reflexivity.
Qed.

Theorem mixcolumns_stage_correct : forall st,
  wf_aes_state st ->
  wf_aes_state (run mixcolumns_prog st) /\
  forall j, j < 8 ->
    bs_block (run mixcolumns_prog st) j = aes_mixcolumns (bs_block st j).
Proof.
  intros st Hwf.
  unfold mixcolumns_prog, mixcolumns_instrs.
  rewrite run_prog_of_list_app.
  pose proof (mc_all_slices 8 st (le_n 8) Hwf) as [Hwf1 [Hpres1 Htu]].
  set (s1 := run (prog_of_list (concat (map mc_slice_instrs (seq 0 8)))) st) in *.
  pose proof (mc_tail_spec s1 Hwf1) as [Hfin_wf [R0 [R1 [R2 [R3 [R4 [R5 [R6 R7]]]]]]]].
  destruct Hwf1 as [Hl1 Hw1].
  split; [exact Hfin_wf|].
  intros j Hj. unfold bs_block, aes_mixcolumns.
  apply map_ext_in. intros p Hin. apply in_seq in Hin. destruct Hin as [_ Hp]. simpl in Hp.
  set (c := p / 4). set (r := p mod 4).
  assert (H0 : 4 * c + r < 16) by (unfold c, r; pose proof (Nat.div_mod_eq p 4); lia).
  assert (H1 : 4 * c + (r + 1) mod 4 < 16) by (pose proof (Nat.mod_upper_bound (r + 1) 4 ltac:(lia)); unfold c; lia).
  assert (H2 : 4 * c + (r + 2) mod 4 < 16) by (pose proof (Nat.mod_upper_bound (r + 2) 4 ltac:(lia)); unfold c; lia).
  assert (H3 : 4 * c + (r + 3) mod 4 < 16) by (pose proof (Nat.mod_upper_bound (r + 3) 4 ltac:(lia)); unfold c; lia).
  rewrite !nth_map_lt with (d := 0) by (rewrite seq_length; assumption).
  rewrite !nth_seq by assumption. rewrite !Nat.add_0_l.
  set (s0 := bs_byte st j (4 * c + r)).
  set (s1b := bs_byte st j (4 * c + (r + 1) mod 4)).
  set (s2 := bs_byte st j (4 * c + (r + 2) mod 4)).
  set (s3 := bs_byte st j (4 * c + (r + 3) mod 4)).
  assert (Hs0 : s0 < 256) by (apply bs_byte_lt256).
  assert (Hs1 : s1b < 256) by (apply bs_byte_lt256).
  assert (Hs2 : s2 < 256) by (apply bs_byte_lt256).
  assert (Hs3 : s3 < 256) by (apply bs_byte_lt256).
  assert (Hmc_lt : mc_byte s0 s1b s2 s3 < 256).
  { unfold mc_byte. apply lxor_lt256.
    - apply lxor_lt256; [rewrite gf_mul2_eq_xtime by exact Hs0; apply gf_xtime_lt256; exact Hs0|].
      rewrite gf_mul3_eq_xtime_xor by exact Hs1. apply lxor_lt256; [apply gf_xtime_lt256; exact Hs1 | exact Hs1].
    - apply lxor_lt256; assumption. }
  rewrite <- (of_bits_bits 8 (mc_byte s0 s1b s2 s3) Hmc_lt).
  unfold bs_byte. f_equal.
  apply nth_ext with (d := false); [rewrite map_length, seq_length, bits_length; reflexivity|].
  intros b Hb. rewrite map_length, seq_length in Hb.
  rewrite nth_map_lt with (d := 0) by (rewrite seq_length; exact Hb).
  rewrite nth_seq by exact Hb. rewrite Nat.add_0_l.
  rewrite bits_mc_byte by assumption.
  rewrite bits_gf_xtime by (try apply lxor_lt256; assumption).
  unfold xtime_bit_spec.
  assert (Hux : forall k, k < 8 ->
    nth k (bits 8 (Nat.lxor s0 s1b)) false = nth (8 * p + j) (get_reg (16 + k) s1) false).
  { intros k Hk. rewrite bit_of_lxor by assumption.
    unfold s0, s1b. rewrite !nth_bits_bs_byte by exact Hk.
    destruct (Htu k p j Hk Hp Hj) as [_ Hu]. rewrite Hu. reflexivity. }
  assert (Htx : forall k, k < 8 ->
    xorb (nth k (bits 8 s0) false)
         (xorb (xorb (nth k (bits 8 s1b) false) (nth k (bits 8 s2) false))
               (nth k (bits 8 s3) false)) =
    nth (8 * p + j) (get_reg (8 + k) s1) false).
  { intros k Hk. unfold s0, s1b, s2, s3. rewrite !nth_bits_bs_byte by exact Hk.
    destruct (Htu k p j Hk Hp Hj) as [Ht _]. rewrite Ht. reflexivity. }
  assert (H0x : forall k, k < 8 ->
    nth k (bits 8 s0) false = nth (8 * p + j) (get_reg k s1) false).
  { intros k Hk. unfold s0. rewrite nth_bits_bs_byte by exact Hk.
    rewrite Hpres1 by exact Hk.
    replace (4 * c + r) with p by (unfold c, r; pose proof (Nat.div_mod_eq p 4); lia).
    reflexivity. }
  assert (Hvx : forall a b0, length a = 128 -> length b0 = 128 ->
    nth (8 * p + j) (v_xor a b0) false = xorb (nth (8 * p + j) a false) (nth (8 * p + j) b0 false)).
  { intros a b0 Ha Hb0. unfold v_xor. rewrite nth_zip_bb by lia. reflexivity. }
  do 8 (destruct b as [|b];
    [ first [ rewrite R0 | rewrite R1 | rewrite R2 | rewrite R3
            | rewrite R4 | rewrite R5 | rewrite R6 | rewrite R7 ];
      rewrite !Hvx by (try (apply length_v_xor; apply Hw1; lia); apply Hw1; lia);
      try rewrite Htx by lia;
      try rewrite H0x by lia;
      try rewrite !Hux by lia;
      reflexivity | ]).
  exfalso; lia.
Qed.

(** ** 8. Stage 4: [add_rk_prog] computes [aes_addroundkey] *)

Definition rk_arena_ok (rks : nat -> list nat) (mem : nat -> nat) : Prop :=
  forall round b p, round <= 14 -> b < 8 -> p < 16 ->
    nth p (rks round) 0 < 256 /\
    mem (128 * round + 16 * b + p) =
      if nth b (bits 8 (nth p (rks round) 0)) false then 255 else 0.

Lemma bits8_255_0 : forall (flag : bool) j, j < 8 ->
  nth j (bits 8 (if flag then 255 else 0)) false = flag.
Proof.
  intros [|] j Hj; do 8 (destruct j as [|j]; [vm_compute; reflexivity | ]); exfalso; lia.
Qed.

Lemma add_rk_stage_correct : forall rks stride disp idx round st,
  disp + stride * idx = 128 * round ->
  round <= 14 ->
  wf_aes_state st ->
  rk_arena_ok rks (arena st) ->
  wf_aes_state (run_idx idx (add_rk_prog stride disp) st) /\
  arena (run_idx idx (add_rk_prog stride disp) st) = arena st /\
  forall j, j < 8 ->
    bs_block (run_idx idx (add_rk_prog stride disp) st) j =
    aes_addroundkey (bs_block st j) (rks round).
Proof.
  intros rks stride disp idx round st Haddr Hround [Hlen Hwf] Hark.
  assert (Hstep : forall b s,
    b < 8 -> wf_aes_state s -> arena s = arena st ->
    let s' := run_idx idx (prog_of_list [IA 8 (Oload_rel stride (disp + 16 * b)) []; IA b Oxor [b; 8]]) s in
    wf_aes_state s' /\
    arena s' = arena st /\
    (forall r, r < 8 -> r <> b -> get_reg r s' = get_reg r s) /\
    (forall p j, p < 16 -> j < 8 ->
      nth (8 * p + j) (get_reg b s') false =
      xorb (nth (8 * p + j) (get_reg b s) false)
           (nth b (bits 8 (nth p (rks round) 0)) false))).
  { intros b s Hb [Hls Hws] Hars s'.
    unfold s', wf_aes_state, prog_of_list, run_idx, step_idx, set_reg, op_sem_idx, get_reg in *.
    cbn [regs arena map].
    set (loaded := concat (map (fun k => bits 8 (arena s (disp + 16 * b + stride * idx + k))) (seq 0 16))).
    assert (Hll : length loaded = 128).
    { unfold loaded. rewrite (length_concat_const _ 8).
      - rewrite map_length, seq_length. reflexivity.
      - intros x Hin. apply in_map_iff in Hin. destruct Hin as [k [<- _]]. apply bits_length. }
    split; [split|].
    - rewrite !set_nth_length. exact Hls.
    - intros r Hr. destruct (Nat.eq_dec r b) as [->|Hne].
      + rewrite nth_set_nth_eq by (rewrite ?set_nth_length; lia).
        rewrite nth_set_nth_neq by lia. rewrite nth_set_nth_eq by (rewrite ?set_nth_length; lia).
        apply length_v_xor; [apply Hws; lia | exact Hll].
      + rewrite nth_set_nth_neq by lia.
        destruct (Nat.eq_dec r 8) as [->|Hne8].
        * rewrite nth_set_nth_eq by lia. exact Hll.
        * rewrite nth_set_nth_neq by lia. apply Hws; exact Hr.
    - split; [exact Hars|].
      split; [intros r Hr Hne; rewrite !nth_set_nth_neq by lia; reflexivity|].
      intros p j Hp Hj.
      rewrite nth_set_nth_eq by (rewrite ?set_nth_length; lia).
      rewrite nth_set_nth_neq by lia. rewrite nth_set_nth_eq by (rewrite ?set_nth_length; lia).
      unfold v_xor. rewrite nth_zip_bb by (try (rewrite (Hws b ltac:(lia))); lia).
      f_equal.
      rewrite <- nth_byte_at by assumption.
      unfold loaded.
      rewrite byte_at_concat.
      + rewrite nth_map_lt with (d := 0) by (rewrite seq_length; exact Hp).
        rewrite nth_seq by exact Hp. rewrite Nat.add_0_l.
        rewrite Hars.
        replace (disp + 16 * b + stride * idx + p) with (128 * round + 16 * b + p) by lia.
        destruct (Hark round b p Hround Hb Hp) as [_ Hmem].
        rewrite Hmem. apply bits8_255_0; exact Hj.
      + intros x Hin. apply in_map_iff in Hin. destruct Hin as [k [<- _]]. apply bits_length.
      + rewrite map_length, seq_length. exact Hp. }
  assert (Hloop : forall k, k <= 8 ->
    let s' := run_idx idx (prog_of_list (concat (map (fun b => [IA 8 (Oload_rel stride (disp + 16 * b)) []; IA b Oxor [b; 8]]) (seq 0 k)))) st in
    wf_aes_state s' /\
    arena s' = arena st /\
    (forall r, k <= r -> r < 8 -> get_reg r s' = get_reg r st) /\
    (forall b p j, b < k -> p < 16 -> j < 8 ->
      nth (8 * p + j) (get_reg b s') false =
      xorb (nth (8 * p + j) (get_reg b st) false)
           (nth b (bits 8 (nth p (rks round) 0)) false))).
  { intros k. induction k as [|k IH]; intros Hk.
    - simpl. split; [split; assumption | split; [reflexivity | split; [reflexivity | intros b ? ? Hb; lia]]].
    - rewrite seq_S, map_app, concat_app, run_idx_prog_of_list_app.
      cbn [map concat]. rewrite app_nil_r.
      destruct (IH ltac:(lia)) as [Hwf1 [Har1 [Hpres1 Hxor1]]].
      set (s1 := run_idx idx (prog_of_list (concat (map (fun b => [IA 8 (Oload_rel stride (disp + 16 * b)) []; IA b Oxor [b; 8]]) (seq 0 k)))) st) in *.
      destruct (Hstep k s1 ltac:(lia) Hwf1 Har1) as [Hwf2 [Har2 [Hpres2 Hxor2]]].
      split; [exact Hwf2 | split; [exact Har2 | split]].
      + intros r Hr1 Hr2. rewrite Hpres2 by lia. apply Hpres1; lia.
      + intros b p j Hb Hp Hj.
        destruct (Nat.eq_dec b k) as [->|Hne].
        * rewrite Hxor2 by assumption. rewrite Hpres1 by lia. reflexivity.
        * rewrite Hpres2 by lia. apply Hxor1; lia. }
  destruct (Hloop 8 (le_n 8)) as [Hwf' [Har' [_ Hxor]]].
  unfold add_rk_prog, add_rk_instrs.
  split; [exact Hwf' | split; [exact Har' |]].
  intros j Hj. unfold bs_block, aes_addroundkey.
  apply map_ext_in. intros p Hin. apply in_seq in Hin. destruct Hin as [_ Hp]. simpl in Hp.
  rewrite nth_map_lt with (d := 0) by (rewrite seq_length; exact Hp).
  rewrite nth_seq by exact Hp. rewrite Nat.add_0_l.
  destruct (Hark round 0 p Hround ltac:(lia) Hp) as [Hrk_lt _].
  assert (Hbs_lt : bs_byte st j p < 256) by (apply bs_byte_lt256).
  assert (Hxor_lt : Nat.lxor (bs_byte st j p) (nth p (rks round) 0) < 256)
    by (apply lxor_lt256; assumption).
  rewrite <- (of_bits_bits 8 _ Hxor_lt).
  unfold bs_byte at 1. f_equal.
  apply nth_ext with (d := false); [rewrite map_length, seq_length, bits_length; reflexivity|].
  intros b Hb. rewrite map_length, seq_length in Hb.
  rewrite nth_map_lt with (d := 0) by (rewrite seq_length; exact Hb).
  rewrite nth_seq by exact Hb. rewrite Nat.add_0_l.
  rewrite bit_of_lxor by assumption.
  rewrite nth_bits_bs_byte by exact Hb.
  apply Hxor; assumption.
Qed.

(** ** 9. Full 14-round [aes_batch_prog] correctness *)

Lemma sbox_preserves_arena : forall st, arena (run sbox_prog st) = arena st.
Proof.
  intros st. unfold sbox_prog, sbox_comp.
  assert (H : forall gs s, arena (run (trace (build_comp gs)) s) = arena s).
  { induction gs as [|[[d o] sc] tl IH]; intros s; simpl; [reflexivity|].
    change (arena (run (trace (build_comp tl)) (step (IA d o sc) s)) = arena s).
    rewrite IH. reflexivity. }
  apply H.
Qed.

Lemma shiftrows_preserves_arena : forall st, arena (run shiftrows_prog st) = arena st.
Proof.
  intros st. unfold shiftrows_prog, shiftrows_instrs. reflexivity.
Qed.

Lemma mixcolumns_preserves_arena : forall st, arena (run mixcolumns_prog st) = arena st.
Proof.
  intros st. unfold mixcolumns_prog, mixcolumns_instrs.
  assert (H : forall l s,
    forallb (fun i => match i with IA _ _ _ => true | IStore _ _ => false end) l = true ->
    arena (run (prog_of_list l) s) = arena s).
  { induction l as [|i tl IH]; intros s Hf; simpl in *; [reflexivity|].
    destruct i; [|discriminate].
    change (arena (run (prog_of_list tl) (step (IA dst o srcs) s)) = arena s).
    rewrite IH by exact Hf. reflexivity. }
  apply H. vm_compute. reflexivity.
Qed.

Local Opaque sbox_prog shiftrows_prog mixcolumns_prog add_rk_prog.

Lemma aes_rounds_S : forall rks start count blk,
  aes_rounds rks start (S count) blk =
  aes_rounds rks (S start) count (aes_round (rks start) blk).
Proof.
  intros rks start count blk.
  Local Opaque aes_round.
  reflexivity.
Qed.

Lemma pfor_correct : forall (rks : nat -> list nat) (body : prog),
  (forall idx st, idx <= 13 -> wf_aes_state st -> rk_arena_ok rks (arena st) ->
    wf_aes_state (run_idx idx body st) /\
    arena (run_idx idx body st) = arena st /\
    forall j, j < 8 -> bs_block (run_idx idx body st) j = aes_round (rks idx) (bs_block st j)) ->
  forall count start st,
    start + count <= 14 -> wf_aes_state st -> rk_arena_ok rks (arena st) ->
    wf_aes_state (run (pfor start count body) st) /\
    arena (run (pfor start count body) st) = arena st /\
    forall j, j < 8 -> bs_block (run (pfor start count body) st) j = aes_rounds rks start count (bs_block st j).
Proof.
  intros rks body Hstep count.
  induction count as [|count IH]; intros start st Hbd Hwf Hark.
  - simpl. split; [exact Hwf | split; [reflexivity | reflexivity]].
  - unfold run. rewrite run_idx_pfor_succ.
    destruct (Hstep start st ltac:(lia) Hwf Hark) as [Hwf1 [Har1 Hs1]].
    assert (Hark1 : rk_arena_ok rks (arena (run_idx start body st))) by (rewrite Har1; exact Hark).
    destruct (IH (S start) (run_idx start body st) ltac:(lia) Hwf1 Hark1) as [Hwf2 [Har2 Hs2]].
    unfold run in Hwf2, Har2, Hs2.
    split; [exact Hwf2 | split; [rewrite Har2, Har1; reflexivity |]].
    intros j Hj. rewrite aes_rounds_S. rewrite Hs2, Hs1 by exact Hj. reflexivity.
Qed.

Local Transparent aes_round.

Lemma aes_body_correct : forall rks idx st,
  idx <= 13 -> wf_aes_state st -> rk_arena_ok rks (arena st) ->
  let body := pseq sbox_prog (pseq shiftrows_prog (pseq mixcolumns_prog (add_rk_prog 128 0))) in
  wf_aes_state (run_idx idx body st) /\
  arena (run_idx idx body st) = arena st /\
  forall j, j < 8 -> bs_block (run_idx idx body st) j = aes_round (rks idx) (bs_block st j).
Proof.
  intros rks idx st Hidx Hwf Hark body.
  unfold body. rewrite !run_idx_pseq.
  rewrite (run_idx_no_idx idx sbox_prog _ sbox_prog_no_idx).
  rewrite (run_idx_no_idx idx shiftrows_prog _ shiftrows_prog_no_idx).
  rewrite (run_idx_no_idx idx mixcolumns_prog _ mixcolumns_prog_no_idx).
  destruct (sbox_stage_correct st Hwf) as [Hwf1 Hs1].
  destruct (shiftrows_stage_correct _ Hwf1) as [Hwf2 Hs2].
  destruct (mixcolumns_stage_correct _ Hwf2) as [Hwf3 Hs3].
  assert (Har3 : arena (run mixcolumns_prog (run shiftrows_prog (run sbox_prog st))) = arena st).
  { rewrite mixcolumns_preserves_arena, shiftrows_preserves_arena, sbox_preserves_arena. reflexivity. }
  assert (Hark3 : rk_arena_ok rks (arena (run mixcolumns_prog (run shiftrows_prog (run sbox_prog st))))).
  { rewrite Har3. exact Hark. }
  destruct (add_rk_stage_correct rks 128 0 idx idx _ ltac:(lia) ltac:(lia) Hwf3 Hark3)
    as [Hwf4 [Har4 Hs4]].
  split; [exact Hwf4 | split; [rewrite Har4, Har3; reflexivity |]].
  intros j Hj. rewrite Hs4, Hs3, Hs2, Hs1 by exact Hj. reflexivity.
Qed.

Theorem aes_batch_prog_correct : forall rks st,
  wf_aes_state st ->
  rk_arena_ok rks (arena st) ->
  wf_aes_state (run aes_batch_prog st) /\
  forall j, j < 8 ->
    bs_block (run aes_batch_prog st) j = aes256_encrypt rks (bs_block st j).
Proof.
  intros rks st Hwf Hark.
  unfold aes_batch_prog. rewrite !run_pseq.
  set (s0 := run (add_rk_prog 0 0) st).
  set (s13 := run (pfor 1 13 (pseq sbox_prog (pseq shiftrows_prog (pseq mixcolumns_prog (add_rk_prog 128 0))))) s0).
  set (s14a := run sbox_prog s13).
  set (s14b := run shiftrows_prog s14a).
  destruct (add_rk_stage_correct rks 0 0 0 0 st ltac:(lia) ltac:(lia) Hwf Hark)
    as [Hwf0 [Har0 Hs0]].
  change (run_idx 0 (add_rk_prog 0 0) st) with s0 in Hwf0, Har0, Hs0.
  assert (Hark0 : rk_arena_ok rks (arena s0)) by (rewrite Har0; exact Hark).
  destruct (pfor_correct rks _ (aes_body_correct rks) 13 1 s0 ltac:(lia) Hwf0 Hark0)
    as [Hwf13 [Har13 Hs13]].
  fold s13 in Hwf13, Har13, Hs13.
  destruct (sbox_stage_correct s13 Hwf13) as [Hwf14a Hs14a].
  fold s14a in Hwf14a, Hs14a.
  destruct (shiftrows_stage_correct s14a Hwf14a) as [Hwf14b Hs14b].
  fold s14b in Hwf14b, Hs14b.
  assert (Har14b : arena s14b = arena st).
  { unfold s14b, s14a. rewrite shiftrows_preserves_arena, sbox_preserves_arena, Har13, Har0. reflexivity. }
  assert (Hark14b : rk_arena_ok rks (arena s14b)) by (rewrite Har14b; exact Hark).
  destruct (add_rk_stage_correct rks 0 1792 0 14 s14b ltac:(lia) ltac:(lia) Hwf14b Hark14b)
    as [Hwf14 [_ Hs14]].
  change (run_idx 0 (add_rk_prog 0 1792) s14b) with (run (add_rk_prog 0 1792) s14b) in Hwf14, Hs14.
  split; [exact Hwf14|].
  intros j Hj.
  unfold aes256_encrypt, aes_final_round.
  rewrite Hs14, Hs14b, Hs14a, Hs13, Hs0 by exact Hj.
  reflexivity.
Qed.

Print Assumptions shiftrows_stage_correct.
Print Assumptions mixcolumns_stage_correct.
Print Assumptions aes_batch_prog_correct.
