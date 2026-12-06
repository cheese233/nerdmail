(** * NmCtr — counter_group_prog equals the 8-block GCM counter schedule.

    Part of P20 (docs/KERNELGEN.md).  Proves that [NmGen.counter_group_prog]
    preserves the 12 nonce bytes of [bases[0..7]] and places the big-endian
    32-bit counters [(c0 + j) mod 2^32] (for [j = 0..7]) into bytes [12..15]
    in canonical bitsliced order:
    - for [p < 12]: bit [8*p + j] of [st'[b]] = bit [8*p + j] of [bases[b]]
    - for [12 <= p < 16]: bit [8*p + j] of [st'[b]] =
        bit [8*(15 - p) + b] of [bits 32 ((c0 + j) mod 2^32)].

    Proof-only theory: built by the Coq gate, not extracted. *)

From Coq Require Import List Bool PeanoNat Lia.
Import ListNotations.
Require Import NmSimd.
Require Import NmGen.
Require Import NmTp8.
Require Import NmS2b.

(** ** 1. Arithmetic helpers (no unary evaluation of [pow2 32]) *)

Lemma of_bits_bits_mod : forall k w,
  of_bits (bits k w) = w mod pow2 k.
Proof.
  induction k as [|k IH]; intros w.
  - change (0 = w mod 1). rewrite Nat.mod_1_r. reflexivity.
  - change (b2n (bit_of w) + 2 * of_bits (bits k (w / 2)) = w mod pow2 (S k)).
    rewrite b2n_bit_of, IH, pow2_succ.
    pose proof (pow2_pos k) as Hpk.
    pose proof (Nat.div_mod_eq w 2) as H1.
    pose proof (Nat.div_mod_eq (w / 2) (pow2 k)) as H2.
    pose proof (Nat.mod_upper_bound w 2 ltac:(lia)) as Hm1.
    pose proof (Nat.mod_upper_bound (w / 2) (pow2 k) ltac:(lia)) as Hm2.
    apply (Nat.mod_unique w (2 * pow2 k) ((w / 2) / pow2 k));
      [lia | rewrite <- Nat.mul_assoc; lia].
Qed.

Lemma lane32_splat32 : forall k c,
  k < 4 -> lane32 k (v_splat32 c) = c mod pow2 32.
Proof.
  intros k c Hk. unfold lane32, v_splat32.
  assert (Hb : length (bits 32 c) = 32) by apply bits_length.
  destruct k as [|[|[|[|?]]]]; try lia.
  - change (32 * 0) with 0. rewrite skipn_O.
    rewrite firstn_app_len by exact Hb. apply of_bits_bits_mod.
  - change (32 * 1) with 32.
    rewrite skipn_app, skipn_all2 by lia. rewrite Hb, Nat.sub_diag, skipn_O, app_nil_l.
    rewrite firstn_app_len by exact Hb. apply of_bits_bits_mod.
  - change (32 * 2) with 64. rewrite app_assoc.
    assert (H64 : length (bits 32 c ++ bits 32 c) = 64) by (rewrite app_length, Hb; lia).
    rewrite skipn_app, skipn_all2 by lia. rewrite H64, Nat.sub_diag, skipn_O, app_nil_l.
    rewrite firstn_app_len by exact Hb. apply of_bits_bits_mod.
  - change (32 * 3) with 96. rewrite !app_assoc.
    assert (H96 : length (((bits 32 c ++ bits 32 c) ++ bits 32 c)) = 96)
      by (rewrite !app_length, Hb; lia).
    rewrite skipn_app, skipn_all2 by lia. rewrite H96, Nat.sub_diag, skipn_O, app_nil_l.
    rewrite <- Hb, firstn_self. apply of_bits_bits_mod.
Qed.

Lemma lane32_ctr_off_lo : forall k, k < 4 -> lane32 k ctr_off_lo = k.
Proof.
  intros k Hk. do 4 (destruct k as [|k]; [vm_compute; reflexivity | ]). exfalso; lia.
Qed.

Lemma lane32_ctr_off_hi : forall k, k < 4 -> lane32 k ctr_off_hi = 4 + k.
Proof.
  intros k Hk. do 4 (destruct k as [|k]; [vm_compute; reflexivity | ]). exfalso; lia.
Qed.

Lemma length_v_splat32 : forall c, length (v_splat32 c) = 128.
Proof.
  intros c. unfold v_splat32. rewrite !app_length, !bits_length. reflexivity.
Qed.

Lemma length_v_add32 : forall a b, length (v_add32 a b) = 128.
Proof.
  intros a b. unfold v_add32. rewrite !app_length, !bits_length. reflexivity.
Qed.

Lemma byte_at_v_add32 : forall a b k m,
  k < 4 -> m < 4 ->
  byte_at (4 * k + m) (v_add32 a b) =
  firstn 8 (skipn (8 * m) (bits 32 ((lane32 k a + lane32 k b) mod pow2 32))).
Proof.
  intros a b k m Hk Hm. unfold v_add32, byte_at.
  set (w0 := bits 32 ((lane32 0 a + lane32 0 b) mod pow2 32)).
  set (w1 := bits 32 ((lane32 1 a + lane32 1 b) mod pow2 32)).
  set (w2 := bits 32 ((lane32 2 a + lane32 2 b) mod pow2 32)).
  set (w3 := bits 32 ((lane32 3 a + lane32 3 b) mod pow2 32)).
  assert (H0 : length w0 = 32) by apply bits_length.
  assert (H1 : length w1 = 32) by apply bits_length.
  assert (H2 : length w2 = 32) by apply bits_length.
  assert (H3 : length w3 = 32) by apply bits_length.
  destruct k as [|[|[|[|?]]]]; try lia.
  - replace (8 * (4 * 0 + m)) with (8 * m) by lia.
    rewrite skipn_app, firstn_app.
    assert (Hz : 8 - length (skipn (8 * m) w0) = 0) by (rewrite skipn_length, H0; lia).
    rewrite Hz, firstn_O, app_nil_r. reflexivity.
  - replace (8 * (4 * 1 + m)) with (32 + 8 * m) by lia.
    rewrite skipn_app, skipn_all2 by lia. rewrite app_nil_l, H0.
    replace (32 + 8 * m - 32) with (8 * m) by lia.
    rewrite skipn_app, firstn_app.
    assert (Hz : 8 - length (skipn (8 * m) w1) = 0) by (rewrite skipn_length, H1; lia).
    rewrite Hz, firstn_O, app_nil_r. reflexivity.
  - rewrite app_assoc.
    assert (H01 : length (w0 ++ w1) = 64) by (rewrite app_length, H0, H1; lia).
    replace (8 * (4 * 2 + m)) with (64 + 8 * m) by lia.
    rewrite skipn_app, skipn_all2 by lia. rewrite app_nil_l, H01.
    replace (64 + 8 * m - 64) with (8 * m) by lia.
    rewrite skipn_app, firstn_app.
    assert (Hz : 8 - length (skipn (8 * m) w2) = 0) by (rewrite skipn_length, H2; lia).
    rewrite Hz, firstn_O, app_nil_r. reflexivity.
  - rewrite !app_assoc.
    assert (H012 : length ((w0 ++ w1) ++ w2) = 96) by (rewrite !app_length, H0, H1, H2; lia).
    replace (8 * (4 * 3 + m)) with (96 + 8 * m) by lia.
    rewrite skipn_app, skipn_all2 by lia. rewrite app_nil_l, H012.
    replace (96 + 8 * m - 96) with (8 * m) by lia. reflexivity.
Qed.

(** ** 2. Relocated [tp8_at] equals [v_tp8x2] on the target register *)

Lemma tp8_stage_at_run : forall r_v r_t r_m r_s r_x k M st,
  r_v < length (regs st) -> r_t < length (regs st) ->
  r_m < length (regs st) -> r_s < length (regs st) -> r_x < length (regs st) ->
  r_v <> r_t -> r_v <> r_m -> r_v <> r_s -> r_v <> r_x ->
  r_t <> r_m -> r_t <> r_s -> r_t <> r_x ->
  r_m <> r_s -> r_m <> r_x -> r_s <> r_x ->
  let st' := run (prog_of_list (tp8_instrs_at r_v r_t r_m r_s r_x k M)) st in
  let v := get_reg r_v st in
  let t := v_and (v_xor v (v_shr64 k v)) M in
  length (regs st') = length (regs st) /\
  get_reg r_v st' = v_xor (v_xor v t) (v_shl64 k t) /\
  (forall r, r <> r_v -> r <> r_t -> r <> r_m -> r <> r_s -> r <> r_x ->
    get_reg r st' = get_reg r st).
Proof.
  intros r_v r_t r_m r_s r_x k M st Hv Ht Hm Hs Hx
    Hvt Hvm Hvs Hvx Htm Hts Htx Hms Hmx Hsx.
  unfold tp8_instrs_at, prog_of_list, run, run_idx, step_idx, set_reg, op_sem_idx, get_reg.
  simpl.
  repeat split.
  - rewrite !set_nth_length. reflexivity.
  - repeat match goal with
    | |- context [nth ?m (set_nth ?n _ _) _] =>
        first [ rewrite (nth_set_nth_eq _ n) by (rewrite ?set_nth_length; lia)
              | rewrite (nth_set_nth_neq _ n m) by lia ]
    end.
    reflexivity.
  - intros r H1 H2 H3 H4 H5.
    rewrite !nth_set_nth_neq by lia. reflexivity.
Qed.

Lemma tp8_at_correct : forall r_v r_t r_m r_s r_x st,
  r_v < length (regs st) -> r_t < length (regs st) ->
  r_m < length (regs st) -> r_s < length (regs st) -> r_x < length (regs st) ->
  r_v <> r_t -> r_v <> r_m -> r_v <> r_s -> r_v <> r_x ->
  r_t <> r_m -> r_t <> r_s -> r_t <> r_x ->
  r_m <> r_s -> r_m <> r_x -> r_s <> r_x ->
  length (get_reg r_v st) = 128 ->
  let st' := run (prog_of_list (tp8_at r_v r_t r_m r_s r_x)) st in
  length (regs st') = length (regs st) /\
  get_reg r_v st' = v_tp8x2 (get_reg r_v st) /\
  (forall r, r <> r_v -> r <> r_t -> r <> r_m -> r <> r_s -> r <> r_x ->
    get_reg r st' = get_reg r st).
Proof.
  intros r_v r_t r_m r_s r_x st Hv Ht Hm Hs Hx
    Hvt Hvm Hvs Hvx Htm Hts Htx Hms Hmx Hsx Hlenv.
  unfold tp8_at. rewrite !run_prog_of_list_app.
  pose proof (tp8_stage_at_run r_v r_t r_m r_s r_x 7 tp8_M1 st
    Hv Ht Hm Hs Hx Hvt Hvm Hvs Hvx Htm Hts Htx Hms Hmx Hsx) as [L1 [V1 F1]].
  set (s1 := run (prog_of_list (tp8_instrs_at r_v r_t r_m r_s r_x 7 tp8_M1)) st) in *.
  pose proof (tp8_stage_at_run r_v r_t r_m r_s r_x 14 tp8_M2 s1
    ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia)
    Hvt Hvm Hvs Hvx Htm Hts Htx Hms Hmx Hsx) as [L2 [V2 F2]].
  set (s2 := run (prog_of_list (tp8_instrs_at r_v r_t r_m r_s r_x 14 tp8_M2)) s1) in *.
  pose proof (tp8_stage_at_run r_v r_t r_m r_s r_x 28 tp8_M3 s2
    ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia)
    Hvt Hvm Hvs Hvx Htm Hts Htx Hms Hmx Hsx) as [L3 [V3 F3]].
  repeat split.
  - lia.
  - rewrite V3, V2, V1.
    set (v := get_reg r_v st) in *.
    pose proof (transpose8_prog_correct v Hlenv) as Htp.
    rewrite <- Htp.
    unfold run_prog, transpose8_prog. rewrite !run_prog_of_list_app.
    assert (Hlen0 : length (regs (NmGen.init1 v)) = 16) by reflexivity.
    pose proof (tp8_stage_at_run 0 1 2 3 4 7 tp8_M1 (NmGen.init1 v)
      ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia)
      ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia)
      ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia)) as [La [Va _]].
    set (u1 := run (prog_of_list (tp8_instrs 7 tp8_M1)) (NmGen.init1 v)).
    assert (Hu1 : run (prog_of_list (tp8_instrs_at 0 1 2 3 4 7 tp8_M1)) (NmGen.init1 v) = u1)
      by reflexivity.
    rewrite Hu1 in La, Va.
    pose proof (tp8_stage_at_run 0 1 2 3 4 14 tp8_M2 u1
      ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia)
      ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia)
      ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia)) as [Lb [Vb _]].
    set (u2 := run (prog_of_list (tp8_instrs 14 tp8_M2)) u1).
    assert (Hu2 : run (prog_of_list (tp8_instrs_at 0 1 2 3 4 14 tp8_M2)) u1 = u2)
      by reflexivity.
    rewrite Hu2 in Lb, Vb.
    pose proof (tp8_stage_at_run 0 1 2 3 4 28 tp8_M3 u2
      ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia)
      ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia)
      ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia)) as [_ [Vc _]].
    change (prog_of_list (tp8_instrs 28 tp8_M3))
      with (prog_of_list (tp8_instrs_at 0 1 2 3 4 28 tp8_M3)).
    rewrite Vc, Vb, Va.
    replace (get_reg 0 (NmGen.init1 v)) with v by reflexivity.
    reflexivity.
  - intros r H1 H2 H3 H4 H5. rewrite F3, F2, F1 by assumption. reflexivity.
Qed.

(** ** 3. Tail shuffle network of [counter_group_prog] *)

Definition ctr_tail_instrs : list instr := [
  IA 15 (Oshuffle sh_int) [13; 13];
  IA 16 (Oshuffle sh_int) [14; 14];
  IA 17 (Oshuffle sh_w0)  [15; 16];
  IA 18 (Oshuffle sh_w1)  [15; 16];
  IA 0  (Oshuffle (sh_splice_ctr 0)) [0; 17];
  IA 1  (Oshuffle (sh_splice_ctr 1)) [1; 17];
  IA 2  (Oshuffle (sh_splice_ctr 2)) [2; 17];
  IA 3  (Oshuffle (sh_splice_ctr 3)) [3; 17];
  IA 4  (Oshuffle (sh_splice_ctr 0)) [4; 18];
  IA 5  (Oshuffle (sh_splice_ctr 1)) [5; 18];
  IA 6  (Oshuffle (sh_splice_ctr 2)) [6; 18];
  IA 7  (Oshuffle (sh_splice_ctr 3)) [7; 18]
].

Lemma ctr_tail_wf : shuffles_wf 19 ctr_tail_instrs = true.
Proof. vm_compute. reflexivity. Qed.

Definition ctr_tail_expected : list (list (nat * nat)) :=
  map (fun b =>
    map (fun p =>
      if p <? 12 then (b, p)
      else if p =? 12 then (13, b)
      else if p =? 13 then (13, 8 + b)
      else if p =? 14 then (14, b)
      else (14, 8 + b))
      (seq 0 16))
    (seq 0 8).

Lemma ctr_tail_sym_eq :
  firstn 8 (sym_run ctr_tail_instrs (sym_init 19)) = ctr_tail_expected.
Proof. vm_compute. reflexivity. Qed.

(** ** 4. Main theorem: [counter_group_prog_correct] *)

Definition ctr_init (bases : list Vec128) (c0 : nat) : state :=
  mkState (firstn 8 bases ++ [v_splat32 c0] ++ repeat v_zero 10) (fun _ => 0).

Lemma ctr_init_len : forall bases c0,
  length bases = 8 -> length (regs (ctr_init bases c0)) = 19.
Proof.
  intros bases c0 Hlen. unfold ctr_init. cbn [regs].
  rewrite app_length, firstn_length, Hlen. reflexivity.
Qed.

Lemma ctr_init_base : forall bases c0 b,
  length bases = 8 -> b < 8 ->
  get_reg b (ctr_init bases c0) = nth b bases v_zero.
Proof.
  intros bases c0 b Hlen Hb. unfold ctr_init, get_reg. cbn [regs].
  rewrite app_nth1 by (rewrite firstn_length, Hlen; lia).
  rewrite nth_firstn by lia. reflexivity.
Qed.

Lemma ctr_init_c0 : forall bases c0,
  length bases = 8 ->
  get_reg 8 (ctr_init bases c0) = v_splat32 c0.
Proof.
  intros bases c0 Hlen. unfold ctr_init, get_reg. cbn [regs].
  rewrite app_nth2 by (rewrite firstn_length, Hlen; lia).
  rewrite firstn_length, Hlen. cbn [Nat.min Nat.sub nth app]. reflexivity.
Qed.

Lemma sh_ctr_p1_in : length sh_ctr_p1 = 16 /\ forall p, In p sh_ctr_p1 -> p < 32.
Proof.
  split; [reflexivity|].
  intros p H. unfold sh_ctr_p1 in H.
  repeat (destruct H as [<- | H]; [lia|]); contradiction.
Qed.

Lemma sh_ctr_p2_in : length sh_ctr_p2 = 16 /\ forall p, In p sh_ctr_p2 -> p < 32.
Proof.
  split; [reflexivity|].
  intros p H. unfold sh_ctr_p2 in H.
  repeat (destruct H as [<- | H]; [lia|]); contradiction.
Qed.

Lemma mod_add_pow2 : forall c0 k,
  ((c0 mod pow2 32 + k) mod pow2 32) = (c0 + k) mod pow2 32.
Proof.
  intros c0 k. pose proof (pow2_pos 32).
  rewrite Nat.Div0.add_mod_idemp_l. reflexivity.
Qed.

Lemma tp8_stage_preserves_wf128 : forall rv rt rm rs rx k M st,
  rv < length (regs st) -> rt < length (regs st) ->
  rm < length (regs st) -> rs < length (regs st) -> rx < length (regs st) ->
  k <= 64 -> length M = 128 ->
  (forall r, r < length (regs st) -> length (get_reg r st) = 128) ->
  forall r, r < length (regs st) ->
    length (get_reg r (run (prog_of_list (tp8_instrs_at rv rt rm rs rx k M)) st)) = 128.
Proof.
  intros rv rt rm rs rx k M st Hrv Hrt Hrm Hrs Hrx Hk HM Hwf.
  assert (Hstep_ok : forall d o srcs s,
    length (regs s) = length (regs st) ->
    (forall r, r < length (regs st) -> length (get_reg r s) = 128) ->
    d < length (regs st) ->
    length (op_sem o (map (fun r => get_reg r s) srcs) (arena s)) = 128 ->
    length (regs (step (IA d o srcs) s)) = length (regs st) /\
    forall r, r < length (regs st) -> length (get_reg r (step (IA d o srcs) s)) = 128).
  { intros d o srcs s Hls Hws Hd Hop.
    unfold step, step_idx, set_reg, get_reg. simpl.
    split; [rewrite set_nth_length; exact Hls|].
    intros r Hr. destruct (Nat.eq_dec r d) as [->|Hne].
    - rewrite nth_set_nth_eq by lia. exact Hop.
    - rewrite nth_set_nth_neq by lia. apply Hws; exact Hr. }
  assert (Hshl : forall x, length x = 128 -> length (v_shl64 k x) = 128).
  { intros x Hx. unfold v_shl64. repeat (rewrite app_length || rewrite repeat_length || rewrite firstn_length || rewrite skipn_length). lia. }
  assert (Hshr : forall x, length x = 128 -> length (v_shr64 k x) = 128).
  { intros x Hx. unfold v_shr64. repeat (rewrite app_length || rewrite repeat_length || rewrite firstn_length || rewrite skipn_length). lia. }
  unfold tp8_instrs_at, prog_of_list, run, run_idx. simpl.
  assert (H0 : length (regs st) = length (regs st) /\ forall r, r < length (regs st) -> length (get_reg r st) = 128)
    by (split; [reflexivity | exact Hwf]).
  destruct H0 as [Hl0 Hw0].
  destruct (Hstep_ok rm (Oimm M) [] st Hl0 Hw0 Hrm HM) as [Hl1 Hw1].
  destruct (Hstep_ok rt (Oshr64 k) [rv] _ Hl1 Hw1 Hrt (Hshr _ (Hw1 rv Hrv))) as [Hl2 Hw2].
  destruct (Hstep_ok rt Oxor [rv; rt] _ Hl2 Hw2 Hrt (length_v_xor _ _ (Hw2 rv Hrv) (Hw2 rt Hrt))) as [Hl3 Hw3].
  destruct (Hstep_ok rt Oand [rt; rm] _ Hl3 Hw3 Hrt (length_v_and _ _ (Hw3 rt Hrt) (Hw3 rm Hrm))) as [Hl4 Hw4].
  destruct (Hstep_ok rs (Oshl64 k) [rt] _ Hl4 Hw4 Hrs (Hshl _ (Hw4 rt Hrt))) as [Hl5 Hw5].
  destruct (Hstep_ok rx Oxor [rv; rt] _ Hl5 Hw5 Hrx (length_v_xor _ _ (Hw5 rv Hrv) (Hw5 rt Hrt))) as [Hl6 Hw6].
  destruct (Hstep_ok rv Oxor [rx; rs] _ Hl6 Hw6 Hrv (length_v_xor _ _ (Hw6 rx Hrx) (Hw6 rs Hrs))) as [_ Hw7].
  exact Hw7.
Qed.

Lemma tp8_at_preserves_wf128 : forall rv rt rm rs rx st,
  rv < length (regs st) -> rt < length (regs st) ->
  rm < length (regs st) -> rs < length (regs st) -> rx < length (regs st) ->
  (forall r, r < length (regs st) -> length (get_reg r st) = 128) ->
  forall r, r < length (regs st) ->
    length (get_reg r (run (prog_of_list (tp8_at rv rt rm rs rx)) st)) = 128.
Proof.
  intros rv rt rm rs rx st Hrv Hrt Hrm Hrs Hrx Hwf.
  unfold tp8_at. rewrite !run_prog_of_list_app.
  assert (Hlen1 : length (regs (run (prog_of_list (tp8_instrs_at rv rt rm rs rx 7 tp8_M1)) st)) = length (regs st)).
  { unfold tp8_instrs_at, prog_of_list, run, run_idx, step_idx, set_reg. simpl. rewrite !set_nth_length. reflexivity. }
  assert (Hw1 : forall r, r < length (regs st) -> length (get_reg r (run (prog_of_list (tp8_instrs_at rv rt rm rs rx 7 tp8_M1)) st)) = 128).
  { apply tp8_stage_preserves_wf128; try assumption; [lia | reflexivity]. }
  set (s1 := run (prog_of_list (tp8_instrs_at rv rt rm rs rx 7 tp8_M1)) st) in *.
  assert (Hlen2 : length (regs (run (prog_of_list (tp8_instrs_at rv rt rm rs rx 14 tp8_M2)) s1)) = length (regs st)).
  { unfold tp8_instrs_at, prog_of_list, run, run_idx, step_idx, set_reg. cbn [regs]. rewrite !set_nth_length. exact Hlen1. }
  assert (Hw2 : forall r, r < length (regs st) -> length (get_reg r (run (prog_of_list (tp8_instrs_at rv rt rm rs rx 14 tp8_M2)) s1)) = 128).
  { intros r Hr. rewrite <- Hlen1 in Hr.
    apply tp8_stage_preserves_wf128; try (rewrite Hlen1; assumption); try lia; try reflexivity. }
  set (s2 := run (prog_of_list (tp8_instrs_at rv rt rm rs rx 14 tp8_M2)) s1) in *.
  intros r Hr. rewrite <- Hlen2 in Hr.
  apply tp8_stage_preserves_wf128; try (rewrite Hlen2; assumption); try lia; try reflexivity.
Qed.

Lemma nth_ctr_p1 : forall c0 j lane b,
  j < 8 -> lane < 2 -> b < 8 ->
  let cL := v_add32 (v_splat32 c0) ctr_off_lo in
  let cH := v_add32 (v_splat32 c0) ctr_off_hi in
  nth (64 * lane + 8 * j + b) (v_shuffle sh_ctr_p1 cL cH) false =
  nth (8 * (3 - lane) + b) (bits 32 ((c0 + j) mod pow2 32)) false.
Proof.
  intros c0 j lane b Hj Hlane Hb cL cH.
  destruct sh_ctr_p1_in as [Hp1l Hp1i].
  replace (64 * lane + 8 * j + b) with (8 * (8 * lane + j) + b) by lia.
  rewrite <- nth_byte_at by (try (apply length_v_shuffle; try apply length_v_add32; assumption); lia).
  rewrite byte_at_v_shuffle by (try apply length_v_add32; try assumption; lia). cbv zeta.
  assert (Hidx : nth (8 * lane + j) sh_ctr_p1 0 = 4 * j + (3 - lane)).
  { clear -Hj Hlane.
    do 2 (destruct lane as [|lane];
      [ do 8 (destruct j as [|j]; [vm_compute; reflexivity | ]); exfalso; lia | ]).
    exfalso; lia. }
  rewrite Hidx.
  destruct (Nat.lt_ge_cases j 4).
  - replace (4 * j + (3 - lane) <? 16) with true by (symmetry; apply Nat.ltb_lt; lia).
    unfold cL. rewrite byte_at_v_add32 by lia.
    rewrite lane32_splat32, lane32_ctr_off_lo by lia.
    rewrite mod_add_pow2.
    rewrite nth_firstn by exact Hb. rewrite NmGen.nth_skipn. reflexivity.
  - replace (4 * j + (3 - lane) <? 16) with false by (symmetry; apply Nat.ltb_ge; lia).
    replace (4 * j + (3 - lane) - 16) with (4 * (j - 4) + (3 - lane)) by lia.
    unfold cH. rewrite byte_at_v_add32 by lia.
    rewrite lane32_splat32, lane32_ctr_off_hi by lia.
    replace (4 + (j - 4)) with j by lia.
    rewrite mod_add_pow2.
    rewrite nth_firstn by exact Hb. rewrite NmGen.nth_skipn. reflexivity.
Qed.

Lemma nth_ctr_p2 : forall c0 j lane b,
  j < 8 -> lane < 2 -> b < 8 ->
  let cL := v_add32 (v_splat32 c0) ctr_off_lo in
  let cH := v_add32 (v_splat32 c0) ctr_off_hi in
  nth (64 * lane + 8 * j + b) (v_shuffle sh_ctr_p2 cL cH) false =
  nth (8 * (1 - lane) + b) (bits 32 ((c0 + j) mod pow2 32)) false.
Proof.
  intros c0 j lane b Hj Hlane Hb cL cH.
  destruct sh_ctr_p2_in as [Hp2l Hp2i].
  replace (64 * lane + 8 * j + b) with (8 * (8 * lane + j) + b) by lia.
  rewrite <- nth_byte_at by (try (apply length_v_shuffle; try apply length_v_add32; assumption); lia).
  rewrite byte_at_v_shuffle by (try apply length_v_add32; try assumption; lia). cbv zeta.
  assert (Hidx : nth (8 * lane + j) sh_ctr_p2 0 = 4 * j + (1 - lane)).
  { clear -Hj Hlane.
    do 2 (destruct lane as [|lane];
      [ do 8 (destruct j as [|j]; [vm_compute; reflexivity | ]); exfalso; lia | ]).
    exfalso; lia. }
  rewrite Hidx.
  destruct (Nat.lt_ge_cases j 4).
  - replace (4 * j + (1 - lane) <? 16) with true by (symmetry; apply Nat.ltb_lt; lia).
    unfold cL. rewrite byte_at_v_add32 by lia.
    rewrite lane32_splat32, lane32_ctr_off_lo by lia.
    rewrite mod_add_pow2.
    rewrite nth_firstn by exact Hb. rewrite NmGen.nth_skipn. reflexivity.
  - replace (4 * j + (1 - lane) <? 16) with false by (symmetry; apply Nat.ltb_ge; lia).
    replace (4 * j + (1 - lane) - 16) with (4 * (j - 4) + (1 - lane)) by lia.
    unfold cH. rewrite byte_at_v_add32 by lia.
    rewrite lane32_splat32, lane32_ctr_off_hi by lia.
    replace (4 + (j - 4)) with j by lia.
    rewrite mod_add_pow2.
    rewrite nth_firstn by exact Hb. rewrite NmGen.nth_skipn. reflexivity.
Qed.

Theorem counter_group_prog_correct : forall bases c0 b p j,
  length bases = 8 ->
  (forall r, r < 8 -> length (nth r bases v_zero) = 128) ->
  b < 8 -> p < 16 -> j < 8 ->
  let st' := run counter_group_prog (ctr_init bases c0) in
  nth (8 * p + j) (get_reg b st') false =
    if p <? 12 then nth (8 * p + j) (nth b bases v_zero) false
    else nth (8 * (15 - p) + b) (bits 32 ((c0 + j) mod pow2 32)) false.
Proof.
  intros bases c0 b p j Hlen Hwf Hb Hp Hj.
  unfold counter_group_prog, counter_group_instrs.
  rewrite !run_prog_of_list_app.
  set (head_instrs := [
    IA 9  (Oimm ctr_off_lo) [];
    IA 10 (Oimm ctr_off_hi) [];
    IA 11 Oadd32 [8; 9];
    IA 12 Oadd32 [8; 10];
    IA 13 (Oshuffle sh_ctr_p1) [11; 12];
    IA 14 (Oshuffle sh_ctr_p2) [11; 12] ]).
  set (s0 := ctr_init bases c0).
  set (s1 := run (prog_of_list head_instrs) s0).
  set (s2 := run (prog_of_list (tp8_at 13 15 16 17 18)) s1).
  set (s3 := run (prog_of_list (tp8_at 14 15 16 17 18)) s2).
  assert (Hs0_len : length (regs s0) = 19) by (apply ctr_init_len; exact Hlen).
  assert (Hs1_len : length (regs s1) = 19).
  { unfold s1, head_instrs, prog_of_list, run, run_idx, step_idx, set_reg. simpl.
    rewrite !set_nth_length. exact Hs0_len. }
  assert (Hs1_base : forall r, r < 8 -> get_reg r s1 = nth r bases v_zero).
  { intros r Hr. unfold s1, head_instrs, prog_of_list, run, run_idx, step_idx, set_reg, get_reg.
    simpl. rewrite !nth_set_nth_neq by lia. apply ctr_init_base; assumption. }
  set (cL := v_add32 (v_splat32 c0) ctr_off_lo).
  set (cH := v_add32 (v_splat32 c0) ctr_off_hi).
  assert (Hs1_13 : get_reg 13 s1 = v_shuffle sh_ctr_p1 cL cH).
  { unfold s1, head_instrs, prog_of_list, run, run_idx, step_idx, set_reg, op_sem_idx, get_reg.
    cbn [regs map].
    repeat match goal with
    | |- context [nth ?m (set_nth ?n _ _) _] =>
        first [ rewrite (nth_set_nth_eq _ n) by (rewrite ?set_nth_length; lia)
              | rewrite (nth_set_nth_neq _ n m) by lia ]
    end.
    unfold s0. change (nth 8 (regs (ctr_init bases c0)) v_zero) with (get_reg 8 (ctr_init bases c0)).
    rewrite (ctr_init_c0 bases c0 Hlen). reflexivity. }
  assert (Hs1_14 : get_reg 14 s1 = v_shuffle sh_ctr_p2 cL cH).
  { unfold s1, head_instrs, prog_of_list, run, run_idx, step_idx, set_reg, op_sem_idx, get_reg.
    cbn [regs map].
    repeat match goal with
    | |- context [nth ?m (set_nth ?n _ _) _] =>
        first [ rewrite (nth_set_nth_eq _ n) by (rewrite ?set_nth_length; lia)
              | rewrite (nth_set_nth_neq _ n m) by lia ]
    end.
    unfold s0. change (nth 8 (regs (ctr_init bases c0)) v_zero) with (get_reg 8 (ctr_init bases c0)).
    rewrite (ctr_init_c0 bases c0 Hlen). reflexivity. }
  destruct sh_ctr_p1_in as [Hp1l Hp1i].
  destruct sh_ctr_p2_in as [Hp2l Hp2i].
  assert (Hl13 : length (get_reg 13 s1) = 128).
  { rewrite Hs1_13. apply length_v_shuffle; try apply length_v_add32; assumption. }
  assert (Hl14 : length (get_reg 14 s1) = 128).
  { rewrite Hs1_14. apply length_v_shuffle; try apply length_v_add32; assumption. }
  assert (Hs1_wf : forall r, r < 19 -> length (get_reg r s1) = 128).
  { intros r Hr.
    destruct (Nat.lt_ge_cases r 8); [rewrite Hs1_base by lia; apply Hwf; exact H|].
    destruct (Nat.eq_dec r 13) as [->|?]; [exact Hl13|].
    destruct (Nat.eq_dec r 14) as [->|?]; [exact Hl14|].
    unfold s1, head_instrs, prog_of_list, run, run_idx, step_idx, set_reg, op_sem_idx, get_reg. cbn [regs map].
    rewrite !nth_set_nth_neq by lia.
    destruct (Nat.eq_dec r 12) as [->|?]; [rewrite nth_set_nth_eq by (rewrite ?set_nth_length; lia); apply length_v_add32|].
    rewrite nth_set_nth_neq by lia.
    destruct (Nat.eq_dec r 11) as [->|?]; [rewrite nth_set_nth_eq by (rewrite ?set_nth_length; lia); apply length_v_add32|].
    rewrite nth_set_nth_neq by lia.
    destruct (Nat.eq_dec r 10) as [->|?]; [rewrite nth_set_nth_eq by (rewrite ?set_nth_length; lia); reflexivity|].
    rewrite nth_set_nth_neq by lia.
    destruct (Nat.eq_dec r 9) as [->|?]; [rewrite nth_set_nth_eq by (rewrite ?set_nth_length; lia); reflexivity|].
    rewrite nth_set_nth_neq by lia.
    destruct (Nat.eq_dec r 8) as [->|?];
      [unfold s0; change (nth 8 (regs (ctr_init bases c0)) v_zero) with (get_reg 8 (ctr_init bases c0));
       rewrite (ctr_init_c0 bases c0 Hlen); apply length_v_splat32|].
    unfold s0, ctr_init. cbn [regs].
    rewrite app_nth2 by (rewrite firstn_length, Hlen; lia).
    rewrite firstn_length, Hlen, Nat.min_id.
    replace (r - 8) with (S (r - 9)) by lia. cbn [nth app].
    rewrite nth_repeat. apply length_v_zero. }
  pose proof (tp8_at_correct 13 15 16 17 18 s1
    ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia)
    ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia)
    ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia) Hl13) as [Hs2_len [Hs2_13 Hs2_f]].
  fold s2 in Hs2_len, Hs2_13, Hs2_f.
  assert (Hs2_14 : get_reg 14 s2 = get_reg 14 s1) by (apply Hs2_f; lia).
  assert (Hs2_wf : forall r, r < 19 -> length (get_reg r s2) = 128).
  { intros r Hr. unfold s2. rewrite <- Hs1_len in Hr.
    apply tp8_at_preserves_wf128; try lia. intros q Hq. rewrite Hs1_len in Hq. apply Hs1_wf; exact Hq. }
  pose proof (tp8_at_correct 14 15 16 17 18 s2
    ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia)
    ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia)
    ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia) ltac:(lia)
    ltac:(rewrite Hs2_14; exact Hl14)) as [Hs3_len [Hs3_14 Hs3_f]].
  fold s3 in Hs3_len, Hs3_14, Hs3_f.
  assert (Hs3_wf : forall r, r < 19 -> length (get_reg r s3) = 128).
  { intros r Hr. unfold s3. rewrite <- Hs1_len, <- Hs2_len in Hr.
    apply tp8_at_preserves_wf128; try lia. intros q Hq. rewrite Hs2_len, Hs1_len in Hq. apply Hs2_wf; exact Hq. }
  pose proof (sym_run_sound 19 ctr_tail_instrs s3 s3 (sym_init 19)
                ctr_tail_wf (state_matches_init 19 s3 ltac:(lia) Hs3_wf)) as [_ [_ Hm]].
  destruct (Hm b ltac:(lia)) as [Hlb [_ Hbyte]].
  change (nth (8 * p + j) (get_reg b (run (prog_of_list ctr_tail_instrs) s3)) false =
          if p <? 12 then nth (8 * p + j) (nth b bases v_zero) false
          else nth (8 * (15 - p) + b) (bits 32 ((c0 + j) mod pow2 32)) false).
  rewrite <- nth_byte_at by assumption.
  rewrite Hbyte by exact Hp.
  assert (Hnth : nth b (sym_run ctr_tail_instrs (sym_init 19)) [] =
                 nth b ctr_tail_expected []).
  { rewrite <- ctr_tail_sym_eq, nth_firstn by exact Hb. reflexivity. }
  rewrite Hnth. unfold ctr_tail_expected.
  rewrite nth_map_lt with (d := 0) by (rewrite seq_length; exact Hb).
  rewrite nth_seq by exact Hb. rewrite Nat.add_0_l.
  rewrite nth_map_lt with (d := 0) by (rewrite seq_length; exact Hp).
  rewrite nth_seq by exact Hp. rewrite Nat.add_0_l.
  destruct (p <? 12) eqn:Ep12.
  - cbn [fst snd]. rewrite Hs3_f, Hs2_f, Hs1_base by lia.
    apply nth_byte_at; [apply Hwf; exact Hb | exact Hp | exact Hj].
  - apply Nat.ltb_ge in Ep12.
    assert (Hp_cases : p = 12 \/ p = 13 \/ p = 14 \/ p = 15) by lia.
    destruct Hp_cases as [-> | [-> | [-> | ->]]]; cbn [Nat.ltb Nat.eqb Nat.sub fst snd].
    + rewrite Hs3_f, Hs2_13 by lia.
      rewrite nth_byte_at by (try (apply length_v_tp8x2; exact Hl13); lia).
      replace (8 * b + j) with (64 * 0 + 8 * b + j) by lia.
      rewrite nth_v_tp8x2 by (try exact Hl13; lia).
      rewrite Hs1_13. apply nth_ctr_p1; lia.
    + rewrite Hs3_f, Hs2_13 by lia.
      rewrite nth_byte_at by (try (apply length_v_tp8x2; exact Hl13); lia).
      replace (8 * (8 + b) + j) with (64 * 1 + 8 * b + j) by lia.
      rewrite nth_v_tp8x2 by (try exact Hl13; lia).
      rewrite Hs1_13. apply nth_ctr_p1; lia.
    + rewrite Hs3_14, Hs2_14.
      rewrite nth_byte_at by (try (apply length_v_tp8x2; exact Hl14); lia).
      replace (8 * b + j) with (64 * 0 + 8 * b + j) by lia.
      rewrite nth_v_tp8x2 by (try exact Hl14; lia).
      rewrite Hs1_14. apply nth_ctr_p2; lia.
    + rewrite Hs3_14, Hs2_14.
      rewrite nth_byte_at by (try (apply length_v_tp8x2; exact Hl14); lia).
      replace (8 * (8 + b) + j) with (64 * 1 + 8 * b + j) by lia.
      rewrite nth_v_tp8x2 by (try exact Hl14; lia).
      rewrite Hs1_14. apply nth_ctr_p2; lia.
Qed.

Print Assumptions counter_group_prog_correct.
