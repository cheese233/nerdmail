(** * NmGmul4 — the four-way interleaved GHASH multiply equals four [ghash_spec]s.

    Part of P20 (docs/KERNELGEN.md).  [NmGen.gmul4_prog] runs four copies of
    the [ghash_body] step on disjoint 5-register banks (registers [0..4],
    [5..9], [10..14], [15..19]) inside one [Repeat 128] loop.  Here we prove
    that each bank [j] independently computes [ghash_spec a_j b_j].

    Proof-only theory: built by the Coq gate, not extracted. *)

From Coq Require Import List Bool PeanoNat Lia.
Import ListNotations.
Require Import NmGen.
Require Import NmS2b.

Definition gmul4_init (a0 a1 a2 a3 b0 b1 b2 b3 : Vec128) : state :=
  mkState
    [ v_zero; b0; a0; v_zero; v_zero;
      v_zero; b1; a1; v_zero; v_zero;
      v_zero; b2; a2; v_zero; v_zero;
      v_zero; b3; a3; v_zero; v_zero ]
    (fun _ => 0).

Lemma ghash_body_at_step : forall base st,
  base + 4 < length (regs st) ->
  let st' := run (prog_of_list (ghash_body_at base)) st in
  length (regs st') = length (regs st) /\
  get_reg (base + 0) st' =
    v_xor (get_reg (base + 0) st)
          (v_and (get_reg (base + 1) st) (v_signmask (get_reg (base + 2) st))) /\
  get_reg (base + 1) st' = v_mulx (get_reg (base + 1) st) /\
  get_reg (base + 2) st' = v_shl_v 1 (get_reg (base + 2) st) /\
  (forall r, r < base \/ base + 5 <= r -> get_reg r st' = get_reg r st).
Proof.
  intros base st Hlen st'.
  unfold st', ghash_body_at, prog_of_list, run, run_idx, step_idx, set_reg, get_reg.
  cbn [regs map op_sem_idx].
  split; [rewrite ?set_nth_length; reflexivity |].
  let simp_regs :=
    repeat match goal with
    | |- context [nth ?m (set_nth ?n _ _) _] =>
        first [ rewrite (nth_set_nth_eq _ n) by (rewrite ?set_nth_length; lia)
              | rewrite (nth_set_nth_neq _ n m) by lia ]
    end in
  repeat split; try (intros r Hr); simp_regs; reflexivity.
Qed.

Lemma gmul4_body_step_bank : forall j st,
  j < 4 ->
  length (regs st) = 20 ->
  let base := 5 * j in
  let st' := run gmul4_body st in
  length (regs st') = 20 /\
  get_reg (base + 0) st' =
    v_xor (get_reg (base + 0) st)
          (v_and (get_reg (base + 1) st) (v_signmask (get_reg (base + 2) st))) /\
  get_reg (base + 1) st' = v_mulx (get_reg (base + 1) st) /\
  get_reg (base + 2) st' = v_shl_v 1 (get_reg (base + 2) st).
Proof.
  intros j st Hj Hlen.
  unfold gmul4_body.
  rewrite !run_prog_of_list_app.
  set (s1 := run (prog_of_list (ghash_body_at 0)) st).
  set (s2 := run (prog_of_list (ghash_body_at 5)) s1).
  set (s3 := run (prog_of_list (ghash_body_at 10)) s2).
  set (s4 := run (prog_of_list (ghash_body_at 15)) s3).
  pose proof (ghash_body_at_step 0 st ltac:(lia)) as [L1 [Z1 [V1 [X1 F1]]]].
  fold s1 in L1, Z1, V1, X1, F1.
  pose proof (ghash_body_at_step 5 s1 ltac:(lia)) as [L2 [Z2 [V2 [X2 F2]]]].
  fold s2 in L2, Z2, V2, X2, F2.
  pose proof (ghash_body_at_step 10 s2 ltac:(lia)) as [L3 [Z3 [V3 [X3 F3]]]].
  fold s3 in L3, Z3, V3, X3, F3.
  pose proof (ghash_body_at_step 15 s3 ltac:(lia)) as [L4 [Z4 [V4 [X4 F4]]]].
  fold s4 in L4, Z4, V4, X4, F4.
  cbn [Nat.add] in Z1, V1, X1, Z2, V2, X2, Z3, V3, X3, Z4, V4, X4.
  split; [lia|].
  destruct j as [|[|[|[|?]]]]; [| | | | lia]; cbn [Nat.mul Nat.add].
  - repeat split.
    + rewrite F4, F3, F2 by lia. exact Z1.
    + rewrite F4, F3, F2 by lia. exact V1.
    + rewrite F4, F3, F2 by lia. exact X1.
  - repeat split.
    + rewrite F4, F3 by lia. rewrite Z2, !F1 by lia. reflexivity.
    + rewrite F4, F3 by lia. rewrite V2, !F1 by lia. reflexivity.
    + rewrite F4, F3 by lia. rewrite X2, !F1 by lia. reflexivity.
  - repeat split.
    + rewrite F4 by lia. rewrite Z3, !F2, !F1 by lia. reflexivity.
    + rewrite F4 by lia. rewrite V3, !F2, !F1 by lia. reflexivity.
    + rewrite F4 by lia. rewrite X3, !F2, !F1 by lia. reflexivity.
  - repeat split.
    + rewrite Z4, !F3, !F2, !F1 by lia. reflexivity.
    + rewrite V4, !F3, !F2, !F1 by lia. reflexivity.
    + rewrite X4, !F3, !F2, !F1 by lia. reflexivity.
Qed.

Lemma gmul4_iter_correct : forall j n st,
  j < 4 ->
  n <= 128 ->
  length (regs st) = 20 ->
  get_reg (5 * j + 0) st = v_zero ->
  length (get_reg (5 * j + 1) st) = 128 ->
  length (get_reg (5 * j + 2) st) = 128 ->
  let stn := iter_body n gmul4_body st in
  length (regs stn) = 20 /\
  length (get_reg (5 * j + 0) stn) = 128 /\
  length (get_reg (5 * j + 1) stn) = 128 /\
  length (get_reg (5 * j + 2) stn) = 128 /\
  get_reg (5 * j + 2) stn = Xiter n (get_reg (5 * j + 2) st) /\
  to_poly (get_reg (5 * j + 1) stn) = powx n (to_poly (get_reg (5 * j + 1) st)) /\
  to_poly (get_reg (5 * j + 0) stn) =
    premul n (to_poly (get_reg (5 * j + 2) st)) (to_poly (get_reg (5 * j + 1) st)) v_zero.
Proof.
  intros j n. induction n as [|n IH]; intros st Hj Hn Hlen H0 Hv Hx.
  - cbn [iter_body Xiter powx premul].
    repeat split; try assumption; try reflexivity;
      try (rewrite H0; apply length_v_zero);
      try (rewrite H0; apply to_poly_v_zero).
  - set (st' := iter_body n gmul4_body st).
    assert (IHa := IH st Hj ltac:(lia) Hlen H0 Hv Hx).
    destruct IHa as [Llen [L0 [L1 [L2 [Xeq [Veq Zeq]]]]]].
    pose proof (gmul4_body_step_bank j st' Hj Llen) as [Blen [B0 [B1 B2]]].
    cbv zeta.
    replace (iter_body (S n) gmul4_body st) with (run gmul4_body st')
      by (unfold st'; reflexivity).
    rewrite B0, B1, B2.
    repeat split.
    + exact Blen.
    + apply length_v_xor; [exact L0 | apply length_v_and; [exact L1 | apply length_v_signmask]].
    + apply length_v_mulx; exact L1.
    + apply length_v_shl_v; [exact L2 | lia].
    + unfold st'. rewrite Xeq. reflexivity.
    + unfold st'. rewrite to_poly_mulx by exact L1. rewrite Veq. reflexivity.
    + unfold st'. rewrite to_poly_v_xor.
      * rewrite to_poly_and_signmask by exact L1.
        rewrite Zeq, Veq, Xeq.
        rewrite (nth127_Xiter n (get_reg (5 * j + 2) st)) by lia.
        rewrite <- (nth_to_poly (get_reg (5 * j + 2) st) n) by lia.
        reflexivity.
      * exact L0.
      * apply length_v_and; [exact L1 | apply length_v_signmask].
Qed.

Theorem gmul4_prog_correct : forall a0 a1 a2 a3 b0 b1 b2 b3,
  wf128 a0 -> wf128 a1 -> wf128 a2 -> wf128 a3 ->
  wf128 b0 -> wf128 b1 -> wf128 b2 -> wf128 b3 ->
  let st := run gmul4_prog (gmul4_init a0 a1 a2 a3 b0 b1 b2 b3) in
  get_reg 0 st = ghash_spec a0 b0 /\
  get_reg 5 st = ghash_spec a1 b1 /\
  get_reg 10 st = ghash_spec a2 b2 /\
  get_reg 15 st = ghash_spec a3 b3.
Proof.
  intros a0 a1 a2 a3 b0 b1 b2 b3 Ha0 Ha1 Ha2 Ha3 Hb0 Hb1 Hb2 Hb3.
  unfold gmul4_prog. rewrite prepeat_sound.
  set (st0 := gmul4_init a0 a1 a2 a3 b0 b1 b2 b3).
  assert (Hlen : length (regs st0) = 20) by reflexivity.
  repeat split.
  - pose proof (gmul4_iter_correct 0 128 st0 ltac:(lia) (le_n 128) Hlen eq_refl Hb0 Ha0)
      as [_ [L0 [_ [_ [_ [_ Zeq]]]]]].
    unfold st0, gmul4_init in Zeq. cbn [get_reg regs nth Nat.mul Nat.add] in Zeq.
    unfold ghash_spec. rewrite <- Zeq. symmetry. apply to_poly_to_poly. exact L0.
  - pose proof (gmul4_iter_correct 1 128 st0 ltac:(lia) (le_n 128) Hlen eq_refl Hb1 Ha1)
      as [_ [L0 [_ [_ [_ [_ Zeq]]]]]].
    unfold st0, gmul4_init in Zeq. cbn [get_reg regs nth Nat.mul Nat.add] in Zeq.
    unfold ghash_spec. rewrite <- Zeq. symmetry. apply to_poly_to_poly. exact L0.
  - pose proof (gmul4_iter_correct 2 128 st0 ltac:(lia) (le_n 128) Hlen eq_refl Hb2 Ha2)
      as [_ [L0 [_ [_ [_ [_ Zeq]]]]]].
    unfold st0, gmul4_init in Zeq. cbn [get_reg regs nth Nat.mul Nat.add] in Zeq.
    unfold ghash_spec. rewrite <- Zeq. symmetry. apply to_poly_to_poly. exact L0.
  - pose proof (gmul4_iter_correct 3 128 st0 ltac:(lia) (le_n 128) Hlen eq_refl Hb3 Ha3)
      as [_ [L0 [_ [_ [_ [_ Zeq]]]]]].
    unfold st0, gmul4_init in Zeq. cbn [get_reg regs nth Nat.mul Nat.add] in Zeq.
    unfold ghash_spec. rewrite <- Zeq. symmetry. apply to_poly_to_poly. exact L0.
Qed.

Print Assumptions gmul4_prog_correct.
