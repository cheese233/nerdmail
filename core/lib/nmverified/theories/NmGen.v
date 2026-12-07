(** * NmGen — a shallow v128 IR, its interpreter, and a trace that is sound by construction.

    This file is the machine-checked half of P19: part of the shipped C SIMD
    kernel ([wasi/nmsimd/kernel.c]) is *generated* from a Coq program whose
    semantics are proved correct here, and only "clang faithfully lowers these
    intrinsics to [v128.*]" is left as the trusted compiler/ISA step
    (docs/KERNELGEN.md).

    The pieces:

    - a model of a [v128] register: 16 bytes = 128 bits, little-endian, i.e.
      the bit list [b_0 .. b_127] where [b_i] is bit [i] of the memory word
      (LSB of byte 0 first).  Each primitive the kernel uses is a plain
      function on that bit list; there are no axioms.

    - a shallow IR: a fixed register file, [instr := dst <- op srcs], a
      program as a list of instructions, plus a [Repeat] node so a round loop
      need not be unrolled.

    - [trace]: a computation in the register/arena state monad, recorded into
      a program.  [trace_sound] proves once, generically, that interpreting
      the recorded program is exactly evaluating the computation.

    - the GHASH multiply program, and [ghash_prog_correct]: its interpretation
      is the independent polynomial definition [ghash_spec].

    Coq stdlib only; deterministic extraction; no proof escape hatches. *)

Require Import Coq.Lists.List.
Require Import Coq.Bool.Bool.
Require Import Coq.Arith.PeanoNat.
Require Import Coq.micromega.Lia.
Import ListNotations.

(** ** 1. The 128-bit register, as 16 bytes of bits *)

Definition word := nat.

(** A [Vec128] is the 128 bits of the register, least significant bit first
    ([b_i] is bit [i] of the little-endian 128-bit word, i.e. bit [i mod 8] of
    byte [i / 8]).  Sixteen consecutive groups of eight bits are the sixteen
    bytes. *)
Definition Vec128 := list bool.

Definition n128 : nat := 128.

Definition wf128 (v : Vec128) : Prop := length v = n128.

Lemma wf128_length : forall v, wf128 v -> length v = 128.
Proof. intros v H. unfold wf128, n128 in H. exact H. Qed.

(** ** 2. Pointwise boolean combinations *)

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

Lemma nth_zip_bb :
  forall f (a b : list bool) d n,
    n < length a -> n < length b ->
    nth n (zip_bb f a b) d = f (nth n a d) (nth n b d).
Proof.
  intros f a. induction a as [|x xs IH]; intros [|y ys] d n Ha Hb; simpl in *;
    try lia.
  destruct n as [|n]; simpl; auto. apply IH; lia.
Qed.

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

Lemma nth_firstn :
  forall (A : Type) (n m : nat) (l : list A) (d : A),
    m < n -> nth m (firstn n l) d = nth m l d.
Proof.
  intros A n. induction n as [|n IH]; intros m l d Hm; [lia|].
  destruct l as [|x xs]; simpl.
  - destruct m; reflexivity.
  - destruct m; simpl; auto. apply IH. lia.
Qed.

Lemma nth_skipn :
  forall (A : Type) (n m : nat) (l : list A) (d : A),
    nth m (skipn n l) d = nth (n + m) l d.
Proof.
  intros A n. induction n as [|n IH]; intros m l d.
  - simpl. reflexivity.
  - destruct l as [|x xs]; simpl.
    + destruct m; reflexivity.
    + rewrite IH. replace (S n + m) with (n + S m) by lia. reflexivity.
Qed.

Lemma nth_seq : forall s k n, n < k -> nth n (seq s k) 0 = s + n.
Proof.
  intros s k. revert s. induction k as [|k IH]; intros s n Hn.
  - exfalso; cbn in Hn; lia.
  - destruct n as [|n]; simpl.
    + rewrite Nat.add_0_r. reflexivity.
    + rewrite IH by lia. lia.
Qed.

Lemma nth_repeat_true : forall m i (d : bool), i < m -> nth i (repeat true m) d = true.
Proof.
  intros m. induction m as [|m IH]; intros i d Hi; [lia|].
  destruct i as [|i]; simpl; auto. apply IH. lia.
Qed.

(** ** 3. The primitives on the bit view *)

Definition v_and (a b : Vec128) : Vec128 := zip_bb andb a b.
Definition v_or (a b : Vec128) : Vec128 := zip_bb orb a b.
Definition v_xor (a b : Vec128) : Vec128 := zip_bb xorb a b.
Definition v_not (a : Vec128) : Vec128 := map negb a.
Definition v_andnot (a b : Vec128) : Vec128 := v_and a (v_not b).

Definition v_zero : Vec128 := repeat false 128.
Definition v_ones : Vec128 := repeat true 128.

(** ** 4. Bits and natural numbers *)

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

Lemma pow2_pos : forall k, 0 < pow2 k.
Proof. induction k; simpl; lia. Qed.

Lemma pow2_succ : forall k, pow2 (S k) = 2 * pow2 k.
Proof. reflexivity. Qed.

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

Definition ones (k : nat) : nat := pow2 k - 1.

Lemma ones_lt : forall k, ones k < pow2 k.
Proof. intros k. unfold ones. pose proof (pow2_pos k). lia. Qed.

(** ** 5. Lanes and the intrinsic-level operations

    Each operation below is the exact semantics of the [wasm_simd128.h]
    intrinsic the generator emits for it (mapping table: docs/KERNELGEN.md).
    Lanes are little-endian: lane 0 is bits 0..63, lane 1 is bits 64..127. *)

Definition lane0 (v : Vec128) : word := of_bits (firstn 64 v).
Definition lane1 (v : Vec128) : word := of_bits (firstn 64 (skipn 64 v)).

Definition v_splat64 (x : word) : Vec128 := bits 64 x ++ bits 64 x.
Definition v_splat32 (x : word) : Vec128 :=
  bits 32 x ++ bits 32 x ++ bits 32 x ++ bits 32 x.

(** per-lane 64-bit logical shift left by [k] ([i64x2.shl]) *)
Definition v_shl64 (k : nat) (v : Vec128) : Vec128 :=
  (repeat false k ++ firstn (64 - k) (firstn 64 v)) ++
  (repeat false k ++ firstn (64 - k) (firstn 64 (skipn 64 v))).

(** per-lane 64-bit logical shift right by [k] ([i64x2.shr_u]) *)
Definition v_shr64 (k : nat) (v : Vec128) : Vec128 :=
  (skipn k (firstn 64 v) ++ repeat false k) ++
  (skipn k (firstn 64 (skipn 64 v)) ++ repeat false k).

(** per-lane 32-bit logical shift left by [k] ([i32x4.shl]) *)
Definition shl32_lane (k : nat) (l : list bool) : list bool :=
  repeat false k ++ firstn (32 - k) l.

Definition v_shl32 (k : nat) (v : Vec128) : Vec128 :=
  shl32_lane k (firstn 32 v) ++
  shl32_lane k (firstn 32 (skipn 32 v)) ++
  shl32_lane k (firstn 32 (skipn 64 v)) ++
  shl32_lane k (firstn 32 (skipn 96 v)).

(** per-lane 32-bit logical shift right by [k] ([i32x4.shr_u]) *)
Definition shr32_lane (k : nat) (l : list bool) : list bool :=
  skipn k l ++ repeat false k.

Definition v_shr32 (k : nat) (v : Vec128) : Vec128 :=
  shr32_lane k (firstn 32 v) ++
  shr32_lane k (firstn 32 (skipn 32 v)) ++
  shr32_lane k (firstn 32 (skipn 64 v)) ++
  shr32_lane k (firstn 32 (skipn 96 v)).

(** per-lane 64-bit wrapping add ([i64x2.add]) *)
Definition v_add64 (a b : Vec128) : Vec128 :=
  bits 64 ((lane0 a + lane0 b) mod pow2 64) ++
  bits 64 ((lane1 a + lane1 b) mod pow2 64).

Definition lane32 (k : nat) (v : Vec128) : word :=
  of_bits (firstn 32 (skipn (32 * k) v)).

(** per-lane 32-bit wrapping add ([i32x4.add]) *)
Definition v_add32 (a b : Vec128) : Vec128 :=
  bits 32 ((lane32 0 a + lane32 0 b) mod pow2 32) ++
  bits 32 ((lane32 1 a + lane32 1 b) mod pow2 32) ++
  bits 32 ((lane32 2 a + lane32 2 b) mod pow2 32) ++
  bits 32 ((lane32 3 a + lane32 3 b) mod pow2 32).

(** per-lane 64-bit equality ([i64x2.eq]) *)
Definition v_cmpeq64 (a b : Vec128) : Vec128 :=
  bits 64 (if Nat.eqb (lane0 a) (lane0 b) then ones 64 else 0) ++
  bits 64 (if Nat.eqb (lane1 a) (lane1 b) then ones 64 else 0).

(** [i64x2.extract_lane n], materialised as a splat so it can feed vector ops *)
Definition v_extract64 (n : nat) (v : Vec128) : Vec128 :=
  if Nat.eqb n 0 then v_splat64 (lane0 v) else v_splat64 (lane1 v).

(** [i64x2.replace_lane n x v]; [x] is carried as a 64-bit splat *)
Definition v_insert64 (n : nat) (x v : Vec128) : Vec128 :=
  if Nat.eqb n 0 then bits 64 (lane0 x) ++ firstn 64 (skipn 64 v)
                else firstn 64 v ++ bits 64 (lane0 x).

Definition byte_at (i : nat) (v : Vec128) : list bool := firstn 8 (skipn (8 * i) v).

(** [i8x16.shuffle perm a b]: byte [i] of the result is byte [perm i] of the
    concatenation a++b (32 lanes, indices 0..31). *)
Definition v_shuffle (perm : list nat) (a b : Vec128) : Vec128 :=
  concat (map (fun p => byte_at p (a ++ b)) perm).

(** ** 6. The shallow IR *)

Definition reg := nat.

(** Whole-vector 128-bit logical shifts, the two shifts the GHASH kernel
    performs (a 128-bit value shifted as one word; in C the generator emits the
    canonical extract/shift/splice over the two 64-bit lanes). *)
Definition v_shl_v (k : nat) (v : Vec128) : Vec128 :=
  repeat false k ++ firstn (n128 - k) v.

Definition v_shr_v (k : nat) (v : Vec128) : Vec128 :=
  skipn k v ++ repeat false k.

(** Broadcast the top bit (sign, index 127) or the low bit (index 0) of a vector
    to all 128 bits: the two mask forms the GHASH loop selects with. *)
Definition v_signmask (v : Vec128) : Vec128 :=
  if nth 127 v false then v_ones else v_zero.

Definition v_lowmask (v : Vec128) : Vec128 :=
  if nth 0 v false then v_ones else v_zero.

(** The GHASH reduction constant in register (wasm little-endian) bit order:
    bits 120,125,126,127, i.e. [0xE1 << 56] in the high lane. *)
Definition const_pred (js : list nat) : Vec128 :=
  map (fun i => existsb (fun j => Nat.eqb i j) js) (seq 0 128).

Definition RvecW : Vec128 := const_pred [120; 125; 126; 127].

(** Multiply by x in the reflected GHASH field: right-shift the 128-bit value
    one bit, and xor the reduction constant when the shifted-out low bit was
    set.  This is exactly [gmul]'s [v] update. *)
Definition v_mulx (v : Vec128) : Vec128 :=
  v_xor (v_shr_v 1 v) (v_and RvecW (v_lowmask v)).

Inductive op : Type :=
| Oxor | Oand | Oor | Oandnot | Onot
| Oshl (k : nat) | Oshr (k : nat)
| Oshl64 (k : nat) | Oshr64 (k : nat)
| Oshl32 (k : nat) | Oshr32 (k : nat)
| Osplat64 | Osplat32
| Oadd64 | Oadd32 | Ocmpeq64
| Oshuffle (perm : list nat)
| Oextract (n : nat)
| Oinsert (n : nat)
| Oload (off : nat)
| Oload_rel (stride disp : nat)
| Osignmask | Olowmask | Omulx
| Oimm (v : Vec128).

(** Semantics of an operation on its (evaluated) source registers, loop index
    [idx], and the arena [mem : nat -> nat] (byte at an address).  Arity errors
    are impossible in a well-formed program; the fallbacks keep it total. *)
Definition op_sem_idx (idx : nat) (o : op) (args : list Vec128)
  (mem : nat -> nat) : Vec128 :=
  match o, args with
  | Oxor, a :: b :: _ => v_xor a b
  | Oand, a :: b :: _ => v_and a b
  | Oor, a :: b :: _ => v_or a b
  | Oandnot, a :: b :: _ => v_andnot a b
  | Onot, a :: _ => v_not a
  | Oshl k, a :: _ => v_shl_v k a
  | Oshr k, a :: _ => v_shr_v k a
  | Oshl64 k, a :: _ => v_shl64 k a
  | Oshr64 k, a :: _ => v_shr64 k a
  | Oshl32 k, a :: _ => v_shl32 k a
  | Oshr32 k, a :: _ => v_shr32 k a
  | Osplat64, a :: _ => v_splat64 (lane0 a)
  | Osplat32, a :: _ => v_splat32 (lane0 a)
  | Oadd64, a :: b :: _ => v_add64 a b
  | Oadd32, a :: b :: _ => v_add32 a b
  | Ocmpeq64, a :: b :: _ => v_cmpeq64 a b
  | Oshuffle perm, a :: b :: _ => v_shuffle perm a b
  | Oextract n, a :: _ => v_extract64 n a
  | Oinsert n, x :: v :: _ => v_insert64 n x v
  | Oload off, _ =>
      concat (map (fun k => bits 8 (mem (off + k))) (seq 0 16))
  | Oload_rel stride disp, _ =>
      concat (map (fun k => bits 8 (mem (disp + stride * idx + k))) (seq 0 16))
  | Osignmask, a :: _ => v_signmask a
  | Olowmask, a :: _ => v_lowmask a
  | Omulx, a :: _ => v_mulx a
  | Oimm v, _ => v
  | _, _ => v_zero
  end.

Definition op_sem (o : op) (args : list Vec128) (mem : nat -> nat) : Vec128 :=
  op_sem_idx 0 o args mem.

Inductive instr : Type :=
| IA (dst : reg) (o : op) (srcs : list reg)
| IStore (off : nat) (src : reg).

Inductive prog : Type :=
| pnil
| pcons (i : instr) (p : prog)
| prepeat (n : nat) (body : prog)
| pseq (p1 p2 : prog)
| pfor (start count : nat) (body : prog).

Record state : Type := mkState {
  regs : list Vec128;
  arena : nat -> nat
}.

Definition nreg : nat := 16.

Definition get_reg (r : reg) (st : state) : Vec128 :=
  nth r (regs st) v_zero.

Definition set_reg (r : reg) (v : Vec128) (st : state) : state :=
  mkState (set_nth r v (regs st)) (arena st).

(** store 16 bytes little-endian at [off] *)
Definition store16 (off : nat) (v : Vec128) (m : nat -> nat) : nat -> nat :=
  fun a => if andb (Nat.leb off a) (Nat.ltb a (off + 16))
           then of_bits (byte_at (a - off) v) else m a.

Definition step_idx (idx : nat) (i : instr) (st : state) : state :=
  match i with
  | IA d o srcs =>
      set_reg d (op_sem_idx idx o (map (fun r => get_reg r st) srcs) (arena st)) st
  | IStore off r =>
      mkState (regs st) (store16 off (get_reg r st) (arena st))
  end.

Definition step (i : instr) (st : state) : state :=
  step_idx 0 i st.

Fixpoint run_idx (idx : nat) (p : prog) (st : state) {struct p} : state :=
  match p with
  | pnil => st
  | pcons i p' => run_idx idx p' (step_idx idx i st)
  | prepeat n body =>
      (fix loop (k : nat) (s : state) : state :=
         match k with
         | 0 => s
         | S k' => loop k' (run_idx idx body s)
         end) n st
  | pseq p1 p2 => run_idx idx p2 (run_idx idx p1 st)
  | pfor start count body =>
      (fix loop (cur rem : nat) (s : state) : state :=
         match rem with
         | 0 => s
         | S rem' => loop (S cur) rem' (run_idx cur body s)
         end) start count st
  end.

Definition run (p : prog) (st : state) : state :=
  run_idx 0 p st.

Definition run_prog (p : prog) (st : state) : Vec128 :=
  get_reg 0 (run p st).

(** ** 7. Computations, their trace, and generic soundness *)

(** A straight-line computation in the register/arena state monad.  It has no
    value-dependent branch: this is what makes the recorded program a function
    of the computation alone, independent of the arena. *)
Inductive comp : Type :=
| Cret
| Cprim (dst : reg) (o : op) (srcs : list reg) (k : comp)
| Cstore (off : nat) (src : reg) (k : comp).

Fixpoint trace (c : comp) : prog :=
  match c with
  | Cret => pnil
  | Cprim d o srcs k => pcons (IA d o srcs) (trace k)
  | Cstore off r k => pcons (IStore off r) (trace k)
  end.

Fixpoint eval (c : comp) (st : state) : state :=
  match c with
  | Cret => st
  | Cprim d o srcs k => eval k (step (IA d o srcs) st)
  | Cstore off r k => eval k (step (IStore off r) st)
  end.

(** The first generic soundness result: interpreting the recorded program is
    exactly evaluating the computation.  Proved once, by induction on the
    computation — every kernel gets it for free. *)
Theorem trace_sound : forall (e : comp) (m : state),
  run (trace e) m = eval e m.
Proof.
  intros e. induction e as [|d o srcs k IH|off r k IH]; intros m; simpl.
  - reflexivity.
  - apply IH.
  - apply IH.
Qed.

(** Corollary in the [run] / [run_prog] form used by the kernel
    obligations: the program built from [e] computes the same value. *)
Corollary trace_result_sound : forall (e : comp) (m : state),
  run_prog (trace e) m = get_reg 0 (eval e m).
Proof. intros e m. unfold run_prog. rewrite trace_sound. reflexivity. Qed.

(** A [Repeat] node is sound against iterating the body, so a future round loop
    need not be unrolled.  (The GHASH kernel below unrolls its fixed
    128 iterations; AES would use this.) *)
Definition iter_body (n : nat) (body : prog) : state -> state :=
  fun st =>
    (fix loop (k : nat) (s : state) : state :=
       match k with
       | 0 => s
       | S k' => run body (loop k' s)
       end) n st.

Lemma run_iter_comm : forall n body st,
  run body (iter_body n body st) = iter_body n body (run body st).
Proof.
  intros n. induction n as [|n IH]; intros body st; simpl.
  - reflexivity.
  - rewrite IH. reflexivity.
Qed.

Lemma prepeat_sound : forall n body st,
  run (prepeat n body) st = iter_body n body st.
Proof.
  intros n. induction n as [|n IH]; intros body st.
  - reflexivity.
  - change (run (prepeat n body) (run body st) = iter_body (S n) body st).
    rewrite IH.
    change (iter_body n body (run body st) = run body (iter_body n body st)).
    rewrite run_iter_comm. reflexivity.
Qed.

(** ** 8. The GHASH multiply: spec, generated program, and its proof *)

(** *** 8.1 The polynomial spec *)

(** [to_poly v] reads the 128 bits of [v] as the coefficients of a polynomial:
    coefficient [i] is bit [127-i] of the little-endian word, i.e. the GHASH
    convention where the first (most significant) bit is the constant term. *)
Definition to_poly (v : Vec128) : Vec128 :=
  map (fun i => nth (127 - i) v false) (seq 0 128).

(** The reduction constant [x^7 + x^2 + x + 1] in polynomial order, i.e. the
    image of the register-order [RvecW]. *)
Definition Rvec : Vec128 := to_poly RvecW.

(** Multiply by [x] modulo [x^128 + x^7 + x^2 + x + 1], on polynomial-order
    coefficient vectors: shift every coefficient up one degree (bit-reversed
    right shift is degree up), and when the [x^127] coefficient drops out, xor
    in the reduction constant. *)
Definition mulxP (p : Vec128) : Vec128 :=
  let q := false :: firstn 127 p in
  if nth 127 p false then v_xor q Rvec else q.

(** [powx s Y] is [Y * x^s] modulo the field polynomial. *)
Fixpoint powx (s : nat) (Y : Vec128) : Vec128 :=
  match s with
  | 0 => Y
  | S k => mulxP (powx k Y)
  end.

(** Schoolbook polynomial multiplication, accumulated: [premul s X Y acc]
    adds [Y * x^k] to [acc] for k = s-1 down to 0 wherever coefficient [k] of
    [X] is set.  (Order is immaterial since addition is xor.)  This is the
    independent polynomial definition [ghash_spec] is built from. *)
Fixpoint premul (s : nat) (X Y acc : Vec128) : Vec128 :=
  match s with
  | 0 => acc
  | S k => v_xor (premul k X Y acc)
                 (if nth k X false then powx k Y else v_zero)
  end.

Definition ghash_spec (a b : Vec128) : Vec128 :=
  to_poly (premul 128 (to_poly a) (to_poly b) v_zero).

(** *** 8.2 The generated program *)

(** One loop iteration.  Registers: 0 = Z, 1 = V, 2 = X.  [X] walks the bits of
    [a] most-significant first (shifted left by one each iteration); [V] is
    multiplied by [x]; [Z] accumulates [V] wherever the current bit of [X] is
    set.  This is the table-free bit-serial GHASH multiply. *)
Definition ghash_body : prog :=
  pcons (IA 3 Osignmask [2])
  (pcons (IA 4 Oand [1; 3])
  (pcons (IA 0 Oxor [0; 4])
  (pcons (IA 1 Omulx [1])
  (pcons (IA 2 (Oshl 1) [2]) pnil)))).

Definition ghash_prog : prog := prepeat 128 ghash_body.

Definition init (a b : Vec128) : state :=
  mkState
    (v_zero :: b :: a ::
     v_zero :: v_zero :: v_zero :: v_zero :: v_zero ::
     v_zero :: v_zero :: v_zero :: v_zero :: v_zero ::
     v_zero :: v_zero :: v_zero :: nil)
    (fun _ => 0).

(** *** 8.3 Arithmetic lemmas about the bit view *)

Lemma length_to_poly : forall v, length (to_poly v) = 128.
Proof. intros v. unfold to_poly. rewrite map_length, seq_length. reflexivity. Qed.

Lemma nth_to_poly :
  forall v k, k < 128 -> nth k (to_poly v) false = nth (127 - k) v false.
Proof.
  intros v k Hk. unfold to_poly.
  rewrite nth_map_lt with (d := 0) (e := false).
  - rewrite nth_seq by lia. reflexivity.
  - rewrite seq_length. exact Hk.
Qed.

Lemma length_const_pred : forall js, length (const_pred js) = 128.
Proof.
  intros js. unfold const_pred. rewrite map_length, seq_length. reflexivity.
Qed.

Lemma nth_const_pred :
  forall js i, i < 128 ->
    nth i (const_pred js) false = existsb (fun j => Nat.eqb i j) js.
Proof.
  intros js i Hi. unfold const_pred.
  rewrite nth_map_lt with (d := 0) (e := false).
  - rewrite nth_seq by lia. reflexivity.
  - rewrite seq_length. exact Hi.
Qed.

Lemma to_poly_v_zero : to_poly v_zero = v_zero.
Proof.
  apply nth_ext with (d := false).
  - rewrite length_to_poly. unfold v_zero. rewrite repeat_length. reflexivity.
  - intros n Hn. rewrite length_to_poly in Hn. rewrite nth_to_poly by lia. unfold v_zero.
    rewrite nth_repeat. rewrite nth_repeat. reflexivity.
Qed.

Lemma to_poly_v_ones : to_poly v_ones = v_ones.
Proof.
  apply nth_ext with (d := false).
  - rewrite length_to_poly. unfold v_ones. rewrite repeat_length. reflexivity.
  - intros n Hn. rewrite length_to_poly in Hn. rewrite nth_to_poly by lia. unfold v_ones.
    assert (H127 : 127 - n < 128) by lia. assert (Hn128 : n < 128) by lia.
    rewrite nth_repeat_true by exact H127. rewrite nth_repeat_true by exact Hn128.
    reflexivity.
Qed.

Lemma to_poly_v_xor :
  forall a b, length a = 128 -> length b = 128 ->
    to_poly (v_xor a b) = v_xor (to_poly a) (to_poly b).
Proof.
  intros a b Ha Hb. apply nth_ext with (d := false).
  - rewrite length_to_poly. unfold v_xor. rewrite zip_bb_length.
    rewrite length_to_poly, length_to_poly. replace (min 128 128) with 128 by lia.
    reflexivity.
  - intros n Hn. rewrite length_to_poly in Hn. rewrite nth_to_poly by lia. unfold v_xor.
    rewrite nth_zip_bb by lia.
    rewrite nth_zip_bb by (rewrite length_to_poly; lia).
    rewrite nth_to_poly by lia. rewrite nth_to_poly by lia. reflexivity.
Qed.

Lemma to_poly_to_poly : forall v, wf128 v -> to_poly (to_poly v) = v.
Proof.
  intros v Hv. apply nth_ext with (d := false).
  - rewrite length_to_poly. rewrite (wf128_length v Hv). reflexivity.
  - intros n Hn. rewrite length_to_poly in Hn.
    rewrite nth_to_poly by lia.
    rewrite nth_to_poly by lia.
    replace (127 - (127 - n)) with n by lia. reflexivity.
Qed.

Lemma length_v_zero : length v_zero = 128.
Proof. unfold v_zero. rewrite repeat_length. reflexivity. Qed.

Lemma length_v_ones : length v_ones = 128.
Proof. unfold v_ones. rewrite repeat_length. reflexivity. Qed.

Lemma v_xor_zero_r : forall a, length a = 128 -> v_xor a v_zero = a.
Proof.
  intros a Ha. apply nth_ext with (d := false).
  - unfold v_xor. rewrite zip_bb_length, Ha. unfold v_zero. rewrite repeat_length.
    replace (min 128 128) with 128 by lia. reflexivity.
  - intros n Hn. unfold v_xor in Hn. unfold v_zero in Hn.
    rewrite zip_bb_length, repeat_length, Ha in Hn.
    replace (min 128 128) with 128 in Hn by lia.
    unfold v_xor, v_zero.
    rewrite nth_zip_bb by (try rewrite repeat_length; lia).
    rewrite nth_repeat. destruct (nth n a false); reflexivity.
Qed.

Lemma v_and_ones : forall a, length a = 128 -> v_and a v_ones = a.
Proof.
  intros a Ha. apply nth_ext with (d := false).
  - unfold v_and. rewrite zip_bb_length, Ha. unfold v_ones. rewrite repeat_length.
    replace (min 128 128) with 128 by lia. reflexivity.
  - intros n Hn. unfold v_and in Hn. unfold v_ones in Hn.
    rewrite zip_bb_length, repeat_length, Ha in Hn.
    replace (min 128 128) with 128 in Hn by lia.
    unfold v_and, v_ones.
    rewrite nth_zip_bb by (try rewrite repeat_length; lia).
    rewrite nth_repeat_true by lia. apply andb_true_r.
Qed.

Lemma v_and_zero : forall a, length a = 128 -> v_and a v_zero = v_zero.
Proof.
  intros a Ha. apply nth_ext with (d := false).
  - unfold v_and. rewrite zip_bb_length, Ha. unfold v_zero. rewrite repeat_length.
    replace (min 128 128) with 128 by lia. reflexivity.
  - intros n Hn. unfold v_and in Hn. unfold v_zero in Hn.
    rewrite zip_bb_length, repeat_length, Ha in Hn.
    replace (min 128 128) with 128 in Hn by lia.
    unfold v_and, v_zero.
    rewrite nth_zip_bb by (try rewrite repeat_length; lia).
    rewrite nth_repeat. apply andb_false_r.
Qed.

Lemma to_poly_and_signmask :
  forall V x, length V = 128 ->
    to_poly (v_and V (v_signmask x)) =
      (if nth 127 x false then to_poly V else v_zero).
Proof.
  intros V x HV. unfold v_signmask. destruct (nth 127 x false) eqn:E.
  - rewrite v_and_ones by exact HV. reflexivity.
  - rewrite v_and_zero by exact HV. apply to_poly_v_zero.
Qed.

Lemma to_poly_shr1 :
  forall V, length V = 128 ->
    to_poly (v_shr_v 1 V) = false :: firstn 127 (to_poly V).
Proof.
  intros V HV. apply nth_ext with (d := false).
  - rewrite length_to_poly.
    change (128 = S (length (firstn 127 (to_poly V)))).
    rewrite firstn_length, length_to_poly. cbn. lia.
  - intros n Hn. rewrite length_to_poly in Hn.
    rewrite nth_to_poly by lia.
    unfold v_shr_v.
    destruct n as [|n'].
    + rewrite app_nth2 by (rewrite skipn_length; rewrite HV; cbn; lia).
      rewrite skipn_length, HV. cbn. reflexivity.
    + replace (127 - S n') with (126 - n') by lia.
      rewrite app_nth1 by (rewrite skipn_length, HV; lia).
      rewrite nth_skipn.
      replace (1 + (126 - n')) with (127 - n') by lia.
      change (nth (127 - n') V false = nth n' (firstn 127 (to_poly V)) false).
      rewrite nth_firstn by lia. rewrite nth_to_poly by lia. reflexivity.
Qed.

Lemma length_v_xor : forall a b, length a = 128 -> length b = 128 ->
  length (v_xor a b) = 128.
Proof.
  intros a b Ha Hb. unfold v_xor. rewrite zip_bb_length, Ha, Hb.
  replace (min 128 128) with 128 by lia. reflexivity.
Qed.

Lemma length_v_and : forall a b, length a = 128 -> length b = 128 ->
  length (v_and a b) = 128.
Proof.
  intros a b Ha Hb. unfold v_and. rewrite zip_bb_length, Ha, Hb.
  replace (min 128 128) with 128 by lia. reflexivity.
Qed.

Lemma length_v_signmask : forall x, length (v_signmask x) = 128.
Proof.
  intros x. unfold v_signmask. destruct (nth 127 x false).
  - apply length_v_ones. - apply length_v_zero.
Qed.

Lemma length_v_lowmask : forall x, length (v_lowmask x) = 128.
Proof.
  intros x. unfold v_lowmask. destruct (nth 0 x false).
  - apply length_v_ones. - apply length_v_zero.
Qed.

Lemma length_v_shr_v : forall k v, length v = 128 -> k <= 128 ->
  length (v_shr_v k v) = 128.
Proof.
  intros k v Hv Hk. unfold v_shr_v. rewrite app_length, skipn_length, repeat_length.
  rewrite Hv. lia.
Qed.

Lemma length_v_shl_v : forall k v, length v = 128 -> k <= 128 ->
  length (v_shl_v k v) = 128.
Proof.
  intros k v Hv Hk. unfold v_shl_v. rewrite app_length, repeat_length.
  assert (Hf : length (firstn (n128 - k) v) = n128 - k)
    by (rewrite firstn_length, Hv; apply Nat.min_l; unfold n128 in *; lia).
  rewrite Hf. unfold n128 in *. lia.
Qed.

Lemma length_v_mulx : forall v, length v = 128 -> length (v_mulx v) = 128.
Proof.
  intros v Hv. unfold v_mulx.
  apply length_v_xor.
  - apply length_v_shr_v; auto. lia.
  - apply length_v_and.
    + apply length_const_pred.
    + apply length_v_lowmask.
Qed.

Lemma to_poly_mulx :
  forall V, length V = 128 -> to_poly (v_mulx V) = mulxP (to_poly V).
Proof.
  intros V HV. unfold v_mulx.
  rewrite to_poly_v_xor.
  - rewrite to_poly_shr1 by exact HV.
    unfold v_lowmask. destruct (nth 0 V false) eqn:E.
    + rewrite v_and_ones by (apply length_const_pred).
      unfold mulxP. rewrite nth_to_poly by lia. replace (127 - 127) with 0 by lia. rewrite E. reflexivity.
    + rewrite v_and_zero by (apply length_const_pred).
      rewrite to_poly_v_zero.
      unfold mulxP. rewrite nth_to_poly by lia. replace (127 - 127) with 0 by lia. rewrite E.
      apply v_xor_zero_r.
      change (S (length (firstn 127 (to_poly V))) = 128).
      rewrite firstn_length, length_to_poly. cbn. lia.
  - apply length_v_shr_v; [exact HV | lia].
  - apply length_v_and.
    + apply length_const_pred.
    + apply length_v_lowmask.
Qed.


(** *** 8.4 X iteration and the loop invariant *)

Fixpoint Xiter (s : nat) (a : Vec128) : Vec128 :=
  match s with
  | 0 => a
  | S k => v_shl_v 1 (Xiter k a)
  end.

Lemma nth_v_shl1 : forall Y j, j < 128 ->
  nth j (v_shl_v 1 Y) false =
    match j with 0 => false | S j' => nth j' Y false end.
Proof.
  intros Y j Hj. unfold v_shl_v. unfold n128.
  change (nth j (false :: firstn 127 Y) false =
          match j with 0 => false | S j' => nth j' Y false end).
  destruct j as [|j'].
  - cbn. reflexivity.
  - change (nth j' (firstn 127 Y) false = nth j' Y false).
    rewrite nth_firstn by lia. reflexivity.
Qed.

Lemma nth_Xiter : forall s k a, k + s <= 127 ->
  nth (k + s) (Xiter s a) false = nth k a false.
Proof.
  induction s as [|s IH]; intros k a H.
  - cbn. replace (k + 0) with k by lia. reflexivity.
  - change (nth (k + S s) (v_shl_v 1 (Xiter s a)) false = nth k a false).
    replace (k + S s) with (S (k + s)) by lia.
    rewrite nth_v_shl1 by lia. apply IH. lia.
Qed.

Lemma nth127_Xiter : forall s a, s <= 127 ->
  nth 127 (Xiter s a) false = nth (127 - s) a false.
Proof.
  intros s a Hs.
  replace 127 with ((127 - s) + s) at 1 by lia.
  apply nth_Xiter. lia.
Qed.

Lemma length_Xiter : forall s a, length a = 128 -> length (Xiter s a) = 128.
Proof.
  intros s. induction s as [|s IH]; intros a Ha.
  - cbn. exact Ha.
  - change (length (v_shl_v 1 (Xiter s a)) = 128).
    apply length_v_shl_v. apply IH; exact Ha. lia.
Qed.

(** *** 8.5 One body step *)

Lemma body_step : forall st z v x,
  length (regs st) = 16 ->
  get_reg 0 st = z -> get_reg 1 st = v -> get_reg 2 st = x ->
  length z = 128 -> length v = 128 -> length x = 128 ->
  length (regs (run ghash_body st)) = 16 /\
  get_reg 0 (run ghash_body st) = v_xor z (v_and v (v_signmask x)) /\
  get_reg 1 (run ghash_body st) = v_mulx v /\
  get_reg 2 (run ghash_body st) = v_shl_v 1 x.
Proof.
  intros st z v x Hlen H0 H1 H2 Hz Hv Hx.
  destruct st as [l ar]. cbn in *.
  destruct l as [|r0 l]; [cbn in Hlen; lia|].
  destruct l as [|r1 l]; [cbn in Hlen; lia|].
  destruct l as [|r2 l]; [cbn in Hlen; lia|].
  destruct l as [|r3 l]; [cbn in Hlen; lia|].
  destruct l as [|r4 l]; [cbn in Hlen; lia|].
  cbn in H0, H1, H2. subst r0 r1 r2.
  unfold ghash_body. cbn.
  repeat split; cbn; try reflexivity; try (simpl in Hlen; lia).
Qed.

(** *** 8.6 The loop invariant *)

Lemma iter_correct : forall n st,
  n <= 128 ->
  length (regs st) = 16 ->
  get_reg 0 st = v_zero ->
  length (get_reg 1 st) = 128 ->
  length (get_reg 2 st) = 128 ->
  length (regs (iter_body n ghash_body st)) = 16 /\
  length (get_reg 0 (iter_body n ghash_body st)) = 128 /\
  length (get_reg 1 (iter_body n ghash_body st)) = 128 /\
  length (get_reg 2 (iter_body n ghash_body st)) = 128 /\
  get_reg 2 (iter_body n ghash_body st) = Xiter n (get_reg 2 st) /\
  to_poly (get_reg 1 (iter_body n ghash_body st)) = powx n (to_poly (get_reg 1 st)) /\
  to_poly (get_reg 0 (iter_body n ghash_body st)) =
    premul n (to_poly (get_reg 2 st)) (to_poly (get_reg 1 st)) v_zero.
Proof.
  intros n. induction n as [|n IH]; intros st Hn Hlen H0 Hv Hx.
  - cbn [iter_body Xiter powx premul].
    repeat split; try assumption; try reflexivity;
      try (rewrite H0; apply length_v_zero);
      try (rewrite H0; apply to_poly_v_zero).
  - set (st' := iter_body n ghash_body st).
    assert (Hn128 : n <= 128) by lia.
    assert (IHa := IH st Hn128 Hlen H0 Hv Hx).
    destruct IHa as [Llen [L0 [L1 [L2 [Xeq [Veq Zeq]]]]]].
    assert (B := body_step st' (get_reg 0 st') (get_reg 1 st') (get_reg 2 st')
                    Llen eq_refl eq_refl eq_refl L0 L1 L2).
    destruct B as [Blen [B0 [B1 B2]]].
    replace (iter_body (S n) ghash_body st) with (run ghash_body st')
      by (unfold st'; reflexivity).
    rewrite B0, B1, B2.
    repeat split.
    + exact Blen.
    + rewrite length_v_xor.
      * reflexivity.
      * exact L0.
      * apply length_v_and; [exact L1 | apply length_v_signmask].
    + apply length_v_mulx. exact L1.
    + apply length_v_shl_v. exact L2. lia.
    + unfold st'. rewrite Xeq. reflexivity.
    + unfold st'. rewrite to_poly_mulx by exact L1. rewrite Veq. cbn [powx]. reflexivity.
    + unfold st'. rewrite to_poly_v_xor.
      * rewrite to_poly_and_signmask by exact L1.
        rewrite Zeq, Veq, Xeq.
        rewrite (nth127_Xiter n (get_reg 2 st)) by lia.
        rewrite <- (nth_to_poly (get_reg 2 st) n) by lia.
        cbn [premul]. reflexivity.
      * exact L0.
      * apply length_v_and; [exact L1 | apply length_v_signmask].
Qed.

(** *** 8.7 The initial state and the main theorem *)

Lemma init_len : forall a b, length (regs (init a b)) = 16.
Proof. intros a b. unfold init. cbn. reflexivity. Qed.

Lemma init_get0 : forall a b, get_reg 0 (init a b) = v_zero.
Proof. intros a b. unfold init, get_reg. cbn. reflexivity. Qed.

Lemma init_get1 : forall a b, get_reg 1 (init a b) = b.
Proof. intros a b. unfold init, get_reg. cbn. reflexivity. Qed.

Lemma init_get2 : forall a b, get_reg 2 (init a b) = a.
Proof. intros a b. unfold init, get_reg. cbn. reflexivity. Qed.

Theorem ghash_prog_correct : forall a b, wf128 a -> wf128 b ->
  run_prog ghash_prog (init a b) = ghash_spec a b.
Proof.
  intros a b Ha Hb.
  unfold run_prog, ghash_prog.
  rewrite prepeat_sound.
  assert (H := iter_correct 128 (init a b) (le_n 128) (init_len a b) (init_get0 a b)).
  assert (H1 : length (get_reg 1 (init a b)) = 128)
    by (rewrite init_get1; apply wf128_length; exact Hb).
  assert (H2 : length (get_reg 2 (init a b)) = 128)
    by (rewrite init_get2; apply wf128_length; exact Ha).
  specialize (H H1 H2).
  destruct H as [Llen [L0 [L1 [L2 [Xeq [Veq Zeq]]]]]].
  rewrite init_get2, init_get1 in Zeq.
  unfold ghash_spec.
  rewrite <- Zeq.
  symmetry. apply to_poly_to_poly. unfold wf128. exact L0.
Qed.

(** ** 9. The AES S-box program (emitted to C; proved in NmSbox.v)

    The 115-gate Boyar-Peralta network, transcribed gate-for-gate as a compact
    table of [(dst, op, srcs)] triples over the shallow IR's 16-register file.
    [build_comp] turns the table into a straight-line [comp]; [trace] records
    it, and [NmSbox.sbox_prog_correct] proves that interpreting the recorded
    program equals an independent algebraic definition of the AES S-box.
    Registers 0..7 are the eight input bit-planes and also receive the eight
    output planes ([s_i] is written to register [7-i], the kernel's slice
    convention).  Representing the program as data keeps the extracted OCaml
    small and lets tools/gen_kernel print it without knowing the algorithm.

    The proof lives in NmSbox.v, a proof-only theory that is not extracted, so
    the algebraic spec's [Nat.lxor] never reaches the standard-library-only
    extracted modules. *)
Definition sbox_gates : list (reg * op * list reg) := [
  (8, Oxor, [4 ; 2]);
  (9, Oxor, [7 ; 1]);
  (10, Oxor, [7 ; 4]);
  (11, Oxor, [7 ; 2]);
  (12, Oxor, [6 ; 5]);
  (13, Oxor, [12 ; 0]);
  (14, Oxor, [13 ; 4]);
  (15, Oxor, [9 ; 8]);
  (16, Oxor, [13 ; 7]);
  (17, Oxor, [13 ; 1]);
  (18, Oxor, [17 ; 11]);
  (19, Oxor, [3 ; 15]);
  (20, Oxor, [19 ; 2]);
  (21, Oxor, [19 ; 6]);
  (22, Oxor, [20 ; 0]);
  (23, Oxor, [20 ; 12]);
  (24, Oxor, [21 ; 10]);
  (25, Oxor, [0 ; 24]);
  (26, Oxor, [23 ; 24]);
  (27, Oxor, [23 ; 11]);
  (28, Oxor, [12 ; 24]);
  (29, Oxor, [9 ; 28]);
  (30, Oxor, [7 ; 28]);
  (31, Oand, [15 ; 20]);
  (32, Oand, [18 ; 22]);
  (33, Oxor, [32 ; 31]);
  (34, Oand, [14 ; 0]);
  (35, Oxor, [34 ; 31]);
  (36, Oand, [9 ; 28]);
  (37, Oand, [17 ; 13]);
  (38, Oxor, [37 ; 36]);
  (39, Oand, [16 ; 25]);
  (40, Oxor, [39 ; 36]);
  (41, Oand, [10 ; 24]);
  (42, Oand, [8 ; 26]);
  (43, Oxor, [42 ; 41]);
  (44, Oand, [11 ; 23]);
  (45, Oxor, [44 ; 41]);
  (46, Oxor, [33 ; 43]);
  (47, Oxor, [35 ; 45]);
  (48, Oxor, [38 ; 43]);
  (49, Oxor, [40 ; 45]);
  (50, Oxor, [46 ; 21]);
  (51, Oxor, [47 ; 27]);
  (52, Oxor, [48 ; 29]);
  (53, Oxor, [49 ; 30]);
  (54, Oxor, [50 ; 51]);
  (55, Oand, [50 ; 52]);
  (56, Oxor, [53 ; 55]);
  (57, Oand, [54 ; 56]);
  (58, Oxor, [57 ; 51]);
  (59, Oxor, [52 ; 53]);
  (60, Oxor, [51 ; 55]);
  (61, Oand, [60 ; 59]);
  (62, Oxor, [61 ; 53]);
  (63, Oxor, [52 ; 62]);
  (64, Oxor, [56 ; 62]);
  (65, Oand, [53 ; 64]);
  (66, Oxor, [65 ; 63]);
  (67, Oxor, [56 ; 65]);
  (68, Oand, [58 ; 67]);
  (69, Oxor, [54 ; 68]);
  (70, Oxor, [69 ; 66]);
  (71, Oxor, [58 ; 62]);
  (72, Oxor, [58 ; 69]);
  (73, Oxor, [62 ; 66]);
  (74, Oxor, [71 ; 70]);
  (75, Oand, [73 ; 20]);
  (76, Oand, [66 ; 22]);
  (77, Oand, [62 ; 0]);
  (78, Oand, [72 ; 28]);
  (79, Oand, [69 ; 13]);
  (80, Oand, [58 ; 25]);
  (81, Oand, [71 ; 24]);
  (82, Oand, [74 ; 26]);
  (83, Oand, [70 ; 23]);
  (84, Oand, [73 ; 15]);
  (85, Oand, [66 ; 18]);
  (86, Oand, [62 ; 14]);
  (87, Oand, [72 ; 9]);
  (88, Oand, [69 ; 17]);
  (89, Oand, [58 ; 16]);
  (90, Oand, [71 ; 10]);
  (91, Oand, [74 ; 8]);
  (92, Oand, [70 ; 11]);
  (93, Oxor, [90 ; 91]);
  (94, Oxor, [85 ; 86]);
  (95, Oxor, [80 ; 88]);
  (96, Oxor, [84 ; 85]);
  (97, Oxor, [77 ; 87]);
  (98, Oxor, [77 ; 80]);
  (99, Oxor, [82 ; 83]);
  (100, Oxor, [75 ; 78]);
  (101, Oxor, [81 ; 82]);
  (102, Oxor, [91 ; 92]);
  (103, Oxor, [87 ; 95]);
  (104, Oxor, [97 ; 100]);
  (105, Oxor, [79 ; 93]);
  (106, Oxor, [78 ; 101]);
  (107, Oxor, [93 ; 104]);
  (108, Oxor, [89 ; 104]);
  (109, Oxor, [99 ; 105]);
  (110, Oxor, [96 ; 105]);
  (111, Oxor, [79 ; 106]);
  (112, Oxor, [108 ; 109]);
  (113, Oxor, [76 ; 110]);
  (7, Oxor, [106 ; 110]);
  (114, Onot, [109]);
  (1, Oxor, [103 ; 114]);
  (115, Onot, [107]);
  (0, Oxor, [95 ; 115]);
  (116, Oxor, [111 ; 112]);
  (4, Oxor, [100 ; 113]);
  (3, Oxor, [98 ; 113]);
  (2, Oxor, [94 ; 112]);
  (117, Onot, [4]);
  (6, Oxor, [111 ; 117]);
  (118, Onot, [116]);
  (5, Oxor, [102 ; 118])
].

Fixpoint build_comp (g : list (reg * op * list reg)) : comp :=
  match g with
  | [] => Cret
  | (d, o, s) :: tl => Cprim d o s (build_comp tl)
  end.

Definition sbox_comp : comp := build_comp sbox_gates.

Definition sbox_prog : prog := trace sbox_comp.

(** ** 10. The v128 byte reversal (GHASH's big-endian convention)

    [reverse16] maps byte [i] of the register to byte [15-i] — the "big-endian
    value order" the GHASH load/store uses for the SP 800-38D block words.  It
    is one [i8x16.shuffle] over a single register (both operands are the same
    register, so the permutation only ever indexes the low 16 lanes).  The
    emitted program is proved equal to the independent index-arithmetic spec
    [NmRev.v_byte_reverse] by [NmRev.reverse16_prog_correct]; this theory only
    holds the [prog] value so [tools/gen_kernel] can print it. *)
Definition rev_perm : list nat :=
  [15; 14; 13; 12; 11; 10; 9; 8; 7; 6; 5; 4; 3; 2; 1; 0].

Definition reverse16_prog : prog :=
  pcons (IA 0 (Oshuffle rev_perm) [0; 0]) pnil.

(** ** 11. The 8x8 bit-transpose program (proved in NmTp8.v)

    The three-stage SWAR butterfly used by the CTR counter gather and the
    ciphertext slice->block unpacker, expressed in the IR: each stage is seven
    instructions over the 16-register file — load the mask, shift the running
    value right by [k], xor, mask, shift the mask result left by [k], then fold
    back with two xors.  Per-lane 64-bit shifts ([Oshl64]/[Oshr64]) are the
    [i64x2.shl] / [i64x2.shr_u] intrinsics the C kernel used; the mask is one
    [Oimm].  The program's interpretation, run from [init1 v] (register 0 = v),
    is proved equal to the two-lane [v_transpose8] shuffle by
    [NmTp8.transpose8_prog_correct].  This theory only holds the [prog] value so
    [tools/gen_kernel] can print [nm_gen_transpose8]. *)

(** One 8-bit byte as eight little-endian bits. *)
Definition nm_byte (b : nat) : list bool := bits 8 b.

(** Sixteen bytes -> a [Vec128]. *)
Definition mk128 (bs : list nat) : Vec128 := concat (map nm_byte bs).

(** The three stage masks (0x00AA…, 0x0000CCCC…, 0x00000000F0F0F0F0), each
    replicated in both 64-bit lanes to form the 128-bit mask vector. *)
Definition tp8_M1 : Vec128 :=
  mk128 [170; 0; 170; 0; 170; 0; 170; 0; 170; 0; 170; 0; 170; 0; 170; 0].
Definition tp8_M2 : Vec128 :=
  mk128 [204; 204; 0; 0; 204; 204; 0; 0; 204; 204; 0; 0; 204; 204; 0; 0].
Definition tp8_M3 : Vec128 :=
  mk128 [240; 240; 240; 240; 0; 0; 0; 0; 240; 240; 240; 240; 0; 0; 0; 0].

(** A list of instructions -> a straight-line program. *)
Fixpoint prog_of_list (l : list instr) : prog :=
  match l with
  | [] => pnil
  | i :: tl => pcons i (prog_of_list tl)
  end.

(** One SWAR stage for shift [k] and mask [M]:
    t = (v ^ (v >> k)) & M ;  v = (v ^ t) ^ (t << k).
    Registers: 0 = v, 1 = t, 2 = M, 3 = t << k, 4 = v ^ t. *)
Definition tp8_instrs (k : nat) (M : Vec128) : list instr :=
  [ IA 2 (Oimm M) [];
    IA 1 (Oshr64 k) [0];
    IA 1 Oxor [0; 1];
    IA 1 Oand [1; 2];
    IA 3 (Oshl64 k) [1];
    IA 4 Oxor [0; 1];
    IA 0 Oxor [4; 3] ].

Definition tp8_stage (k : nat) (M : Vec128) : prog :=
  prog_of_list (tp8_instrs k M).

Definition transpose8_prog : prog :=
  prog_of_list
    (tp8_instrs 7 tp8_M1 ++ tp8_instrs 14 tp8_M2 ++ tp8_instrs 28 tp8_M3).

(** The initial state: register 0 holds the input, the rest are zero. *)
Definition init1 (v : Vec128) : state :=
  mkState (v :: repeat v_zero 15) (fun _ => 0).

(** ** 11b. Generic lemmas for [pseq], [pfor], and [prog_of_list] *)

Lemma run_idx_pseq : forall idx p1 p2 st,
  run_idx idx (pseq p1 p2) st = run_idx idx p2 (run_idx idx p1 st).
Proof. reflexivity. Qed.

Lemma run_pseq : forall p1 p2 st,
  run (pseq p1 p2) st = run p2 (run p1 st).
Proof. reflexivity. Qed.

Lemma run_idx_prog_of_list_app : forall idx l1 l2 st,
  run_idx idx (prog_of_list (l1 ++ l2)) st =
  run_idx idx (prog_of_list l2) (run_idx idx (prog_of_list l1) st).
Proof.
  intros idx l1. induction l1 as [|i tl IH]; intros l2 st; simpl.
  - reflexivity.
  - apply IH.
Qed.

Lemma run_prog_of_list_app : forall l1 l2 st,
  run (prog_of_list (l1 ++ l2)) st =
  run (prog_of_list l2) (run (prog_of_list l1) st).
Proof. intros. apply run_idx_prog_of_list_app. Qed.

Lemma run_idx_pfor_zero : forall idx start body st,
  run_idx idx (pfor start 0 body) st = st.
Proof. reflexivity. Qed.

Lemma run_idx_pfor_succ : forall idx start count body st,
  run_idx idx (pfor start (S count) body) st =
  run_idx idx (pfor (S start) count body) (run_idx start body st).
Proof. reflexivity. Qed.

(** ** 12. Byte transpose and slice-to-block reassembly (proved in NmS2b.v)

    The 24-shuffle [byte_transpose] network and the 32-shuffle
    [reassemble_blocks] network that sandwich the 8 [transpose8] calls in
    [slices_to_blocks].  Registers 0..7 carry the 8 input vectors and receive
    the 8 output vectors; registers 8..23 are temporaries. *)

Definition sh_lo : list nat :=
  [0; 16; 1; 17; 2; 18; 3; 19; 4; 20; 5; 21; 6; 22; 7; 23].
Definition sh_hi : list nat :=
  [8; 24; 9; 25; 10; 26; 11; 27; 12; 28; 13; 29; 14; 30; 15; 31].
Definition sh_w0 : list nat :=
  [0; 1; 16; 17; 2; 3; 18; 19; 4; 5; 20; 21; 6; 7; 22; 23].
Definition sh_w1 : list nat :=
  [8; 9; 24; 25; 10; 11; 26; 27; 12; 13; 28; 29; 14; 15; 30; 31].
Definition sh_d0 : list nat :=
  [0; 1; 2; 3; 16; 17; 18; 19; 4; 5; 6; 7; 20; 21; 22; 23].
Definition sh_d1 : list nat :=
  [8; 9; 10; 11; 24; 25; 26; 27; 12; 13; 14; 15; 28; 29; 30; 31].
Definition sh_int : list nat :=
  [0; 8; 1; 9; 2; 10; 3; 11; 4; 12; 5; 13; 6; 14; 7; 15].
Definition sh_q0 : list nat :=
  [0; 1; 2; 3; 4; 5; 6; 7; 16; 17; 18; 19; 20; 21; 22; 23].
Definition sh_q1 : list nat :=
  [8; 9; 10; 11; 12; 13; 14; 15; 24; 25; 26; 27; 28; 29; 30; 31].

Definition byte_transpose_instrs : list instr := [
  IA 8  (Oshuffle sh_lo) [0; 1];
  IA 9  (Oshuffle sh_lo) [2; 3];
  IA 10 (Oshuffle sh_lo) [4; 5];
  IA 11 (Oshuffle sh_lo) [6; 7];
  IA 12 (Oshuffle sh_hi) [0; 1];
  IA 13 (Oshuffle sh_hi) [2; 3];
  IA 14 (Oshuffle sh_hi) [4; 5];
  IA 15 (Oshuffle sh_hi) [6; 7];
  IA 16 (Oshuffle sh_w0) [8; 9];
  IA 17 (Oshuffle sh_w1) [8; 9];
  IA 18 (Oshuffle sh_w0) [10; 11];
  IA 19 (Oshuffle sh_w1) [10; 11];
  IA 20 (Oshuffle sh_w0) [12; 13];
  IA 21 (Oshuffle sh_w1) [12; 13];
  IA 22 (Oshuffle sh_w0) [14; 15];
  IA 23 (Oshuffle sh_w1) [14; 15];
  IA 0  (Oshuffle sh_d0) [16; 18];
  IA 1  (Oshuffle sh_d1) [16; 18];
  IA 2  (Oshuffle sh_d0) [17; 19];
  IA 3  (Oshuffle sh_d1) [17; 19];
  IA 4  (Oshuffle sh_d0) [20; 22];
  IA 5  (Oshuffle sh_d1) [20; 22];
  IA 6  (Oshuffle sh_d0) [21; 23];
  IA 7  (Oshuffle sh_d1) [21; 23]
].

Definition byte_transpose_prog : prog := prog_of_list byte_transpose_instrs.

Definition reassemble_blocks_instrs : list instr := [
  IA 0  (Oshuffle sh_int) [0; 0];
  IA 1  (Oshuffle sh_int) [1; 1];
  IA 2  (Oshuffle sh_int) [2; 2];
  IA 3  (Oshuffle sh_int) [3; 3];
  IA 4  (Oshuffle sh_int) [4; 4];
  IA 5  (Oshuffle sh_int) [5; 5];
  IA 6  (Oshuffle sh_int) [6; 6];
  IA 7  (Oshuffle sh_int) [7; 7];
  IA 8  (Oshuffle sh_w0)  [0; 1];
  IA 9  (Oshuffle sh_w1)  [0; 1];
  IA 10 (Oshuffle sh_w0)  [2; 3];
  IA 11 (Oshuffle sh_w1)  [2; 3];
  IA 12 (Oshuffle sh_w0)  [4; 5];
  IA 13 (Oshuffle sh_w1)  [4; 5];
  IA 14 (Oshuffle sh_w0)  [6; 7];
  IA 15 (Oshuffle sh_w1)  [6; 7];
  IA 16 (Oshuffle sh_d0)  [8; 10];
  IA 17 (Oshuffle sh_d1)  [8; 10];
  IA 18 (Oshuffle sh_d0)  [9; 11];
  IA 19 (Oshuffle sh_d1)  [9; 11];
  IA 20 (Oshuffle sh_d0)  [12; 14];
  IA 21 (Oshuffle sh_d1)  [12; 14];
  IA 22 (Oshuffle sh_d0)  [13; 15];
  IA 23 (Oshuffle sh_d1)  [13; 15];
  IA 0  (Oshuffle sh_q0)  [16; 20];
  IA 1  (Oshuffle sh_q1)  [16; 20];
  IA 2  (Oshuffle sh_q0)  [17; 21];
  IA 3  (Oshuffle sh_q1)  [17; 21];
  IA 4  (Oshuffle sh_q0)  [18; 22];
  IA 5  (Oshuffle sh_q1)  [18; 22];
  IA 6  (Oshuffle sh_q0)  [19; 23];
  IA 7  (Oshuffle sh_q1)  [19; 23]
].

Definition reassemble_blocks_prog : prog := prog_of_list reassemble_blocks_instrs.

(** ** 13. AES-256 8-block bitsliced round function (proved in NmAes.v)

    ShiftRows, MixColumns, AddRoundKey (loaded from the 1920-byte bitsliced
    round-key blob in the arena), and the complete 14-round [aes_batch_prog].
    Registers 0..7 hold the eight bit-planes; registers 8..118 are temporaries
    (shared with [sbox_prog]). *)

Definition sh_shr : list nat :=
  [0; 5; 10; 15; 4; 9; 14; 3; 8; 13; 2; 7; 12; 1; 6; 11].
Definition sh_rot1 : list nat :=
  [1; 2; 3; 0; 5; 6; 7; 4; 9; 10; 11; 8; 13; 14; 15; 12].
Definition sh_rot2 : list nat :=
  [2; 3; 0; 1; 6; 7; 4; 5; 10; 11; 8; 9; 14; 15; 12; 13].
Definition sh_rot3 : list nat :=
  [3; 0; 1; 2; 7; 4; 5; 6; 11; 8; 9; 10; 15; 12; 13; 14].

Definition shiftrows_instrs : list instr :=
  map (fun b => IA b (Oshuffle sh_shr) [b; b]) (seq 0 8).

Definition shiftrows_prog : prog := prog_of_list shiftrows_instrs.

Definition mc_slice_instrs (b : nat) : list instr := [
  IA 24 (Oshuffle sh_rot1) [b; b];
  IA 25 (Oshuffle sh_rot2) [b; b];
  IA 26 (Oshuffle sh_rot3) [b; b];
  IA 27 Oxor [24; 25];
  IA 27 Oxor [27; 26];
  IA (8 + b)  Oxor [b; 27];
  IA (16 + b) Oxor [b; 24]
].

Definition mixcolumns_instrs : list instr :=
  concat (map mc_slice_instrs (seq 0 8)) ++ [
    IA 25 Oxor [16; 23];
    IA 27 Oxor [18; 23];
    IA 28 Oxor [19; 23];
    IA 0 Oxor [0; 8];  IA 0 Oxor [0; 23];
    IA 1 Oxor [1; 9];  IA 1 Oxor [1; 25];
    IA 2 Oxor [2; 10]; IA 2 Oxor [2; 17];
    IA 3 Oxor [3; 11]; IA 3 Oxor [3; 27];
    IA 4 Oxor [4; 12]; IA 4 Oxor [4; 28];
    IA 5 Oxor [5; 13]; IA 5 Oxor [5; 20];
    IA 6 Oxor [6; 14]; IA 6 Oxor [6; 21];
    IA 7 Oxor [7; 15]; IA 7 Oxor [7; 22]
  ].

Definition mixcolumns_prog : prog := prog_of_list mixcolumns_instrs.

Definition add_rk_instrs (stride disp : nat) : list instr :=
  concat (map (fun b => [
    IA 8 (Oload_rel stride (disp + 16 * b)) [];
    IA b Oxor [b; 8]
  ]) (seq 0 8)).

Definition add_rk_prog (stride disp : nat) : prog :=
  prog_of_list (add_rk_instrs stride disp).

Definition aes_batch_prog : prog :=
  pseq (add_rk_prog 0 0)
    (pseq (pfor 1 13
            (pseq sbox_prog
              (pseq shiftrows_prog
                (pseq mixcolumns_prog (add_rk_prog 128 0)))))
          (pseq sbox_prog
            (pseq shiftrows_prog (add_rk_prog 0 1792)))).

(** ** 14. Counter group generation (proved in NmCtr.v)

    Given [bases[0..7]] in registers 0..7 and [splat32(c0)] in register 8,
    produces the 8 bitsliced counter blocks for [c0..c0+7] in registers 0..7.
    Uses [tp8_instrs_at] (relocated [transpose8_prog]) and pure [v128] shuffles
    — no scalar lane extraction. *)

Definition tp8_instrs_at (r_v r_t r_m r_s r_x : reg) (k : nat) (M : Vec128)
  : list instr :=
  [ IA r_m (Oimm M) [];
    IA r_t (Oshr64 k) [r_v];
    IA r_t Oxor [r_v; r_t];
    IA r_t Oand [r_t; r_m];
    IA r_s (Oshl64 k) [r_t];
    IA r_x Oxor [r_v; r_t];
    IA r_v Oxor [r_x; r_s] ].

Definition tp8_at (r_v r_t r_m r_s r_x : reg) : list instr :=
  tp8_instrs_at r_v r_t r_m r_s r_x 7 tp8_M1 ++
  tp8_instrs_at r_v r_t r_m r_s r_x 14 tp8_M2 ++
  tp8_instrs_at r_v r_t r_m r_s r_x 28 tp8_M3.

Definition ctr_off_lo : Vec128 :=
  mk128 [0; 0; 0; 0; 1; 0; 0; 0; 2; 0; 0; 0; 3; 0; 0; 0].
Definition ctr_off_hi : Vec128 :=
  mk128 [4; 0; 0; 0; 5; 0; 0; 0; 6; 0; 0; 0; 7; 0; 0; 0].

Definition sh_ctr_p1 : list nat :=
  [3; 7; 11; 15; 19; 23; 27; 31; 2; 6; 10; 14; 18; 22; 26; 30].
Definition sh_ctr_p2 : list nat :=
  [1; 5; 9; 13; 17; 21; 25; 29; 0; 4; 8; 12; 16; 20; 24; 28].

Definition sh_splice_ctr (k : nat) : list nat :=
  [0; 1; 2; 3; 4; 5; 6; 7; 8; 9; 10; 11;
   16 + 4 * k; 17 + 4 * k; 18 + 4 * k; 19 + 4 * k].

Definition counter_group_instrs : list instr :=
  [ IA 9  (Oimm ctr_off_lo) [];
    IA 10 (Oimm ctr_off_hi) [];
    IA 11 Oadd32 [8; 9];
    IA 12 Oadd32 [8; 10];
    IA 13 (Oshuffle sh_ctr_p1) [11; 12];
    IA 14 (Oshuffle sh_ctr_p2) [11; 12] ] ++
  tp8_at 13 15 16 17 18 ++
  tp8_at 14 15 16 17 18 ++
  [ IA 15 (Oshuffle sh_int) [13; 13];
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
    IA 7  (Oshuffle (sh_splice_ctr 3)) [7; 18] ].

Definition counter_group_prog : prog := prog_of_list counter_group_instrs.

(** ** 15. Four-way interleaved GHASH multiply (proved in NmGmul4.v)

    Four independent instances of [ghash_body] in one [Repeat 128] loop, on
    disjoint 5-register banks: bank [j] uses registers [5*j + 0..4] for
    [(Z_j, V_j, X_j, mask_j, tmp_j)].  Outputs land in registers 0, 5, 10, 15. *)

Definition ghash_body_at (base : nat) : list instr :=
  [ IA (base + 3) Osignmask [base + 2];
    IA (base + 4) Oand [base + 1; base + 3];
    IA (base + 0) Oxor [base + 0; base + 4];
    IA (base + 1) Omulx [base + 1];
    IA (base + 2) (Oshl 1) [base + 2] ].

Definition gmul4_body : prog :=
  prog_of_list (ghash_body_at 0 ++ ghash_body_at 5 ++
                ghash_body_at 10 ++ ghash_body_at 15).

Definition gmul4_prog : prog := prepeat 128 gmul4_body.

(** ** 16. ChaCha20 20-round v128 block function (RFC 8439 §2.3, proved in NmChaCha.v)

    Four rows of the 4x4 32-bit state live in [r0..r3] (working state) and
    [r4..r7] (saved initial state); [r8..r9] are temporaries for the 12-bit
    and 7-bit rotations.  16-bit and 8-bit rotations use a single
    [i8x16.shuffle].  Outputs land in [r0..r3]. *)

Definition sh_rotl32_16 : list nat :=
  [2; 3; 0; 1; 6; 7; 4; 5; 10; 11; 8; 9; 14; 15; 12; 13].

Definition sh_rotl32_8 : list nat :=
  [3; 0; 1; 2; 7; 4; 5; 6; 11; 8; 9; 10; 15; 12; 13; 14].

Definition sh_rot_words1 : list nat :=
  [4; 5; 6; 7; 8; 9; 10; 11; 12; 13; 14; 15; 0; 1; 2; 3].

Definition sh_rot_words2 : list nat :=
  [8; 9; 10; 11; 12; 13; 14; 15; 0; 1; 2; 3; 4; 5; 6; 7].

Definition sh_rot_words3 : list nat :=
  [12; 13; 14; 15; 0; 1; 2; 3; 4; 5; 6; 7; 8; 9; 10; 11].

Definition chacha_qr_instrs : list instr :=
  [ IA 0 Oadd32 [0; 1];
    IA 3 Oxor [3; 0];
    IA 3 (Oshuffle sh_rotl32_16) [3; 3];
    IA 2 Oadd32 [2; 3];
    IA 1 Oxor [1; 2];
    IA 8 (Oshl32 12) [1];
    IA 9 (Oshr32 20) [1];
    IA 1 Oor [8; 9];
    IA 0 Oadd32 [0; 1];
    IA 3 Oxor [3; 0];
    IA 3 (Oshuffle sh_rotl32_8) [3; 3];
    IA 2 Oadd32 [2; 3];
    IA 1 Oxor [1; 2];
    IA 8 (Oshl32 7) [1];
    IA 9 (Oshr32 25) [1];
    IA 1 Oor [8; 9] ].

Definition chacha_double_round_prog : prog :=
  prog_of_list (
    chacha_qr_instrs ++
    [ IA 1 (Oshuffle sh_rot_words1) [1; 1];
      IA 2 (Oshuffle sh_rot_words2) [2; 2];
      IA 3 (Oshuffle sh_rot_words3) [3; 3] ] ++
    chacha_qr_instrs ++
    [ IA 1 (Oshuffle sh_rot_words3) [1; 1];
      IA 2 (Oshuffle sh_rot_words2) [2; 2];
      IA 3 (Oshuffle sh_rot_words1) [3; 3] ]).

Definition chacha20_block_prog : prog :=
  pseq (prepeat 10 chacha_double_round_prog)
       (prog_of_list
          [ IA 0 Oadd32 [0; 4];
            IA 1 Oadd32 [1; 5];
            IA 2 Oadd32 [2; 6];
            IA 3 Oadd32 [3; 7] ]).
