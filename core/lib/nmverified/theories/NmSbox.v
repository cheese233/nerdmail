(** * NmSbox — the AES S-box network equals the AES S-box permutation.

    The 115-gate Boyar-Peralta network is transcribed in NmGen.v as the IR
    program [NmGen.sbox_prog].  Here we prove that its interpretation is the
    AES S-box, defined *independently* and algebraically as the GF(2^8)
    multiplicative inverse followed by the AES affine map.  The obligation is
    a finite computation over the 256 possible bytes, checked with
    [vm_compute]; there are no axioms and no admitted goals, and
    [Print Assumptions] reports *Closed under the global context*.

    This theory is deliberately proof-only: it is built by the Coq gate but is
    **not** extracted to OCaml (NmExtract.v does not list it), so the algebraic
    spec's use of [Nat.lxor] never reaches the standard-library-only extracted
    modules.  The emitted C comes from [NmGen.sbox_prog]. *)

Require Import Coq.Lists.List.
Require Import Coq.Bool.Bool.
Require Import Coq.Arith.PeanoNat.
Require Import Coq.micromega.Lia.
Import ListNotations.
Require Import NmGen.

(** ** 1. v_of_bool: the all-ones/all-zeros vector of a single-bit plane *)
Definition v_of_bool (b : bool) : Vec128 := if b then v_ones else v_zero.

(** ** 2. An independent algebraic AES S-box *)

Definition gf_xtime (a : nat) : nat :=
  let a2 := (2 * a) mod 256 in
  if Nat.leb 128 a then Nat.lxor a2 27 else a2.

Fixpoint gf_mul_n (n a b : nat) : nat :=
  match n with
  | 0 => 0
  | S k => let r := gf_mul_n k (gf_xtime a) (b / 2) in
           if bit_of b then Nat.lxor r a else r
  end.

Definition gf_mul (a b : nat) : nat := gf_mul_n 8 a b.

Fixpoint gf_pow_bits (k e base acc : nat) : nat :=
  match k with
  | 0 => acc
  | S k' => gf_pow_bits k' (e / 2) (gf_mul base base)
              (if bit_of e then gf_mul acc base else acc)
  end.

Definition gf_pow (e base : nat) : nat := gf_pow_bits 8 e base 1.

(** [gf_inv a] is [a^254], the multiplicative inverse for [a <> 0] and [0] at
    [a = 0] — exactly the AES convention. *)
Definition gf_inv (a : nat) : nat := gf_pow 254 a.

Definition rotl8 (v : nat) : nat := ((2 * v) mod 256) + (v / 128).

Definition sbox_affine (v : nat) : nat :=
  Nat.lxor
    (Nat.lxor
       (Nat.lxor
          (Nat.lxor (Nat.lxor v (rotl8 v)) (rotl8 (rotl8 v)))
          (rotl8 (rotl8 (rotl8 v))))
       (rotl8 (rotl8 (rotl8 (rotl8 v)))))
    99.

Definition sbox_alg (x : nat) : nat := sbox_affine (gf_inv x).

(** ** 3. The byte-level I/O of the network *)

(** Register [p] (for [p < 8]) holds the all-ones/all-zeros plane for bit [p]
    of the byte; the network writes its eight output planes back to registers
    0..7. *)
Definition sbox_init (x : nat) : state :=
  mkState
    (map (fun p => if Nat.ltb p 8 then v_of_bool (nth p (bits 8 x) false)
                   else v_zero) (seq 0 128))
    (fun _ => 0).

Definition run_out8 (p : prog) (st : state) : list Vec128 :=
  map (fun r => get_reg r (run p st)) (seq 0 8).

Definition sbox_expected (x : nat) : list Vec128 :=
  map (fun p => v_of_bool (nth p (bits 8 (sbox_alg x)) false)) (seq 0 8).

(** ** 4. The theorem: the emitted program is the AES S-box *)

Theorem sbox_prog_correct : forall x, x < 256 ->
  run_out8 sbox_prog (sbox_init x) = sbox_expected x.
Proof.
  intros x Hx.
  do 256 (destruct x as [|x]; [vm_compute; reflexivity | ]).
  exfalso; lia.
Qed.

Print Assumptions sbox_prog_correct.
