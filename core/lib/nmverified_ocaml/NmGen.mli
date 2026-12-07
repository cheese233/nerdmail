
type word = int

type coq_Vec128 = bool list

val n128 : int

val zip_bb : (bool -> bool -> bool) -> bool list -> bool list -> bool list

val v_and : coq_Vec128 -> coq_Vec128 -> coq_Vec128

val v_or : coq_Vec128 -> coq_Vec128 -> coq_Vec128

val v_xor : coq_Vec128 -> coq_Vec128 -> coq_Vec128

val v_not : coq_Vec128 -> coq_Vec128

val v_andnot : coq_Vec128 -> coq_Vec128 -> coq_Vec128

val v_zero : coq_Vec128

val v_ones : coq_Vec128

val b2n : bool -> int

val bit_of : int -> bool

val bits : int -> int -> bool list

val of_bits : bool list -> int

val pow2 : int -> int

val set_nth : int -> 'a1 -> 'a1 list -> 'a1 list

val ones : int -> int

val lane0 : coq_Vec128 -> word

val lane1 : coq_Vec128 -> word

val v_splat64 : word -> coq_Vec128

val v_splat32 : word -> coq_Vec128

val v_shl64 : int -> coq_Vec128 -> coq_Vec128

val v_shr64 : int -> coq_Vec128 -> coq_Vec128

val shl32_lane : int -> bool list -> bool list

val v_shl32 : int -> coq_Vec128 -> coq_Vec128

val shr32_lane : int -> bool list -> bool list

val v_shr32 : int -> coq_Vec128 -> coq_Vec128

val v_add64 : coq_Vec128 -> coq_Vec128 -> coq_Vec128

val lane32 : int -> coq_Vec128 -> word

val v_add32 : coq_Vec128 -> coq_Vec128 -> coq_Vec128

val v_cmpeq64 : coq_Vec128 -> coq_Vec128 -> coq_Vec128

val v_extract64 : int -> coq_Vec128 -> coq_Vec128

val v_insert64 : int -> coq_Vec128 -> coq_Vec128 -> coq_Vec128

val byte_at : int -> coq_Vec128 -> bool list

val v_shuffle : int list -> coq_Vec128 -> coq_Vec128 -> coq_Vec128

type reg = int

val v_shl_v : int -> coq_Vec128 -> coq_Vec128

val v_shr_v : int -> coq_Vec128 -> coq_Vec128

val v_signmask : coq_Vec128 -> coq_Vec128

val v_lowmask : coq_Vec128 -> coq_Vec128

val const_pred : int list -> coq_Vec128

val coq_RvecW : coq_Vec128

val v_mulx : coq_Vec128 -> coq_Vec128

type op =
| Oxor
| Oand
| Oor
| Oandnot
| Onot
| Oshl of int
| Oshr of int
| Oshl64 of int
| Oshr64 of int
| Oshl32 of int
| Oshr32 of int
| Osplat64
| Osplat32
| Oadd64
| Oadd32
| Ocmpeq64
| Oshuffle of int list
| Oextract of int
| Oinsert of int
| Oload of int
| Oload_rel of int * int
| Osignmask
| Olowmask
| Omulx
| Oimm of coq_Vec128

val op_rect :
  'a1 -> 'a1 -> 'a1 -> 'a1 -> 'a1 -> (int -> 'a1) -> (int -> 'a1) -> (int ->
  'a1) -> (int -> 'a1) -> (int -> 'a1) -> (int -> 'a1) -> 'a1 -> 'a1 -> 'a1
  -> 'a1 -> 'a1 -> (int list -> 'a1) -> (int -> 'a1) -> (int -> 'a1) -> (int
  -> 'a1) -> (int -> int -> 'a1) -> 'a1 -> 'a1 -> 'a1 -> (coq_Vec128 -> 'a1)
  -> op -> 'a1

val op_rec :
  'a1 -> 'a1 -> 'a1 -> 'a1 -> 'a1 -> (int -> 'a1) -> (int -> 'a1) -> (int ->
  'a1) -> (int -> 'a1) -> (int -> 'a1) -> (int -> 'a1) -> 'a1 -> 'a1 -> 'a1
  -> 'a1 -> 'a1 -> (int list -> 'a1) -> (int -> 'a1) -> (int -> 'a1) -> (int
  -> 'a1) -> (int -> int -> 'a1) -> 'a1 -> 'a1 -> 'a1 -> (coq_Vec128 -> 'a1)
  -> op -> 'a1

val op_sem_idx : int -> op -> coq_Vec128 list -> (int -> int) -> coq_Vec128

val op_sem : op -> coq_Vec128 list -> (int -> int) -> coq_Vec128

type instr =
| IA of reg * op * reg list
| IStore of int * reg

val instr_rect :
  (reg -> op -> reg list -> 'a1) -> (int -> reg -> 'a1) -> instr -> 'a1

val instr_rec :
  (reg -> op -> reg list -> 'a1) -> (int -> reg -> 'a1) -> instr -> 'a1

type prog =
| Coq_pnil
| Coq_pcons of instr * prog
| Coq_prepeat of int * prog
| Coq_pseq of prog * prog
| Coq_pfor of int * int * prog

val prog_rect :
  'a1 -> (instr -> prog -> 'a1 -> 'a1) -> (int -> prog -> 'a1 -> 'a1) ->
  (prog -> 'a1 -> prog -> 'a1 -> 'a1) -> (int -> int -> prog -> 'a1 -> 'a1)
  -> prog -> 'a1

val prog_rec :
  'a1 -> (instr -> prog -> 'a1 -> 'a1) -> (int -> prog -> 'a1 -> 'a1) ->
  (prog -> 'a1 -> prog -> 'a1 -> 'a1) -> (int -> int -> prog -> 'a1 -> 'a1)
  -> prog -> 'a1

type state = { regs : coq_Vec128 list; arena : (int -> int) }

val regs : state -> coq_Vec128 list

val arena : state -> int -> int

val nreg : int

val get_reg : reg -> state -> coq_Vec128

val set_reg : reg -> coq_Vec128 -> state -> state

val store16 : int -> coq_Vec128 -> (int -> int) -> int -> int

val step_idx : int -> instr -> state -> state

val step : instr -> state -> state

val run_idx : int -> prog -> state -> state

val run : prog -> state -> state

val run_prog : prog -> state -> coq_Vec128

type comp =
| Cret
| Cprim of reg * op * reg list * comp
| Cstore of int * reg * comp

val comp_rect :
  'a1 -> (reg -> op -> reg list -> comp -> 'a1 -> 'a1) -> (int -> reg -> comp
  -> 'a1 -> 'a1) -> comp -> 'a1

val comp_rec :
  'a1 -> (reg -> op -> reg list -> comp -> 'a1 -> 'a1) -> (int -> reg -> comp
  -> 'a1 -> 'a1) -> comp -> 'a1

val trace : comp -> prog

val eval : comp -> state -> state

val iter_body : int -> prog -> state -> state

val to_poly : coq_Vec128 -> coq_Vec128

val coq_Rvec : coq_Vec128

val mulxP : coq_Vec128 -> coq_Vec128

val powx : int -> coq_Vec128 -> coq_Vec128

val premul : int -> coq_Vec128 -> coq_Vec128 -> coq_Vec128 -> coq_Vec128

val ghash_spec : coq_Vec128 -> coq_Vec128 -> coq_Vec128

val ghash_body : prog

val ghash_prog : prog

val init : coq_Vec128 -> coq_Vec128 -> state

val coq_Xiter : int -> coq_Vec128 -> coq_Vec128

val sbox_gates : ((reg * op) * reg list) list

val build_comp : ((reg * op) * reg list) list -> comp

val sbox_comp : comp

val sbox_prog : prog

val rev_perm : int list

val reverse16_prog : prog

val nm_byte : int -> bool list

val mk128 : int list -> coq_Vec128

val tp8_M1 : coq_Vec128

val tp8_M2 : coq_Vec128

val tp8_M3 : coq_Vec128

val prog_of_list : instr list -> prog

val tp8_instrs : int -> coq_Vec128 -> instr list

val tp8_stage : int -> coq_Vec128 -> prog

val transpose8_prog : prog

val init1 : coq_Vec128 -> state

val sh_lo : int list

val sh_hi : int list

val sh_w0 : int list

val sh_w1 : int list

val sh_d0 : int list

val sh_d1 : int list

val sh_int : int list

val sh_q0 : int list

val sh_q1 : int list

val byte_transpose_instrs : instr list

val byte_transpose_prog : prog

val reassemble_blocks_instrs : instr list

val reassemble_blocks_prog : prog

val sh_shr : int list

val sh_rot1 : int list

val sh_rot2 : int list

val sh_rot3 : int list

val shiftrows_instrs : instr list

val shiftrows_prog : prog

val mc_slice_instrs : int -> instr list

val mixcolumns_instrs : instr list

val mixcolumns_prog : prog

val add_rk_instrs : int -> int -> instr list

val add_rk_prog : int -> int -> prog

val aes_batch_prog : prog

val tp8_instrs_at :
  reg -> reg -> reg -> reg -> reg -> int -> coq_Vec128 -> instr list

val tp8_at : reg -> reg -> reg -> reg -> reg -> instr list

val ctr_off_lo : coq_Vec128

val ctr_off_hi : coq_Vec128

val sh_ctr_p1 : int list

val sh_ctr_p2 : int list

val sh_splice_ctr : int -> int list

val counter_group_instrs : instr list

val counter_group_prog : prog

val ghash_body_at : int -> instr list

val gmul4_body : prog

val gmul4_prog : prog

val sh_rotl32_16 : int list

val sh_rotl32_8 : int list

val sh_rot_words1 : int list

val sh_rot_words2 : int list

val sh_rot_words3 : int list

val chacha_qr_instrs : instr list

val chacha_double_round_prog : prog

val chacha20_block_prog : prog
