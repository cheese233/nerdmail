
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

val zip3_bb :
  (bool -> bool -> bool -> bool) -> bool list -> bool list -> bool list ->
  bool list

val v_bitselect : coq_Vec128 -> coq_Vec128 -> coq_Vec128 -> coq_Vec128

val v_shl : int -> coq_Vec128 -> coq_Vec128

val v_shr : int -> coq_Vec128 -> coq_Vec128

val b2n : bool -> int

val bit_of : int -> bool

val bits : int -> int -> bool list

val of_bits : bool list -> int

val pow2 : int -> int

val chunks_fuel : int -> int -> bool list -> bool list list

val chunks : int -> bool list -> bool list list

val of_ws : int -> word list -> coq_Vec128

val to_ws : int -> coq_Vec128 -> word list

val ones : int -> int

val zip_n : (int -> int -> int) -> word list -> word list -> word list

val set_nth : int -> 'a1 -> 'a1 list -> 'a1 list

val v_extract_i32 : int -> coq_Vec128 -> word

val v_replace_i32 : int -> word -> coq_Vec128 -> coq_Vec128

val v_splat32 : word -> coq_Vec128

val v_add32 : coq_Vec128 -> coq_Vec128 -> coq_Vec128

val v_sub32 : coq_Vec128 -> coq_Vec128 -> coq_Vec128

val v_cmp_eq32 : coq_Vec128 -> coq_Vec128 -> coq_Vec128

val v_extract_i8 : int -> coq_Vec128 -> word

val v_replace_i8 : int -> word -> coq_Vec128 -> coq_Vec128

val v_splat8 : word -> coq_Vec128

val v_add8 : coq_Vec128 -> coq_Vec128 -> coq_Vec128

val v_shuffle8 : int list -> coq_Vec128 -> coq_Vec128

val bs_word : (int -> int -> int) -> int -> int -> int -> bool

val bs_byte : (int -> int -> int -> bool) -> int -> int -> int

type coq_Vec64 = bool list

val tp8 : int -> int

val v_transpose8 : coq_Vec64 -> coq_Vec64

val ctr_max : int

val inc32 : int -> int option
