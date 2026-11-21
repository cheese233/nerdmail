open NmTime

type bytes = int list

val coq_PK_LEN : int

val coq_PK_PREFIX_0 : int

val coq_PK_PREFIX_1 : int

val coq_T_HAT_BYTES : int

val coq_COEFF_COUNT : int

val coq_Q : int

val coq_N_MIN : int

val coq_N_MAX : int

val bytes_okb : bytes -> bool

val byte_at : bytes -> int -> int

val coeff_at : bytes -> int -> int

val prefix_okb : bytes -> bool

val t_hat_coeffs_ok : bytes -> bool

val pk_ok : bytes -> bool

val bytes_eqb : bytes -> bytes -> bool

val nodupb : bytes list -> bool

val group_ok : bytes list -> bool

val coq_ACC_META : int

val coq_ACC_EV : int

val coq_ACC_BODY : int

val coq_ACC_IDX : int

val access_of : bool -> bool -> int

val arch_access : int

val metadata_access : int

type class_pair = int * bytes

val add_to_group :
  int -> bytes -> (int * bytes list) list -> (int * bytes list) list

val part_acc :
  class_pair list -> (int * bytes list) list -> (int * bytes list) list

val partition_by_access : class_pair list -> (int * bytes list) list

val flatten_groups : (int * bytes list) list -> bytes list

val recipients_of : class_pair list -> bytes list

val count_bytes : bytes -> bytes list -> int

val keys_of : (int * bytes list) list -> int list

val take_bytes : int -> bytes list -> bytes list

val drop_bytes : int -> bytes list -> bytes list

val split_list_fuel : int -> bytes list -> bytes list list

val split_list : bytes list -> bytes list list

val concat_list : bytes list list -> bytes list

val add_class_chunks : int -> bytes list list -> (int * bytes list) list

val split_group : (int * bytes list) -> (int * bytes list) list

val split_groups : (int * bytes list) list -> (int * bytes list) list
