open NmTime

val sum_range : (int -> int) -> int -> int

val nchunks : int -> int -> int

val chunk_off : int -> int -> int

val chunk_len : int -> int -> int -> int

val u32_byte : int -> int -> int

val u32be : int -> int list

val u32val : int list -> int

val nonce_suffix : int -> bool -> int list

val nonce : int list -> int -> bool -> int list

val chunk_is_last : int -> int -> int -> bool

val message_nonces : int list -> int -> int -> int list list
