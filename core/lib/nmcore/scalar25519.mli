(* Scalar arithmetic modulo the edwards25519 group order L.

   The type is abstract: values are 16 x 16-bit limbs (see the .ml for the
   representation invariant and the binary-reduction proof).  `mul_wide`
   returns a 32-limb wide value; it is only meaningful as input to `reduce`. *)

type t

val limb_count : int
(** 16 *)

val order_len_bytes : int
(** 32: the serialised length of a reduced scalar. *)

val order : t
(** L = 2^252 + 27742317777372353535851937790883648493. *)

val zero : t
val one : t

val of_bytes_le : string -> t
(** Exactly 32 little-endian bytes.  Raises [Invalid_argument] otherwise. *)

val to_bytes_le : t -> string
(** 32 little-endian bytes.  Raises [Invalid_argument] for a wide value. *)

val compare : t -> t -> int
(** Unsigned 256-bit comparison: -1, 0 or 1. *)

val is_zero : t -> bool
val bit : t -> int -> int
(** [bit a i] is 0 or 1; out-of-range bits are 0. *)

val add_raw : t -> t -> t
(** [a + b] without reduction; requires the sum to fit in 256 bits. *)

val sub_raw : t -> t -> t
(** [a - b]; requires [a >= b]. *)

val add_mod : t -> t -> t
(** [(a + b) mod L] for reduced [a], [b]. *)

val sub_mod : t -> t -> t
(** [(a - b) mod L] for reduced [a], [b]. *)

val mul_wide : t -> t -> t
(** 512-bit product; feed the result to [reduce]. *)

val reduce : t -> t
(** Reduce a 16- or 32-limb value modulo L (MSB-first binary reduction). *)

val mulmod : t -> t -> t
val muladd : t -> t -> t -> t
(** [muladd a b c = (a * b + c) mod L]. *)

val reduce512 : string -> t
(** [reduce512 s] reduces the 64-byte little-endian integer [s] modulo L. *)

val selftest : unit -> (string * bool) list