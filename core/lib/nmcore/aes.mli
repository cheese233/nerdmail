(** AES-256 block cipher (FIPS 197), table-free.

    The S-box and inverse S-box are computed algebraically (GF(2^8) inverse
    by a fixed x^254 addition chain plus the affine transform), and SubBytes
    inverts its sixteen round bytes with one shared batch inversion.  No
    lookup table is indexed by secret data, and no branch or loop bound
    depends on a secret.  See the module implementation for the full
    construction and the constant-time argument.

    Length policy: `key_size = 32` and `block_size = 16`; a wrong length is a
    programmer error and raises [Invalid_argument].  Valid-length calls never
    raise. *)

val block_size : int
(** 16 bytes. *)

val key_size : int
(** 32 bytes (AES-256, Nk = 8, Nr = 14). *)

val rounds : int
(** 14. *)

val sbox : int -> int
(** FIPS 197 §5.1.1 forward S-box, computed; the argument is masked to a
    byte.  Exposed so tests can check all 256 entries against the published
    Figure 7 table. *)

val inv_sbox : int -> int
(** FIPS 197 §5.3.2 inverse S-box, computed.  Exposed for tests
    (Figure 14). *)

(** Expanded key schedule: 60 words = 240 bytes.  Abstract so callers cannot
    corrupt it; build it with {!schedule_of_key}. *)
type schedule

val schedule_of_key : string -> schedule
(** @raise Invalid_argument if the key is not [key_size] bytes. *)

val encrypt_scheduled : schedule -> string -> string
(** One 16-byte block.  @raise Invalid_argument if the block is not 16
    bytes. *)

val decrypt_scheduled : schedule -> string -> string
(** One 16-byte block.  @raise Invalid_argument if the block is not 16
    bytes. *)

val encrypt_block : key:string -> string -> string
(** Convenience: expands the key per call.  Use {!schedule_of_key} plus
    {!encrypt_scheduled} for bulk work. *)

val round_key : schedule -> int -> string
(** One 16-byte round key of an expanded schedule (round 0..14) in FIPS 197
    state-byte order.  Exposed for the bitsliced {!Aes_bs}, which precomputes
    all fifteen rounds as bitsliced words once per key.
    @raise Invalid_argument for a round outside 0..14. *)

val decrypt_block : key:string -> string -> string
(** Convenience: expands the key per call. *)