(** RFC 8439 ChaCha20-Poly1305 AEAD (docs/CRYPTO-CORE.md §3.1 suite 0x0002).

    Pure OCaml, constant-time Poly1305 using 26-bit limbs in [int64] (works
    identically on 64-bit native and 32-bit wasm).  No tables, no secret-
    dependent branches. *)

val key_size : int
(** 32 bytes. *)

val nonce_size : int
(** 12 bytes (96-bit IETF nonce). *)

val tag_size : int
(** 16 bytes. *)

val chacha20_block : key:string -> counter:int32 -> nonce:string -> string
(** [chacha20_block ~key ~counter ~nonce] computes a single 64-byte ChaCha20
    keystream block (RFC 8439 §2.3).  Raises [Invalid_argument] if [key] is not
    32 bytes or [nonce] is not 12 bytes. *)

val chacha20_xor : key:string -> counter:int32 -> nonce:string -> string -> string
(** [chacha20_xor ~key ~counter ~nonce data] XORs [data] with the ChaCha20
    keystream starting at [counter] (RFC 8439 §2.4).  Dispatches to the
    Coq-generated [v128] SIMD kernel when [Nmsimd.bulk_available] is [true]. *)

val chacha20_xor_scalar : key:string -> counter:int32 -> nonce:string -> string -> string
(** Pure-OCaml scalar ChaCha20-CTR oracle (used for differential checks). *)

val poly1305 : key:string -> string -> string
(** [poly1305 ~key msg] computes the 16-byte Poly1305 MAC of [msg] under the
    32-byte one-time key [key] (RFC 8439 §2.5). *)

val seal : key:string -> nonce:string -> aad:string -> string -> string
(** [seal ~key ~nonce ~aad pt] returns [ct || tag16] (RFC 8439 §2.8).  Raises
    [Invalid_argument] if [key] is not 32 bytes or [nonce] is not 12 bytes. *)

val open_ :
  key:string -> nonce:string -> aad:string -> string -> (string, [> `Auth ]) result
(** [open_ ~key ~nonce ~aad ct_and_tag] verifies the 16-byte tag in constant
    time and returns [Ok pt], or [Error `Auth] on any failure (including input
    shorter than 16 bytes). *)
