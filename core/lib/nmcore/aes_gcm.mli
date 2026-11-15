(** AES-256-GCM with a 96-bit nonce and a 128-bit tag (NIST SP 800-38D), on
    the table-free {!Aes}.  GHASH multiplies in GF(2^128) bit-serially with
    masks only: no table, no secret-dependent branch.  The tag is compared
    with the constant-time equality helper, and plaintext is only decrypted
    after the tag verifies (so a failure can never yield partial plaintext).

    Length policy: a key that is not 32 bytes or a nonce that is not 12 bytes
    raises [Invalid_argument] (programmer/framing error, never a wire
    condition: NMC3 §8.2 fixes the nonce at 12 bytes).  A ciphertext shorter
    than the 16-byte tag is `Error `Auth`. *)

val key_size : int
val nonce_size : int
(** 12 bytes, the only accepted nonce length. *)

val tag_size : int
(** 16 bytes. *)

val max_blocks : int64
(** 2^32 - 2; the largest number of payload blocks the 32-bit counter can
    serve (SP 800-38D §8.3). *)

val max_plaintext_len : int64
(** [(2^32 - 2) * 16] bytes = 68 719 476 704 bytes, enforced by [seal] and
    [open_].  The OCaml string length is the tighter practical limit. *)

val seal : key:string -> nonce:string -> aad:string -> string -> string
(** [seal ~key ~nonce ~aad pt] is [ct || tag16].  Deterministic. *)

val open_ :
  key:string -> nonce:string -> aad:string -> string ->
  (string, [> `Auth ]) result
(** [open_ ~key ~nonce ~aad (ct || tag)] verifies the tag first and returns
    the plaintext only on success; any mismatch (tag, ciphertext, AAD, key
    or nonce) is `Error `Auth`. *)