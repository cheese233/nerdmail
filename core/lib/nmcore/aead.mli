(** AEAD suite registry and dispatcher for the NMC payload AEAD of
    docs/CRYPTO-CORE.md §3.1.

    | suite    | algorithm            | status                       |
    |----------|----------------------|------------------------------|
    | [0x0001] | AES-256-GCM          | required, default, compiled  |
    | [0x0002] | ChaCha20-Poly1305    | optional, compiled (P21)     |
    | [0x0003] | AES-256-GCM-SIV      | reserved, rejected           |

    Any value other than 0x0001/0x0002 -- the reserved 0x0003 included -- is
    `Error `Unsupported`.  0x0002 is recognised by {!of_int} because it is a
    registered suite, but {!seal} and {!open_} answer `Error `Unsupported`
    until it is compiled in. *)

type suite = Aes256_gcm | Chacha20_poly1305

val to_int : suite -> int
(** 0x0001 or 0x0002. *)

val of_int : int -> (suite, [> `Unsupported ]) result
(** Registry lookup; everything outside {0x0001, 0x0002} is
    `Error `Unsupported`. *)

val name : suite -> string
(** Stable lowercase name for logs/vectors, e.g. ["aes-256-gcm"]. *)

val key_size : int
(** 32 bytes for both registered suites. *)

val nonce_size : int
(** 12 bytes for both registered suites. *)

val tag_size : int
(** 16 bytes for both registered suites. *)

val seal :
  ?ghash:Aes_gcm.ghash ->
  suite:suite -> key:string -> nonce:string -> aad:string -> string ->
  (string, [> `Unsupported ]) result
(** [seal ~suite ~key ~nonce ~aad pt] is [Ok (ct || tag16)].  A suite that is
    not compiled in is `Error `Unsupported`, never an exception. *)

val open_ :
  ?ghash:Aes_gcm.ghash ->
  suite:suite -> key:string -> nonce:string -> aad:string -> string ->
  (string, [> `Auth | `Unsupported ]) result
(** Authentication failure is `Error `Auth` (no plaintext); an unavailable
    suite is `Error `Unsupported`. *)