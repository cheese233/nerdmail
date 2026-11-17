(** AES-256-GCM (NIST SP 800-38D) with a 96-bit nonce and a 128-bit tag.

    The block cipher is the bitsliced {!Aes_bs} (16 blocks per batch), and the
    GCM construction is unchanged: J0 = nonce || 0x00000001, GCTR starts at
    counter 2, GHASH authenticates [A || pad || C || pad || lengths], and the
    tag is `AES_K(J0) xor GHASH_H(...)`.

    Two GHASH implementations are provided and selectable per call with
    [?ghash]; they produce identical output:

    - {!Table} (the default): 4-bit tables, one per nibble position.  They hold
      multiples of the secret H but are indexed only by nibbles of the
      ciphertext and AAD, which are public; the per-block loop is a pure XOR
      accumulation (no secret-indexed reduction).  This is the usual
      nettle/OpenSSL trade.
    - {!Strict}: table-free bit-serial GF(2^128) multiplication, four blocks
      aggregated with precomputed H^2..H^4.

    AES itself remains table-free and constant time in both modes (§3.4).
    The tag is compared with the constant-time equality helper, and plaintext
    is only decrypted after the tag verifies.

    Length policy: a key that is not 32 bytes or a nonce that is not 12 bytes
    raises [Invalid_argument]; a ciphertext shorter than the 16-byte tag is
    `Error `Auth`. *)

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
    [open_]. *)


(** GHASH implementation. *)
type ghash = Table | Strict

val default_ghash : ghash
(** {!Table}: measurably the faster of the two (docs/AEAD.md §6). *)

val seal :
  ?ghash:ghash -> key:string -> nonce:string -> aad:string -> string -> string
(** [seal ~key ~nonce ~aad pt] is [ct || tag16].  Deterministic. *)

val open_ :
  ?ghash:ghash ->
  key:string ->
  nonce:string ->
  aad:string ->
  string ->
  (string, [> `Auth ]) result
(** [open_ ~key ~nonce ~aad (ct || tag)] verifies the tag first and returns
    the plaintext only on success; any mismatch (tag, ciphertext, AAD, key
    or nonce) is `Error `Auth`. *)

val ctr_xor : key:string -> nonce:string -> string -> string
(** Raw GCTR over the payload counter schedule (the CTR stream `seal` uses),
    exposed for the throughput harness.  Same length policy as [seal]. *)

val ghash_bytes :
  ?ghash:ghash -> h:string -> aad:string -> ct:string -> unit -> string
(** [ghash_bytes ~h ~aad ~ct ()] is the 16-byte GHASH with hash key [h]
    (16 bytes).  A measurement / cross-check helper; [seal] and [open_] do
    not use this entry point. *)
(** {!gmul_nmsimd} is the GHASH multiplication expressed over
    {!Nmsimd.Int64x2} (lane 0 = the low 64 bits, lane 1 = the high 64 bits of
    the reflected representation).  It produces the same bytes as the internal
    table-free multiplier and exists so that the lane pair — including the
    multiply-by-x step, which is the whole-vector logical shift proved in
    NmSimd.v §5 — is written once in the SIMD API.  It is not used by the
    default path: the proved scalar backend is a bit list, so this expression
    is much slower than the direct [Int64] one (docs/NMSIMD.md §6), and the
    v128 backend that would make it fast cannot be linked yet (docs/SIMD.md
    §1.3).  It is checked against the direct multiplier by the selftest
    (test/unit/test_nmsimd.ml). *)
val gmul_nmsimd : int64 * int64 -> int64 * int64 -> int64 * int64