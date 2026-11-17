(** AES-256-GCM (NIST SP 800-38D) with a 96-bit nonce and a 128-bit tag.

    The block cipher is the bitsliced {!Aes_bs} (16 blocks per batch), and the
    GCM construction is unchanged: J0 = nonce || 0x00000001, GCTR starts at
    counter 2, GHASH authenticates [A || pad || C || pad || lengths], and the
    tag is `AES_K(J0) xor GHASH_H(...)`.

    Two GHASH implementations are provided and selectable per call with
    [?ghash]; they produce identical output:

    - {!Strict} (the default): table-free bit-serial GF(2^128) multiplication,
      four blocks aggregated with precomputed H^2..H^4.  No array is ever
      indexed by a secret-derived value, so this is the only path that
      satisfies the constant-time discipline end to end.
    - {!Table} (opt-in): 4-bit tables, one per nibble position.  The per-block
      loop is a pure XOR accumulation, but its index is `Y_{i-1} ^ C_i`, and
      `Y_{i-1}` is the **secret** GHASH state, so the table path is *not*
      constant time; docs/AEAD.md §4.3 says where it may be used (seal-only
      Worker paths, never a client `open_`).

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
(** {!Strict}: the constant-time choice (P12 follow-up made it the default;
    docs/AEAD.md §4.2). *)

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
val ghash_table_simd :
  h:string -> aad:string -> ct:string -> byte_tables:bool -> string
(** [ghash_table_simd ~h ~aad ~ct ~byte_tables] is the {!Table} GHASH with
    every 128-bit table entry carried as one {!Nmsimd.Int64x2} value, so the
    per-lookup XOR pair of the direct table code is one [Int64x2.logxor] and
    the mask-select table build writes its AND/XOR network once instead of
    once per 64-bit word.  [byte_tables] selects the 256-entry byte tables
    (what {!seal} uses from 4096 blocks up) instead of the 16-entry nibble
    tables.  Byte-identical to `ghash_bytes ~ghash:Table`, which is checked by
    the selftest for both table shapes; it is a reference expression and not a
    shipped path, because even the native backend costs more per immutable
    vector than the direct code costs per extra [logxor] (docs/NMSIMD.md §6). *)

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