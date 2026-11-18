(** AES-256 (FIPS 197), **bitsliced**, constant time.

    The block cipher is evaluated 16 blocks at a time: every 64-bit word holds
    one state bit of 16 independent blocks (4 rows x 8 bit-planes = 32 words
    per batch).  `SubBytes` is the 115-gate Boyar–Peralta boolean network,
    `ShiftRows` is a rotation of the plane words, `MixColumns` is the standard
    XOR/`xtime` network on the bit-planes, and the round keys are precomputed
    as bitsliced words once per {!ctx}.

    This is the portable substitute for 128-bit SIMD: the build's wasm backend
    (wasm_of_ocaml 6.5.0) cannot emit `v128` (see docs/SIMD.md), and the
    bit-parallel 64-bit word does the same job in the portable subset.  The
    §3.4 table-free constant-time rule is preserved: there is no S-box table,
    no table indexed by a secret, no branch on key or plaintext, and the key
    schedule still uses the computed algebraic S-box of {!Aes}.

    Only forward AES is provided: AES-GCM needs exactly that.  The audited
    decryption path stays in {!Aes}. *)

val block_size : int
(** 16 bytes. *)

val key_size : int
(** 32 bytes (AES-256, Nk = 8, Nr = 14). *)

val rounds : int
(** 14. *)

val blocks_per_batch : int
(** 16: the number of blocks evaluated in one bitsliced batch. *)

(** Bitsliced key context: 15 round keys x 32 words, built once per key. *)
type ctx

val init : key:string -> ctx
(** [init ~key] expands [key] and bitslices all 15 round keys.
    @raise Invalid_argument if the key is not 32 bytes. *)

val v128_round_keys : ctx -> bytes
(** The same 15 round keys in the canonical 8-slice layout that
    {!Nmsimd.ctr_xor} hands to the wasm kernel: 15 x 8 slices x 16 bytes
    (docs/NMSIMD.md §4.4).  Empty when the v128 backend is not compiled in
    (the blob costs nothing on a native build). *)

val encrypt_blocks :
  ctx ->
  blocks:int ->
  src:string ->
  src_off:int ->
  dst:Bytes.t ->
  dst_off:int ->
  unit
(** [encrypt_blocks ctx ~blocks ~src ~src_off ~dst ~dst_off] encrypts [blocks]
    (>= 1) 16-byte blocks of [src] into [dst].  A trailing group of fewer than
    {!blocks_per_batch} blocks is zero-padded to a full batch, computed
    anyway and discarded, so the work per call is independent of the tail
    length.  Raises [Invalid_argument] for [blocks < 1], a negative offset or
    a buffer that is too short. *)

val encrypt_block : ctx -> string -> string
(** One 16-byte block.  @raise Invalid_argument if the block is not 16
    bytes. *)

val transpose8 : Int64.t -> Int64.t
(** The 8x8 bit-matrix transpose used by the load/store transposition.
    Exposed for the test that checks it against the bit-by-bit definition. *)
val encrypt_batch_simd : ctx -> Nmsimd.Int64x2.t array -> unit
(** [encrypt_batch_simd ctx v] encrypts one batch of 16 blocks on the
    16-vector [Nmsimd.Int64x2] state: vector [k] ([k < 8]) holds plane [k] of
    rows 0 and 1 in its lanes, vector [8 + k] holds plane [k] of rows 2 and 3.
    SubBytes runs the 115-gate network twice (two rows per lane), ShiftRows is
    [Nmsimd.Int8x16.shuffle], MixColumns is the bit-plane [xtime] network over
    [Nmsimd.Int64x2], AddRoundKey is a vector [logxor].  This is the
    backend-agnostic expression of the kernel of {!encrypt_batch}; the two are
    byte-identical (test/unit/test_nmsimd.ml, group ["aes"]). *)

val encrypt_blocks_simd :
  ctx ->
  blocks:int ->
  src:string ->
  src_off:int ->
  dst:Bytes.t ->
  dst_off:int ->
  unit
(** {!encrypt_blocks} evaluated with {!encrypt_batch_simd}.  Same arguments,
    same byte-for-byte output, same [Invalid_argument] conditions.  It is not
    the default path: with the only backend this toolchain can link (the
    extracted Coq model) it is orders of magnitude slower, and the v128
    backend is blocked upstream (docs/NMSIMD.md §6, docs/SIMD.md §2). *)
