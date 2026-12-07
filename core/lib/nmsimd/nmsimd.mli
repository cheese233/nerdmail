(** 128-bit SIMD primitives with a proved scalar backend.

    The API mirrors Jane Street's OxCaml [Simd] modules so that a kernel
    written against it is the same source in both worlds.  The backends
    differ (docs/NMSIMD.md §1, §3):

    - {!backend_name} = ["scalar"] (default): every operation is the extracted
      Coq model [Nmsimd_ref] (lib/nmverified/theories/NmSimd.v).  Proved and
      portable; an order of magnitude slower than hand-written [Int64] code,
      which is why the nmcore kernels keep their direct fast path.
    - {!backend_name} = ["fast"] (build with [NMSIMD_BACKEND=fast]): a pure
      OCaml [(int64 * int64)] backend that runs the same API at native word
      speed.  Not the proved backend, but byte-checked against [Nmsimd_ref]
      and the direct implementation by test/unit/test_nmsimd.ml; docs/NMSIMD.md
      §6 measures its cost.
    - {!backend_name} = ["v128"] (build with [NMSIMD_BACKEND=v128]): the real
      SIMD backend.  The fine-grained operations are one hardware instruction
      each in wasi/nmsimd/nmsimd.wat (ABI glue), and the two bulk entry points
      below run the whole AES-CTR and GHASH loops in wasi/nmsimd/kernel.c,
      compiled to wasm32 with clang; the shipped artifacts
      (scripts/build-wasi.sh) use this backend.  See docs/KERNEL.md and
      docs/NMSIMD.md §4 for the `(ref eq)` ABI.

    Every value is 128 bits.  Lane values are:
    - {!Int8x16}: [char], interpreted as an unsigned byte;
    - {!Int32x4}: [int32];
    - {!Int64x2}: [int64].
    Bytes are little-endian: byte 0 of {!of_bytes} is the least significant
    byte of lane 0, i.e. the value a [v128.load] would produce. *)

type t

(** Name of the compiled-in backend: ["scalar"] (proved, default), ["fast"]
    (native OCaml, byte-checked against the model) or ["v128"] (wasm ABI). *)
val backend_name : string

(** Whether a backend is compiled in at all (always [true]; it exists so that
    callers can branch without knowing the build flags). *)
val available : bool

(** {2 Bulk entry points}

    The fine-grained API below is one call (well, two, one per 64-bit half) per
    operation, which is fine for expressing a kernel and useless for running
    one.  These two entry points are the ones the shipped AEAD hot path uses:
    each takes whole [string]/[bytes] buffers, which the wasm module reads and
    writes in place, and does the whole loop inside wasm.

    They exist only when the wasm v128 backend is compiled in (the shipped
    artifacts).  {!bulk_available} is the runtime probe: it is [false] for the
    [scalar] and [fast] backends, and callers must fall back to their direct
    code in that case.  Both raise [Invalid_argument] for an impossible
    length.

    P18: the kernel is C, and C cannot read a GC `(array i8)`, so these entry
    points stage through the linear-memory arena for every size — one copy in
    and one copy out per call (docs/KERNEL.md §5).  Their result is unchanged:
    the same bytes as before, checked against the direct OCaml kernels by the
    wasm vector harness. *)

val bulk_available : bool

val ctr_xor :
  round_keys:bytes ->
  iv:string ->
  src:string ->
  dst:bytes ->
  first:int32 ->
  len:int ->
  unit

val chacha20_xor :
  key:string ->
  nonce:string ->
  counter:int32 ->
  src:string ->
  dst:bytes ->
  len:int ->
  unit

val chacha20_xor_buf :
  key:Nmbuf.t ->
  nonce:Nmbuf.t ->
  counter:int32 ->
  src:Nmbuf.t ->
  dst:Nmbuf.t ->
  len:int ->
  unit
(** [ctr_xor ~round_keys ~iv ~src ~dst ~first ~len] XORs the AES-256-CTR
    keystream for the counter blocks whose 32-bit counters are [first],
    [first+1], ... into [dst] at offset 0, taking [len] bytes from [src].
    One call covers a whole contiguous message: the last (partial) block is
    truncated to [len], so a caller never has to split a tail into a second
    call.  [src] and [dst] may be the same buffer.

    [iv] is the 16-byte J0 counter block (12-byte nonce || 00000001); the
    low 32 bits are not read, the counter schedule comes from [first].
    [round_keys] is the 1920-byte bitsliced key blob produced by the caller's
    AES implementation ([Aes_bs.v128_round_keys] in nmcore); the key schedule
    does not run in this module.

    @raise Invalid_argument if [round_keys] is not 1920 bytes, [iv] is not
    16 bytes, [len] is negative, or a buffer is shorter than [len]. *)

val ghash : h:string -> aad:string -> ct:string -> out:bytes -> unit
(** [ghash ~h ~aad ~ct ~out] writes the 16-byte GHASH of
    [aad || pad || ct || pad || len(aad)*8 || len(ct)*8] with hash key [h]
    (16 bytes byteswapped big-endian) into [out].  This is the *strict*
    (table-free) multiplication only: the opt-in [Table] path stays on the
    direct OCaml code so that this module never indexes memory with a
    secret-derived value (docs/AEAD.md §4.3).

    @raise Invalid_argument if [h] or [out] is not 16 bytes. *)

val ghash_agg4 : h:string -> aad:string -> ct:string -> out:bytes -> unit
(** [ghash_agg4] is {!ghash} with four GHASH blocks aggregated in one multiply
    loop (`Z' = Z*H^4 ^ X1*H^4 ^ X2*H^3 ^ X3*H^2 ^ X4*H`, `H^2..H^4`
    precomputed).  It is byte-identical to {!ghash} — the wasm harness checks
    random, all-zero, all-ones and 4-block-boundary inputs — and it is still
    the *table-free* multiply, so it is still constant time: the aggregation
    changes the schedule, never the indexing.

    Opt-in only.  [Aes_gcm.default_ghash] is [Strict], which calls {!ghash};
    nothing in the shipped tree calls this entry point yet. *)

(** {2 Arena entry points}

    The same two kernels over {!Nmbuf} buffers: they take a handle (an
    absolute linear-memory offset plus a length) instead of a GC
    `(array i8)`, so the wasm side reads and writes the bytes with
    [v128.load]/[v128.store] — one 16-byte access per block instead of
    sixteen `array.get_u`s (docs/NMSIMD.md §4.5, docs/NMBUF.md).

    They exist only in the v128 build whose [Nmbuf] is the linear-memory
    arena; {!buf_available} is the runtime probe and is [false] on the
    [scalar]/[fast] backends and on a `Bytes`-backed `Nmbuf`.  Callers must
    keep the `$bytes` path for those builds (the two are byte-identical; the
    wasm harness checks it). *)

val buf_available : bool

val ctr_xor_buf :
  rk:Nmbuf.t ->
  iv:Nmbuf.t ->
  src:Nmbuf.t ->
  dst:Nmbuf.t ->
  first_block:int32 ->
  len:int ->
  unit
(** [ctr_xor_buf ~rk ~iv ~src ~dst ~first_block ~len] is {!ctr_xor} over
    arena buffers: [rk] holds the 1920-byte round-key blob, [iv] the 16-byte
    J0 block, [src]/[dst] the message (they may be the same buffer: every
    byte is loaded before it is stored), [len] bytes starting at offset 0.
    The partial last block is written through a temporary 16-byte arena
    scratch allocated here and released in a [Fun.protect].
    @raise Invalid_argument if a buffer is too short or [len] is negative. *)

val ghash_buf :
  h:Nmbuf.t -> aad:Nmbuf.t -> ct:Nmbuf.t -> out:Nmbuf.t -> unit
(** [ghash_buf ~h ~aad ~ct ~out] is {!ghash} over arena buffers.  [h] and
    [out] are 16 bytes; the aad/ct lengths are their handles' lengths, so a
    view can be passed directly. *)

(** [of_bits l] is the vector whose bit [i] is [l.(i)] (least significant
    first); [l] must have 128 elements.
    @raise Invalid_argument if [l] is not 128 bits long. *)
val of_bits : bool list -> t

(** [to_bits v] is the 128-bit list of [v], least significant first. *)
val to_bits : t -> bool list

(** [of_bytes s] is the 16-byte little-endian vector [s] (a [v128.load]).
    @raise Invalid_argument if [s] is not 16 bytes. *)
val of_bytes : string -> t

(** [to_bytes v] is the 16-byte little-endian encoding of [v] (a [v128.store]). *)
val to_bytes : t -> string

(** The two 64-bit halves, as [lo, hi] (little-endian halves of the vector). *)
val of_uint64_pair : int64 -> int64 -> t
val to_uint64_pair : t -> int64 * int64

(** [Int64x2] — two 64-bit lanes.

    [add], [sub], [shift_left], [shift_right_logical], [cmp_eq],
    [extract_lane] and [replace_lane] are OCaml [Int64] (the extraction
    boundary, docs/NMSIMD.md §5); the boolean operations, [bitselect] and the
    whole-vector [bit_shift_*] are the proved model. *)
module Int64x2 : sig
  type nonrec t = t

  val zero : t
  val one : t
  val splat : int64 -> t

  val of_bytes : string -> t
  val to_bytes : t -> string
  val of_uint64_pair : int64 -> int64 -> t
  val to_uint64_pair : t -> int64 * int64

  val logand : t -> t -> t
  val logor : t -> t -> t
  val logxor : t -> t -> t
  val xor : t -> t -> t
  val logandnot : t -> t -> t
  val lognot : t -> t
  val bitselect : t -> t -> t -> t

  val add : t -> t -> t
  val sub : t -> t -> t

  (** per-lane 64-bit shifts ([i64x2.shl] / [i64x2.shr_u]) *)
  val shift_left : t -> int -> t
  val shift_right_logical : t -> int -> t

  (** whole-128-bit logical shifts ([NmSimd.v] §5): bit [i] of the result is
      bit [i +/- k] of the input, zero-filled; this is the shift GHASH uses *)
  val bit_shift_left : t -> int -> t
  val bit_shift_right_logical : t -> int -> t

  (** per-lane equality: all-ones in a lane iff the lanes are equal *)
  val cmp_eq : t -> t -> t

  val extract_lane : t -> int -> int64
  val replace_lane : t -> int -> int64 -> t
end

(** [Int32x4] — four 32-bit lanes.  [add], [sub], [cmp_eq], the per-lane shifts
    and the lane round trips are the backend's ([i32x4.*] on the v128 backend,
    the extracted model on the scalar one).

    [of_words]/[to_words] carry lane values in OCaml [int]s.  That is lossless
    natively, but wasm_of_ocaml maps [int] to a 31-bit i31, so under the v128
    backend a lane value of 2^30 or more does not survive the conversion; the
    entry points that must stay exact use [int32] ([splat], [extract_lane],
    [replace_lane]).  No shipped kernel calls [of_words]/[to_words]. *)
module Int32x4 : sig
  type nonrec t = t

  val zero : t
  val one : t
  val splat : int32 -> t

  val of_bytes : string -> t
  val to_bytes : t -> string
  val of_words : int list -> t
  val to_words : t -> int list

  val logand : t -> t -> t
  val logor : t -> t -> t
  val logxor : t -> t -> t
  val xor : t -> t -> t
  val logandnot : t -> t -> t
  val lognot : t -> t
  val bitselect : t -> t -> t -> t

  val add : t -> t -> t
  val sub : t -> t -> t
  val cmp_eq : t -> t -> t

  val shift_left : t -> int -> t
  val shift_right_logical : t -> int -> t
  val bit_shift_left : t -> int -> t
  val bit_shift_right_logical : t -> int -> t

  val extract_lane : t -> int -> int32
  val replace_lane : t -> int -> int32 -> t
end

(** [Int8x16] — sixteen byte lanes.  [add], [shuffle] and the boolean
    operations are the extracted model ([NmSimd.v] §9); [sub] and [cmp_eq]
    are composed from them in OCaml. *)
module Int8x16 : sig
  type nonrec t = t

  val zero : t
  val one : t
  val splat : char -> t

  val of_bytes : string -> t
  val to_bytes : t -> string

  val logand : t -> t -> t
  val logor : t -> t -> t
  val logxor : t -> t -> t
  val xor : t -> t -> t
  val logandnot : t -> t -> t
  val lognot : t -> t
  val bitselect : t -> t -> t -> t
  val bit_shift_left : t -> int -> t
  val bit_shift_right_logical : t -> int -> t

  val add : t -> t -> t
  val sub : t -> t -> t

  (** all-ones in a lane iff the lanes are equal *)
  val cmp_eq : t -> t -> t

  val extract_lane : t -> int -> char
  val replace_lane : t -> int -> char -> t

  (** [shuffle perm v]: byte [i] of the result is byte [perm.(i)] of [v]
      ([i8x16.shuffle] with one input vector).
      @raise Invalid_argument if [perm] is not 16 indices in 0..15. *)
  val shuffle : int array -> t -> t
end