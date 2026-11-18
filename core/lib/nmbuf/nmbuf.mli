(** [Nmbuf] — a bigstringaf-style buffer type whose bytes can live in linear
    memory.

    A buffer is a handle on a byte range.  The handle itself is tiny and lives
    in the OCaml heap ({[ { base; off; len; gen; view } ]} — five integers);
    the bytes it names live in an arena outside the OCaml heap.  Two builds
    provide the arena:

    - **native/default** ([NMBUF_BACKEND] unset or ["bytes"]): the arena is
      one growable [Bytes.t].  This is what native tests and the direct
      kernels use, with zero wasm;
    - **v128** ([NMBUF_BACKEND=v128], set by [scripts/build-wasi.sh] together
      with [NMSIMD_BACKEND=v128]): the arena is the shared linear memory.  The
      bytes are written by [v128.load]/[v128.store] in
      [wasi/nmsimd/nmsimd.wat], which is the point of the type: the v128
      kernels take [off/len] instead of addressing a GC [array i8] byte by
      byte.

    Both builds run the **same allocator** ([nmbuf.ml]); only the store
    ([Nmbuf_store]) differs.  The allocator is a first-fit free list with
    coalescing over explicit allocation headers (magic, size, generation,
    in-use flag).  The header is what turns a double release or a stale handle
    into a documented error instead of silent corruption: a release validates
    the header *and* the generation carried by the handle, so the same offset
    reused for a new buffer cannot be mistaken for the old one.

    {2 Memory discipline}

    The arena is invisible to the GC, so it is never reclaimed automatically:
    [release] is the only way back.  [with_buffer]/[with_buffers] bracket an
    allocation with [Fun.protect], so an exception in the body still releases
    it; every suite ends with {!check_leaks}.  A program that keeps a handle
    after release, or hands a kernel an offset outside the buffer, is making
    a program error: it is caught by the header/generation checks and the
    OCaml-side bounds checks before any wasm call, or refused by the wasm
    store (which returns a sentinel rather than trapping).  It is not a
    memory-safety hole in the host — the wasm memory is a sandboxed linear
    memory, so a stray store cannot escape the instance.

    {2 Thresholds}

    The bytes backend reports [arena_enabled = false], so the AEAD path never
    leaves its direct code there.  The linear backend reports [true] and
    [lib/nmcore/aes_gcm.ml] decides per message; the measured staging cost and
    crossover are in [docs/NMBUF.md]. *)

(** Allocation errors, all returned rather than raised. *)
type error =
  | Out_of_bounds  (** an offset/length pair does not fit the buffer *)
  | Not_owned  (** [release] on a sub-view: a view borrows, it does not own *)
  | Released  (** the header says the block is free, or the generation differs *)
  | Unknown_handle  (** no live allocation starts at the handle's base *)
  | Out_of_memory  (** the arena could not grow (memory.grow/pages limit) *)
  | Bad_size  (** a negative allocation size *)

val error_message : error -> string

(** A handle on a byte range.  Its bytes are GC-invisible; see the module
    doc. *)
type t

(** Name of the compiled-in store: ["bytes"] or ["linear"]. *)
val backend_name : string

(** Whether the arena is addressable by the v128 kernels.  [false] on the
    bytes backend, which is why the native AEAD path is unchanged. *)
val arena_enabled : bool

(** {2 Lifecycle} *)

val create : int -> t
(** [create n] allocates [n] bytes (16-byte aligned) in the arena.
    @raise Invalid_argument if [n < 0] (use [create 0] for an empty buffer).
    @raise Failure if the arena cannot grow. *)

val release : t -> (unit, error) result
(** [release t] frees the allocation [t] owns.  On a view it is
    [Error Not_owned].  A second release, or a release after the block was
    reused, is [Error Released]; a handle whose base is not a live block is
    [Error Unknown_handle].  Nothing is written on error. *)

val with_buffer : int -> (t -> 'a) -> 'a
(** [with_buffer n f] creates a buffer, calls [f], and releases it in a
    [Fun.protect] finally — including when [f] raises. *)

val with_buffers : int list -> (t list -> 'a) -> 'a
(** The bracket for several buffers; releases in reverse order. *)

val check_leaks : unit -> unit
(** Test/diagnostic helper: raises [Failure] with the stats if any block is
    still live.  Every suite asserts it, and so does the NMC3 integration
    flow. *)

(** {2 Access} *)

val length : t -> int
val unsafe_off : t -> int
(** The absolute offset of byte 0 (linear-memory address in the v128 build).
    For the kernel ABI only; it is invalidated by [release] and must not
    outlive the handle's owner. *)

val get_uint8 : t -> int -> int
val set_uint8 : t -> int -> int -> unit
(** @raise Invalid_argument on an out-of-range offset / byte value. *)

val fill : t -> off:int -> len:int -> byte:int -> unit
val blit_in :
  t -> dst_off:int -> src:Bytes.t -> src_off:int -> len:int -> unit
val blit_out :
  t -> src_off:int -> dst:Bytes.t -> dst_off:int -> len:int -> unit
(** All bounds are checked in OCaml *before* any wasm call.
    @raise Invalid_argument when a range does not fit. *)

val of_bytes : Bytes.t -> t
(** [of_bytes b] copies [b] into a new buffer. *)

val to_bytes : t -> Bytes.t
(** A fresh [Bytes.t] with the buffer's contents. *)

val sub : t -> off:int -> len:int -> t
(** [sub t ~off ~len] is a **view**: no copy, no allocation.  Access is
    bounds-checked against the view's own range.  A view must not be
    released ([Error Not_owned]) and must not outlive the handle it was
    taken from (releasing the owner while a view exists is the documented
    use-after-free hazard, caught by the header check if it is ever touched
    through [release]). *)

(** {2 Statistics} *)

type stats = {
  live_bytes : int;  (** bytes currently allocated (user bytes) *)
  live_blocks : int;  (** live allocations *)
  allocs : int;  (** lifetime count of successful [create]s *)
  frees : int;  (** lifetime count of successful releases *)
  segments : int;  (** distinct memory regions the allocator tracks *)
  grown_pages : int;  (** 64 KiB pages obtained with [memory.grow]/Bytes growth *)
  high_water : int;  (** maximum [live_bytes] ever reached *)
}

val stats : unit -> stats

(** Current size of the arena in bytes (diagnostic; the wasm harness prints
    it). *)
val arena_bytes : unit -> int