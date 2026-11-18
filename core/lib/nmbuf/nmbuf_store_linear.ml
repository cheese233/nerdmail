(* The v128 backing store of `nmbuf`: the bytes live in the shared linear
   memory, which the hand-written wasm module wasi/nmsimd/nmsimd.wat grows on
   request and reads/writes with [v128.load] / [v128.store].

   Offsets are *absolute* linear-memory addresses.  That is deliberate: the
   OCaml runtime can grow memory between two of our `caml_nmbuf_grow` calls
   (probe 13 measures this: the second growth was not adjacent to the first),
   so the allocator tracks a list of segments instead of assuming one
   contiguous region.  Each segment is a run of pages we grew ourselves;
   libc's/the runtime's heap never moves back over them.

   Every external below is a `(ref eq)`-typed export of the WAT module, and
   the OCaml ints crossing it are i31 values (not boxed int32).  The WAT side
   re-checks the address against `memory.size` and returns -1 instead of
   trapping; the OCaml allocator has already checked every range before the
   call, so a -1 is an internal error, not a user error. *)

let name = "linear"

let arena_enabled = true

let page_size = 65536

(* Keep the arena below 1 GiB: an OCaml int is 31 bits on wasm32, so an
   absolute offset must stay below 2^30. *)
let max_pages = 16383

external grow_stub : int -> int = "caml_nmbuf_grow"
external get8_stub : int -> int = "caml_nmbuf_get8"
external set8_stub : int -> int -> int = "caml_nmbuf_set8"
external fill_stub : int -> int -> int -> int = "caml_nmbuf_fill"
external blit_in_stub : bytes -> int -> int -> int -> int =
  "caml_nmbuf_blit_in"
external blit_out_stub : int -> bytes -> int -> int -> int =
  "caml_nmbuf_blit_out"

let grown_pages = ref 0

let grown_pages_count () = !grown_pages

let grow pages =
  if pages <= 0 || pages > max_pages then None
  else
    let base = grow_stub pages in
    if base < 0 then None
    else begin
      grown_pages := !grown_pages + pages;
      Some (base, pages * page_size)
    end

let get8 off = get8_stub off

let set8 off v = ignore (set8_stub off (v land 0xFF))

let fill off len v = ignore (fill_stub off len (v land 0xFF))

let blit_in src src_off dst_off len =
  if len > 0 && blit_in_stub src src_off dst_off len < 0 then
    failwith "Nmbuf: the wasm arena refused a checked blit_in"

let blit_out src_off dst dst_off len =
  if len > 0 && blit_out_stub src_off dst dst_off len < 0 then
    failwith "Nmbuf: the wasm arena refused a checked blit_out"

(** The current memory size in bytes, for diagnostics.  The dummy argument is
    there because every export needs at least one `(ref eq)` parameter (a
    zero-parameter export trips the exact-heap-type merge check). *)
external memory_bytes_stub : int -> int = "caml_nmbuf_memory_bytes"

let memory_bytes () = memory_bytes_stub 0