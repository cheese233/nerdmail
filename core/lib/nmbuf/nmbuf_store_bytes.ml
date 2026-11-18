(* The native/default backing store of `nmbuf`: one growable [Bytes.t] that
   plays the role of the linear-memory arena.

   The allocator in nmbuf.ml is the *same code* in both builds; only this
   module differs.  That is what makes the native test suite a real test of
   the allocator (first fit, coalescing, header/magic checks, stats) rather
   than a mock: the bytes live in a GC string here and in linear memory in
   the v128 build, and everything above this file is identical.

   This store is deliberately not performant (a growth copies the old bytes);
   it exists so that native tests and the direct kernels run with zero wasm.
   The shipped artifacts use nmbuf_store_linear.ml. *)

let name = "bytes"

(* [arena_enabled] tells the AEAD path whether the kernels can address this
   arena; for a [Bytes.t] they cannot, so every caller stays on the direct
   or `$bytes`-in-place code. *)
let arena_enabled = false

let page_size = 65536

(** The arena itself.  Offsets are indices into this buffer. *)
let buf = ref Bytes.empty

let grown_pages = ref 0

let grown_pages_count () = !grown_pages

let get8 off =
  if off < 0 || off >= Bytes.length !buf then -1
  else Char.code (Bytes.unsafe_get !buf off)

let set8 off v =
  if off >= 0 && off < Bytes.length !buf then
    Bytes.unsafe_set !buf off (Char.unsafe_chr (v land 0xFF))

let fill off len v =
  if off >= 0 && len >= 0 && off <= Bytes.length !buf - len then
    Bytes.fill !buf off len (Char.unsafe_chr (v land 0xFF))

let blit_in src src_off dst_off len =
  if
    src_off >= 0 && dst_off >= 0 && len >= 0
    && src_off <= Bytes.length src - len
    && dst_off <= Bytes.length !buf - len
  then Bytes.blit src src_off !buf dst_off len

let blit_out src_off dst dst_off len =
  if
    src_off >= 0 && dst_off >= 0 && len >= 0
    && src_off <= Bytes.length !buf - len
    && dst_off <= Bytes.length dst - len
  then Bytes.blit !buf src_off dst dst_off len

(** Grow by [pages] 64 KiB pages.  The new region starts at the end of the
    current buffer, so this store always yields contiguous segments (unlike
    linear memory, which the OCaml runtime may grow between our calls). *)
let grow pages =
  if pages <= 0 then None
  else begin
    let add = pages * page_size in
    let old = !buf in
    let n = Bytes.length old + add in
    if add < 0 || n < Bytes.length old || n > Sys.max_string_length then None
    else begin
      let nb = Bytes.make n '\000' in
      Bytes.blit old 0 nb 0 (Bytes.length old);
      buf := nb;
      grown_pages := !grown_pages + pages;
      Some (Bytes.length old, add)
    end
  end

(** The arena's current memory size in bytes (for the store's own bounds
    checks and for the v128 build's diagnostics). *)
let memory_bytes () = Bytes.length !buf