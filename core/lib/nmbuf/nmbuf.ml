(* [Nmbuf] — the allocator.  This file is the *same* in both builds; the
   bytes live in a [Bytes.t] (native) or in linear memory (v128) and only
   [Nmbuf_store] knows which (see nmbuf_store_bytes.ml /
   nmbuf_store_linear.ml).

   Arena layout
   ------------
   A segment is a run of 64 KiB units obtained from the store (`memory.grow`
   in the v128 build; a [Bytes.t] growth natively).  Every allocation is a
   block *inside* one segment: a 16-byte header followed by the user bytes:

       block  off+0   magic  0x4E4D4231 ("NMB1")
              off+4   size   block size in bytes, 16-byte multiple
              off+8   gen    generation of the allocation
              off+12  state  1 = in use, 0 = free
       user   off+16 .. off+16+len-1

   The header is written with the store's byte primitives (16 x set8 for a
   full allocation, 4 for the free transition).  It is a second line of
   defence next to the OCaml block table: [release] checks both, so a stale
   handle into a reused offset is refused by the generation even though its
   magic still matches.

   Allocator
   ---------
   One sorted list of blocks (free and used) per arena.  Allocation is first
   fit over the free blocks; a block with more than [hdr + min_split] bytes
   left is split.  When a segment grows contiguously with the previous one
   (always true of the [Bytes] store, sometimes true of linear memory) the
   segment records are merged and the boundary blocks coalesce.  Freeing a
   block marks it free, clears its state word and coalesces with *both*
   neighbours, so freeing A then B and freeing B then A leave the same arena.
   There is no compaction and no GC interaction: [release] is the only way
   back, which is why the test suite ends with [check_leaks]. *)

module S = Nmbuf_store

type error =
  | Out_of_bounds
  | Not_owned
  | Released
  | Unknown_handle
  | Out_of_memory
  | Bad_size

let error_message = function
  | Out_of_bounds -> "range does not fit the buffer"
  | Not_owned -> "release on a sub-view (a view is borrowed, not owned)"
  | Released -> "the allocation was already released or reused"
  | Unknown_handle -> "no live allocation starts at this handle"
  | Out_of_memory -> "the arena could not grow"
  | Bad_size -> "negative allocation size"

type t = { base : int; off : int; len : int; gen : int; view : bool }

type stats = {
  live_bytes : int;
  live_blocks : int;
  allocs : int;
  frees : int;
  segments : int;
  grown_pages : int;
  high_water : int;
}

(* ------------------------------------------------------------------ *)
(* Header encoding                                                      *)
(* ------------------------------------------------------------------ *)

let hdr = 16
let magic = 0x4E4D_4231
let min_split = 32

let align16 n = (n + 15) land lnot 15

let get_u32 off =
  let b i =
    let v = S.get8 (off + i) in
    if v < 0 then failwith "Nmbuf: arena byte out of range in a header read";
    v
  in
  b 0 lor (b 1 lsl 8) lor (b 2 lsl 16) lor (b 3 lsl 24)

let put_u32 off v =
  S.set8 off (v land 0xFF);
  S.set8 (off + 1) ((v lsr 8) land 0xFF);
  S.set8 (off + 2) ((v lsr 16) land 0xFF);
  S.set8 (off + 3) ((v lsr 24) land 0xFF)

(* ------------------------------------------------------------------ *)
(* Block table                                                          *)
(* ------------------------------------------------------------------ *)

(** [seg_end] is mutable because a contiguous growth extends the segment:
    the blocks of the old region then belong to the new one and may coalesce
    across the old boundary. *)
type block = {
  off : int;
  mutable size : int;
  mutable free : bool;
  mutable gen : int;
  mutable seg_end : int;
  mutable usize : int;
}

let blocks : block list ref = ref []

(** [(base, end)] of every region we own, newest first. *)
let segments : (int * int) list ref = ref []

let live_bytes = ref 0
let live_blocks = ref 0
let total_allocs = ref 0
let total_frees = ref 0
let high_water = ref 0
let next_gen = ref 1

let stats () =
  {
    live_bytes = !live_bytes;
    live_blocks = !live_blocks;
    allocs = !total_allocs;
    frees = !total_frees;
    segments = List.length !segments;
    grown_pages = S.grown_pages_count ();
    high_water = !high_water;
  }

let insert b =
  let rec go = function
    | [] -> [ b ]
    | x :: tl when x.off < b.off -> x :: go tl
    | rest -> b :: rest
  in
  blocks := go !blocks

let find_block off =
  let rec go = function
    | [] -> None
    | b :: tl -> if b.off = off then Some b else go tl
  in
  go !blocks

let find_free need =
  let rec go = function
    | [] -> None
    | b :: tl -> if b.free && b.size >= need then Some b else go tl
  in
  go !blocks

(* Coalesce adjacent free blocks.  A single pass suffices because only one
   block changed; [seg_end] equality keeps the merge inside one segment. *)
let coalesce () =
  let rec go acc = function
    | b1 :: b2 :: tl
      when b1.free && b2.free
           && b1.off + b1.size = b2.off
           && b1.seg_end = b2.seg_end ->
        b1.size <- b1.size + b2.size;
        put_u32 (b1.off + 4) b1.size;
        (* keep b1 in the stream so it can absorb the next block too *)
        go acc (b1 :: tl)
    | b :: rest -> go (b :: acc) rest
    | [] -> List.rev acc
  in
  blocks := go [] !blocks

let write_header b state =
  put_u32 b.off magic;
  put_u32 (b.off + 4) b.size;
  put_u32 (b.off + 8) b.gen;
  put_u32 (b.off + 12) state

(* ------------------------------------------------------------------ *)
(* Growth                                                               *)
(* ------------------------------------------------------------------ *)

(** Get at least [need] more bytes.  Returns [false] when the store refuses
    (linear memory exhausted / above the 1 GiB i31 limit). *)
let grow_for need =
  let pages =
    if need <= 0 then 1 else (need + S.page_size - 1) / S.page_size
  in
  match S.grow pages with
  | None -> false
  | Some (base, size) ->
      if size < need then false
      else begin
        let seg_end = base + size in
        (match !segments with
        | (b0, e0) :: rest when e0 = base ->
            (* Contiguous with the newest segment: extend it and retag its
               blocks so the boundary can coalesce. *)
            List.iter (fun b -> if b.seg_end = e0 then b.seg_end <- seg_end) !blocks;
            segments := (b0, seg_end) :: rest
        | _ -> segments := (base, seg_end) :: !segments);
        let b =
          { off = base; size; free = true; gen = 0; seg_end; usize = 0 }
        in
        insert b;
        coalesce ();
        true
      end

(* ------------------------------------------------------------------ *)
(* Allocation                                                          *)
(* ------------------------------------------------------------------ *)

let alloc_from b need size =
  if b.size - need >= hdr + min_split then begin
    let rest =
      {
        off = b.off + need;
        size = b.size - need;
        free = true;
        gen = 0;
        seg_end = b.seg_end;
        usize = 0;
      }
    in
    b.size <- need;
    insert rest
  end;
  b.free <- false;
  b.gen <- !next_gen;
  next_gen := !next_gen + 1;
  b.usize <- size;
  write_header b 1

let create size =
  if size < 0 then invalid_arg "Nmbuf.create: negative size";
  let need = align16 (hdr + size) in
  let b =
    match find_free need with
    | Some b -> b
    | None -> (
        match grow_for need with
        | false -> failwith "Nmbuf: arena exhausted (out of memory)"
        | true -> (
            match find_free need with
            | Some b -> b
            | None ->
                failwith "Nmbuf: arena grew but no block fits (internal)"))
  in
  alloc_from b need size;
  incr total_allocs;
  incr live_blocks;
  live_bytes := !live_bytes + size;
  if !live_bytes > !high_water then high_water := !live_bytes;
  { base = b.off; off = b.off + hdr; len = size; gen = b.gen; view = false }

let release t =
  if t.view then Error Not_owned
  else if t.base < 0 then Error Unknown_handle
  else
    match find_block t.base with
    | None -> Error Unknown_handle
    | Some b ->
        let state = get_u32 (b.off + 12) in
        if b.free || b.gen <> t.gen then Error Released
        else if get_u32 b.off <> magic || get_u32 (b.off + 8) <> t.gen
                || state <> 1
        then Error Released
        else begin
          let usize = b.usize in
          b.free <- true;
          b.usize <- 0;
          put_u32 (b.off + 12) 0;
          decr live_blocks;
          live_bytes := !live_bytes - usize;
          incr total_frees;
          coalesce ();
          Ok ()
        end

(* ------------------------------------------------------------------ *)
(* Access                                                               *)
(* ------------------------------------------------------------------ *)

let valid_range what off len total =
  if off < 0 || len < 0 || off > total - len then
    invalid_arg
      (Printf.sprintf "Nmbuf.%s: [off=%d len=%d] does not fit %d bytes" what
         off len total)

let length t = t.len

let unsafe_off (t : t) = t.off

let get_uint8 t i =
  valid_range "get_uint8" i 1 t.len;
  let v = S.get8 (t.off + i) in
  if v < 0 then failwith "Nmbuf.get_uint8: arena byte out of range";
  v

let set_uint8 t i v =
  valid_range "set_uint8" i 1 t.len;
  if v < 0 || v > 255 then invalid_arg "Nmbuf.set_uint8: byte out of range";
  S.set8 (t.off + i) v

let fill t ~off ~len ~byte =
  valid_range "fill" off len t.len;
  if byte < 0 || byte > 255 then invalid_arg "Nmbuf.fill: byte out of range";
  if len > 0 then S.fill (t.off + off) len byte

let blit_in t ~dst_off ~src ~src_off ~len =
  valid_range "blit_in" dst_off len t.len;
  valid_range "blit_in" src_off len (Bytes.length src);
  if len > 0 then S.blit_in src src_off (t.off + dst_off) len

let blit_out t ~src_off ~dst ~dst_off ~len =
  valid_range "blit_out" src_off len t.len;
  valid_range "blit_out" dst_off len (Bytes.length dst);
  if len > 0 then S.blit_out (t.off + src_off) dst dst_off len

let of_bytes src =
  let t = create (Bytes.length src) in
  blit_in t ~dst_off:0 ~src ~src_off:0 ~len:(Bytes.length src);
  t

let to_bytes t =
  let b = Bytes.create t.len in
  blit_out t ~src_off:0 ~dst:b ~dst_off:0 ~len:t.len;
  b

let sub t ~off ~len =
  valid_range "sub" off len t.len;
  { t with off = t.off + off; len; view = true }

(* ------------------------------------------------------------------ *)
(* Brackets                                                             *)
(* ------------------------------------------------------------------ *)

let release_quietly t = match release t with Ok () -> () | Error _ -> ()

let with_buffers sizes f =
  let bufs = List.map create sizes in
  Fun.protect
    ~finally:(fun () -> List.iter release_quietly (List.rev bufs))
    (fun () -> f bufs)

let with_buffer n f = with_buffers [ n ] (fun l -> f (List.hd l))

let check_leaks () =
  let s = stats () in
  if s.live_blocks <> 0 || s.live_bytes <> 0 then
    failwith
      (Printf.sprintf
         "Nmbuf: leak: %d live block(s), %d live byte(s) after the suite"
         s.live_blocks s.live_bytes)

(* ------------------------------------------------------------------ *)
(* Store identity                                                       *)
(* ------------------------------------------------------------------ *)

let backend_name = S.name
let arena_enabled = S.arena_enabled

(* The wasm build's arena diagnostics; native builds report the Bytes
   buffer length.  Exposed for the wasm test harness. *)
let arena_bytes () = S.memory_bytes ()