(* Native tests for lib/nmbuf over the Bytes-backed arena.

   The point of the separate store is that this is the *same* allocator code
   the v128 build runs (lib/nmbuf/nmbuf.ml is shared; only Nmbuf_store
   differs), so the semantics asserted here — first fit, coalescing both
   ways, header/generation checks, stats, leak detection — are the semantics
   of the shipped arena too.  The wasm-side kernel coverage is
   test/unit/test_nmsimd_v128.ml. *)

let ( =~ ) name a b =
  if a <> b then
    failwith (Printf.sprintf "%s: got %d, want %d" name a b)

let check name cond = if not cond then failwith name

let expect_error name want = function
  | Error e when e = want -> ()
  | Error e ->
      failwith
        (Printf.sprintf "%s: unexpected error (%s)" name
           (Nmbuf.error_message e))
  | Ok () -> failwith (name ^ ": expected an error")

let expect_ok name = function
  | Ok () -> ()
  | Error e ->
      failwith (Printf.sprintf "%s: %s" name (Nmbuf.error_message e))

let raises_invalid f =
  match f () with _ -> false | exception Invalid_argument _ -> true

(* ------------------------------------------------------------------ *)

let test_backend () =
  check "backend is bytes" (Nmbuf.backend_name = "bytes");
  check "arena disabled natively" (not (Nmbuf.arena_enabled));
  let s = Nmbuf.stats () in
  ( =~ ) "clean live_bytes" s.Nmbuf.live_bytes 0;
  ( =~ ) "clean live_blocks" s.Nmbuf.live_blocks 0

let test_create_release_reuse () =
  let a = Nmbuf.create 100 in
  ( =~ ) "length" (Nmbuf.length a) 100;
  check "16-byte alignment" (Nmbuf.unsafe_off a mod 16 = 0);
  Nmbuf.set_uint8 a 0 0x11;
  Nmbuf.set_uint8 a 99 0x22;
  ( =~ ) "set/get first" (Nmbuf.get_uint8 a 0) 0x11;
  ( =~ ) "set/get last" (Nmbuf.get_uint8 a 99) 0x22;
  let off = Nmbuf.unsafe_off a in
  expect_ok "release a" (Nmbuf.release a);
  let s = Nmbuf.stats () in
  ( =~ ) "live after release" s.Nmbuf.live_bytes 0;
  ( =~ ) "live blocks after release" s.live_blocks 0;
  let b = Nmbuf.create 100 in
  ( =~ ) "first fit reuses the freed offset" (Nmbuf.unsafe_off b) off;
  expect_ok "release b" (Nmbuf.release b)

let test_coalescing () =
  let a = Nmbuf.create 64 in
  let b = Nmbuf.create 64 in
  let c = Nmbuf.create 64 in
  let oa = Nmbuf.unsafe_off a and ob = Nmbuf.unsafe_off b in
  check "b follows a" (ob = oa + 64 + 16);
  expect_ok "release c" (Nmbuf.release c);
  expect_ok "release b" (Nmbuf.release b);
  expect_ok "release a" (Nmbuf.release a);
  (* freed in the order C,B,A: the two-way coalescer merges the three blocks
     (and the free segment tail) back into one starting at oa, so a larger
     request than any single original block fits there *)
  let big = Nmbuf.create 160 in
  ( =~ ) "coalesced block reused" (Nmbuf.unsafe_off big) oa;
  ( =~ ) "coalesced live bytes" (Nmbuf.stats ()).Nmbuf.live_bytes 160;
  expect_ok "release big" (Nmbuf.release big)

let test_with_buffer_exception () =
  let leaked = ref None in
  (try
     Nmbuf.with_buffer 32 (fun t ->
         leaked := Some (Nmbuf.unsafe_off t);
         raise Exit)
   with Exit -> ());
  check "with_buffer created" (Option.is_some !leaked);
  let s = Nmbuf.stats () in
  ( =~ ) "with_buffer released on exception" s.Nmbuf.live_bytes 0;
  (* and the offset is available again *)
  let t = Nmbuf.create 32 in
  check "offset reused after exception" (Nmbuf.unsafe_off t = Option.get !leaked);
  expect_ok "release" (Nmbuf.release t)

let test_errors () =
  let a = Nmbuf.create 64 in
  expect_ok "first release" (Nmbuf.release a);
  expect_error "double release" Nmbuf.Released (Nmbuf.release a);
  (* the same offset is handed to a new block; the stale handle must still be
     refused by the generation, even though the magic in memory matches *)
  let b = Nmbuf.create 64 in
  expect_error "stale handle" Nmbuf.Released (Nmbuf.release a);
  let v = Nmbuf.sub b ~off:4 ~len:8 in
  expect_error "view release" Nmbuf.Not_owned (Nmbuf.release v);
  expect_ok "release b" (Nmbuf.release b);
  (* an empty buffer has no addressable byte; reads are bounds-checked (a
     read through a *released* handle is a documented program error rather
     than a bounds error — release is the operation that catches it) *)
  let z = Nmbuf.create 0 in
  check "bounds: get on an empty buffer"
    (raises_invalid (fun () -> Nmbuf.get_uint8 z 0));
  expect_ok "release z" (Nmbuf.release z);
  expect_error "double release after reuse" Nmbuf.Released (Nmbuf.release b)

let test_bounds () =
  let t = Nmbuf.create 32 in
  check "get -1" (raises_invalid (fun () -> Nmbuf.get_uint8 t (-1)));
  check "get 32" (raises_invalid (fun () -> Nmbuf.get_uint8 t 32));
  check "set 32" (raises_invalid (fun () -> Nmbuf.set_uint8 t 32 1));
  check "set 256" (raises_invalid (fun () -> Nmbuf.set_uint8 t 0 256));
  check "fill overrun"
    (raises_invalid (fun () -> Nmbuf.fill t ~off:16 ~len:17 ~byte:0));
  let src = Bytes.make 8 '\000' in
  check "blit_in overrun"
    (raises_invalid (fun () ->
         Nmbuf.blit_in t ~dst_off:0 ~src ~src_off:0 ~len:9));
  check "blit_in source overrun"
    (raises_invalid (fun () ->
         Nmbuf.blit_in t ~dst_off:0 ~src ~src_off:4 ~len:5));
  check "blit_out overrun"
    (raises_invalid (fun () ->
         Nmbuf.blit_out t ~src_off:0 ~dst:src ~dst_off:0 ~len:9));
  check "sub overrun"
    (raises_invalid (fun () -> ignore (Nmbuf.sub t ~off:16 ~len:17)));
  expect_ok "release" (Nmbuf.release t)

let test_blit_offsets () =
  let src = Bytes.init 64 (fun i -> Char.chr (((i * 7) + 1) land 0xff)) in
  let t = Nmbuf.create 80 in
  Nmbuf.blit_in t ~dst_off:5 ~src ~src_off:3 ~len:40;
  Nmbuf.fill t ~off:0 ~len:5 ~byte:0xEE;
  let dst = Bytes.make 80 '\000' in
  Nmbuf.blit_out t ~src_off:0 ~dst ~dst_off:0 ~len:45;
  for i = 0 to 4 do
    ( =~ ) (Printf.sprintf "fill byte %d" i) (Char.code (Bytes.get dst i)) 0xEE
  done;
  for i = 0 to 39 do
    ( =~ )
      (Printf.sprintf "blit byte %d" i)
      (Char.code (Bytes.get dst (5 + i)))
      (Char.code (Bytes.get src (3 + i)))
  done;
  expect_ok "release" (Nmbuf.release t)

let test_sub_view () =
  let b = Nmbuf.of_bytes (Bytes.init 100 Char.chr) in
  let v = Nmbuf.sub b ~off:10 ~len:20 in
  ( =~ ) "view length" (Nmbuf.length v) 20;
  ( =~ ) "view first byte" (Nmbuf.get_uint8 v 0) 10;
  ( =~ ) "view last byte" (Nmbuf.get_uint8 v 19) 29;
  Nmbuf.set_uint8 v 0 0x5A;
  ( =~ ) "view write reaches the owner" (Nmbuf.get_uint8 b 10) 0x5A;
  let w = Nmbuf.sub v ~off:2 ~len:3 in
  ( =~ ) "nested view byte" (Nmbuf.get_uint8 w 0) 12;
  expect_error "release nested view" Nmbuf.Not_owned (Nmbuf.release w);
  expect_error "release view" Nmbuf.Not_owned (Nmbuf.release v);
  expect_ok "release owner" (Nmbuf.release b)

let test_stats () =
  let before = Nmbuf.stats () in
  let a = Nmbuf.create 1000 in
  let b = Nmbuf.create 2000 in
  let s = Nmbuf.stats () in
  ( =~ ) "live_bytes" s.Nmbuf.live_bytes (before.Nmbuf.live_bytes + 3000);
  ( =~ ) "live_blocks" s.Nmbuf.live_blocks (before.Nmbuf.live_blocks + 2);
  ( =~ ) "allocs" s.Nmbuf.allocs (before.Nmbuf.allocs + 2);
  check "high water" (s.Nmbuf.high_water >= 3000);
  expect_ok "release a" (Nmbuf.release a);
  expect_ok "release b" (Nmbuf.release b);
  let s = Nmbuf.stats () in
  ( =~ ) "live after" s.Nmbuf.live_bytes before.Nmbuf.live_bytes;
  ( =~ ) "frees" s.Nmbuf.frees (before.Nmbuf.frees + 2)

let test_check_leaks () =
  let t = Nmbuf.create 8 in
  (try
     Nmbuf.check_leaks ();
     failwith "check_leaks: a leak was not detected"
   with Failure msg ->
     check "leak message" (String.length msg > 0));
  expect_ok "release" (Nmbuf.release t);
  Nmbuf.check_leaks ()

(** 10 000 deterministic mixed operations over a live set; every released
    block returns to the free list and the arena ends with zero live bytes,
    whatever fragmentation it went through. *)
let test_churn () =
  let st = Random.State.make [| 0x4E42_5546 |] in
  let live = ref [] in
  let before_stats = Nmbuf.stats () in
  for _ = 1 to 10_000 do
    let do_alloc =
      match !live with
      | [] -> true
      | _ -> Random.State.int st 100 < 55
    in
    if do_alloc then begin
      let n = Random.State.int st 4096 in
      live := (Nmbuf.create n, n) :: !live
    end
    else begin
      let k = Random.State.int st (List.length !live) in
      let victim = List.nth !live k in
      let rest = List.filteri (fun i _ -> i <> k) !live in
      (match Nmbuf.release (fst victim) with
      | Ok () -> ()
      | Error e -> failwith (Nmbuf.error_message e));
      live := rest
    end
  done;
  List.iter
    (fun (t, _) ->
      match Nmbuf.release t with
      | Ok () -> ()
      | Error e -> failwith (Nmbuf.error_message e))
    !live;
  live := [];
  let s = Nmbuf.stats () in
  ( =~ ) "churn live_bytes" s.Nmbuf.live_bytes 0;
  ( =~ ) "churn live_blocks" s.Nmbuf.live_blocks 0;
  ( =~ )
    "churn balanced"
    (s.Nmbuf.allocs - before_stats.Nmbuf.allocs)
    (s.Nmbuf.frees - before_stats.Nmbuf.frees);
  check "churn allocs grew" (s.Nmbuf.allocs > before_stats.Nmbuf.allocs);
  Nmbuf.check_leaks ()

let () =
  let tests =
    [
      ("backend", test_backend);
      ("create-release-reuse", test_create_release_reuse);
      ("coalescing", test_coalescing);
      ("with-buffer-exception", test_with_buffer_exception);
      ("errors", test_errors);
      ("bounds", test_bounds);
      ("blit-offsets", test_blit_offsets);
      ("sub-view", test_sub_view);
      ("stats", test_stats);
      ("check-leaks", test_check_leaks);
      ("churn-10000", test_churn);
    ]
  in
  List.iter
    (fun (name, f) ->
      (try f ()
       with e ->
         Printf.printf "FAIL %s: %s\n" name (Printexc.to_string e);
         exit 1);
      Printf.printf "PASS %s\n%!" name)
    tests;
  Nmbuf.check_leaks ();
  Printf.printf "test_nmbuf: OK (%d groups, backend=%s)\n%!" (List.length tests)
    Nmbuf.backend_name