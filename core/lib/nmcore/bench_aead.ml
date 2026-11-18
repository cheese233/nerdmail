(* Throughput harness for the AEAD path — shared by the native benchmark
   (`test/bench/bench_aead.ml`) and by the `bench` command of both WASI
   artifacts, so the number reported for the Worker is the number this code
   produces inside the real `dist/nmcore.wasm`.

   Every measurement is `Sys.time` (CPU time), one warm-up call, then a timed
   run whose iteration count is chosen so a run lasts ~50 ms (1 iteration for
   the 8 MiB row), repeated 3 times with the best run reported.  This is the
   same "best of a few" policy used elsewhere in the tree: it is a
   reproducibility convention, not a way to hide a slow path — the slow number
   is what a single cold call would produce.

   Output is one line per size and one column per operation, in MiB/s:

     size  AES-blocks  CTR  GHASH  seal  open

   Sizes smaller than a block are reported with their real byte count; a
   9-byte row is dominated by per-call setup and is there because NMC3
   recipients wrap 48-byte DEKs and headers are small. *)

let sizes = [ 9; 16; 1024; 64 * 1024; 1024 * 1024; 8 * 1024 * 1024 ]
let reps = 3

let mib_of_bytes n = float_of_int n /. (1024. *. 1024.)

(** Run [f] once for warm-up, then find an iteration count for ~[target]
    seconds, then time [reps] runs and return the best seconds per call. *)
let best_time ~target ~max_iters f =
  ignore (f ());
  let t0 = Sys.time () in
  ignore (f ());
  let one = Sys.time () -. t0 in
  let iters =
    if one <= 0. then 1
    else
      let k = int_of_float (target /. one) in
      if k < 1 then 1 else if k > max_iters then max_iters else k
  in
  let best = ref infinity in
  for _ = 1 to reps do
    let t0 = Sys.time () in
    for _ = 1 to iters do
      ignore (f ())
    done;
    let dt = (Sys.time () -. t0) /. float_of_int iters in
    if dt < !best then best := dt
  done;
  !best

let rate ~bytes per_call =
  if per_call <= 0. then infinity
  else mib_of_bytes bytes /. per_call

(** The table, printed to stdout.  [?sizes] overrides the default size list;
    both the native harness and the `bench` WASI command accept explicit sizes
    on the command line (docs/BUDGET.md uses that for the 10 KiB/100 KiB rows). *)
let run ?(sizes = sizes) ?(nmsimd = false) () =
  let key = String.init 32 (fun i -> Char.chr ((i * 37 + 11) land 0xff)) in
  let nonce = String.init 12 (fun i -> Char.chr ((i * 13 + 7) land 0xff)) in
  let aad = "nm/v3/bench/aead" in
  let ctx = Aes_bs.init ~key in
  let h = Aes_bs.encrypt_block ctx (String.make 16 '\000') in
  Printf.printf "size      AES-blocks      CTR    GHASH     seal     open   (MiB/s)\n%!";
  List.iter
    (fun n ->
      let pt = String.make n 'A' in
      let nblocks = if n < 16 then 16 else (n / 16) * 16 in
      let block_src = String.make nblocks 'B' in
      let aes_t =
        best_time ~target:0.05 ~max_iters:1000 (fun () ->
            let dst = Bytes.create nblocks in
            Aes_bs.encrypt_blocks ctx ~blocks:(nblocks / 16) ~src:block_src
              ~src_off:0 ~dst ~dst_off:0)
      in
      let ctr_t =
        best_time ~target:0.05 ~max_iters:1000 (fun () ->
            Aes_gcm.ctr_xor ~key ~nonce pt)
      in
      let ct = Aes_gcm.ctr_xor ~key ~nonce pt in
      let ghash_t =
        best_time ~target:0.05 ~max_iters:1000 (fun () ->
            Aes_gcm.ghash_bytes ~h ~aad ~ct ())
      in
      let sealed = Aes_gcm.seal ~key ~nonce ~aad pt in
      let seal_t =
        best_time ~target:0.05 ~max_iters:1000 (fun () ->
            Aes_gcm.seal ~key ~nonce ~aad pt)
      in
      let open_t =
        best_time ~target:0.05 ~max_iters:1000 (fun () ->
            match Aes_gcm.open_ ~key ~nonce ~aad sealed with
            | Ok pt' -> if String.length pt' <> n then failwith "bench: open length"
            | Error `Auth -> failwith "bench: open failed")
      in
      ignore sealed;
      Printf.printf "%-8d %11.2f %9.2f %7.2f %8.2f %8.2f\n%!" n
        (rate ~bytes:nblocks aes_t)
        (rate ~bytes:n ctr_t)
        (rate ~bytes:n ghash_t)
        (rate ~bytes:n seal_t)
        (rate ~bytes:n open_t))
    sizes;
  (* The table-free GHASH path is measured on one 1 MiB input so the default
     (Table) can be justified from numbers rather than from the algorithm
     shape: docs/AEAD.md §6. *)
  let n = 1 lsl 20 in
  let pt = String.make n 'A' in
  let ct = Aes_gcm.ctr_xor ~key ~nonce pt in
  let strict_ghash =
    best_time ~target:0.05 ~max_iters:1000 (fun () ->
        Aes_gcm.ghash_bytes ~ghash:Aes_gcm.Strict ~arena:Aes_gcm.Never ~h ~aad ~ct ())
  in
  let table_ghash =
    best_time ~target:0.05 ~max_iters:1000 (fun () ->
        Aes_gcm.ghash_bytes ~ghash:Aes_gcm.Table ~h ~aad ~ct ())
  in
  let strict_seal =
    best_time ~target:0.05 ~max_iters:1000 (fun () ->
        Aes_gcm.seal ~ghash:Aes_gcm.Strict ~arena:Aes_gcm.Never ~key ~nonce ~aad pt)
  in
  let table_seal =
    best_time ~target:0.05 ~max_iters:1000 (fun () ->
        Aes_gcm.seal ~ghash:Aes_gcm.Table ~key ~nonce ~aad pt)
  in
  Printf.printf
    "1 MiB: GHASH table %.2f vs strict %.2f MiB/s | seal table %.2f vs strict %.2f MiB/s\n%!"
    (rate ~bytes:n table_ghash)
    (rate ~bytes:n strict_ghash)
    (rate ~bytes:n table_seal)
    (rate ~bytes:n strict_seal);

  (* P16: the arena path, measured separately so the crossover is a number.
     The staging row is exactly what a seal pays in blit_in + blit_out for
     one message. *)
  if Nmbuf.arena_enabled then begin
    let src = Bytes.of_string pt in
    let dst = Bytes.create n in
    let staging =
      best_time ~target:0.05 ~max_iters:200 (fun () ->
          Nmbuf.with_buffer n (fun b ->
              Nmbuf.blit_in b ~dst_off:0 ~src ~src_off:0 ~len:n;
              Nmbuf.blit_out b ~src_off:0 ~dst ~dst_off:0 ~len:n))
    in
    let ctr_b =
      best_time ~target:0.05 ~max_iters:1000 (fun () ->
          Aes_gcm.ctr_xor ~arena:Aes_gcm.Never ~key ~nonce pt)
    in
    let ctr_a =
      best_time ~target:0.05 ~max_iters:1000 (fun () ->
          Aes_gcm.ctr_xor ~arena:Aes_gcm.Force ~key ~nonce pt)
    in
    let ghash_a =
      best_time ~target:0.05 ~max_iters:1000 (fun () ->
          Aes_gcm.ghash_bytes ~arena:Aes_gcm.Force ~h ~aad ~ct ())
    in
    let seal_a =
      best_time ~target:0.05 ~max_iters:1000 (fun () ->
          Aes_gcm.seal ~arena:Aes_gcm.Force ~key ~nonce ~aad pt)
    in
    Printf.printf
      "1 MiB arena: staging %.3f ms (%.1f MiB/s for in+out) | \
       CTR bytes %.2f vs arena %.2f | GHASH bytes %.2f vs arena %.2f | \
       seal bytes %.2f vs arena %.2f MiB/s\n%!"
      (staging *. 1000.) (rate ~bytes:(2 * n) staging)
      (rate ~bytes:n ctr_b) (rate ~bytes:n ctr_a)
      (rate ~bytes:n strict_ghash) (rate ~bytes:n ghash_a)
      (rate ~bytes:n strict_seal) (rate ~bytes:n seal_a);
    (* the same 8 MiB one-shot, where staging dominates even more *)
    let n8 = 8 * 1024 * 1024 in
    let pt8 = String.make n8 'A' in
    let seal8_b =
      best_time ~target:0.2 ~max_iters:1 (fun () ->
          Aes_gcm.seal ~arena:Aes_gcm.Never ~key ~nonce ~aad pt8)
    in
    let seal8_a =
      best_time ~target:0.2 ~max_iters:1 (fun () ->
          Aes_gcm.seal ~arena:Aes_gcm.Force ~key ~nonce ~aad pt8)
    in
    let s = Nmbuf.stats () in
    Printf.printf
      "8 MiB seal: bytes %.2f vs arena %.2f MiB/s | nmbuf %d alloc(s) / %d \
       free(s), live %d, %d page(s) grown, high-water %d\n%!"
      (rate ~bytes:n8 seal8_b) (rate ~bytes:n8 seal8_a)
      s.Nmbuf.allocs s.frees s.live_bytes s.grown_pages s.high_water;
    (* Where the arena starts to pay for its staging: the fixed per-seal cost
       (a handful of allocations and ~2 KB of prelude blits) against a saving
       proportional to the message.  This table is what [arena_threshold]
       encodes (docs/NMBUF.md §7). *)
    Printf.printf "arena crossover (seal, Force vs the bytes path):\n%!";
    List.iter
      (fun m ->
        let p = String.make m 'A' in
        let tb =
          best_time ~target:0.02 ~max_iters:5000 (fun () ->
              Aes_gcm.seal ~arena:Aes_gcm.Never ~key ~nonce ~aad p)
        in
        let ta =
          best_time ~target:0.02 ~max_iters:5000 (fun () ->
              Aes_gcm.seal ~arena:Aes_gcm.Force ~key ~nonce ~aad p)
        in
        Printf.printf
          "  %8d B: bytes %8.2f vs arena %8.2f MiB/s  (arena/bytes %.3f)\n%!"
          m (rate ~bytes:m tb) (rate ~bytes:m ta) (tb /. ta))
      [ 1024; 4096; 16384; 65536; 262144 ]
  end;

  (* P13: the same kernels expressed over the nmsimd API.  Off by default: the
     scalar backend makes one call take milliseconds (24 ms per GHASH
     multiply, 256 B of AES per ~5 ms), which would dominate the run and
     perturb the timings that follow it in the WASI `bench` command.  The
     native harness passes [~nmsimd:true] so the abstraction cost is still a
     harness output rather than a hand note (docs/NMSIMD.md §6,
     docs/BUDGET.md §4). *)
  if nmsimd then begin
  let batch_src = String.make 256 'B' in
  let direct_batch =
    best_time ~target:0.05 ~max_iters:2000 (fun () ->
        let dst = Bytes.create 256 in
        Aes_bs.encrypt_blocks ctx ~blocks:16 ~src:batch_src ~src_off:0
          ~dst ~dst_off:0)
  in
  let simd_batch =
    best_time ~target:0.05 ~max_iters:50 (fun () ->
        let dst = Bytes.create 256 in
        Aes_bs.encrypt_blocks_simd ctx ~blocks:16 ~src:batch_src ~src_off:0
          ~dst ~dst_off:0)
  in
  let one_block = String.make 16 'C' in
  let direct_ghash =
    best_time ~target:0.05 ~max_iters:2000 (fun () ->
        Aes_gcm.ghash_bytes ~ghash:Aes_gcm.Strict ~h ~aad:"" ~ct:one_block ())
  in
  let hpair = (0x66e94bd4ef8a2c3bL, 0x884cfa59ca342b2eL) in
  let xpair = (0L, 1L) in
  let simd_gmul =
    best_time ~target:0.05 ~max_iters:200 (fun () ->
        ignore (Aes_gcm.gmul_nmsimd hpair xpair))
  in
  (* The 128-bit-entry Table path against the direct tables on one 240-byte
     message (15 payload blocks + the length block).  The table build is part
     of every call, so this is what a per-message [Table] GHASH pays. *)
  let tab_msg = String.make 240 'D' in
  let direct_tab =
    best_time ~target:0.05 ~max_iters:200 (fun () ->
        ignore
          (Aes_gcm.ghash_bytes ~ghash:Aes_gcm.Table ~h ~aad:"" ~ct:tab_msg ()))
  in
  let time_tab byte_tables =
    best_time ~target:0.05 ~max_iters:10 (fun () ->
        ignore
          (Aes_gcm.ghash_table_simd ~h ~aad:"" ~ct:tab_msg ~byte_tables))
  in
  let simd_tab = time_tab false and simd_tab_bytes = time_tab true in
  let us t = t *. 1e6 in
  let mibs bytes t = mib_of_bytes bytes /. t in
  Printf.printf
    "256 B AES batch: direct %.1f us (%.1f MiB/s) vs nmsimd %.0f us (%.2f MiB/s) (%.0fx) | \
     GHASH multiply: direct %.2f us vs nmsimd %.1f us (%.0fx)\n%!"
    (us direct_batch) (mibs 256 direct_batch)
    (us simd_batch) (mibs 256 simd_batch)
    (simd_batch /. direct_batch)
    (us direct_ghash) (us simd_gmul)
    (simd_gmul /. direct_ghash);
  Printf.printf
    "240 B GHASH table: direct %.1f us vs nmsimd %.0f us (%.0fx, nibble tables) / \
     %.0f us (%.0fx, byte tables)\n%!"
    (us direct_tab) (us simd_tab) (simd_tab /. direct_tab) (us simd_tab_bytes)
    (simd_tab_bytes /. direct_tab)
  end

(** Native entry point used by test/bench/bench_aead.ml. *)
let main ?sizes ?nmsimd () = run ?sizes ?nmsimd ()