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
let run ?(sizes = sizes) () =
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
        Aes_gcm.ghash_bytes ~ghash:Aes_gcm.Strict ~h ~aad ~ct ())
  in
  let table_ghash =
    best_time ~target:0.05 ~max_iters:1000 (fun () ->
        Aes_gcm.ghash_bytes ~ghash:Aes_gcm.Table ~h ~aad ~ct ())
  in
  let strict_seal =
    best_time ~target:0.05 ~max_iters:1000 (fun () ->
        Aes_gcm.seal ~ghash:Aes_gcm.Strict ~key ~nonce ~aad pt)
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
    (rate ~bytes:n strict_seal)

(** Native entry point used by test/bench/bench_aead.ml. *)
let main ?sizes () = run ?sizes ()