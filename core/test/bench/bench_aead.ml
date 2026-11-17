(* Native throughput harness: AES-256-GCM at 9 B, 16 B, 1 KiB, 64 KiB, 1 MiB
   and 8 MiB, in MiB/s, one line per size.  The implementation lives in
   Nmcore.Bench_aead so the two WASI artifacts (`... bench`) print exactly the
   same table from inside the real Worker artifact.

   Run with: dune exec test/bench/bench_aead.exe
   Extra sizes may be given: dune exec test/bench/bench_aead.exe -- 10240 102400
   (docs/BUDGET.md uses that for its 10 KiB/100 KiB rows). *)

let sizes_of_argv () =
  match Array.to_list Sys.argv with
  | _ :: rest when rest <> [] ->
      let rec conv acc = function
        | [] -> Ok (List.rev acc)
        | s :: tl -> (
            match int_of_string_opt s with
            | Some n when n > 0 && n <= 64 * 1024 * 1024 -> conv (n :: acc) tl
            | _ -> Error s)
      in
      (match conv [] rest with
      | Ok l -> Some l
      | Error s ->
          Printf.eprintf "bench_aead: bad size %s\n%!" s;
          exit 2)
  | _ -> None

let () = Nmcore.Bench_aead.main ?sizes:(sizes_of_argv ()) ~nmsimd:true ()