(* Shared command driver for the two WASI executables.

   Both artifacts are WASI preview1 *commands*: one instantiation per request,
   arguments from [argv], stdout for the response.  They expose the same five
   commands:

   {v
     version            ABI info, one line each
     selftest           fast internal check, "selftest ok" + exit 0/1
     kat                deterministic known-answer report
     bench              AEAD throughput table (one line per size, MiB/s)
     invoke <hex>       CBOR request -> CBOR response, both hex
   v}

   [invoke -] reads the hex payload from stdin instead of [argv].  This is
   written against exactly what wasm_of_ocaml 6.5.0's `--enable wasi` backend
   supports (probed): [argv] and stdin work, environment variables do not (the
   generated module does not import environ_get for a program that never asks
   for one).  docs/WASI.md records the probe.

   The request is a strict deterministic-CBOR map
   [[{ "op": text, "args": [bstr, ...] }]]; integer parameters are decimal
   ASCII bytes (e.g. bstr "32"), because §3.3's argument array is byte strings.
   The response is [[{ "ok": true, "out": bstr }]] or
   [[{ "ok": false, "err": text }]].  An ABI error is a valid response (exit 0);
   a malformed request is a response plus exit 1, so a caller can never mistake
   it for a cryptographic answer. *)

type request = { op : string; args : string list }

let hex_encode = Nmcore.Bytes_util.hex_encode

let hex_decode s =
  match Nmcore.Bytes_util.hex_decode s with
  | Ok b -> Ok b
  | Error `Hex -> Error "payload is not hexadecimal"

let read_stdin () = In_channel.input_all stdin

let parse_request (raw : string) : (request, string) result =
  match Nmcbor.decode raw with
  | Error _ -> Error "request is not valid canonical CBOR"
  | Ok (Nmcbor.Map _ as value) -> (
      let bindings = Nmcbor.map_bindings value in
      match bindings with
      | Error _ -> Error "request is not a map"
      | Ok bs when List.length bs <> 2 ->
          Error "request must have exactly the keys op and args"
      | Ok _ -> (
          match Nmcbor.map_get ~key:(Nmcbor.Text "op") value with
          | Ok (Nmcbor.Text op) -> (
              match Nmcbor.map_get ~key:(Nmcbor.Text "args") value with
              | Ok (Nmcbor.Array args) ->
                  let rec conv acc = function
                    | [] -> Ok (List.rev acc)
                    | Nmcbor.Bytes b :: rest -> conv (b :: acc) rest
                    | _ -> Error "args must be an array of bstr"
                  in
                  conv [] args
                  |> Result.map (fun args -> { op; args })
              | _ -> Error "args must be an array")
          | _ -> Error "op must be text"))
  | Ok _ -> Error "request must be a CBOR map"

let encode_ok (out : string) : string =
  hex_encode
    (Nmcbor.encode
       (Nmcbor.Map
          [ (Nmcbor.Text "ok", Nmcbor.Bool true); (Nmcbor.Text "out", Nmcbor.Bytes out) ]))

let encode_err (message : string) : string =
  hex_encode
    (Nmcbor.encode
       (Nmcbor.Map
          [
            (Nmcbor.Text "ok", Nmcbor.Bool false);
            (Nmcbor.Text "err", Nmcbor.Text message);
          ]))

let int_arg name (s : string) : (int, string) result =
  match int_of_string_opt s with
  | Some n when n >= 0 -> Ok n
  | _ -> Error (name ^ " must be a non-negative decimal integer")

let bool_out b = if b then "\001" else "\000"

(* CBOR response value carrying a group header, its id and the per-recipient
   shared secrets, as used by the mKEM cross-process smoke test. *)
let mkem_out ~header ~grp ~shares =
  Nmcbor.encode
    (Nmcbor.Map
       [
         (Nmcbor.Text "header", Nmcbor.Bytes header);
         (Nmcbor.Text "grp", Nmcbor.Bytes grp);
         (Nmcbor.Text "to", Nmcbor.Array (List.map (fun (kid, ss) -> Nmcbor.Array [ Nmcbor.Bytes kid; Nmcbor.Bytes ss ]) shares));
       ])

(* [profile_seal] is an optional measurement of the *profile's* seal entry point
   -- the path the Worker/client actually calls -- so ench reports the ABI
   rate next to the library rate.  Seal-only selects the table GHASH and the
   full profile the constant-time one (see nmabi/seal.ml), so the two artifacts
   legitimately differ here; keeping the line in the artifact makes the budget
   claim checkable on the artifact rather than on the library. *)
let run ?profile_seal ~info ~selftest ~kat ~dispatch (argv : string array) : int =
  let cmd = if Array.length argv >= 2 then argv.(1) else "version" in
  match cmd with
  | "version" ->
      List.iter print_endline (Nmabi.Types.info_to_lines info);
      flush stdout;
      0
  | "selftest" ->
      let ok = selftest () in
      print_endline (if ok then "selftest ok" else "selftest failed");
      flush stdout;
      if ok then 0 else 1
  | "kat" ->
      kat ();
      flush stdout;
      0
  | "bench" ->
      (* optional extra sizes on the command line: `... bench 10240 102400` *)
      let sizes =
        match Array.to_list argv with
        | _ :: _ :: rest ->
            List.filter_map
              (fun s ->
                match int_of_string_opt s with
                | Some n when n > 0 && n <= 64 * 1024 * 1024 -> Some n
                | _ -> None)
              rest
        | _ -> []
      in
      let sizes = if sizes = [] then None else Some sizes in
      Nmcore.Bench_aead.run ?sizes ();
      (match profile_seal with
      | None -> ()
      | Some f ->
          let n = 1 lsl 20 in
          let pt = String.make n 'A' in
          let nonce = String.make 12 '\000' in
          let t0 = Sys.time () in
          let iters = 3 in
          for _ = 1 to iters do ignore (f ~nonce ~aad:"" pt) done;
          let dt = (Sys.time () -. t0) /. float_of_int iters in
          let mib = float_of_int n /. (1024. *. 1024.) in
          Printf.printf "profile seal (1 MiB, ABI path) %.2f MiB/s  %.2f ms/call\n%!"
            (mib /. dt) (dt *. 1000.));
      flush stdout;
      0
  | "invoke" ->
      let payload =
        if Array.length argv >= 3 then argv.(2) else if Array.length argv = 2 then "-" else ""
      in
      if payload = "" then begin
        prerr_endline "usage: invoke <hex> | invoke - (hex on stdin)";
        2
      end
      else begin
        let hex = if payload = "-" then read_stdin () else payload in
        let hex = String.trim hex in
        match hex_decode hex with
        | Error message ->
            print_endline (encode_err message);
            flush stdout;
            1
        | Ok raw -> (
            match parse_request raw with
            | Error message ->
                print_endline (encode_err message);
                flush stdout;
                1
            | Ok request -> (
                match dispatch request.op request.args with
                | Ok out ->
                    print_endline (encode_ok out);
                    flush stdout;
                    0
                | Error e ->
                    print_endline (encode_err (Nmabi.Types.error_to_string e));
                    flush stdout;
                    0))
      end
  | other ->
      prerr_endline ("unknown command: " ^ other);
      prerr_endline "commands: version | selftest | kat | bench | invoke <hex>";
      2
