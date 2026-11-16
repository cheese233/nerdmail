(* §14.2 request authentication: a valid request, the exact δ boundaries, a
   replayed nonce, a body-hash mismatch, malformed nonces and bad signatures.

   `P10_PRINT=1 dune runtest` prints the golden CBOR / sig-input hashes. *)

open Nmproto

let failf fmt = Printf.ksprintf (fun m -> Alcotest.fail m) fmt
let hex = Nmcore.Bytes_util.hex_encode
let sha = Nmcore.Sha256.digest

let ok = function
  | Ok v -> v
  | Error e -> failwith ("unexpected error: " ^ Request.error_to_string e)

let seed = String.init 32 (fun j -> Char.chr ((11 * 43 + j * 17 + 5) land 0xFF))
let pub = Nmcore.Ed25519.public_of_seed seed
let sign msg = Nmcore.Ed25519.sign ~seed ~msg
let h16 i = String.init 16 (fun j -> Char.chr ((i * 31 + j) land 0xFF))
let h32 i = String.init 32 (fun j -> Char.chr ((i * 29 + j) land 0xFF))

let cert = h16 2
let worker_slot = 15_608_000
let nonce = String.init 16 (fun j -> Char.chr ((j * 7 + 1) land 0xFF))
let body = "{\"ids\":[]}"

let auth ?(s = worker_slot) ?(n = nonce) ?(b = body) () : Request.t =
  ok
    (Request.make ~cert ~meth:"POST" ~path:"/api/o/mail/abc/rcpt"
       ~body_hash:(Request.body_hash_of b) ~s ~nonce:n ())

let verify ~cert_id ~msg ~signature =
  String.equal cert_id cert && Nmcore.Ed25519.verify_bool ~pub ~msg ~signature

let seen_nonce _ = false

let good = auth ()
let good_sig = sign (Request.sig_input good)

let expect expected label ?(seen = seen_nonce) ?(delta = 32) a signature =
  match Request.check ~delta ~worker_slot ~verify ~seen_nonce:seen a ~signature with
  | Error e when e = expected -> ()
  | Error e ->
      failf "%s: expected %s, got %s" label (Request.error_to_string expected)
        (Request.error_to_string e)
  | Ok () -> failf "%s: accepted" label

(* ------------------------------------------------------------------ *)
(* Encoding                                                            *)
(* ------------------------------------------------------------------ *)

let test_roundtrip () =
  let encoded = Request.encode good in
  let decoded = ok (Request.decode encoded) in
  Alcotest.(check string) "encode(decode) is byte-identical" encoded
    (Request.encode decoded);
  Alcotest.(check bool) "decoded auth equals the original" true (decoded = good);
  Alcotest.(check int) "body_hash is 32 bytes" 32
    (String.length (Request.body_hash_of body));
  (match Request.decode (encoded ^ "\x00") with
  | Error (Request.Malformed _) -> ()
  | _ -> failf "trailing bytes accepted");
  let extra =
    match Request.to_cbor good with
    | Nmcbor.Map kvs -> Nmcbor.Map ((Nmcbor.Text "extra", Nmcbor.Int 1) :: kvs)
    | x -> x
  in
  match Request.of_cbor extra with
  | Error (Request.Malformed _) -> ()
  | _ -> failf "unknown key accepted"

let test_golden () =
  let cbor = Request.encode good in
  if Sys.getenv_opt "P10_PRINT" = Some "1" then
    Alcotest.fail
      (Printf.sprintf "AUTH_CBOR_SHA=%s AUTH_CBOR_LEN=%d AUTH_SIG_SHA=%s"
         (hex (sha cbor)) (String.length cbor) (hex (sha (Request.sig_input good))))
  else begin
    Alcotest.(check int) "canonical CBOR length" 135 (String.length cbor);
    Alcotest.(check string) "canonical CBOR SHA-256"
      "c9561e423c69ae9edfc3c1f1fdae4c51d3b46cd6b056b677a473def2e9d88c9d"
      (hex (sha cbor));
    Alcotest.(check string) "sig_input SHA-256"
      "c5b1981e2de7ca5b1f4f9c8cb01c8ed2f549e534829afe5e12b30bb02750be5a"
      (hex (sha (Request.sig_input good)))
  end

(* ------------------------------------------------------------------ *)
(* Checks                                                              *)
(* ------------------------------------------------------------------ *)

let test_valid () =
  (match Request.check ~worker_slot ~verify ~seen_nonce good ~signature:good_sig with
  | Ok () -> ()
  | Error e -> failf "valid request rejected: %s" (Request.error_to_string e));
  (* The body binding. *)
  match
    Request.check_with_body ~worker_slot ~body ~verify ~seen_nonce good
      ~signature:good_sig
  with
  | Ok () -> ()
  | Error e -> failf "valid request with body rejected: %s" (Request.error_to_string e)

let test_skew () =
  (* s = worker_slot is exact. *)
  expect Request.Skew "delta+1 forward" (auth ~s:(worker_slot + 33) ())
    good_sig;
  expect Request.Skew "delta+1 backward" (auth ~s:(worker_slot - 33) ())
    good_sig;
  (* Exactly delta is accepted -- both directions. *)
  List.iter
    (fun s ->
      let a = auth ~s () in
      match
        Request.check ~worker_slot ~verify ~seen_nonce a
          ~signature:(sign (Request.sig_input a))
      with
      | Ok () -> ()
      | Error e -> failf "|s-worker| = 32 rejected: %s" (Request.error_to_string e))
    [ worker_slot + 32; worker_slot - 32 ];
  (* A narrower delta shrinks the window. *)
  let a = auth ~s:(worker_slot + 1) () in
  (match
     Request.check ~delta:0 ~worker_slot ~verify ~seen_nonce a
       ~signature:(sign (Request.sig_input a))
   with
  | Error Request.Skew -> ()
  | _ -> failf "delta = 0 accepted a one-slot skew")

let test_replay () =
  expect Request.Replayed "used nonce" good good_sig
    ~seen:(fun n -> String.equal n nonce)

let test_body_mismatch () =
  (match
     Request.check_with_body ~worker_slot ~body:"other" ~verify ~seen_nonce good
       ~signature:good_sig
   with
  | Error Request.Body_hash_mismatch -> ()
  | Error e -> failf "body mismatch gave %s" (Request.error_to_string e)
  | Ok () -> failf "body mismatch accepted")

let test_bad_nonce () =
  let expect_make expected label n =
    match
      Request.make ~cert ~meth:"POST" ~path:"/api/x" ~body_hash:(h32 1) ~s:1
        ~nonce:n ()
    with
    | Error e when e = expected -> ()
    | Error e -> failf "%s: got %s" label (Request.error_to_string e)
    | Ok _ -> failf "%s: accepted" label
  in
  expect_make Request.Nonce_length "15 bytes" (String.make 15 'n');
  expect_make Request.Nonce_length "65 bytes" (String.make 65 'n');
  (* A nonce that is not even a byte string. *)
  let tree =
    match Request.to_cbor good with
    | Nmcbor.Map kvs ->
        Nmcbor.Map
          (List.map
             (fun (k, v) -> if k = Nmcbor.Text "nonce" then (k, Nmcbor.Int 7) else (k, v))
             kvs)
    | x -> x
  in
  (match Request.of_cbor tree with
  | Error (Request.Malformed _) -> ()
  | _ -> failf "integer nonce accepted")

let test_bad_signature () =
  expect Request.Signature "wrong key"
    (auth ())
    (Nmcore.Ed25519.sign
       ~seed:(String.init 32 (fun _ -> '\001'))
       ~msg:(Request.sig_input (auth ())));
  expect Request.Signature "short signature" (auth ()) (String.make 63 's');
  (* A signature over different bytes (a replayed header) fails. *)
  let other = auth ~s:(worker_slot + 1) () in
  expect Request.Signature "signature for another header" (auth ()) (sign (Request.sig_input other))

let test_bounds () =
  let check_make expected label (mk : unit -> (Request.t, Request.error) result) =
    match mk () with
    | Error e when e = expected -> ()
    | Error e -> failf "%s: got %s" label (Request.error_to_string e)
    | Ok _ -> failf "%s: accepted" label
  in
  check_make Request.Cert_id_length "empty cert" (fun () ->
      Request.make ~cert:"" ~meth:"GET" ~path:"/api/log" ~body_hash:(h32 1) ~s:1
        ~nonce:(String.make 16 'n') ());
  check_make Request.Cert_id_length "15-byte cert" (fun () ->
      Request.make ~cert:(String.make 15 'c') ~meth:"GET" ~path:"/api/log"
        ~body_hash:(h32 1) ~s:1 ~nonce:(String.make 16 'n') ());
  check_make Request.Cert_id_length "33-byte cert" (fun () ->
      Request.make ~cert:(String.make 33 'c') ~meth:"GET" ~path:"/api/log"
        ~body_hash:(h32 1) ~s:1 ~nonce:(String.make 16 'n') ());
  check_make Request.Method_length "empty method" (fun () ->
      Request.make ~cert ~meth:"" ~path:"/api/log" ~body_hash:(h32 1) ~s:1
        ~nonce:(String.make 16 'n') ());
  check_make Request.Method_length "17-byte method" (fun () ->
      Request.make ~cert ~meth:(String.make 17 'M') ~path:"/api/log"
        ~body_hash:(h32 1) ~s:1 ~nonce:(String.make 16 'n') ());
  check_make Request.Path_length "relative path" (fun () ->
      Request.make ~cert ~meth:"GET" ~path:"api/log" ~body_hash:(h32 1) ~s:1
        ~nonce:(String.make 16 'n') ());
  check_make Request.Path_length "1025-byte path" (fun () ->
      Request.make ~cert ~meth:"GET" ~path:("/" ^ String.make 1024 'p')
        ~body_hash:(h32 1) ~s:1 ~nonce:(String.make 16 'n') ());
  check_make Request.Body_hash_length "31-byte body_hash" (fun () ->
      Request.make ~cert ~meth:"GET" ~path:"/api/log" ~body_hash:(String.make 31 'b')
        ~s:1 ~nonce:(String.make 16 'n') ());
  check_make Request.S_negative "negative s" (fun () ->
      Request.make ~cert ~meth:"GET" ~path:"/api/log" ~body_hash:(h32 1) ~s:(-1)
        ~nonce:(String.make 16 'n') ())

let () =
  let open Alcotest in
  run "request"
    [
      ( "encoding",
        [
          test_case "round trip" `Quick test_roundtrip;
          test_case "golden" `Quick test_golden;
        ] );
      ( "checks",
        [
          test_case "valid" `Quick test_valid;
          test_case "skew" `Quick test_skew;
          test_case "replay" `Quick test_replay;
          test_case "body mismatch" `Quick test_body_mismatch;
          test_case "nonce" `Quick test_bad_nonce;
          test_case "signature" `Quick test_bad_signature;
          test_case "bounds" `Quick test_bounds;
        ] );
    ]