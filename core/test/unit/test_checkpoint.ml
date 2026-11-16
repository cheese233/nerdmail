(* §9.3 checkpoint chain: a 3-checkpoint chain signed with a real Ed25519 key,
   every inclusion position of a 5-leaf interval, tampering, and the interval
   rules.

   `P10_PRINT=1 dune runtest` prints the golden hash/signature-input values that
   are frozen in [test_golden]. *)

open Nmproto

let failf fmt = Printf.ksprintf (fun m -> Alcotest.fail m) fmt
let hex = Nmcore.Bytes_util.hex_encode
let sha = Nmcore.Sha256.digest

let ok = function
  | Ok v -> v
  | Error e -> failwith ("unexpected error: " ^ Checkpoint.error_to_string e)

let seed = String.init 32 (fun j -> Char.chr ((7 * 41 + j * 13 + 3) land 0xFF))
let pub = Nmcore.Ed25519.public_of_seed seed
let sign msg = Nmcore.Ed25519.sign ~seed ~msg
let verify msg signature = Nmcore.Ed25519.verify_bool ~pub ~msg ~signature

let h32 i = String.init 32 (fun j -> Char.chr ((i * 29 + j) land 0xFF))
let h16 i = String.init 16 (fun j -> Char.chr ((i * 31 + j) land 0xFF))
let leaf i = sha ("ingest-leaf-" ^ string_of_int i)

let ingest_cert = h16 5

let mk ?prev ~n ~s_from ~s_to ~leaves () : Checkpoint.t =
  ok
    (Checkpoint.make ~ingest_cert ~n
       ~prev:(Option.value ~default:Checkpoint.zero_hash prev)
       ~s_from ~s_to ~leaves ~anchor:None ())

let resign (cp : Checkpoint.t) = (cp, sign (Checkpoint.sig_input cp))

(* cp0 covers [0,64), cp1 [128,192) (a legitimate gap: the interval is closed and
   nothing may be inserted into it) and cp2 [192,256) with no objects at all. *)
let leaves0 = [ leaf 0; leaf 1 ]
let cp0 = mk ~n:0 ~s_from:0 ~s_to:64 ~leaves:leaves0 ()
let cp1 = mk ~prev:(Checkpoint.hash cp0) ~n:1 ~s_from:128 ~s_to:192 ~leaves:[ leaf 2 ] ()
let cp2 = mk ~prev:(Checkpoint.hash cp1) ~n:2 ~s_from:192 ~s_to:256 ~leaves:[] ()

let ranges ~s_from ~s_to =
  match (s_from, s_to) with
  | 0, 64 -> leaves0
  | 128, 192 -> [ leaf 2 ]
  | 192, 256 -> []
  | _ -> failwith "unexpected range"

let chain () = [ resign cp0; resign cp1; resign cp2 ]

let check le cps =
  Checkpoint.verify_chain
    ~check_sig:(fun cp signature -> verify (Checkpoint.sig_input cp) signature)
    ~leaves_of_range:le cps

(* ------------------------------------------------------------------ *)
(* Encoding                                                            *)
(* ------------------------------------------------------------------ *)

let test_roundtrip () =
  let cp = cp1 in
  let encoded = Checkpoint.encode cp in
  let decoded = ok (Checkpoint.decode encoded) in
  Alcotest.(check string) "encode(decode) is byte-identical" encoded
    (Checkpoint.encode decoded);
  Alcotest.(check bool) "decoded checkpoint equals the original" true (decoded = cp);
  Alcotest.(check int) "hash is 32 bytes" 32 (String.length (Checkpoint.hash cp));
  Alcotest.(check bool) "sig_input differs from the hash" true
    (Checkpoint.sig_input cp <> Checkpoint.hash cp);
  (match Checkpoint.decode (Checkpoint.encode cp ^ "!") with
  | Error (Checkpoint.Malformed _) -> ()
  | _ -> failf "trailing bytes accepted");
  let tree =
    match Checkpoint.to_cbor cp with
    | Nmcbor.Map kvs -> Nmcbor.Map (List.filter (fun (k, _) -> k <> Nmcbor.Text "root") kvs)
    | x -> x
  in
  (match Checkpoint.of_cbor tree with
  | Error (Checkpoint.Malformed _) -> ()
  | _ -> failf "missing root accepted")

let test_golden () =
  let cbor = Checkpoint.encode cp1 in
  if Sys.getenv_opt "P10_PRINT" = Some "1" then
    Alcotest.fail
      (Printf.sprintf "CP_CBOR_SHA=%s CP_CBOR_LEN=%d CP_HASH=%s CP_SIG_SHA=%s"
         (hex (sha cbor)) (String.length cbor) (hex (Checkpoint.hash cp1))
         (hex (sha (Checkpoint.sig_input cp1))))
  else begin
    Alcotest.(check int) "canonical CBOR length" 135 (String.length cbor);
    Alcotest.(check string) "canonical CBOR SHA-256"
      "d966e5d6cb13bbf9725d789415e7d4e80465a825bdbe3e8a568189b46b4d3ba6"
      (hex (sha cbor));
    Alcotest.(check string) "checkpoint hash"
      "2accb74a205c4113fabf00ad12198260152d89b6880c64154f5bcb14ea6b36fc"
      (hex (Checkpoint.hash cp1));
    Alcotest.(check string) "sig_input SHA-256"
      "0af876e18f3cd70fcf187bf0dd2c1e247789287bbe0381f9ba7f7c003128c844"
      (hex (sha (Checkpoint.sig_input cp1)))
  end

(* ------------------------------------------------------------------ *)
(* Chain rules                                                         *)
(* ------------------------------------------------------------------ *)

let test_chain_ok () =
  (match check ranges (chain ()) with
  | Ok () -> ()
  | Error e -> failf "valid chain rejected: %s" (Checkpoint.error_to_string e));
  (match check ranges [ resign cp0 ] with
  | Ok () -> ()
  | Error e -> failf "single checkpoint rejected: %s" (Checkpoint.error_to_string e))

let expect expected label cps =
  match check ranges cps with
  | Error e when e = expected -> ()
  | Error e ->
      failf "%s: expected %s, got %s" label
        (Checkpoint.error_to_string expected)
        (Checkpoint.error_to_string e)
  | Ok () -> failf "%s: accepted" label

let test_chain_rejections () =
  (* A tampered root is re-signed, so the failure is the root check itself. *)
  expect Checkpoint.Root_mismatch "tampered root"
    [ resign cp0; resign { cp1 with root = h32 99 }; resign cp2 ];
  expect Checkpoint.Prev_mismatch "tampered prev"
    [ resign cp0; resign { cp1 with prev = h32 98 }; resign cp2 ];
  expect Checkpoint.Chain_gap "non-contiguous n"
    [ resign cp0; resign { cp1 with n = 3 }; resign cp2 ];
  expect Checkpoint.Range_gap "overlapping intervals"
    [ resign cp0; resign (mk ~prev:(Checkpoint.hash cp0) ~n:1 ~s_from:32 ~s_to:96 ~leaves:[ leaf 2 ] ()) ];
  expect Checkpoint.Chain_gap "missing n = 1" [ resign cp0; resign cp2 ];
  expect Checkpoint.Prev_mismatch "first prev is not zero"
    [ resign (mk ~prev:(h32 5) ~n:0 ~s_from:0 ~s_to:64 ~leaves:leaves0 ()) ];
  (* A wrong signature is the last check, so the record itself is valid. *)
  expect Checkpoint.Signature "tampered signature" [ resign cp0; (cp1, String.make 64 'x') ];
  (* A different leaf list makes the recomputed root disagree. *)
  let le ~s_from ~s_to = if s_from = 128 then [ leaf 3 ] else ranges ~s_from ~s_to in
  (match check le (chain ()) with
  | Error Checkpoint.Root_mismatch -> ()
  | Error e -> failf "wrong leaves gave %s" (Checkpoint.error_to_string e)
  | Ok () -> failf "wrong leaves accepted")

let test_prefix () =
  (* A chain starting at n > 0 is a prefix: the first prev is the caller's
     trusted head, and there is no predecessor to recompute. *)
  let cp5 = mk ~prev:(h32 6) ~n:5 ~s_from:320 ~s_to:384 ~leaves:[ leaf 5 ] () in
  match check (fun ~s_from ~s_to -> ignore (s_from, s_to); [ leaf 5 ]) [ resign cp5 ] with
  | Ok () -> ()
  | Error e -> failf "prefix chain rejected: %s" (Checkpoint.error_to_string e)

let test_interval_rules () =
  let try_make s_from s_to =
    Checkpoint.make ~ingest_cert ~n:0 ~prev:Checkpoint.zero_hash ~s_from ~s_to
      ~leaves:leaves0 ~anchor:None ()
  in
  let expect_make expected label s_from s_to =
    match try_make s_from s_to with
    | Error e when e = expected -> ()
    | Error e -> failf "interval %s gave %s" label (Checkpoint.error_to_string e)
    | Ok _ -> failf "interval %s accepted" label
  in
  expect_make Checkpoint.Range_too_long "0..65" 0 65;
  expect_make Checkpoint.Range_empty "10..10" 10 10;
  expect_make Checkpoint.Range_order "10..5" 10 5;
  expect_make Checkpoint.Range_negative "-1..10" (-1) 10;
  (* Exactly 2^6 is the maximum accepted interval. *)
  match try_make 0 64 with
  | Ok _ -> ()
  | Error e -> failf "64-slot interval rejected: %s" (Checkpoint.error_to_string e)

(* ------------------------------------------------------------------ *)
(* Inclusion                                                           *)
(* ------------------------------------------------------------------ *)

let five = List.init 5 leaf
let cp_five = mk ~n:0 ~s_from:0 ~s_to:64 ~leaves:five ()

let test_inclusion () =
  List.iter
    (fun i ->
      let l = List.nth five i in
      let proof =
        match Checkpoint.proof_of_leaves ~leaf:l five with
        | Some p -> p
        | None -> failf "no proof for leaf %d" i
      in
      Alcotest.(check int) "proof index" i proof.Checkpoint.index;
      Alcotest.(check int) "proof size" 5 proof.Checkpoint.size;
      Alcotest.(check bool) "contains" true
        (Checkpoint.contains ~leaf:l ~proof cp_five);
      Alcotest.(check bool) "contains_with_leaves" true
        (Checkpoint.contains_with_leaves ~leaves:five ~leaf:l ~proof cp_five);
      Alcotest.(check bool) "a different leaf is not contained" false
        (Checkpoint.contains ~leaf:(leaf 99) ~proof cp_five);
      Alcotest.(check bool) "a shifted index is rejected" false
        (Checkpoint.contains ~leaf:l ~proof:{ proof with index = (i + 1) mod 5 } cp_five);
      (* RFC 6962's audit walk is not size-binding: for some indices a path
         verifies under another claimed size.  Only the authenticated form can
         insist on the interval's real leaf count. *)
      Alcotest.(check bool) "contains_with_leaves rejects a wrong size" false
        (Checkpoint.contains_with_leaves ~leaves:five ~leaf:l
           ~proof:{ proof with size = 6 } cp_five))
    [ 0; 1; 2; 3; 4 ];
  (* A tampered audit path fails. *)
  let proof = Option.get (Checkpoint.proof_of_leaves ~leaf:(List.nth five 2) five) in
  let flip s = String.init (String.length s) (fun i -> if i = 0 then Char.chr ((Char.code s.[0] lxor 1) land 0xFF) else s.[i]) in
  (match proof.Checkpoint.path with
  | [] -> failf "5-leaf path must be non-empty"
  | p0 :: rest ->
      Alcotest.(check bool) "tampered path rejected" false
        (Checkpoint.contains ~leaf:(List.nth five 2)
           ~proof:{ proof with path = flip p0 :: rest } cp_five));
  (* Proof round trip. *)
  let decoded = ok (Checkpoint.decode_proof (Checkpoint.encode_proof proof)) in
  Alcotest.(check bool) "proof round trips" true (decoded = proof)

let () =
  let open Alcotest in
  run "checkpoint"
    [
      ( "encoding",
        [
          test_case "round trip" `Quick test_roundtrip;
          test_case "golden" `Quick test_golden;
        ] );
      ( "chain",
        [
          test_case "valid chain" `Quick test_chain_ok;
          test_case "rejections" `Quick test_chain_rejections;
          test_case "prefix chain" `Quick test_prefix;
          test_case "interval rules" `Quick test_interval_rules;
        ] );
      ("inclusion", [ test_case "every position" `Quick test_inclusion ]);
    ]