(* §16.2 signed log: a 6-entry chain across the type table with real Ed25519
   signatures, the Coq `NmLog.wf` wiring, append, the negative matrix and the
   anti-rollback comparison.

   `P10_PRINT=1 dune runtest` prints the frozen entry CBOR/hash goldens. *)

open Nmproto

let failf fmt = Printf.ksprintf (fun m -> Alcotest.fail m) fmt
let hex = Nmcore.Bytes_util.hex_encode
let sha = Nmcore.Sha256.digest

let ok = function
  | Ok v -> v
  | Error e -> failwith ("unexpected error: " ^ Log.error_to_string e)

let seed = String.init 32 (fun j -> Char.chr ((13 * 47 + j * 19 + 11) land 0xFF))
let pub = Nmcore.Ed25519.public_of_seed seed
let sign msg = Nmcore.Ed25519.sign ~seed ~msg
let verify msg signature = Nmcore.Ed25519.verify_bool ~pub ~msg ~signature
let h32 i = String.init 32 (fun j -> Char.chr ((i * 29 + j) land 0xFF))
let body i = Nmcbor.encode (Nmcbor.Map [ (Nmcbor.Text "op", Nmcbor.Text (Printf.sprintf "op-%d" i)) ])

(* The §16.2 type -> signer mapping used by the tests (one allowed kind per type). *)
let kind_for = function
  | Log.Cert_add -> Log.Signer_parent
  | Log.Cert_revoke -> Log.Signer_ancestor
  | Log.Cert_retire -> Log.Signer_self
  | Log.Grant_add -> Log.Signer_grant_issuer
  | Log.Grant_revoke -> Log.Signer_grant_issuer
  | Log.Vault_add -> Log.Signer_vault_admin
  | Log.Ingest_cp -> Log.Signer_ingest
  | Log.Countersign -> Log.Signer_device
  | Log.Dkim_state -> Log.Signer_dns_device

let etypes = [ Log.Cert_add; Log.Cert_retire; Log.Grant_add; Log.Vault_add; Log.Ingest_cp; Log.Countersign ]

let signed_of (e : Log.t) : Log.signed =
  { entry = e; signature = sign (Log.sig_input e) }

let sign_entry (e : Log.t) = sign (Log.sig_input e)

let check_sig (e : Log.t) signature = verify (Log.sig_input e) signature
let check_signer (e : Log.t) = kind_for e.Log.etype

let verify_chain (l : Log.log) =
  Log.verify_chain ~check_sig ~signer_kind:check_signer l

(* A 6-entry history, one entry per type of the table. *)
let build ?(s0 = 1000) ?(reverse = false) () : Log.log =
  let rec go i prev acc =
    if i = 6 then List.rev acc
    else
      let etype = List.nth etypes i in
      let s = if reverse then s0 - i else s0 + i in
      let e = ok (Log.make ~prev ~s ~etype ~body:(body i) ()) in
      go (i + 1) (Log.hash e) (signed_of e :: acc)
  in
  go 0 Log.zero_hash []

let flat () : Log.log = build ()

let expect expected label l =
  match verify_chain l with
  | Error e when e = expected -> ()
  | Error e ->
      failf "%s: expected %s, got %s" label (Log.error_to_string expected)
        (Log.error_to_string e)
  | Ok () -> failf "%s: accepted" label

(* ------------------------------------------------------------------ *)
(* Encoding                                                            *)
(* ------------------------------------------------------------------ *)

let test_roundtrip () =
  let l = flat () in
  let e = (List.hd l).entry in
  let encoded = Log.encode e in
  let decoded = ok (Log.decode encoded) in
  Alcotest.(check string) "encode(decode) is byte-identical" encoded
    (Log.encode decoded);
  Alcotest.(check bool) "decoded entry equals the original" true (decoded = e);
  Alcotest.(check int) "hash is 32 bytes" 32 (String.length (Log.hash e));
  Alcotest.(check bool) "sig_input differs from the hash" true
    (Log.sig_input e <> Log.hash e);
  (match Log.decode (encoded ^ "\x00") with
  | Error (Log.Malformed _) -> ()
  | _ -> failf "trailing bytes accepted");
  let tree =
    match Log.to_cbor e with
    | Nmcbor.Map kvs -> Nmcbor.Map (List.filter (fun (k, _) -> k <> Nmcbor.Text "s") kvs)
    | x -> x
  in
  (match Log.of_cbor tree with
  | Error (Log.Malformed _) -> ()
  | _ -> failf "missing s accepted");
  let bad_type =
    match Log.to_cbor e with
    | Nmcbor.Map kvs ->
        Nmcbor.Map
          (List.map
             (fun (k, v) -> if k = Nmcbor.Text "type" then (k, Nmcbor.Text "bogus") else (k, v))
             kvs)
    | x -> x
  in
  (match Log.of_cbor bad_type with
  | Error (Log.Malformed _) -> ()
  | _ -> failf "unknown type accepted")

let test_golden () =
  let e = (List.hd (flat ())).entry in
  let cbor = Log.encode e in
  if Sys.getenv_opt "P10_PRINT" = Some "1" then
    Alcotest.fail
      (Printf.sprintf
         "LOG_CBOR_SHA=%s LOG_CBOR_LEN=%d LOG_HASH=%s LOG_SIG_SHA=%s \
          LOG_HEAD_AFTER_6=%s"
         (hex (sha cbor)) (String.length cbor) (hex (Log.hash e))
         (hex (sha (Log.sig_input e)))
         (hex (Log.head_hash (flat ()))))
  else begin
    Alcotest.(check int) "canonical CBOR length" 74 (String.length cbor);
    Alcotest.(check string) "canonical CBOR SHA-256"
      "5f4d2bb0d6cc40da3dbcbc77a1af143a0207be763ccbad5417b5c19c87f824ed"
      (hex (sha cbor));
    Alcotest.(check string) "entry hash"
      "670872d6e082e5b846256b54a4e3175eb6f9fc788e208df3de6ddd1f7fb42d7e"
      (hex (Log.hash e));
    Alcotest.(check string) "sig_input SHA-256"
      "3267dd83ebd79f05f0bcb5f8f311ac397dec60006d5113cd0ac783e5bc91e11a"
      (hex (sha (Log.sig_input e)));
    Alcotest.(check string) "6-entry head hash"
      "f0082ed708ff75b122bf35a4a72232f7891b2e4c9d36575abbc20bc87f707901"
      (hex (Log.head_hash (flat ())))
  end

(* ------------------------------------------------------------------ *)
(* Chain rules                                                         *)
(* ------------------------------------------------------------------ *)

let test_chain_ok () =
  let l = flat () in
  Alcotest.(check int) "length" 6 (Log.length l);
  (match verify_chain l with
  | Ok () -> ()
  | Error e -> failf "valid log rejected: %s" (Log.error_to_string e));
  (* The structural predicate is the extracted NmLog.wf over the model order. *)
  Alcotest.(check bool) "NmLog.wf accepts the chain" true
    (NmLog.wf (Log.to_nmlog l));
  Alcotest.(check int) "the model sees every entry" 6
    (List.length (Log.to_nmlog l));
  (* A verdict for the empty history is also the model's. *)
  Alcotest.(check bool) "NmLog.wf []" true (NmLog.wf (Log.to_nmlog []))

let test_rejections () =
  (* out-of-order s: newest entry earlier than its predecessor *)
  let l = build ~reverse:true () in
  expect Log.Order "s runs backwards" l;
  (* broken prev *)
  let l = flat () in
  let e1 = (List.nth l 0).entry in
  let e2 = (List.nth l 1).entry in
  let broken = { e2 with prev = h32 7 } in
  let l2 = [ signed_of e1; signed_of broken ] in
  Alcotest.(check bool) "NmLog.wf rejects the broken chain" false
    (NmLog.wf (Log.to_nmlog l2));
  expect Log.Prev_mismatch "broken prev" l2;
  (* tampered body: the signature was made over the original entry *)
  let good = (List.nth l 1) in
  let tampered = { good.entry with body = body 99 } in
  expect Log.Signature "tampered body"
    [ signed_of e1; { entry = tampered; signature = good.signature } ];
  (* short signature *)
  expect Log.Signature_length "63-byte signature"
    [ { (signed_of e1) with signature = String.make 63 'z' } ];
  (* the first entry's prev must be zero *)
  let lone = ok (Log.make ~prev:(h32 9) ~s:1000 ~etype:Log.Cert_add ~body:(body 0) ()) in
  expect Log.Prev_first "nonzero first prev" [ signed_of lone ];
  (* the signer table *)
  let wrong_signer (e : Log.t) =
    match e.Log.etype with Log.Cert_add -> Log.Signer_device | t -> kind_for t
  in
  (match
     Log.verify_chain ~check_sig ~signer_kind:wrong_signer (flat ())
   with
  | Error Log.Signer_denied -> ()
  | Error e -> failf "wrong signer kind gave %s" (Log.error_to_string e)
  | Ok () -> failf "cert_add signed by a device was accepted")

let test_append () =
  let l = flat () in
  let head = Option.get (Log.head l) in
  let e7 = ok (Log.make ~prev:(Log.head_hash l) ~s:(head.s + 1) ~etype:Log.Dkim_state ~body:(body 7) ()) in
  (match Log.append ~sign:sign_entry e7 l with
  | Error e -> failf "append failed: %s" (Log.error_to_string e)
  | Ok (l', appended, signature) ->
      Alcotest.(check int) "length grows" 7 (Log.length l');
      Alcotest.(check string) "new head hash" (hex (Log.hash e7)) (hex (Log.head_hash l'));
      Alcotest.(check bool) "new head entry" true
        (Option.get (Log.head l') = e7);
      Alcotest.(check bool) "signature verifies" true
        (verify (Log.sig_input appended) signature);
      Alcotest.(check bool) "NmLog.wf holds after append" true
        (NmLog.wf (Log.to_nmlog l')));
  (* a wrong prev is refused *)
  let bad = ok (Log.make ~prev:(h32 3) ~s:(head.s + 1) ~etype:Log.Dkim_state ~body:(body 8) ()) in
  (match Log.append ~sign:sign_entry bad l with
  | Error Log.Prev_mismatch -> ()
  | _ -> failf "append accepted a wrong prev");
  (* an earlier s is refused *)
  let late = ok (Log.make ~prev:(Log.head_hash l) ~s:(head.s - 1) ~etype:Log.Dkim_state ~body:(body 9) ()) in
  (match Log.append ~sign:sign_entry late l with
  | Error Log.Order -> ()
  | _ -> failf "append accepted an earlier s");
  (* appending the first entry needs prev = zero *)
  let first_bad = ok (Log.make ~prev:(h32 4) ~s:1000 ~etype:Log.Cert_add ~body:(body 0) ()) in
  (match Log.append ~sign:sign_entry first_bad [] with
  | Error Log.Prev_mismatch -> ()
  | _ -> failf "first append accepted a nonzero prev");
  let first_ok = ok (Log.make ~s:1000 ~etype:Log.Cert_add ~body:(body 0) ()) in
  match Log.append ~sign:sign_entry first_ok [] with
  | Ok (l', _, _) -> Alcotest.(check int) "first append" 1 (Log.length l')
  | Error e -> failf "first append failed: %s" (Log.error_to_string e)

let test_views () =
  let l = flat () in
  let head = Option.get (Log.head l) in
  Alcotest.(check bool) "head is the last entry" true (head = (List.nth l 5).entry);
  Alcotest.(check string) "head_hash" (hex (Log.hash head)) (hex (Log.head_hash l));
  Alcotest.(check bool) "find by hash" true
    (Option.get (Log.find (Log.hash head) l) = head);
  Alcotest.(check bool) "find an absent hash" true
    (Log.find (h32 42) l = None);
  Alcotest.(check bool) "empty log has no head" true (Log.head [] = None);
  Alcotest.(check string) "empty head hash is zero" (hex Log.zero_hash)
    (hex (Log.head_hash []));
  Alcotest.(check int) "empty length" 0 (Log.length [])

(* ------------------------------------------------------------------ *)
(* The §16.2 signer table                                             *)
(* ------------------------------------------------------------------ *)

let test_signer_table () =
  let table =
    [
      (Log.Cert_add, [ Log.Signer_parent; Log.Signer_ceremony ]);
      (Log.Cert_revoke, [ Log.Signer_ancestor ]);
      (Log.Cert_retire, [ Log.Signer_self ]);
      (Log.Grant_add, [ Log.Signer_grant_issuer ]);
      (Log.Grant_revoke, [ Log.Signer_grant_issuer; Log.Signer_ancestor ]);
      (Log.Vault_add, [ Log.Signer_vault_admin ]);
      (Log.Ingest_cp, [ Log.Signer_ingest ]);
      (Log.Countersign, [ Log.Signer_device ]);
      (Log.Dkim_state, [ Log.Signer_dns_device; Log.Signer_ceremony ]);
    ]
  in
  List.iter
    (fun (t, kinds) ->
      Alcotest.(check (list string))
        ("allowed signers for " ^ Log.etype_to_text t)
        (List.map Log.signer_kind_to_text kinds)
        (List.map Log.signer_kind_to_text (Log.allowed_signers t)))
    table;
  List.iter
    (fun (i, t) ->
      Alcotest.(check int) "etype_index" i (Log.etype_index t);
      Alcotest.(check bool) "etype text round trip" true
        (Log.etype_of_text (Log.etype_to_text t) = Some t))
    (List.mapi (fun i t -> (i, t)) (List.map fst table));
  Alcotest.(check bool) "unknown type text" true (Log.etype_of_text "nope" = None)

(* ------------------------------------------------------------------ *)
(* Anti-rollback                                                      *)
(* ------------------------------------------------------------------ *)

let test_rollback () =
  let l = flat () in
  let base = Log.max_seen_of ~gen:2 ~seq:5 l in
  let check expected label observed =
    match Log.check_not_rollback ~seen:base ~observed with
    | Error e when e = expected -> ()
    | Error e ->
        failf "%s: expected %s, got %s" label (Log.error_to_string expected)
          (Log.error_to_string e)
    | Ok () -> failf "%s: accepted" label
  in
  Alcotest.(check bool) "identical observation is fine" true
    (Log.check_not_rollback ~seen:base ~observed:base = Ok ());
  check Log.Rollback_gen "older generation" { base with gen = 1 };
  check Log.Rollback_seq "older sequence" { base with seq = 4 };
  check Log.Rollback_length "shorter log" { base with length = base.Log.length - 1 };
  check Log.Forked_head "same length, different head" { base with head = h32 1 };
  check Log.Inconsistent_head "longer log with the same head"
    { base with length = base.Log.length + 1 };
  Alcotest.(check bool) "a strictly longer log with a new head is forward" true
    (Log.check_not_rollback ~seen:base
       ~observed:{ base with length = base.Log.length + 2; head = h32 2 }
     = Ok ())

let () =
  let open Alcotest in
  run "log"
    [
      ( "encoding",
        [
          test_case "round trip" `Quick test_roundtrip;
          test_case "golden" `Quick test_golden;
        ] );
      ( "chain",
        [
          test_case "valid chain" `Quick test_chain_ok;
          test_case "rejections" `Quick test_rejections;
          test_case "append" `Quick test_append;
          test_case "views" `Quick test_views;
          test_case "signer table" `Quick test_signer_table;
        ] );
      ("rollback", [ test_case "detection" `Quick test_rollback ]);
    ]

