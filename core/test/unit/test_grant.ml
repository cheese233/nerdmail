(* §13.1 grants: frozen CBOR, hashing/signing inputs, validation and the
   permission containment matrix.

   Coverage: a full-field object round trip and golden CBOR, the validity
   boundary, Root vs device deadlines, all validate rejections (alignment,
   issuer, lengths, push/body, auto-send policy, zero rates), the grant-vs-issuer
   permission matrix including each opaque field, the send enum mapping, and
   the strict decoder. *)

open Nmproto

let failf fmt = Printf.ksprintf (fun m -> Alcotest.fail m) fmt

let hex = Nmcore.Bytes_util.hex_encode

let seed i = String.init 32 (fun j -> Char.chr ((i * 41 + j * 13 + 7) land 0xFF))
let pub i = Nmcore.Ed25519.public_of_seed (seed i)
let kem i = String.init 1186 (fun j -> Char.chr ((i * 97 + j * 11 + 3) land 0xFF))
let h32 i = String.init 32 (fun j -> Char.chr ((i * 29 + j) land 0xFF))
let h16 i = String.init 16 (fun j -> Char.chr ((i * 29 + j) land 0xFF))

let root_issuer : Grant.issuer =
  { hash = h32 9; is_root = true; not_after = 0; perms = Cert.root_perms }

let device_issuer ?(perms = Perm.complete) ?(not_after = 15_708_160) hash :
    Grant.issuer =
  { hash; is_root = false; not_after; perms }

let read ?mailboxes ?from_filter ?since_s ?max_msgs ?(meta = true) ?(body = true)
    ?(history = true) () : Grant.read =
  { meta; body; mailboxes; from_filter; since_s; max_msgs; history }

let perms ?(read = read ()) ?(search = false) ?(draft = false)
    ?(send = Grant.Send_none)
    ?(rate = { Grant.refresh_per_hour = 12; objects_per_hour = 1000 }) () :
    Grant.perms =
  { read; search; draft; send; rate }

let mk ?(issuer = h16 1) ?(agent = { Grant.sig_pub = pub 1; kem_pub = kem 2 })
    ?(not_after = 15_615_680) ?(perms = perms ())
    ?(delivery = Grant.Pull)
    ?(refresh = { Grant.approve = Grant.Approve_auto; max_idle = 3600 }) () :
    Grant.t =
  { Grant.v = 3; issuer; agent; not_after; perms; delivery; refresh }

(* Every optional field present; the golden CBOR pins the layout. *)
let full =
  mk ~issuer:(h16 1) ~agent:{ Grant.sig_pub = pub 1; kem_pub = kem 2 }
    ~not_after:15_615_680
    ~perms:
      (perms
         ~read:
           (read ~mailboxes:[ "inbox"; "lists/ocaml" ]
              ~from_filter:[ "domain:example.com"; "from:alice@example.com" ]
              ~since_s:15_608_448 ~max_msgs:500 ())
         ~search:true ~draft:false ~send:Grant.Send_approve
         ~rate:{ Grant.refresh_per_hour = 12; objects_per_hour = 1000 } ())
    ~delivery:Grant.Push
    ~refresh:{ Grant.approve = Grant.Approve_each; max_idle = 3600 } ()

let golden_cbor_sha = "f32f8281f027f28bf7e91de547dc4d5420619c29c55baecd69d632f07fd57797"
let golden_cbor_len = 1552
let golden_cbor_hash = "1251a6e62e2dc21503ce6661eb11be5dd29045c5e405fbd909b4342fe89c0262"
let golden_sig_input_sha = "cd1ea2138cfbddc81869d208fce4601dc5c8129d7b7a7976fb45a414996e0a64"

let test_roundtrip () =
  let encoded = Grant.encode full in
  let decoded =
    match Grant.decode encoded with
    | Ok g -> g
    | Error e -> failf "decode failed: %s" (Grant.error_to_string e)
  in
  Alcotest.(check string) "encode(decode(x)) is byte-identical" encoded
    (Grant.encode decoded);
  Alcotest.(check bool) "round trip is structurally equal" true (decoded = full);
  Alcotest.(check int) "grant hash length" 32 (String.length (Grant.hash full));
  Alcotest.(check bool) "sig_input is longer than the hash" true (String.length (Grant.sig_input full) > 64);
  (* The signature input is not the hash (§3.2). *)
  Alcotest.(check bool) "sig_input <> hash" true
    (Grant.sig_input full <> Grant.hash full)

let test_golden () =
  if Sys.getenv_opt "P9_PRINT" = Some "1" then begin
    Printf.printf "GRANT_CBOR_SHA=%s\n%!" (hex (Nmcore.Sha256.digest (Grant.encode full)));
    Printf.printf "GRANT_CBOR_LEN=%d\n%!" (String.length (Grant.encode full));
    Printf.printf "GRANT_HASH=%s\n%!" (hex (Grant.hash full));
    Printf.printf "GRANT_SIG_SHA=%s\n%!" (hex (Nmcore.Sha256.digest (Grant.sig_input full)));
    Alcotest.(check string) "printed" "" ""
  end
  else begin
    Alcotest.(check string) "frozen grant CBOR SHA-256" golden_cbor_sha
      (hex (Nmcore.Sha256.digest (Grant.encode full)));
    Alcotest.(check int) "frozen grant CBOR length" golden_cbor_len
      (String.length (Grant.encode full));
    Alcotest.(check int) "grant hash is 32 bytes" 32
      (String.length (Grant.hash full));
    Alcotest.(check string) "frozen grant hash" golden_cbor_hash
      (hex (Grant.hash full));
    Alcotest.(check string) "frozen grant sig input SHA-256"
      golden_sig_input_sha
      (hex (Nmcore.Sha256.digest (Grant.sig_input full)))
  end

let test_valid () =
  let g = mk ~not_after:15_615_680 () in
  Alcotest.(check bool) "one slot before the end" true (Grant.valid g 15_615_679);
  Alcotest.(check bool) "at the end" false (Grant.valid g 15_615_680);
  Alcotest.(check bool) "after the end" false (Grant.valid g 15_700_000)

let test_validate_ok () =
  let ok =
    match
      Grant.validate ~issuer:(device_issuer (h16 1)) ~now_s:15_608_491 (mk ())
    with
    | Ok () -> true
    | Error e -> failf "valid grant rejected: %s" (Grant.error_to_string e)
  in
  Alcotest.(check bool) "device grant validates" true ok;
  let root_grant =
    mk ~issuer:(h32 9) ~not_after:99_999_999_488 ~agent:{ Grant.sig_pub = pub 1; kem_pub = kem 2 } ()
  in
  Alcotest.(check bool) "Root grant exempt from the issuer deadline" true
    (match
       Grant.validate ~issuer:root_issuer ~now_s:15_608_491 root_grant
     with
    | Ok () -> true
    | Error e -> failf "Root grant rejected: %s" (Grant.error_to_string e))

let expect_error name want res =
  match res with
  | Ok () -> failf "%s: expected %s, got Ok" name (Grant.error_to_string want)
  | Error got ->
      if got <> want then
        failf "%s: expected %s, got %s" name (Grant.error_to_string want)
          (Grant.error_to_string got)

let test_validate_rejections () =
  let iss = device_issuer (h16 1) in
  let check name want g =
    expect_error name want (Grant.validate ~issuer:iss ~now_s:15_608_491 g)
  in
  check "version" Grant.Version { (mk ()) with Grant.v = 4 };
  check "issuer length" Grant.Issuer_length (mk ~issuer:"short" ());
  check "issuer mismatch" Grant.Issuer_mismatch (mk ~issuer:(h16 2) ());
  check "alignment" Grant.Not_after_alignment (mk ~not_after:15_615_681 ());
  check "outlives device" Grant.Not_after_outlives_issuer
    (mk ~not_after:15_708_224 ());
  check "agent sig length" Grant.Holder_length
    (mk ~agent:{ Grant.sig_pub = String.make 31 '\000'; kem_pub = kem 2 } ());
  check "agent kem length" Grant.Holder_length
    (mk ~agent:{ Grant.sig_pub = pub 1; kem_pub = String.make 1185 '\000' } ());
  check "zero refresh rate" Grant.Rate_zero
    (mk ~perms:(perms ~rate:{ Grant.refresh_per_hour = 0; objects_per_hour = 10 } ()) ());
  check "zero object rate" Grant.Rate_zero
    (mk ~perms:(perms ~rate:{ Grant.refresh_per_hour = 10; objects_per_hour = 0 } ()) ());
  check "push without meta" Grant.Push_requires_meta
    (mk ~delivery:Grant.Push ~perms:(perms ~read:(read ~meta:false ()) ()) ());
  check "push without body" Grant.Push_requires_body
    (mk ~delivery:Grant.Push ~perms:(perms ~read:(read ~body:false ()) ()) ());
  check "auto without policy" Grant.Auto_send_requires_policy
    (mk ~perms:(perms ~send:Grant.Send_auto ()) ());
  (* With the documented hook the same grant validates. *)
  Alcotest.(check bool) "auto with policy" true
    (match
       Grant.validate
         ~policy:{ Grant.auto_send_permitted = true }
         ~issuer:iss ~now_s:15_608_491
         (mk ~perms:(perms ~send:Grant.Send_auto ()) ())
     with
    | Ok () -> true
    | Error e -> failf "auto grant with policy rejected: %s" (Grant.error_to_string e));
  (* Issuer hash equality is checked even against Root. *)
  expect_error "Root mismatch" Grant.Issuer_mismatch
    (Grant.validate ~issuer:root_issuer ~now_s:15_608_491 (mk ~issuer:(h16 3) ()))

let test_perms_matrix () =
  let dev ?(inbound = true) ?(body = true) search send =
    device_issuer
      ~perms:
        {
          (Perm.complete) with
          Perm.read_inbound = inbound;
          read_body = body;
          search;
          send;
          draft = false;
          vault = false;
        }
      (h16 1)
  in
  let grant ?(search = false) ?(draft = false) ?(send = Grant.Send_none)
      ?(read = read ()) () =
    mk ~perms:(perms ~read ~search ~draft ~send ()) ()
  in
  let subset g iss = Grant.perms_subset_of_cert g iss in
  Alcotest.(check bool) "readonly grant within a complete device" true
    (subset (grant ()) (device_issuer ~perms:Perm.complete (h16 1)));
  Alcotest.(check bool) "search escalation" false
    (subset (grant ~search:true ()) (dev false false));
  Alcotest.(check bool) "draft escalation" false
    (subset (grant ~draft:true ()) (dev true false));
  Alcotest.(check bool) "meta escalation" false
    (subset (grant ~read:(read ~meta:true ()) ()) (dev ~inbound:false true false));
  Alcotest.(check bool) "body escalation" false
    (subset (grant ~read:(read ~body:true ()) ()) (dev ~body:false true false));
  (* The send enum maps to the cert boolean. *)
  Alcotest.(check bool) "send=none needs no send permission" true
    (subset (grant ~send:Grant.Send_none ()) (dev true false));
  Alcotest.(check bool) "send=approve needs the issuer send permission" false
    (subset (grant ~send:Grant.Send_approve ()) (dev true false));
  Alcotest.(check bool) "send=auto needs the issuer send permission" false
    (subset (grant ~send:Grant.Send_auto ()) (dev true false));
  Alcotest.(check bool) "send=approve with a send device" true
    (subset (grant ~send:Grant.Send_approve ()) (dev true true));
  Alcotest.(check bool) "send=auto with a send device" true
    (subset (grant ~send:Grant.Send_auto ()) (dev true true));
  (* Opaque fields. *)
  Alcotest.(check bool) "mailboxes within the issuer's set" true
    (subset
       (grant ~read:(read ~mailboxes:[ "inbox" ] ()) ())
       (device_issuer
          ~perms:
            { (Perm.complete) with
              Perm.read_body = true;
              mailboxes = Some [ "inbox"; "sent" ]
            }
          (h16 1)));
  Alcotest.(check bool) "mailboxes exceeding the issuer's set" false
    (subset
       (grant ~read:(read ~mailboxes:[ "inbox"; "archive" ] ()) ())
       (device_issuer
          ~perms:
            { (Perm.complete) with mailboxes = Some [ "inbox"; "sent" ] }
          (h16 1)));
  Alcotest.(check bool) "from_filter extra clauses are narrower" true
    (subset
       (grant ~read:(read ~from_filter:[ "domain:example.com"; "from:a@example.com" ] ()) ())
       (device_issuer
          ~perms:
            { (Perm.complete) with
              from_filter = Some [ "domain:example.com" ]
            }
          (h16 1)));
  Alcotest.(check bool) "from_filter dropping a parent clause is wider" false
    (subset
       (grant ~read:(read ~from_filter:[ "from:a@example.com" ] ()) ())
       (device_issuer
          ~perms:
            { (Perm.complete) with
              from_filter = Some [ "domain:example.com" ]
            }
          (h16 1)));
  Alcotest.(check bool) "max_msgs shrink" true
    (subset
       (grant ~read:(read ~max_msgs:100 ()) ())
       (device_issuer
          ~perms:{ (Perm.complete) with max_msgs = Some 200 }
          (h16 1)));
  Alcotest.(check bool) "max_msgs widen" false
    (subset
       (grant ~read:(read ~max_msgs:300 ()) ())
       (device_issuer
          ~perms:{ (Perm.complete) with max_msgs = Some 200 }
          (h16 1)));
  (* `history` is a material-distribution switch, not a cert permission. *)
  Alcotest.(check bool) "history true within a full-history issuer" true
    (subset (grant ~read:(read ~history:true ()) ()) (device_issuer ~perms:Perm.complete (h16 1)));
  Alcotest.(check bool) "history false is not an escalation" true
    (subset (grant ~read:(read ~history:false ()) ()) (device_issuer ~perms:Perm.complete (h16 1)));
  (* The escalation path through validate reports Perms_escalation. *)
  expect_error "validate rejects search escalation" Grant.Perms_escalation
    (Grant.validate ~issuer:(dev false false) ~now_s:15_608_491
       (grant ~search:true ()))

let test_decode_rejections () =
  let good = Grant.encode full in
  Alcotest.(check bool) "good decodes" true
    (match Grant.decode good with Ok _ -> true | Error _ -> false);
  (match Grant.decode (String.sub good 0 (String.length good - 1)) with
  | Error _ -> ()
  | Ok _ -> failf "truncated grant accepted");
  (* Version. *)
  let v4 = Grant.encode { full with Grant.v = 4 } in
  (match Grant.decode v4 with
  | Error Grant.Version -> ()
  | Error e -> failf "v=4 gave %s" (Grant.error_to_string e)
  | Ok _ -> failf "v=4 accepted");
  (* An unknown top-level key. *)
  let with_unknown =
    Nmcbor.encode
      (match Grant.to_cbor full with
      | Nmcbor.Map kvs -> Nmcbor.Map ((Nmcbor.Text "extra", Nmcbor.Int 1) :: kvs)
      | _ -> Nmcbor.Null)
  in
  (match Grant.decode with_unknown with
  | Error (Grant.Malformed _) -> ()
  | Error e -> failf "unknown key gave %s" (Grant.error_to_string e)
  | Ok _ -> failf "unknown key accepted");
  (* Non-map. *)
  (match Grant.decode (Nmcbor.encode (Nmcbor.Int 1)) with
  | Error (Grant.Malformed _) -> ()
  | _ -> failf "non-map accepted");
  (* Unknown enum value. *)
  let bad_send =
    match Grant.to_cbor full with
    | Nmcbor.Map kvs -> (
        match List.assoc_opt (Nmcbor.Text "perms") kvs with
        | Some (Nmcbor.Map pkvs) ->
            let pkvs =
              List.map
                (fun (k, v) ->
                  if k = Nmcbor.Text "send" then (k, Nmcbor.Text "sometimes")
                  else (k, v))
                pkvs
            in
            Nmcbor.encode
              (Nmcbor.Map (List.map (fun (k, v) -> if k = Nmcbor.Text "perms" then (k, Nmcbor.Map pkvs) else (k, v)) kvs))
        | _ -> "")
    | _ -> ""
  in
  (match Grant.decode bad_send with
  | Error (Grant.Malformed _) -> ()
  | _ -> failf "unknown send enum accepted")

let () =
  let open Alcotest in
  run "grant"
    [
      ( "encoding",
        [
          test_case "round trip" `Quick test_roundtrip;
          test_case "golden CBOR" `Quick test_golden;
          test_case "decoder rejections" `Quick test_decode_rejections;
        ] );
      ( "rules",
        [
          test_case "validity boundary" `Quick test_valid;
          test_case "valid grants" `Quick test_validate_ok;
          test_case "validate rejections" `Quick test_validate_rejections;
          test_case "permission matrix" `Quick test_perms_matrix;
        ] );
    ]
