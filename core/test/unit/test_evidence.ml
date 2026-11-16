(* §9.2 evidence records: frozen CBOR, the 64 KiB cap, the status enum, the
   DNS bounds, raw_matches and the §9.3 leaf.

   The golden values in [test_golden] were frozen from one run with
   `P10_PRINT=1 dune runtest`; they pin the wire layout and the leaf bytes. *)

open Nmproto

let failf fmt = Printf.ksprintf (fun m -> Alcotest.fail m) fmt
let hex = Nmcore.Bytes_util.hex_encode
let sha = Nmcore.Sha256.digest

let ok = function
  | Ok v -> v
  | Error e -> failwith ("unexpected error: " ^ Evidence.error_to_string e)

let h32 i = String.init 32 (fun j -> Char.chr ((i * 29 + j) land 0xFF))
let h16 i = String.init 16 (fun j -> Char.chr ((i * 31 + j) land 0xFF))
let cbor_bytes = Nmcbor.encode (Nmcbor.Array [ Nmcbor.Text "chain"; Nmcbor.Int 1 ])

let raw = "Subject: hello\r\n\r\nbody\r\n"
let obj_id = h16 3

let env : Evidence.env =
  {
    mail_from = "alice@example.com";
    rcpt_to = [ "bob@example.org" ];
    client_ip = "192.0.2.7";
    helo = "mx.example.com";
  }

let spf : Evidence.spf = { result = "pass"; asserted = true }

let arc = [ "i=1; a=rsa-sha256; d=example.com; s=sel1" ]

let dns_entry ?(status = Evidence.Collected) ?(resolvers = [ "doh-a"; "doh-b" ])
    ?(ttl = 300) ?(rrtype = "TXT") ?(qname = "sel1._domainkey.example.com")
    ?(rrset = [ "v=DKIM1; k=ed25519; p=AAAA" ]) ?(dnssec = Some cbor_bytes) () :
    Evidence.dns_entry =
  { qname; rrtype; rrset; ttl; resolvers; dnssec; status }

let anchor = Some { Evidence.slot = 15_608_000; root = h32 7 }

let base () : Evidence.t =
  ok
    (Evidence.create ~obj_id ~raw ~env ~s_recv:15_608_123 ~anchor
       ~dns:[ dns_entry () ]
       ~spf ~arc ())

(* A 20 x 4 KiB ARC list: within the per-header and count bounds, but past the
   64 KiB cap of §9.2. *)
let oversize () : Evidence.t =
  { (base ()) with arc = List.init 20 (fun i -> String.make 4000 (Char.chr (65 + i))) }

(* ------------------------------------------------------------------ *)
(* CBOR surgery helpers (for the strict-decoder tests)                 *)
(* ------------------------------------------------------------------ *)

let map_update (k : string) (f : Nmcbor.t -> Nmcbor.t) (v : Nmcbor.t) : Nmcbor.t =
  match v with
  | Nmcbor.Map kvs ->
      Nmcbor.Map
        (List.map
           (fun (key, value) ->
             if key = Nmcbor.Text k then (key, f value) else (key, value))
           kvs)
  | _ -> v

let map_remove (k : string) (v : Nmcbor.t) : Nmcbor.t =
  match v with
  | Nmcbor.Map kvs ->
      Nmcbor.Map (List.filter (fun (key, _) -> key <> Nmcbor.Text k) kvs)
  | _ -> v

let map_add (k : string) (x : Nmcbor.t) (v : Nmcbor.t) : Nmcbor.t =
  match v with
  | Nmcbor.Map kvs -> Nmcbor.Map ((Nmcbor.Text k, x) :: kvs)
  | _ -> v

let dns0 f =
  map_update "dns" (function
    | Nmcbor.Array (d :: tl) -> Nmcbor.Array (f d :: tl)
    | x -> x)

let reencode v = Nmcbor.encode v
let decode_v v = Evidence.of_cbor v

(* ------------------------------------------------------------------ *)
(* Encoding                                                            *)
(* ------------------------------------------------------------------ *)

let test_roundtrip () =
  let ev = base () in
  let encoded = Evidence.encode ev in
  let decoded = ok (Evidence.decode encoded) in
  Alcotest.(check string) "encode(decode) is byte-identical" encoded
    (Evidence.encode decoded);
  Alcotest.(check bool) "decoded record equals the original" true (decoded = ev);
  Alcotest.(check string) "raw_hash is SHA-256(raw)" (hex (sha raw))
    (hex (Evidence.digest ev));
  Alcotest.(check bool) "raw_matches accepts the same bytes" true
    (Evidence.raw_matches ev raw);
  Alcotest.(check bool) "raw_matches rejects a changed message" false
    (Evidence.raw_matches ev (raw ^ "x"));
  Alcotest.(check int) "leaf is 32 bytes" 32
    (String.length (Evidence.leaf ev ~ctx:"mail/ev" ~digest:(h32 9) ~s_created:15_608_100))

let test_golden () =
  let ev = base () in
  let cbor = Evidence.encode ev in
  let leaf_hex =
    hex (Evidence.leaf ev ~ctx:"mail/ev" ~digest:(h32 9) ~s_created:15_608_100)
  in
  if Sys.getenv_opt "P10_PRINT" = Some "1" then
    Alcotest.fail
      (Printf.sprintf
         "EVIDENCE_CBOR_SHA=%s EVIDENCE_CBOR_LEN=%d EVIDENCE_RAW_HASH=%s \
          EVIDENCE_LEAF=%s"
         (hex (sha cbor)) (String.length cbor) (hex (Evidence.digest ev)) leaf_hex)
  else begin
    Alcotest.(check int) "canonical CBOR length" 462 (String.length cbor);
    Alcotest.(check string) "canonical CBOR SHA-256"
      "c307131fb12038f373f2e1d38d5b0380b35cd793155ae323844a950664e362ab"
      (hex (sha cbor));
    Alcotest.(check string) "raw_hash"
      "49ccf1cff08fab376ae95bd83f5314aca6c4aded01defd83e4d3424a4db50e25"
      (hex (Evidence.digest ev));
    Alcotest.(check string) "leaf"
      "47513d9e2d84c25bfc237adcd2981f5ecca693916c012492d014ab34f5a0fbd3"
      leaf_hex
  end

let test_status_enum () =
  List.iter
    (fun status ->
      let d = dns_entry ~status ~dnssec:None () in
      let ev = { (base ()) with dns = [ d ] } in
      let decoded = ok (Evidence.decode (Evidence.encode ev)) in
      Alcotest.(check bool)
        ("status " ^ Evidence.status_to_text status ^ " round trips") true
        (decoded = ev))
    [ Evidence.Collected; Evidence.Insecure; Evidence.Split; Evidence.Fail ];
  let tree = dns0 (map_update "status" (fun _ -> Nmcbor.Text "maybe")) (Evidence.to_cbor (base ())) in
  (match decode_v tree with
  | Error (Evidence.Malformed _) -> ()
  | _ -> failf "unknown status string accepted");
  List.iter
    (fun s ->
      match Evidence.status_of_text s with
      | Some st -> Alcotest.(check string) "status text" s (Evidence.status_to_text st)
      | None -> failf "status %s not recognised" s)
    [ "collected"; "insecure"; "split"; "fail" ]

let test_size_limit () =
  (match Evidence.create ~obj_id ~raw ~env ~s_recv:1 ~anchor
           ~dns:[ dns_entry () ]
           ~spf ~arc:(List.init 20 (fun i -> String.make 4000 (Char.chr (65 + i)))) () with
  | Error Evidence.Too_large -> ()
  | Error e -> failf "oversize builder gave %s" (Evidence.error_to_string e)
  | Ok _ -> failf "oversize builder accepted a record over 64 KiB");
  let big = oversize () in
  Alcotest.(check bool) "the oversized encoding really is over 64 KiB" true
    (String.length (Evidence.encode big) > Evidence.max_encoded_bytes);
  (match Evidence.decode (Evidence.encode big) with
  | Error Evidence.Too_large -> ()
  | _ -> failf "decoder accepted an input over 64 KiB")

let test_dns_bounds () =
  let nine = List.init 9 (fun i -> dns_entry ~qname:(Printf.sprintf "s%d.x" i) ()) in
  (match Evidence.create ~obj_id ~raw ~env ~s_recv:1 ~anchor ~dns:nine ~spf ~arc () with
  | Error Evidence.Dns_count -> ()
  | _ -> failf "9 DNS entries accepted");
  let tree = Evidence.to_cbor { (base ()) with dns = nine } in
  (match decode_v tree with
  | Error Evidence.Dns_count -> ()
  | _ -> failf "9 DNS entries accepted by the decoder");
  (* Per-entry schema and bounds. *)
  let bad_entry expected d =
    match Evidence.create ~obj_id ~raw ~env ~s_recv:1 ~anchor ~dns:[ d ] ~spf ~arc () with
    | Error e when e = expected -> ()
    | Error e -> failf "expected %s, got %s" (Evidence.error_to_string expected)
                   (Evidence.error_to_string e)
    | Ok _ -> failf "bad DNS entry accepted"
  in
  bad_entry (Evidence.Dns_entry 0) (dns_entry ~rrtype:"A" ());
  bad_entry (Evidence.Dns_entry 0) (dns_entry ~ttl:(-1) ());
  bad_entry (Evidence.Dns_entry 0) (dns_entry ~qname:"" ());
  bad_entry (Evidence.Dns_entry 0) (dns_entry ~resolvers:[ "only-one" ] ());
  bad_entry (Evidence.Dns_entry 0)
    (dns_entry ~resolvers:[ "dup"; "dup" ] ());
  bad_entry (Evidence.Dns_entry 0) (dns_entry ~dnssec:(Some "not cbor") ());
  (* A failed query need not have two resolvers. *)
  ignore (Evidence.create ~obj_id ~raw ~env ~s_recv:1 ~anchor
            ~dns:[ dns_entry ~status:Evidence.Fail ~dnssec:None ~resolvers:[] () ]
            ~spf ~arc ())

let test_anchor () =
  (match Evidence.create ~obj_id ~raw ~env ~s_recv:1
           ~anchor:(Some { Evidence.slot = 1; root = String.make 31 'a' })
           ~dns:[ dns_entry () ] ~spf ~arc () with
  | Error Evidence.Anchor -> ()
  | _ -> failf "31-byte anchor root accepted");
  (match Evidence.create ~obj_id ~raw ~env ~s_recv:1
           ~anchor:(Some { Evidence.slot = -1; root = h32 1 })
           ~dns:[ dns_entry () ] ~spf ~arc () with
  | Error Evidence.Anchor -> ()
  | _ -> failf "negative anchor slot accepted");
  let tree =
    map_update "anchor"
      (map_update "root" (fun _ -> Nmcbor.Bytes (String.make 16 'a')))
      (Evidence.to_cbor (base ()))
  in
  (match decode_v tree with
  | Error Evidence.Anchor -> ()
  | _ -> failf "malformed anchor accepted by the decoder")

let test_decode_rejections () =
  let encoded = Evidence.encode (base ()) in
  (match Evidence.decode (encoded ^ "\x00") with
  | Error (Evidence.Malformed _) -> ()
  | _ -> failf "trailing bytes accepted");
  (match decode_v (map_add "extra" (Nmcbor.Int 1) (Evidence.to_cbor (base ()))) with
  | Error (Evidence.Malformed _) -> ()
  | _ -> failf "unknown key accepted");
  (match decode_v (map_remove "arc" (Evidence.to_cbor (base ()))) with
  | Error (Evidence.Malformed _) -> ()
  | _ -> failf "missing key accepted");
  (match decode_v (map_update "v" (fun _ -> Nmcbor.Int 2) (Evidence.to_cbor (base ()))) with
  | Error Evidence.Version -> ()
  | _ -> failf "version 2 accepted");
  (match decode_v (map_update "obj_id" (fun _ -> Nmcbor.Bytes (h16 1 ^ "x")) (Evidence.to_cbor (base ()))) with
  | Error Evidence.Obj_id_length -> ()
  | _ -> failf "17-byte obj_id accepted");
  (match decode_v (dns0 (map_update "ttl" (fun _ -> Nmcbor.Text "300")) (Evidence.to_cbor (base ()))) with
  | Error (Evidence.Malformed _) -> ()
  | _ -> failf "text ttl accepted");
  (match decode_v (dns0 (map_update "rrset" (fun _ -> Nmcbor.Array [ Nmcbor.Int 1 ])) (Evidence.to_cbor (base ()))) with
  | Error (Evidence.Malformed _) -> ()
  | _ -> failf "non-text rdata accepted");
  (match decode_v (map_update "spf" (map_update "asserted" (fun _ -> Nmcbor.Int 1)) (Evidence.to_cbor (base ()))) with
  | Error (Evidence.Malformed _) -> ()
  | _ -> failf "integer asserted accepted")

let test_leaf () =
  let ev = base () in
  let l1 = Evidence.leaf ev ~ctx:"mail/ev" ~digest:(h32 1) ~s_created:100 in
  let l2 = Evidence.leaf ev ~ctx:"mail/meta" ~digest:(h32 1) ~s_created:100 in
  let l3 = Evidence.leaf ev ~ctx:"mail/ev" ~digest:(h32 2) ~s_created:100 in
  let l4 = Evidence.leaf ev ~ctx:"mail/ev" ~digest:(h32 1) ~s_created:101 in
  Alcotest.(check int) "32 bytes" 32 (String.length l1);
  Alcotest.(check bool) "ctx changes the leaf" true (l1 <> l2);
  Alcotest.(check bool) "digest changes the leaf" true (l1 <> l3);
  Alcotest.(check bool) "s_created changes the leaf" true (l1 <> l4);
  let ev2 = { ev with obj_id = h16 4 } in
  Alcotest.(check bool) "obj_id changes the leaf" true
    (l1 <> Evidence.leaf ev2 ~ctx:"mail/ev" ~digest:(h32 1) ~s_created:100)

let () =
  let open Alcotest in
  run "evidence"
    [
      ( "encoding",
        [
          test_case "round trip" `Quick test_roundtrip;
          test_case "golden" `Quick test_golden;
          test_case "status enum" `Quick test_status_enum;
          test_case "size limit" `Quick test_size_limit;
          test_case "dns bounds" `Quick test_dns_bounds;
          test_case "anchor" `Quick test_anchor;
          test_case "decoder rejections" `Quick test_decode_rejections;
          test_case "leaf" `Quick test_leaf;
        ] );
    ]