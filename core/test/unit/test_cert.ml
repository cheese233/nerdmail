(* §6.1/§6.3/§6.4 sub-certificates and §6.1 permissions.

   The suite pins the frozen CBOR (golden vectors), the permission subset
   lattice including every opaque field, the §5.2 presets, and the rule layer
   against the extracted Coq `NmCert.check`: R1/R2/R8/grant are the OCaml
   inputs, R3-R7/R9-R11 are decided by Coq.  Every negative case has a distinct
   expected error, and the final test validates a full Root -> device ->
   {agent, ingest} material chain (siblings; an agent cannot issue ingest
   certificates) signed by real Ed25519 keys. *)

open Nmproto

let failf fmt = Printf.ksprintf (fun m -> Alcotest.fail m) fmt

let hex = Nmcore.Bytes_util.hex_encode

(* Deterministic key material: seed i -> Ed25519 key, kemi -> 1186-byte mKEM
   key (only the length matters for certificates). *)
let seed i = String.init 32 (fun j -> Char.chr ((i * 41 + j * 13 + 7) land 0xFF))
let pub i = Nmcore.Ed25519.public_of_seed (seed i)
let kem i = String.init 1186 (fun j -> Char.chr ((i * 97 + j * 11 + 3) land 0xFF))
let h32 i = String.init 32 (fun j -> Char.chr ((i * 29 + j) land 0xFF))
let h16 i = String.init 16 (fun j -> Char.chr ((i * 29 + j) land 0xFF))
let bytes n v = String.make n (Char.chr v)

let ik_seed = seed 0
let ik_pub = pub 0
let dev_seed = seed 2
let dev_pub = pub 2
let dev_holder = { Cert.sig_pub = dev_pub; kem_pub = kem 3 }
let agent_seed = seed 4
let agent_holder = { Cert.sig_pub = pub 4; kem_pub = kem 5 }
let ingest_seed = seed 6
let ingest_holder = { Cert.sig_pub = pub 6; kem_pub = kem 7 }

let verify = Nmcore.Ed25519.verify_bool
let sign_by s c = Nmcore.Ed25519.sign ~seed:s ~msg:(Cert.sig_input c)
let anchor slot : Cert.anchor = { slot; root = h32 (slot land 0xFF) }
let anchor_fresh ~slot:_ ~root:_ = true

(* The only permission set an agent certificate may hold (R10): read, body,
   draft; no vault/search/send/ingest/dns/admin/state_write and delegate 0. *)
let agent_perms : Perm.t =
  {
    (Perm.readonly) with
    Perm.vault = false;
    search = false;
    draft = true;
  }

(* §6.3 R11: exactly {ingest}, delegate 0, no bounds. *)
let ingest_perms : Perm.t =
  {
    Perm.read_inbound = false;
    read_body = false;
    vault = false;
    search = false;
    send = false;
    state_write = false;
    draft = false;
    ingest = true;
    dns = false;
    admin = false;
    delegate = 0;
    mailboxes = None;
    from_filter = None;
    since_s = None;
    max_msgs = None;
    hist_from_e = None;
  }

let get = function
  | Ok v -> v
  | Error e -> failf "construction failed: %s" (Cert.error_to_string e)

let device ?(perms = Perm.complete) ?(w_first = 7621) ?(w_last = 7669)
    ?(slot = 15_608_000) ?(holder = dev_holder) () =
  let c =
    get
      (Cert.make_device ~ik_pub ~holder ~w_first ~w_last ~anchor:(anchor slot)
         ~perms)
  in
  get (Cert.with_pk_root c (h32 77))

let agent ?(perms = agent_perms) ?(w_first = 243_882) ?(slot = 15_608_491)
    ?(holder = agent_holder) ~grant parent () =
  let c =
    get
      (Cert.make_agent ~parent:(Cert.cert_id parent) ~grant:(Grant.hash grant)
         ~holder ~w_first ~w_last:(w_first + 1) ~anchor:(anchor slot) ~perms)
  in
  get (Cert.with_pk_root c (h32 88))

let ingest ?(w_first = 7621) ?(w_last = 7621) ?(slot = 15_608_000)
    ?(perms = ingest_perms) ?(holder = ingest_holder) parent () =
  let c =
    get
      (Cert.make_ingest ~parent:(Cert.cert_id parent) ~holder ~w_first ~w_last
         ~anchor:(anchor slot) ~perms)
  in
  c

(* §13.1 grant whose issuer is the given device; [read] supplies the read
   bounds, the booleans come from the §5.2 preset shape. *)
let grant_holder (h : Cert.holder) : Grant.holder =
  { Grant.sig_pub = h.Cert.sig_pub; kem_pub = h.Cert.kem_pub }

let grant ?(read = Perm.readonly) ?(not_after = 15_615_680)
    ?(agent = agent_holder) issuer =
  {
    Grant.v = 3;
    issuer = Cert.cert_id issuer;
    agent = grant_holder agent;
    not_after;
    perms =
      {
        read =
          {
            meta = read.Perm.read_inbound;
            body = read.Perm.read_body;
            mailboxes = read.Perm.mailboxes;
            from_filter = read.Perm.from_filter;
            since_s = read.Perm.since_s;
            max_msgs = read.Perm.max_msgs;
            history = true;
          };
        search = false;
        draft = true;
        send = Grant.Send_none;
        rate = { Grant.refresh_per_hour = 12; objects_per_hour = 1000 };
      };
    delivery = Grant.Pull;
    refresh = { Grant.approve = Grant.Approve_auto; max_idle = 3600 };
  }

let check_device ?(now_s = 15_608_491) ?sig_ ?(grant = None) c =
  let signature = match sig_ with Some s -> s | None -> sign_by ik_seed c in
  Cert.check ~now_s ~parent:None ~parent_is_root:true ~root_pub:ik_pub
    ~signature ~verify ~grant ~anchor_fresh c

let check_agent ?(now_s = 15_608_491) ?sig_ parent grant_ c =
  let signature = match sig_ with Some s -> s | None -> sign_by dev_seed c in
  Cert.check ~now_s ~parent:(Some parent) ~parent_is_root:false ~root_pub:ik_pub
    ~signature ~verify ~grant:grant_ ~anchor_fresh c

let check_ingest ?(now_s = 15_608_491) ?sig_ parent c =
  let signature = match sig_ with Some s -> s | None -> sign_by dev_seed c in
  Cert.check ~now_s ~parent:(Some parent) ~parent_is_root:false ~root_pub:ik_pub
    ~signature ~verify ~grant:None ~anchor_fresh c

let expect_error name want res =
  match res with
  | Ok () -> failf "%s: expected %s, got Ok" name (Cert.error_to_string want)
  | Error got ->
      if got <> want then
        failf "%s: expected %s, got %s" name (Cert.error_to_string want)
          (Cert.error_to_string got)

(* ------------------------------------------------------------------ *)
(* §6.1 Perms / §5.2 presets / R6                                      *)
(* ------------------------------------------------------------------ *)

let test_presets () =
  let c = Perm.complete in
  Alcotest.(check int) "complete delegate" 1 c.Perm.delegate;
  List.iter
    (fun (name, value) -> Alcotest.(check bool) name true value)
    [
      ("complete read.inbound", c.Perm.read_inbound);
      ("complete read.body", c.Perm.read_body);
      ("complete vault", c.Perm.vault);
      ("complete search", c.Perm.search);
      ("complete send", c.Perm.send);
      ("complete state_write", c.Perm.state_write);
      ("complete draft", c.Perm.draft);
      ("complete ingest", c.Perm.ingest);
      ("complete dns", c.Perm.dns);
      ("complete admin", c.Perm.admin);
    ];
  let r = Perm.readonly in
  Alcotest.(check int) "readonly delegate" 0 r.Perm.delegate;
  Alcotest.(check bool) "readonly inbound" true r.Perm.read_inbound;
  Alcotest.(check bool) "readonly body" true r.Perm.read_body;
  Alcotest.(check bool) "readonly vault" true r.Perm.vault;
  Alcotest.(check bool) "readonly search" true r.Perm.search;
  Alcotest.(check bool) "readonly send" false r.Perm.send;
  Alcotest.(check bool) "readonly state_write" false r.Perm.state_write;
  Alcotest.(check bool) "readonly draft" false r.Perm.draft;
  Alcotest.(check bool) "readonly ingest" false r.Perm.ingest;
  Alcotest.(check bool) "readonly dns" false r.Perm.dns;
  Alcotest.(check bool) "readonly admin" false r.Perm.admin;
  let rr = Perm.readonly_recent ~vault_epoch:238 in
  Alcotest.(check (option int)) "readonly recent hist e-1" (Some 237)
    rr.Perm.hist_from_e;
  Alcotest.(check (option int)) "readonly recent epoch 0 clamps" (Some 0)
    (Perm.readonly_recent ~vault_epoch:0).Perm.hist_from_e;
  Alcotest.(check bool) "metadata inbound" true Perm.metadata_only.Perm.read_inbound;
  Alcotest.(check bool) "metadata body" false Perm.metadata_only.Perm.read_body;
  Alcotest.(check bool) "readonly within complete" true
    (Perm.subset Perm.readonly Perm.complete);
  Alcotest.(check bool) "complete within readonly" false
    (Perm.subset Perm.complete Perm.readonly);
  Alcotest.(check bool) "metadata within readonly" true
    (Perm.subset Perm.metadata_only Perm.readonly)

let test_bool_escalations () =
  let parent = Perm.readonly in
  List.iter
    (fun (name, child) ->
      Alcotest.(check bool) name false (Perm.subset child parent))
    [
      ("send escalated", { parent with Perm.send = true });
      ("state_write escalated", { parent with Perm.state_write = true });
      ("draft escalated", { parent with Perm.draft = true });
      ("ingest escalated", { parent with Perm.ingest = true });
      ("dns escalated", { parent with Perm.dns = true });
      ("admin escalated", { parent with Perm.admin = true });
      ("delegate escalated", { parent with Perm.delegate = 1 });
    ];
  (* A search escalation needs a parent without search. *)
  Alcotest.(check bool) "search escalated" false
    (Perm.subset { parent with Perm.search = true }
       { parent with Perm.search = false });
  (* The remaining read/vault booleans need a parent without them. *)
  let bare = { Perm.metadata_only with Perm.read_inbound = false } in
  List.iter
    (fun (name, child) -> Alcotest.(check bool) name false (Perm.subset child bare))
    [
      ("inbound escalated", { bare with Perm.read_inbound = true });
      ("body escalated", { bare with Perm.read_body = true });
      ("vault escalated", { bare with Perm.vault = true });
    ];
  Alcotest.(check bool) "delegate widening" false
    (Perm.subset { Perm.complete with delegate = 2 } Perm.complete);
  Alcotest.(check bool) "same permissions" true
    (Perm.subset Perm.readonly Perm.readonly)

let test_bounds () =
  let base = Perm.readonly in
  (* hist_from_e may only grow (a larger epoch is a narrower history). *)
  Alcotest.(check bool) "hist grows" true
    (Perm.subset { base with hist_from_e = Some 10 } { base with hist_from_e = Some 5 });
  Alcotest.(check bool) "hist equal" true
    (Perm.subset { base with hist_from_e = Some 5 } { base with hist_from_e = Some 5 });
  Alcotest.(check bool) "hist shrinks" false
    (Perm.subset { base with hist_from_e = Some 4 } { base with hist_from_e = Some 5 });
  Alcotest.(check bool) "hist none under some" false
    (Perm.subset { base with hist_from_e = None } { base with hist_from_e = Some 5 });
  Alcotest.(check bool) "hist some under none" true
    (Perm.subset { base with hist_from_e = Some 5 } { base with hist_from_e = None });
  (* since_s has the same direction. *)
  Alcotest.(check bool) "since grows" true
    (Perm.subset { base with since_s = Some 20 } { base with since_s = Some 10 });
  Alcotest.(check bool) "since shrinks" false
    (Perm.subset { base with since_s = Some 9 } { base with since_s = Some 10 });
  Alcotest.(check bool) "since none under some" false
    (Perm.subset { base with since_s = None } { base with since_s = Some 10 });
  (* from_filter = parent AND extra. *)
  Alcotest.(check bool) "filter extra clause" true
    (Perm.subset
       { base with from_filter = Some [ "domain:a"; "from:b@a" ] }
       { base with from_filter = Some [ "domain:a" ] });
  Alcotest.(check bool) "filter missing parent clause" false
    (Perm.subset { base with from_filter = Some [ "from:b@a" ] }
       { base with from_filter = Some [ "domain:a" ] });
  Alcotest.(check bool) "filter none child under some parent" false
    (Perm.subset { base with from_filter = None }
       { base with from_filter = Some [ "domain:a" ] });
  Alcotest.(check bool) "filter any under none parent" true
    (Perm.subset { base with from_filter = Some [ "x" ] }
       { base with from_filter = None });
  (* mailboxes can only shrink. *)
  Alcotest.(check bool) "mailboxes shrink" true
    (Perm.subset { base with mailboxes = Some [ "inbox" ] }
       { base with mailboxes = Some [ "inbox"; "sent" ] });
  Alcotest.(check bool) "mailboxes widen" false
    (Perm.subset { base with mailboxes = Some [ "inbox"; "archive" ] }
       { base with mailboxes = Some [ "inbox"; "sent" ] });
  Alcotest.(check bool) "mailboxes none child under finite parent" false
    (Perm.subset { base with mailboxes = None }
       { base with mailboxes = Some [ "inbox" ] });
  Alcotest.(check bool) "mailboxes finite child under none parent" true
    (Perm.subset { base with mailboxes = Some [ "inbox" ] }
       { base with mailboxes = None });
  (* max_msgs can only shrink. *)
  Alcotest.(check bool) "max_msgs shrink" true
    (Perm.subset { base with max_msgs = Some 10 } { base with max_msgs = Some 20 });
  Alcotest.(check bool) "max_msgs widen" false
    (Perm.subset { base with max_msgs = Some 21 } { base with max_msgs = Some 20 });
  Alcotest.(check bool) "max_msgs unbounded under finite" false
    (Perm.subset { base with max_msgs = None } { base with max_msgs = Some 20 });
  Alcotest.(check bool) "max_msgs finite under unbounded" true
    (Perm.subset { base with max_msgs = Some 20 } { base with max_msgs = None })

let test_perm_agent_ok () =
  let a = { Perm.readonly with Perm.vault = false; search = false } in
  Alcotest.(check bool) "read/draft agent permissions" true
    (Perm.agent_ok { a with Perm.draft = true });
  List.iter
    (fun (name, p) -> Alcotest.(check bool) name false (Perm.agent_ok p))
    [
      ("vault", { a with Perm.vault = true });
      ("search", { a with Perm.search = true });
      ("send", { a with Perm.send = true });
      ("ingest", { a with Perm.ingest = true });
      ("dns", { a with Perm.dns = true });
      ("admin", { a with Perm.admin = true });
      ("state_write", { a with Perm.state_write = true });
      ("delegate", { a with Perm.delegate = 1 });
    ]

let golden_perm_cbor =
  "aa63646e73f56472656164a264626f6479f567696e626f756e64f56473656e64f56561646d696ef5656472616674f5657661756c74f566696e67657374f566736561726368f56864656c6567617465016b73746174655f7772697465f5"

let test_perm_cbor () =
  let encoded = Perm.encode Perm.complete in
  (match Perm.decode encoded with
  | Ok p -> Alcotest.(check bool) "complete round trip" true (p = Perm.complete)
  | Error e -> failf "perms decode: %s" (Perm.error_to_string e));
  (* Optional fields present, including empty lists (distinct from absent). *)
  let full =
    {
      (Perm.complete) with
      Perm.mailboxes = Some [ "inbox"; "sent" ];
      from_filter = Some [ "domain:a"; "from:b@a" ];
      since_s = Some 15_608_491;
      max_msgs = Some 42;
      hist_from_e = Some 237;
    }
  in
  (match Perm.decode (Perm.encode full) with
  | Ok p -> Alcotest.(check bool) "full round trip" true (p = full)
  | Error e -> failf "full perms decode: %s" (Perm.error_to_string e));
  Alcotest.(check bool) "Some [] differs from None" true
    (Perm.encode { Perm.complete with Perm.mailboxes = Some [] }
    <> Perm.encode Perm.complete);
  (match Perm.decode (Perm.encode { Perm.complete with Perm.mailboxes = Some [] }) with
  | Ok p -> Alcotest.(check (option (list string))) "empty allow-list" (Some []) p.Perm.mailboxes
  | Error e -> failf "empty list decode: %s" (Perm.error_to_string e));
  (* Unknown field, missing field, out-of-range delegate, negative bound. *)
  let with_extra =
    Nmcbor.encode
      (match Perm.to_cbor Perm.complete with
      | Nmcbor.Map kvs -> Nmcbor.Map ((Nmcbor.Text "extra", Nmcbor.Int 1) :: kvs)
      | _ -> Nmcbor.Null)
  in
  (match Perm.decode with_extra with
  | Error (Perm.Malformed _) -> ()
  | _ -> failf "unknown perms key accepted");
  (match Perm.decode (Nmcbor.encode (Nmcbor.Map [ (Nmcbor.Text "read", Nmcbor.Map []) ])) with
  | Error _ -> ()
  | Ok _ -> failf "missing perms keys accepted");
  let delegate_256 =
    Nmcbor.encode
      (match Perm.to_cbor Perm.complete with
      | Nmcbor.Map kvs ->
          Nmcbor.Map
            (List.map
               (fun (k, v) ->
                 if k = Nmcbor.Text "delegate" then (k, Nmcbor.Int 256) else (k, v))
               kvs)
      | _ -> Nmcbor.Null)
  in
  (match Perm.decode delegate_256 with
  | Error (Perm.Out_of_range "delegate") -> ()
  | _ -> failf "delegate 256 accepted");
  let negative_since =
    Nmcbor.encode
      (match Perm.to_cbor Perm.complete with
      | Nmcbor.Map kvs -> (
          match List.assoc_opt (Nmcbor.Text "read") kvs with
          | Some (Nmcbor.Map rkvs) ->
              Nmcbor.Map
                (List.map
                   (fun (k, v) ->
                     if k = Nmcbor.Text "read" then
                       (k, Nmcbor.Map ((Nmcbor.Text "since_s", Nmcbor.Int (-1)) :: rkvs))
                     else (k, v))
                   kvs)
          | _ -> Nmcbor.Null)
      | _ -> Nmcbor.Null)
  in
  (match Perm.decode negative_since with
  | Error (Perm.Out_of_range "since_s") -> ()
  | _ -> failf "negative since_s accepted");
  Alcotest.(check string) "frozen perms CBOR" golden_perm_cbor (hex encoded)

(* ------------------------------------------------------------------ *)
(* §6.1 cert encoding                                                  *)
(* ------------------------------------------------------------------ *)

let golden_cert =
  device ()

let golden_cert_hash = "3a37e04ad7aec3af8370fcb52b32b49806b7e36e2720d6b451bd48209bef0f03"
let golden_cert_cbor_sha = "0897b12dceb95ffdecbcd69ace2ae12a7a78a6dec9fff64f8923d146b0c73add"
let golden_cert_cbor_len = 1526
let golden_sans_root = "bfcd507c943e5188f68d69dd029bc836263fe393229dbafb89ad09925b66a501"
let golden_sans_cbor_sha = "0191590efec66310102ca48f148e4e11299f25d7a7ac73c95bf5f13749053107"
let golden_sig_input = "ba01773b83790a33a808b2276cb6cea3bbbe5db9de58271370530fd2a70885ac"

let test_cert_golden () =
  if Sys.getenv_opt "P9_PRINT" = Some "1" then begin
    Printf.printf "CERT_CBOR_SHA=%s\n%!"
      (hex (Nmcore.Sha256.digest (Cert.encode golden_cert)));
    Printf.printf "CERT_CBOR_LEN=%d\n%!" (String.length (Cert.encode golden_cert));
    Printf.printf "CERT_HASH=%s\n%!" (hex (Cert.hash golden_cert));
    Printf.printf "CERT_SANS=%s\n%!" (hex (Cert.hash_sans_root golden_cert));
    Printf.printf "CERT_SANS_SHA=%s\n%!"
      (hex (Nmcore.Sha256.digest (Cert.encode_sans_root golden_cert)));
    Printf.printf "CERT_SIG_SHA=%s\n%!"
      (hex (Nmcore.Sha256.digest (Cert.sig_input golden_cert)));
    Alcotest.(check string) "printed" "" ""
  end
  else begin
    Alcotest.(check string) "frozen cert CBOR SHA-256" golden_cert_cbor_sha
      (hex (Nmcore.Sha256.digest (Cert.encode golden_cert)));
    Alcotest.(check int) "frozen cert CBOR length" golden_cert_cbor_len
      (String.length (Cert.encode golden_cert));
    Alcotest.(check string) "frozen cert hash" golden_cert_hash
      (hex (Cert.hash golden_cert));
    Alcotest.(check string) "frozen cert id" (String.sub golden_cert_hash 0 32)
      (hex (Cert.cert_id golden_cert));
    Alcotest.(check string) "frozen sans-root hash" golden_sans_root
      (hex (Cert.hash_sans_root golden_cert));
    Alcotest.(check string) "frozen sans-root CBOR SHA-256"
      golden_sans_cbor_sha
      (hex (Nmcore.Sha256.digest (Cert.encode_sans_root golden_cert)));
    Alcotest.(check string) "frozen sig input SHA-256" golden_sig_input
      (hex (Nmcore.Sha256.digest (Cert.sig_input golden_cert)))
  end

let test_cert_roundtrip () =
  let c = device () in
  (match Cert.decode (Cert.encode c) with
  | Ok p ->
      Alcotest.(check bool) "round trip equal" true (p = c);
      Alcotest.(check string) "re-encodes identically" (Cert.encode c)
        (Cert.encode p)
  | Error e -> failf "cert decode: %s" (Cert.error_to_string e));
  (* sans-root removes exactly one field and therefore changes the digest. *)
  Alcotest.(check bool) "sans-root cbor differs" true
    (Cert.encode_sans_root c <> Cert.encode c);
  Alcotest.(check bool) "cert hash differs from sans-root hash" true
    (Cert.hash c <> Cert.hash_sans_root c);
  Alcotest.(check bool) "cert id is a hash prefix" true
    (String.length (Cert.cert_id c) = 16
    && String.sub (Cert.hash c) 0 16 = Cert.cert_id c)

let test_cert_decode_rejections () =
  let d = device () in
  let a = agent ~grant:(grant ~read:Perm.readonly d) d () in
  let i = ingest ~perms:ingest_perms d () in
  let enc c = Cert.encode c in
  (match Cert.decode (enc { a with Cert.grant = None }) with
  | Error _ -> ()
  | Ok _ -> failf "agent without grant accepted by the decoder");
  (match Cert.decode (enc { d with Cert.grant = Some (h32 1) }) with
  | Error _ -> ()
  | Ok _ -> failf "device with grant accepted by the decoder");
  (match Cert.decode (enc { i with Cert.pk_root = Some (h32 1) }) with
  | Error _ -> ()
  | Ok _ -> failf "ingest with pk_root accepted by the decoder");
  (match Cert.decode (enc { d with Cert.holder = { d.holder with Cert.sig_pub = bytes 31 0 } }) with
  | Error _ -> ()
  | Ok _ -> failf "31-byte holder key accepted");
  (match Cert.decode (enc { d with Cert.v = 4 }) with
  | Error Cert.Bad_version -> ()
  | _ -> failf "cert v=4 accepted");
  let with_extra =
    Nmcbor.encode
      (match Cert.to_cbor d with
      | Nmcbor.Map kvs -> Nmcbor.Map ((Nmcbor.Text "extra", Nmcbor.Int 1) :: kvs)
      | _ -> Nmcbor.Null)
  in
  (match Cert.decode with_extra with
  | Error _ -> ()
  | Ok _ -> failf "unknown cert key accepted");
  (match Cert.decode (String.sub (enc d) 0 (String.length (enc d) - 1)) with
  | Error _ -> ()
  | Ok _ -> failf "truncated cert accepted");
  match Cert.decode "not cbor" with Error _ -> () | Ok _ -> failf "garbage accepted"

(* ------------------------------------------------------------------ *)
(* §6.3 device certificates                                            *)
(* ------------------------------------------------------------------ *)

let test_device_ok () =
  let d = device () in
  (match check_device d with
  | Ok () -> ()
  | Error e -> failf "valid device rejected: %s" (Cert.error_to_string e));
  Alcotest.(check int) "start" (7621 * 2048) (Cert.start d);
  Alcotest.(check int) "not_after" (7670 * 2048) (Cert.not_after d);
  Alcotest.(check int) "not_after is the §2 value" 15_708_160 (Cert.not_after d)

let test_device_negatives () =
  let d = device () in
  let re c = check_device c in
  expect_error "wrong parent hash" Cert.Parent_hash
    (re { d with Cert.parent = h32 123 });
  expect_error "bad signature" Cert.Signature
    (check_device ~sig_:(Nmcore.Ed25519.sign ~seed:dev_seed ~msg:(Cert.sig_input d))
       d);
  expect_error "no parent" Cert.Parent_missing
    (Cert.check ~now_s:15_608_491 ~parent:None ~parent_is_root:false
       ~root_pub:ik_pub ~signature:(sign_by ik_seed d) ~verify ~grant:None
       ~anchor_fresh d);
  expect_error "root pub length" Cert.Parent_length
    (Cert.check ~now_s:15_608_491 ~parent:None ~parent_is_root:true
       ~root_pub:(bytes 31 0) ~signature:(sign_by ik_seed d) ~verify ~grant:None
       ~anchor_fresh d);
  expect_error "version" Cert.Bad_version (re { d with Cert.v = 4 });
  expect_error "k=12" Cert.K_role (re { d with Cert.k = 12 });
  expect_error "w_first > w_last" Cert.Windows
    (re { d with Cert.w_first = 7670 });
  expect_error "holder sig length" Cert.Holder_length
    (re { d with Cert.holder = { d.holder with Cert.sig_pub = bytes 31 0 } });
  expect_error "holder kem length" Cert.Holder_length
    (re { d with Cert.holder = { d.holder with Cert.kem_pub = bytes 1185 0 } });
  expect_error "missing pk_root" Cert.Pk_root (re { d with Cert.pk_root = None });
  expect_error "short anchor root" Cert.Anchor_length
    (re { d with Cert.anchor = { d.anchor with Cert.root = bytes 31 0 } });
  expect_error "delegate 256" Cert.Delegate_range
    (re { d with Cert.perms = { d.perms with Perm.delegate = 256 } });
  (* A device certificate's parent field is 32 bytes by §6.1, so a device
     issued by another device is rejected structurally before R9. *)
  expect_error "device parent must be ik_pub" Cert.Parent_length
    (let parent = device () in
     let child =
       {
         d with
         Cert.parent = Cert.cert_id parent;
         perms = { d.perms with Perm.delegate = 0 };
       }
     in
     Cert.check ~now_s:15_608_491 ~parent:(Some parent) ~parent_is_root:false
       ~root_pub:ik_pub ~signature:(sign_by dev_seed child) ~verify ~grant:None
       ~anchor_fresh child);
  expect_error "device lifetime > MAX_DEV" Cert.Device_lifetime
    (re (device ~w_last:7760 ()));
  (* R7: the start must not precede the anchor window. *)
  expect_error "start before the anchor window" Cert.Anchor
    (re (device ~slot:15_610_000 ()));
  (* R8, the light-client predicate is the caller's. *)
  expect_error "anchor not fresh" Cert.Anchor_fresh
    (Cert.check ~now_s:15_608_491 ~parent:None ~parent_is_root:true
       ~root_pub:ik_pub ~signature:(sign_by ik_seed d) ~verify ~grant:None
       ~anchor_fresh:(fun ~slot:_ ~root:_ -> false) d);
  (* A Root-anchored agent/ingest is not in §6.1's table. *)
  expect_error "agent at Root" Cert.Parent_is_root_role
    (let g = grant ~read:Perm.readonly d in
     let a = agent ~grant:g ~w_first:243_882 d () in
     Cert.check ~now_s:15_608_491 ~parent:None ~parent_is_root:true
       ~root_pub:ik_pub ~signature:(sign_by ik_seed a) ~verify
       ~grant:(Some g) ~anchor_fresh a)

(* ------------------------------------------------------------------ *)
(* §6.3 agent certificates                                             *)
(* ------------------------------------------------------------------ *)

let test_agent_ok () =
  let d = device () in
  let g = grant ~read:Perm.readonly d in
  Alcotest.(check bool) "grant validates against its device" true
    (match
       Grant.validate ~issuer:(Cert.grant_issuer d) ~now_s:15_608_491 g
     with
    | Ok () -> true
    | Error e -> failf "grant: %s" (Grant.error_to_string e));
  let a = agent ~grant:g d () in
  (match check_agent d (Some g) a with
  | Ok () -> ()
  | Error e -> failf "valid agent rejected: %s" (Cert.error_to_string e));
  Alcotest.(check int) "agent not_after" 15_608_576 (Cert.not_after a);
  Alcotest.(check (option string)) "agent grant hash" (Some (Grant.hash g))
    a.Cert.grant;
  Alcotest.(check int) "agent id" 16 (String.length (Cert.cert_id a))

let test_agent_negatives () =
  let d = device () in
  let g = grant ~read:Perm.readonly d in
  let a = agent ~grant:g d () in
  let re ?now_s ?sig_ grant_ c = check_agent ?now_s ?sig_ d grant_ c in
  expect_error "agent k=7" Cert.K_role (re (Some g) { a with Cert.k = 7 });
  expect_error "agent span 3" Cert.Agent_span
    (re (Some g) { a with Cert.w_last = a.Cert.w_first + 2 });
  expect_error "agent without grant" Cert.Grant_required
    (re (Some g) { a with Cert.grant = None });
  expect_error "agent holder length" Cert.Holder_length
    (re (Some g) { a with Cert.holder = { a.holder with Cert.sig_pub = bytes 31 0 } });
  expect_error "agent wrong parent hash" Cert.Parent_hash
    (re (Some g) { a with Cert.parent = h16 55 });
  expect_error "agent bad signature" Cert.Signature
    (re ~sig_:(sign_by ik_seed a) (Some g) a);
  (* Grant checks. *)
  let g2 = { g with Grant.not_after = 15_615_744 } in
  expect_error "grant hash mismatch" Cert.Grant_hash (re (Some g2) a);
  expect_error "grant expired" Cert.Grant_expired (re ~now_s:15_615_680 (Some g) a);
  let g_other_agent =
    grant ~agent:{ Cert.sig_pub = pub 8; kem_pub = kem 9 } d
  in
  expect_error "grant agent mismatch" Cert.Grant_agent
    (re (Some g_other_agent) { a with Cert.grant = Some (Grant.hash g_other_agent) });
  let g_no_body =
    grant
      ~read:{ Perm.readonly with Perm.read_body = false }
      d
  in
  expect_error "grant permission escalation" Cert.Grant_perms
    (re (Some g_no_body) { a with Cert.grant = Some (Grant.hash g_no_body) });
  let g_other_issuer = { g with Grant.issuer = h16 55 } in
  expect_error "grant issuer not parent" Cert.Grant_issuer
    (re (Some g_other_issuer) { a with Cert.grant = Some (Grant.hash g_other_issuer) });
  (* R10: the certificate may not outlive the grant.  Grant deadline is
     15,615,680; a two-window agent cert ending at 15,615,744 fails. *)
  let a_late =
    agent ~grant:g ~w_first:243_994 ~slot:15_615_616 d ()
  in
  expect_error "agent outlives grant" Cert.Grant_deadline (re (Some g) a_late);
  (* R5: the certificate may not outlive its device.  Device not_after is
     7670*2048 = 15,708,160, so an agent window pair ending past it fails. *)
  expect_error "agent outlives device" Cert.Containment
    (re (Some g)
       (agent ~grant:g ~w_first:245_440 ~slot:15_708_160 d ()));
  (* R7 anchor slot regression against the device's anchor. *)
  expect_error "agent anchor regression" Cert.Anchor
    (re (Some g) (agent ~grant:g ~slot:15_607_900 d ()));
  expect_error "agent start before anchor window" Cert.Anchor
    (re (Some g) (agent ~grant:g ~slot:15_608_512 d ()));
  (* R4: k above the parent's.  The parent has k = 5, a tiny deadline and a
     matching grant, so window_rules is the first rule that fails. *)
  let small_parent = { d with Cert.k = 5 } in
  let g_small = grant ~not_after:245_440 ~read:Perm.readonly small_parent in
  let child = agent ~grant:g_small ~w_first:3_835 ~slot:15_608_000 small_parent () in
  expect_error "k above parent" Cert.K_above_parent
    (Cert.check ~now_s:100_000 ~parent:(Some small_parent) ~parent_is_root:false
       ~root_pub:ik_pub ~signature:(sign_by dev_seed child) ~verify
       ~grant:(Some g_small) ~anchor_fresh child);
  (* R6: a Root-issued grant may exceed the device's own permissions, and the
     extracted R6 predicate then rejects the certificate. *)
  let d_limited =
    device ~perms:{ (Perm.readonly) with Perm.delegate = 1; Perm.vault = false } ()
  in
  let g_root =
    {
      (grant ~read:Perm.readonly d_limited) with
      Grant.issuer = ik_pub;
    }
  in
  let a_root =
    agent ~grant:g_root ~w_first:243_882 d_limited ()
  in
  expect_error "agent permission not within parent" Cert.Perms_subset
    (check_agent d_limited (Some g_root) a_root);
  (* R6's opaque fields are enforced by the same Perm.subset: a Root grant may
     allow every mailbox, but the device certificate itself only allows
     "inbox", so an agent certificate listing more is a widening. *)
  let d_mb =
    device
      ~perms:{ (Perm.complete) with Perm.mailboxes = Some [ "inbox" ] }
      ()
  in
  let g_mb = { (grant ~read:Perm.readonly d_mb) with Grant.issuer = ik_pub } in
  let a_mb =
    agent ~grant:g_mb ~w_first:243_882 d_mb ()
  in
  let a_mb =
    { a_mb with
      Cert.perms = { a_mb.perms with Perm.mailboxes = Some [ "inbox"; "archive" ] } }
  in
  expect_error "agent mailbox widening" Cert.Perms_subset
    (check_agent d_mb (Some g_mb) a_mb)

(* ------------------------------------------------------------------ *)
(* §6.3 ingest certificates                                           *)
(* ------------------------------------------------------------------ *)

let test_ingest_ok () =
  let d = device () in
  let i = ingest d () in
  (match check_ingest d i with
  | Ok () -> ()
  | Error e -> failf "valid ingest rejected: %s" (Cert.error_to_string e));
  Alcotest.(check (option string)) "ingest has no pk_root" None i.Cert.pk_root

let test_ingest_negatives () =
  let d = device () in
  let i = ingest d () in
  let re c = check_ingest d c in
  expect_error "ingest extra permissions" Cert.Ingest_rules
    (re { i with Cert.perms = Perm.complete });
  expect_error "ingest pk_root" Cert.Pk_root (re { i with Cert.pk_root = Some (h32 1) });
  expect_error "ingest delegate" Cert.Ingest_rules
    (re { i with Cert.perms = { i.perms with Perm.delegate = 1 } });
  expect_error "ingest with grant" Cert.Grant_unexpected
    (re { i with Cert.grant = Some (h32 1) });
  expect_error "ingest k=10" Cert.K_role (re { i with Cert.k = 10 });
  (* R3 for ingest requires the parent's ingest permission. *)
  let d_ro = device ~perms:Perm.readonly () in
  expect_error "ingest parent lacks ingest" Cert.Delegate
    (check_ingest d_ro (ingest d_ro ()));
  expect_error "ingest lifetime > MAX_INGEST" Cert.Ingest_rules
    (re (ingest ~w_first:7621 ~w_last:7625 d ()));
  (* R7 anchor. *)
  expect_error "ingest start before anchor window" Cert.Anchor
    (re (ingest ~slot:15_610_000 d ()))

(* ------------------------------------------------------------------ *)
(* Runtime validity and §6.4 purposes                                  *)
(* ------------------------------------------------------------------ *)

let test_valid_at () =
  let d = device () in
  Alcotest.(check bool) "device at start" true
    (Cert.valid_at d (Cert.start d) false);
  Alcotest.(check bool) "device before start" false
    (Cert.valid_at d (Cert.start d - 1) false);
  Alcotest.(check bool) "device at not_after" false
    (Cert.valid_at d (Cert.not_after d) false);
  Alcotest.(check bool) "revoked" false (Cert.valid_at d 15_608_491 true);
  let g = grant ~read:Perm.readonly d in
  let a = agent ~grant:g d () in
  Alcotest.(check bool) "agent valid with grant" true
    (Cert.valid_at ~grant:g a 15_608_491 false);
  Alcotest.(check bool) "agent invalid at grant deadline" false
    (Cert.valid_at ~grant:g a 15_615_680 false)

let test_purposes () =
  let d = device () in
  let ro = device ~perms:Perm.readonly () in
  let g = grant ~read:Perm.readonly d in
  let a = agent ~grant:g d () in
  let i = ingest d () in
  Alcotest.(check bool) "device inbound" true (Cert.can_receive_inbound d);
  Alcotest.(check bool) "readonly device inbound" true (Cert.can_receive_inbound ro);
  Alcotest.(check bool) "agent inbound needs push" false
    (Cert.can_receive_inbound ~grant:g ~filter_matches:true a);
  let g_push = { g with Grant.delivery = Grant.Push } in
  Alcotest.(check bool) "agent push without filter evaluation" false
    (Cert.can_receive_inbound ~grant:g_push a);
  Alcotest.(check bool) "agent push with filter" true
    (Cert.can_receive_inbound ~grant:g_push ~filter_matches:true a);
  Alcotest.(check bool) "vault device" true (Cert.can_vault d);
  Alcotest.(check bool) "vault agent" false (Cert.can_vault a);
  Alcotest.(check bool) "vault readonly device" true (Cert.can_vault ro);
  Alcotest.(check bool) "log write" true (Cert.can_write_log i);
  Alcotest.(check bool) "nmc device" true (Cert.can_sign_nmc ~ctx:"mail/body" d);
  Alcotest.(check bool) "nmc agent draft" true (Cert.can_sign_nmc ~ctx:"draft/x" a);
  Alcotest.(check bool) "nmc agent relay" true (Cert.can_sign_nmc ~ctx:"relay/req" a);
  Alcotest.(check bool) "nmc agent mail" false (Cert.can_sign_nmc ~ctx:"mail/body" a);
  Alcotest.(check bool) "nmc ingest" false (Cert.can_sign_nmc ~ctx:"ingest/x" i);
  Alcotest.(check bool) "dkim device" true (Cert.can_dkim_send d);
  Alcotest.(check bool) "dkim readonly" false (Cert.can_dkim_send ro);
  Alcotest.(check bool) "sign ingest cert" true (Cert.can_sign_ingest_cert d);
  Alcotest.(check bool) "sign ingest cert readonly" false
    (Cert.can_sign_ingest_cert ro);
  Alcotest.(check bool) "sign grant" true (Cert.can_sign_grant d);
  Alcotest.(check bool) "sign grant readonly" false (Cert.can_sign_grant ro);
  Alcotest.(check bool) "sign agent cert" true (Cert.can_sign_agent_cert d);
  Alcotest.(check bool) "sign agent cert by agent" false
    (Cert.can_sign_agent_cert a);
  Alcotest.(check bool) "Root does not sign agent certs" false
    (Cert.can_sign_agent_cert (Cert.root_cert ~ik_pub))

(* ------------------------------------------------------------------ *)
(* Full chain                                                          *)
(* ------------------------------------------------------------------ *)

let rho = String.init 32 (fun i -> Char.chr ((i * 7 + 1) land 0xFF))
let k_cert = String.init 32 (fun i -> Char.chr ((i * 5 + 2) land 0xFF))

let test_full_chain () =
  (* Root -> device. *)
  let d0 = device () in
  let chain_d =
    match
      Cert_chain.derive_for_cert ~rho ~cert:d0 ~secret_parent:k_cert
    with
    | Ok c -> c
    | Error e -> failf "device chain: %s" (Cert_chain.error_to_string e)
  in
  Alcotest.(check int) "device chain has 49 windows" 49
    (List.length chain_d.windows);
  let d = get (Cert.with_pk_root d0 chain_d.pk_root) in
  Alcotest.(check (option string)) "device pk_root is the chain root"
    (Some chain_d.pk_root) d.Cert.pk_root;
  (match check_device d with
  | Ok () -> ()
  | Error e -> failf "device in chain rejected: %s" (Cert.error_to_string e));
  (* Device -> agent. *)
  let g = grant ~read:Perm.readonly d in
  Alcotest.(check bool) "chain grant validates" true
    (match Grant.validate ~issuer:(Cert.grant_issuer d) ~now_s:15_608_491 g with
    | Ok _ -> true
    | Error e -> failf "chain grant: %s" (Grant.error_to_string e));
  let a0 = agent ~grant:g d () in
  let secret_a =
    match
      Cert_chain.deleg_for_child ~parent_k:d.k
        ~parent_windows:chain_d.windows
        ~child_not_after:(Cert.not_after a0)
    with
    | Ok s -> s
    | Error e -> failf "agent delegation: %s" (Cert_chain.error_to_string e)
  in
  let chain_a =
    match
      Cert_chain.derive_for_cert ~rho ~cert:a0 ~secret_parent:secret_a
    with
    | Ok c -> c
    | Error e -> failf "agent chain: %s" (Cert_chain.error_to_string e)
  in
  let a = get (Cert.with_pk_root a0 chain_a.pk_root) in
  (match check_agent d (Some g) a with
  | Ok () -> ()
  | Error e -> failf "agent in chain rejected: %s" (Cert.error_to_string e));
  (* Device -> ingest (a sibling; an agent cannot issue ingest certificates:
     R3 needs the parent's ingest permission and R5 forbids the lifetime). *)
  let i0 = ingest d () in
  let secret_i =
    match
      Cert_chain.deleg_for_child ~parent_k:d.k
        ~parent_windows:chain_d.windows
        ~child_not_after:(Cert.not_after i0)
    with
    | Ok s -> s
    | Error e -> failf "ingest delegation: %s" (Cert_chain.error_to_string e)
  in
  let chain_i =
    match
      Cert_chain.derive_for_cert ~rho ~cert:i0 ~secret_parent:secret_i
    with
    | Ok c -> c
    | Error e -> failf "ingest chain: %s" (Cert_chain.error_to_string e)
  in
  let i = i0 in
  Alcotest.(check int) "ingest chain is one window" 1
    (List.length chain_i.windows);
  Alcotest.(check (option string)) "ingest certificate has no pk_root" None
    i.Cert.pk_root;
  (match check_ingest d i with
  | Ok () -> ()
  | Error e -> failf "ingest in chain rejected: %s" (Cert.error_to_string e));
  (* The same derivation function does not special-case roles: an agent-parent
     chain succeeds structurally when the deadline lives inside its windows.
     (A *valid* ingest certificate under an agent is impossible by R3/R5/R11;
     that is asserted separately. *)
  let fake_ingest =
    match
      Cert_chain.derive_chain ~rho ~k:6 ~w_first:243_882 ~w_last:243_883
        ~relaunch_salt:a0.anchor.root
        ~seed_material:(Cert.hash_sans_root a0, a0.holder.sig_pub)
        (match
           Cert_chain.deleg_for_child ~parent_k:a.k
             ~parent_windows:chain_a.windows
             ~child_not_after:15_608_576
         with
        | Ok s -> s
        | Error _ -> failf "agent delegation for a nested chain")
    with
    | Ok c -> c
    | Error _ -> failf "nested chain derivation failed"
  in
  Alcotest.(check int) "nested chain has two windows" 2
    (List.length fake_ingest.windows);
(* An agent may not issue certificates at all: §6.1's table only gives
     devices the right to sign ingest certificates. *)
  let bad_ingest =
    get
      (Cert.make_ingest ~parent:(Cert.cert_id a) ~holder:ingest_holder
         ~w_first:7621 ~w_last:7621 ~anchor:(anchor 15_607_900)
         ~perms:ingest_perms)
  in
  expect_error "ingest under an agent" Cert.Issuer_role
    (Cert.check ~now_s:15_608_491 ~parent:(Some a) ~parent_is_root:false
       ~root_pub:ik_pub ~signature:(sign_by agent_seed bad_ingest) ~verify
       ~grant:None ~anchor_fresh bad_ingest)

let () =
  let open Alcotest in
  run "cert"
    [
      ( "perms",
        [
          test_case "§5.2 presets" `Quick test_presets;
          test_case "boolean escalations" `Quick test_bool_escalations;
          test_case "lower bounds and opaque fields" `Quick test_bounds;
          test_case "agent permissions" `Quick test_perm_agent_ok;
          test_case "frozen CBOR" `Quick test_perm_cbor;
        ] );
      ( "cert-encoding",
        [
          test_case "golden vectors" `Quick test_cert_golden;
          test_case "round trip" `Quick test_cert_roundtrip;
          test_case "decoder rejections" `Quick test_cert_decode_rejections;
        ] );
      ( "device",
        [
          test_case "valid device" `Quick test_device_ok;
          test_case "device negatives" `Quick test_device_negatives;
        ] );
      ( "agent",
        [
          test_case "valid agent" `Quick test_agent_ok;
          test_case "agent negatives" `Quick test_agent_negatives;
        ] );
      ( "ingest",
        [
          test_case "valid ingest" `Quick test_ingest_ok;
          test_case "ingest negatives" `Quick test_ingest_negatives;
        ] );
      ( "runtime",
        [
          test_case "valid_at" `Quick test_valid_at;
          test_case "§6.4 purposes" `Quick test_purposes;
          test_case "full Root -> device -> {agent, ingest}" `Quick test_full_chain;
        ] );
    ]
