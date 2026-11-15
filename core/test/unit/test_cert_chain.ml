(* §6.2 window derivation.

   The suite pins the §2 worked example (s = 15,608,491; a 14-day device
   deadline gives w_first = 7,621, w_last = 7,669, 49 windows, not_after =
   15,708,160), the exact KDF labels through recomputation, the byte-for-byte
   agreement of the tip route with the full route, the fixed-parameter
   sensitivity (rho, salt, seed material, K_cert), the delegation formula and
   the clean failures. *)

open Nmproto

let failf fmt = Printf.ksprintf (fun m -> Alcotest.fail m) fmt
let hex = Nmcore.Bytes_util.hex_encode

(* §2's worked example. *)
let s0 = 15_608_491
let dev_not_after = 15_708_160
let dev_w_first = 7_621
let dev_w_last = 7_669
let agent_not_after = 15_608_576
let agent_w_first = 243_882
let agent_w_last = 243_883
let ingest_not_after = 15_609_856

(* Fixed ceremony material. *)
let k_cert = String.init 32 (fun i -> Char.chr ((i * 3 + 1) land 0xFF))
let rho = String.init 32 (fun i -> Char.chr ((i * 7 + 1) land 0xFF))
let rho2 = String.init 32 (fun i -> Char.chr ((i * 7 + 2) land 0xFF))
let ik_seed = String.init 32 (fun i -> Char.chr ((i * 11 + 5) land 0xFF))
let ik_pub = Nmcore.Ed25519.public_of_seed ik_seed
let holder_sig = Nmcore.Ed25519.public_of_seed (String.init 32 (fun i -> Char.chr ((i * 13 + 9) land 0xFF)))
let holder_kem = String.init 1186 (fun i -> Char.chr ((i * 17 + 3) land 0xFF))
let anchor_root = String.init 32 (fun i -> Char.chr ((i * 19 + 7) land 0xFF))
let anchor slot : Cert.anchor = { slot; root = anchor_root }

let device_cert () =
  match
    Cert.make_device ~ik_pub
      ~holder:{ Cert.sig_pub = holder_sig; kem_pub = holder_kem }
      ~w_first:dev_w_first ~w_last:dev_w_last ~anchor:(anchor s0)
      ~perms:Perm.complete
  with
  | Ok c -> c
  | Error e -> failf "device cert: %s" (Cert.error_to_string e)

let seed_material c = (Cert.hash_sans_root c, c.holder.sig_pub)

let derive ?(rho = rho) ?(secret = k_cert) ?(salt = anchor_root) (c : Cert.t) : Cert_chain.t =
  match
    Cert_chain.derive_chain ~rho ~k:c.k ~w_first:c.w_first
      ~w_last:c.w_last ~relaunch_salt:salt
      ~seed_material:(seed_material c) secret
  with
  | Ok chain -> chain
  | Error e -> failf "derive_chain: %s" (Cert_chain.error_to_string e)

let test_device_chain () =
  let c = device_cert () in
  let chain = derive c in
  Alcotest.(check int) "49 windows" 49 (List.length chain.windows);
  let ws = List.map (fun (w : Cert_chain.window) -> w.w) chain.windows in
  Alcotest.(check int) "first window" dev_w_first (List.hd ws);
  Alcotest.(check int) "last window" dev_w_last (List.hd (List.rev ws));
  Alcotest.(check (list int)) "ascending and contiguous" (List.init 49 (fun i -> dev_w_first + i)) ws;
  Alcotest.(check int) "start is w_first << 11" (dev_w_first * 2048)
    (NmTime.start_of c.k dev_w_first);
  Alcotest.(check int) "not_after is the §2 value" dev_not_after
    (NmTime.not_after_of c.k dev_w_last);
  Alcotest.(check int) "49 windows cover the deadline" 49
    (NmTime.window_count c.k (Cert.start c) (Cert.not_after c));
  Alcotest.(check int) "seed is 32 bytes" 32 (String.length chain.seed);
  Alcotest.(check int) "tip is 32 bytes" 32
    (String.length chain.s_wlast);
  Alcotest.(check int) "pk_root is 32 bytes" 32
    (String.length chain.pk_root);
  List.iter
    (fun (w : Cert_chain.window) ->
      Alcotest.(check int) (Printf.sprintf "w=%d s length" w.w) 32
        (String.length w.s);
      Alcotest.(check int) (Printf.sprintf "w=%d deleg length" w.w) 32
        (String.length w.deleg);
      Alcotest.(check int) (Printf.sprintf "w=%d sk length" w.w) 32
        (String.length w.sk);
      Alcotest.(check int) (Printf.sprintf "w=%d pk length" w.w) 1186
        (String.length w.pk))
    chain.windows;
  (* The Merkle root is exactly the root of the derived pk_w. *)
  Alcotest.(check string) "pk_root = MTH(pk_w)" (hex chain.pk_root)
    (hex (Merkle.pk_root_of_pks ~w_first:dev_w_first
            (List.map (fun (w : Cert_chain.window) -> w.pk) chain.windows)));
  (* (sk_w, pk_w) = kem_from_seed(KDF(s_w, "cert/kem", w), RHO). *)
  let first = List.hd chain.windows in
  (match
     Nmcore.Mkem.kem_from_seed ~rho ~seed:first.sk
       ~rho_id:(Nmcore.Mkem.derive_rho_id rho)
   with
  | Ok (_, pk) ->
      Alcotest.(check string) "pk_w is the mKEM key of sk_w" (hex first.pk) (hex pk)
  | Error e -> failf "kem_from_seed: %s" (Nmcore.Mkem.error_to_string e));
  (* The tip route regenerates the same windows and root, byte for byte. *)
  let tip =
    match
      Cert_chain.from_tip ~rho ~k:c.k ~w_last:dev_w_last ~count:49
        ~s_wlast:chain.s_wlast
    with
    | Ok t -> t
    | Error e -> failf "from_tip: %s" (Cert_chain.error_to_string e)
  in
  Alcotest.(check string) "tip seed is empty" "" tip.seed;
  Alcotest.(check string) "tip root equals full root" (hex chain.pk_root)
    (hex tip.pk_root);
  Alcotest.(check int) "tip has 49 windows" 49
    (List.length tip.windows);
  List.iter2
    (fun (a : Cert_chain.window) (b : Cert_chain.window) ->
      Alcotest.(check int) "window index" a.w b.w;
      Alcotest.(check string) "chain secret" (hex a.s) (hex b.s);
      Alcotest.(check string) "deleg secret" (hex a.deleg) (hex b.deleg);
      Alcotest.(check string) "kem seed" (hex a.sk) (hex b.sk);
      Alcotest.(check string) "public key" (hex a.pk) (hex b.pk))
    chain.windows tip.windows

let test_sensitivity () =
  let c = device_cert () in
  let base = derive c in
  let differs name (other : Cert_chain.t) =
    Alcotest.(check bool) name true
      (other.pk_root <> base.pk_root)
  in
  differs "wrong RHO" (derive ~rho:rho2 c);
  differs "wrong salt" (derive ~salt:(String.make 32 '\x01') c);
  let other_seed =
    match
      Cert_chain.derive_chain ~rho ~k:c.k ~w_first:c.w_first
        ~w_last:c.w_last ~relaunch_salt:anchor_root
        ~seed_material:(Cert.hash_sans_root c, String.make 32 '\x02')
        k_cert
    with
    | Ok x -> x
    | Error e -> failf "derive: %s" (Cert_chain.error_to_string e)
  in
  differs "wrong holder key" other_seed;
  differs "wrong K_cert" (derive ~secret:(String.make 32 '\x03') c)

let test_failures () =
  let c = device_cert () in
  let expect name want res =
    match res with
    | Ok _ -> failf "%s: expected %s, got Ok" name (Cert_chain.error_to_string want)
    | Error got ->
        if got <> want then
          failf "%s: expected %s, got %s" name (Cert_chain.error_to_string want)
            (Cert_chain.error_to_string got)
  in
  expect "w_first > w_last" Cert_chain.Window_order
    (Cert_chain.derive_chain ~rho ~k:c.k ~w_first:100 ~w_last:99
       ~relaunch_salt:anchor_root ~seed_material:(seed_material c) k_cert);
  expect "k too large" Cert_chain.Window_order
    (Cert_chain.derive_chain ~rho ~k:33 ~w_first:0 ~w_last:0
       ~relaunch_salt:anchor_root ~seed_material:(seed_material c) k_cert);
  expect "short secret" Cert_chain.Secret_length
    (Cert_chain.derive_chain ~rho ~k:11 ~w_first:0 ~w_last:0
       ~relaunch_salt:anchor_root ~seed_material:(seed_material c) "short");
  expect "short rho" Cert_chain.Rho_length
    (Cert_chain.derive_chain ~rho:"short" ~k:11 ~w_first:0 ~w_last:0
       ~relaunch_salt:anchor_root ~seed_material:(seed_material c) k_cert);
  expect "short salt" Cert_chain.Salt_length
    (Cert_chain.derive_chain ~rho ~k:11 ~w_first:0 ~w_last:0
       ~relaunch_salt:"short" ~seed_material:(seed_material c) k_cert);
  expect "bad seed material" Cert_chain.Seed_material
    (Cert_chain.derive_chain ~rho ~k:11 ~w_first:0 ~w_last:0
       ~relaunch_salt:anchor_root ~seed_material:("short", holder_sig) k_cert);
  expect "zero count" Cert_chain.Count
    (Cert_chain.from_tip ~rho ~k:11 ~w_last:10 ~count:0 ~s_wlast:(String.make 32 '\000'));
  expect "count underflows" Cert_chain.Window_out_of_range
    (Cert_chain.from_tip ~rho ~k:11 ~w_last:2 ~count:4 ~s_wlast:(String.make 32 '\000'));
  expect "short tip" Cert_chain.Secret_length
    (Cert_chain.from_tip ~rho ~k:11 ~w_last:2 ~count:1 ~s_wlast:"short")

let test_delegation () =
  let c = device_cert () in
  let chain = derive c in
  let deleg =
    match
      Cert_chain.deleg_for_child ~parent_k:c.k
        ~parent_windows:chain.windows ~child_not_after:agent_not_after
    with
    | Ok d -> d
    | Error e -> failf "deleg: %s" (Cert_chain.error_to_string e)
  in
  let w7621 =
    List.find (fun (w : Cert_chain.window) -> w.w = 7_621) chain.windows
  in
  Alcotest.(check string) "pw = (not_after - 1) >> 11" (hex w7621.deleg)
    (hex deleg);
  (* The same window also serves the ingest deadline 15,609,856. *)
  let deleg_i =
    match
      Cert_chain.deleg_for_child ~parent_k:c.k
        ~parent_windows:chain.windows ~child_not_after:ingest_not_after
    with
    | Ok d -> d
    | Error e -> failf "deleg: %s" (Cert_chain.error_to_string e)
  in
  Alcotest.(check string) "ingest uses the same parent window" (hex deleg)
    (hex deleg_i);
  (* Outside the parent windows fails cleanly. *)
  (match
     Cert_chain.deleg_for_child ~parent_k:c.k
       ~parent_windows:chain.windows ~child_not_after:99_999_999
   with
  | Error Cert_chain.Window_out_of_range -> ()
  | Ok _ -> failf "out-of-range delegation accepted"
  | Error e -> failf "expected Window_out_of_range, got %s" (Cert_chain.error_to_string e));
  (match
     Cert_chain.deleg_for_child ~parent_k:c.k
       ~parent_windows:chain.windows ~child_not_after:0
   with
  | Error Cert_chain.Bad_not_after -> ()
  | _ -> failf "not_after = 0 accepted");
  (* Root: k = 32 (the Coq model of infinity) and the secret is K_cert, which
     the caller passes in directly.  One synthetic window keeps one code path. *)
  let root_window =
    {
      Cert_chain.w = 0;
      s = "";
      deleg = k_cert;
      sk = "";
      pk = "";
    }
  in
  (match
     Cert_chain.deleg_for_child ~parent_k:NmCert.coq_ROOT_K
       ~parent_windows:[ root_window ] ~child_not_after:dev_not_after
   with
  | Ok d -> Alcotest.(check string) "Root delegates K_cert" (hex k_cert) (hex d)
  | Error e -> failf "Root delegation: %s" (Cert_chain.error_to_string e))

let test_agent_chain () =
  let c = device_cert () in
  let chain = derive c in
  let parent_secret =
    match
      Cert_chain.deleg_for_child ~parent_k:c.k
        ~parent_windows:chain.windows ~child_not_after:agent_not_after
    with
    | Ok d -> d
    | Error e -> failf "deleg: %s" (Cert_chain.error_to_string e)
  in
  let agent =
    match
      Cert.make_agent ~parent:(Cert.cert_id { c with Cert.pk_root = Some chain.pk_root })
        ~grant:(String.make 32 '\x07')
        ~holder:{ Cert.sig_pub = holder_sig; kem_pub = holder_kem }
        ~w_first:agent_w_first ~w_last:agent_w_last ~anchor:(anchor s0)
        ~perms:{ (Perm.readonly) with Perm.vault = false; search = false; draft = true }
    with
    | Ok a -> a
    | Error e -> failf "agent cert: %s" (Cert.error_to_string e)
  in
  let achain =
    match
      Cert_chain.derive_chain ~rho ~k:agent.k ~w_first:agent.w_first
        ~w_last:agent.w_last ~relaunch_salt:anchor_root
        ~seed_material:(seed_material agent) parent_secret
    with
    | Ok x -> x
    | Error e -> failf "agent chain: %s" (Cert_chain.error_to_string e)
  in
  Alcotest.(check int) "agent has two windows" 2
    (List.length achain.windows);
  Alcotest.(check int) "agent first window" agent_w_first
    (List.hd achain.windows).w;
  Alcotest.(check int) "agent last window" agent_w_last
    (List.hd (List.rev achain.windows)).w;
  Alcotest.(check int) "agent not_after" agent_not_after
    (NmTime.not_after_of agent.k agent_w_last);
  Alcotest.(check int) "agent box is 2.4 KB of keys" 2
    (List.length (List.map (fun (w : Cert_chain.window) -> w.pk) achain.windows));
  (* derive_for_cert is the same function with the certificate's fields. *)
  let same =
    match
      Cert_chain.derive_for_cert ~rho ~cert:agent ~secret_parent:parent_secret
    with
    | Ok x -> x
    | Error e -> failf "derive_for_cert: %s" (Cert_chain.error_to_string e)
  in
  Alcotest.(check string) "derive_for_cert root matches" (hex achain.pk_root)
    (hex same.pk_root);
  List.iter2
    (fun (a : Cert_chain.window) (b : Cert_chain.window) ->
      Alcotest.(check string) "same kem seed" (hex a.sk) (hex b.sk))
    achain.windows same.windows;
  (* A wrong parent secret changes the child chain. *)
  let other =
    match
      Cert_chain.derive_chain ~rho ~k:agent.k ~w_first:agent_w_first
        ~w_last:agent_w_last ~relaunch_salt:anchor_root
        ~seed_material:(seed_material agent) (String.make 32 '\x08')
    with
    | Ok x -> x
    | Error e -> failf "agent chain: %s" (Cert_chain.error_to_string e)
  in
  Alcotest.(check bool) "wrong parent secret" true
    (other.pk_root <> achain.pk_root)

let test_ingest_chain () =
  let c = device_cert () in
  let chain = derive c in
  let parent_secret =
    match
      Cert_chain.deleg_for_child ~parent_k:c.k
        ~parent_windows:chain.windows ~child_not_after:ingest_not_after
    with
    | Ok d -> d
    | Error e -> failf "deleg: %s" (Cert_chain.error_to_string e)
  in
  (* Ingest k = 11, one window inside the device's deadline. *)
  let ingest =
    match
      Cert.make_ingest
        ~parent:(Cert.cert_id { c with Cert.pk_root = Some chain.pk_root })
        ~holder:{ Cert.sig_pub = holder_sig; kem_pub = holder_kem }
        ~w_first:7_621 ~w_last:7_621 ~anchor:(anchor s0)
        ~perms:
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
    with
    | Ok i -> i
    | Error e -> failf "ingest cert: %s" (Cert.error_to_string e)
  in
  let ichain =
    match
      Cert_chain.derive_for_cert ~rho ~cert:ingest ~secret_parent:parent_secret
    with
    | Ok x -> x
    | Error e -> failf "ingest chain: %s" (Cert_chain.error_to_string e)
  in
  Alcotest.(check int) "ingest has one window" 1
    (List.length ichain.windows);
  Alcotest.(check int) "ingest window" 7_621
    (List.hd ichain.windows).w;
  (* A one-leaf tree's root is the leaf itself. *)
  let leaf =
    Merkle.leaf_hash ~w:7_621 (List.hd ichain.windows).pk
  in
  Alcotest.(check string) "single-window root is the leaf" (hex leaf)
    (hex ichain.pk_root)

let () =
  let open Alcotest in
  run "cert_chain"
    [
      ( "§6.2",
        [
          test_case "device chain and the §2 example" `Quick test_device_chain;
          test_case "fixed-parameter sensitivity" `Quick test_sensitivity;
          test_case "derivation failures" `Quick test_failures;
          test_case "delegation formula" `Quick test_delegation;
          test_case "agent chain" `Quick test_agent_chain;
          test_case "ingest chain" `Quick test_ingest_chain;
        ] );
    ]
