(* End-to-end flow of docs/CRYPTO-CORE.md §5.2 / §7.1 / §8 / §9 / §16.2.

   This is the acceptance test that the libraries compose: ceremony
   derivation (RS -> IK/ARCH/K_cert), Root -> device certificate with the §2
   window chain, an mKEM group over [ARCH, device], two NMC3 objects with an
   mKEM group entry plus one vault entry, opening them as the device (mKEM
   decap -> wrap key -> DEK -> commit/digest/signature), the §9.2 evidence
   record and §9.3 checkpoints, the §16.2 log and its anti-rollback check, and
   the ARCH backup path of §5.2 step 5.

   It uses only public module APIs, exactly as an application would.  Times
   are slot numbers (§2): the §2 example s = 15,608,491 gives the device
   windows [7,621, 7,669] and not_after 15,708,160. *)

open Nmproto

let failf fmt = Printf.ksprintf failwith fmt

let cert name = function
  | Ok v -> v
  | Error e -> failf "%s: %s" name (Cert.error_to_string e)

let chain name = function
  | Ok v -> v
  | Error e -> failf "%s: %s" name (Cert_chain.error_to_string e)

let mkem name = function
  | Ok v -> v
  | Error e -> failf "%s: %s" name (Nmcore.Mkem.error_to_string e)

let nmc name = function
  | Ok v -> v
  | Error e -> failf "%s: %s" name (Nmc3.error_to_string e)

let evidence name = function
  | Ok v -> v
  | Error e -> failf "%s: %s" name (Evidence.error_to_string e)

let checkpoint name = function
  | Ok v -> v
  | Error e -> failf "%s: %s" name (Checkpoint.error_to_string e)

let log name = function
  | Ok v -> v
  | Error e -> failf "%s: %s" name (Log.error_to_string e)

(* ------------------------------------------------------------------ *)
(* Fixed ceremony material                                             *)
(* ------------------------------------------------------------------ *)

let gen = 0

(* Root Seed and the §5.1 derivations.  §5.1 writes KDF(RS, "ik") etc. with no
   extra fields; the label lives in the §3.2 CBOR info array. *)
let root_seed = String.init 32 (fun i -> Char.chr ((i * 7 + 11) land 0xFF))
let kdf label = Nmcore.Domain.kdf ~label [] root_seed 32
let ik_seed = kdf "ik"
let ik_pub = Nmcore.Ed25519.public_of_seed ik_seed
let arch_seed = kdf "archive"
let k_cert = kdf "cert"
let rho, rho_id = Nmcore.Mkem.derive_rho ~root_seed ~gen

let anchor_root = String.init 32 (fun i -> Char.chr ((i * 19 + 7) land 0xFF))
let s0 = 15_608_491
let dev_w_first = 7_621
let dev_w_last = 7_669
let anchor slot : Cert.anchor = { slot; root = anchor_root }

let holder_sig_seed = String.init 32 (fun i -> Char.chr ((i * 13 + 9) land 0xFF))
let holder_sig_pub = Nmcore.Ed25519.public_of_seed holder_sig_seed
let holder_kem_seed = String.init 32 (fun i -> Char.chr ((i * 17 + 3) land 0xFF))
let _holder_kem_sk, holder_kem_pub =
  mkem "holder kem"
    (Nmcore.Mkem.kem_from_seed ~rho ~seed:holder_kem_seed ~rho_id)

let ingest_sig_seed = String.init 32 (fun i -> Char.chr ((i * 23 + 5) land 0xFF))
let ingest_sig_pub = Nmcore.Ed25519.public_of_seed ingest_sig_seed
let ingest_kem_seed = String.init 32 (fun i -> Char.chr ((i * 29 + 1) land 0xFF))
let _, ingest_kem_pub =
  mkem "ingest kem"
    (Nmcore.Mkem.kem_from_seed ~rho ~seed:ingest_kem_seed ~rho_id)

let verify_fn ~pub ~msg ~signature =
  Nmcore.Ed25519.verify_bool ~pub ~msg ~signature

(* ------------------------------------------------------------------ *)
(* 1-2. Root, device and ingest certificates                             *)
(* ------------------------------------------------------------------ *)

let device_cert () =
  let c =
    cert "device cert"
      (Cert.make_device ~ik_pub
         ~holder:{ Cert.sig_pub = holder_sig_pub; kem_pub = holder_kem_pub }
         ~w_first:dev_w_first ~w_last:dev_w_last ~anchor:(anchor s0)
         ~perms:Perm.complete)
  in
  let chain =
    chain "device chain"
      (Cert_chain.derive_chain ~rho ~k:c.Cert.k ~w_first:c.Cert.w_first
         ~w_last:c.Cert.w_last ~relaunch_salt:anchor_root
         ~seed_material:(Cert.hash_sans_root c, holder_sig_pub)
         k_cert)
  in
  (c, chain)

let ingest_cert device =
  let perms =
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
  in
  cert "ingest cert"
    (Cert.make_ingest ~parent:(Cert.cert_id device)
       ~holder:{ Cert.sig_pub = ingest_sig_pub; kem_pub = ingest_kem_pub }
       ~w_first:dev_w_first ~w_last:dev_w_first ~anchor:(anchor s0)
       ~perms)

(* ------------------------------------------------------------------ *)
(* 3-4. mKEM group and the NMC3 objects                                  *)
(* ------------------------------------------------------------------ *)

let dek_meta = String.init 32 (fun i -> Char.chr ((i * 3 + 1) land 0xFF))
let dek_body = String.init 32 (fun i -> Char.chr ((i * 5 + 2) land 0xFF))
let mail_id = String.init 16 (fun i -> Char.chr ((i * 31 + 13) land 0xFF))
let meta_id = String.init 16 (fun i -> Char.chr ((i * 37 + 1) land 0xFF))
let body_id = String.init 16 (fun i -> Char.chr ((i * 41 + 3) land 0xFF))
let salt_meta = String.init 32 (fun i -> Char.chr ((i * 43 + 7) land 0xFF))
let salt_body = String.init 32 (fun i -> Char.chr ((i * 47 + 9) land 0xFF))
let vault_key = String.init 32 (fun i -> Char.chr ((i * 53 + 11) land 0xFF))
let vault_kid = String.init 16 (fun i -> Char.chr ((i * 59 + 1) land 0xFF))
let zeros12 = String.make 12 '\000'
let suite = Nmcore.Aead.Aes256_gcm

let rfc5322 =
  "From: Alice <alice@example.org>\r\nTo: Bob <bob@example.net>\r\n\
   Subject: NerdMail P11 integration\r\nDate: Thu, 16 Nov 2026 12:00:00 +0000\r\n\
   Message-ID: <p11@example.org>\r\n\r\nHello from the end-to-end flow.\r\n"

let meta_plain =
  Nmcbor.encode
    (Nmcbor.Map
       [
         (Nmcbor.Text "subject", Nmcbor.Text "NerdMail P11 integration");
         (Nmcbor.Text "size", Nmcbor.Int (String.length rfc5322));
       ])

(* The container module and one instantiation: [N] carries the wire types and
   constructors, [T] the operations. *)
module N = Nmc3

module Det = struct
  include Crypto.Default

  (* Deterministic entropy for the NMC3 sym nonce only (test scaffolding; the
     production object path injects the ABI's CSPRNG). *)
  let random n = String.init n (fun i -> Char.chr ((0x37 + (i * 0x2B)) land 0xFF))
end

module T = N.Make (Det)

(* ------------------------------------------------------------------ *)
(* The flow                                                            *)
(* ------------------------------------------------------------------ *)

let run () =
  (* --- ceremony: derive IK/ARCH/K_cert and the device chain ---------- *)
  if String.length ik_pub <> 32 then failf "IK public key is not 32 bytes";
  if String.length rho_id <> 8 then failf "rho_id is not 8 bytes";
  let arch_sk, arch_pk =
    mkem "ARCH key"
      (Nmcore.Mkem.kem_from_seed ~rho ~seed:arch_seed ~rho_id)
  in
  let device0, device_chain = device_cert () in
  let device = cert "pk_root" (Cert.with_pk_root device0 device_chain.pk_root) in
  let device_sig =
    Nmcore.Ed25519.sign ~seed:ik_seed ~msg:(Cert.sig_input device)
  in
  cert "device check"
    (Cert.check ~now_s:s0 ~parent:None ~parent_is_root:true ~root_pub:ik_pub
       ~signature:device_sig ~verify:verify_fn ~grant:None
       ~anchor_fresh:(fun ~slot:_ ~root:_ -> true)
       device)
  |> fun () -> ();
  if not (Cert.valid_at device s0 false) then failf "device is not valid at s0";
  let device_window =
    match
      List.find_opt (fun (w : Cert_chain.window) -> w.w = s0 lsr 11)
        device_chain.windows
    with
    | Some w -> w
    | None -> failf "the §2 device window is missing"
  in
  let dev_kid = Nmcore.Mkem.derive_kid ~rho_id ~pk:device_window.pk in
  if String.length dev_kid <> 16 then failf "device kid is not 16 bytes";

  (* --- ingest certificate signed by the device ----------------------- *)
  let ingest = ingest_cert device in
  let ingest_sig =
    Nmcore.Ed25519.sign ~seed:holder_sig_seed ~msg:(Cert.sig_input ingest)
  in
  cert "ingest check"
    (Cert.check ~now_s:s0 ~parent:(Some device) ~parent_is_root:false
       ~root_pub:ik_pub ~signature:ingest_sig
       ~verify:verify_fn ~grant:None
       ~anchor_fresh:(fun ~slot:_ ~root:_ -> true)
       ingest)
  |> fun () -> ();
  let ingest_id = Cert.cert_id ingest in
  if not (Cert.valid_at ingest s0 false) then failf "ingest is not valid at s0";

  (* --- mKEM group over [ARCH, device window] (§7.1) ------------------- *)
  let ctx =
    Nmcbor.Array
      [
        Nmcbor.Text "nm/v3/mkem";
        Nmcbor.Bytes mail_id;
        Nmcbor.Int 0;
        Nmcbor.Int s0;
      ]
  in
  let random n = String.init n (fun i -> Char.chr ((0x91 + i * 0x1D) land 0xFF)) in
  let header, shares =
    mkem "mkem encap"
      (Nmcore.Mkem.encap ~rho ~rho_id
         ~pks:[ arch_pk; device_window.pk ]
         ~ctx ~random)
  in
  if List.length shares <> 2 then failf "mKEM did not produce two shares";
  let grp = Nmcore.Mkem.grp_id header in

  (* --- NMC3 seal of meta and body ------------------------------------- *)
  let recipients =
    [ N.Mkem_t { grp; shares }; N.Sym_t { kid = vault_kid; vault_key } ]
  in
  let seal dek ctx obj_id salt plaintext =
    nmc "nmc3 seal"
      (T.seal ~dek ~suite ~ctx ~obj_id ~chunk:N.default_chunk ~s_created:s0
         ~origin:(N.Ingest ingest_id) ~salt ~recipients ~plaintext
         ~sign:(fun msg -> Nmcore.Ed25519.sign ~seed:ingest_sig_seed ~msg))
  in
  let meta = seal dek_meta "mail/meta" meta_id salt_meta meta_plain in
  let body = seal dek_body "mail/body" body_id salt_body rfc5322 in
  (* Wire round trip: the parser must accept exactly what the builder wrote. *)
  let meta = nmc "parse meta" (T.parse (nmc "serialise meta" (T.serialise meta))) in
  let body = nmc "parse body" (T.parse (nmc "serialise body" (T.serialise body))) in

  (* --- open both objects as the device (§8.3) ------------------------- *)
  let window_sk, _window_pk =
    mkem "window key"
      (Nmcore.Mkem.kem_from_seed ~rho ~seed:device_window.sk ~rho_id)
  in
  let dev_ss =
    match mkem "mkem decap" (Nmcore.Mkem.decap ~sk:window_sk ~header) with
    | [ ss ] -> ss
    | l -> failf "device decap returned %d shares" (List.length l)
  in
  let ss_for g kid =
    if String.equal g grp && String.equal kid dev_kid then Some dev_ss else None
  in
  let vault_key_of kid =
    if String.equal kid vault_kid then Some vault_key else None
  in
  let verify origin msg signature =
    match origin with
    | N.Ingest id when String.equal id ingest_id ->
        Nmcore.Ed25519.verify_bool ~pub:ingest_sig_pub ~msg ~signature
    | _ -> false
  in
  let meta_pt =
    nmc "open meta"
      (T.open_ meta ~ctx:"mail/meta" ~obj_id:meta_id ~ss_for
         ~vault_key:vault_key_of ~verify)
  in
  let body_pt =
    nmc "open body"
      (T.open_ body ~ctx:"mail/body" ~obj_id:body_id ~ss_for
         ~vault_key:vault_key_of ~verify)
  in
  if meta_pt <> meta_plain then failf "meta plaintext differs";
  if body_pt <> rfc5322 then failf "body plaintext differs";
  if not (Cert.valid_at ingest body.header.s_created false) then
    failf "ingest certificate not valid at the object's creation slot";

  (* --- §9.2 evidence and §9.3 checkpoints ----------------------------- *)
  let env =
    {
      Evidence.mail_from = "alice@example.org";
      rcpt_to = [ "bob@example.net" ];
      client_ip = "192.0.2.10";
      helo = "mx.example.org";
    }
  in
  let spf = { Evidence.result = "pass"; asserted = true } in
  let ev =
    evidence "evidence"
      (Evidence.create ~obj_id:body_id ~raw:rfc5322 ~env ~s_recv:s0
         ~anchor:(Some { Evidence.slot = s0; root = anchor_root })
         ~dns:[] ~spf ~arc:[] ())
  in
  if not (Evidence.raw_matches ev rfc5322) then failf "raw_hash does not match";
  let body_leaf =
    Evidence.leaf ev ~ctx:"mail/body" ~digest:body.trailer.digest ~s_created:s0
  in
  let meta_leaf =
    (* No evidence record for meta: its leaf binds the object's own values. *)
    Nmcore.Domain.hs "ingest-leaf"
      (Nmcbor.Array
         [
           Nmcbor.Bytes meta_id;
           Nmcbor.Text "mail/meta";
           Nmcbor.Bytes meta.trailer.digest;
           Nmcbor.Int s0;
         ])
  in
  let leaves = [ meta_leaf; body_leaf ] in
  let cp0 =
    checkpoint "cp0"
      (Checkpoint.make_first ~ingest_cert:ingest_id ~n:0 ~s_from:0 ~s_to:64
         ~leaves ~anchor:(Some { Checkpoint.slot = s0; root = anchor_root }) ())
  in
  let cp1 =
    checkpoint "cp1"
      (Checkpoint.make ~ingest_cert:ingest_id ~n:1 ~prev:(Checkpoint.hash cp0)
         ~s_from:64 ~s_to:128 ~leaves:[] ~anchor:None ())
  in
  let resign cp =
    (cp, Nmcore.Ed25519.sign ~seed:ingest_sig_seed ~msg:(Checkpoint.sig_input cp))
  in
  checkpoint "checkpoint chain"
    (Checkpoint.verify_chain
       ~check_sig:(fun cp signature ->
         Nmcore.Ed25519.verify_bool ~pub:ingest_sig_pub
           ~msg:(Checkpoint.sig_input cp) ~signature)
       ~leaves_of_range:(fun ~s_from ~s_to ->
         if s_from = 0 && s_to = 64 then leaves else [])
       [ resign cp0; resign cp1 ])
  |> fun () -> ();
  let proof =
    match Checkpoint.proof_of_leaves ~leaf:body_leaf leaves with
    | Some p -> p
    | None -> failf "no inclusion proof for the body leaf"
  in
  if not (Checkpoint.contains_with_leaves ~leaves ~leaf:body_leaf ~proof cp0) then
    failf "body leaf is not included in cp0";

  (* --- §16.2 log ------------------------------------------------------ *)
  let log_body what =
    Nmcbor.encode (Nmcbor.Map [ (Nmcbor.Text "what", Nmcbor.Text what) ])
  in
  let sign_with seed e = Nmcore.Ed25519.sign ~seed ~msg:(Log.sig_input e) in
  let e_cert =
    log "log cert_add"
      (Log.make ~s:s0 ~etype:Log.Cert_add ~body:(log_body "device") ())
  in
  let l1, _, _ = log "append cert_add" (Log.append ~sign:(sign_with ik_seed) e_cert []) in
  let e_cp =
    log "log ingest_cp"
      (Log.make ~prev:(Log.head_hash l1) ~s:(s0 + 1) ~etype:Log.Ingest_cp
         ~body:
           (Nmcbor.encode
              (Nmcbor.Map [ (Nmcbor.Text "cp", Nmcbor.Bytes (Checkpoint.hash cp0)) ]))
         ())
  in
  let l2, _, _ =
    log "append ingest_cp" (Log.append ~sign:(sign_with ingest_sig_seed) e_cp l1)
  in
  let e_counter =
    log "log countersign"
      (Log.make ~prev:(Log.head_hash l2) ~s:(s0 + 2) ~etype:Log.Countersign
         ~body:(log_body "cp0") ())
  in
  let entries, _, _ =
    log "append countersign" (Log.append ~sign:(sign_with holder_sig_seed) e_counter l2)
  in
  let pub_of = function
    | Log.Cert_add -> ik_pub
    | Log.Ingest_cp -> ingest_sig_pub
    | Log.Countersign -> holder_sig_pub
    | _ -> failf "unexpected log type"
  in
  let kind_of = function
    | Log.Cert_add -> Log.Signer_ceremony
    | Log.Ingest_cp -> Log.Signer_ingest
    | Log.Countersign -> Log.Signer_device
    | _ -> failf "unexpected log type"
  in
  log "log chain"
    (Log.verify_chain
       ~check_sig:(fun e signature ->
         Nmcore.Ed25519.verify_bool ~pub:(pub_of e.Log.etype)
           ~msg:(Log.sig_input e) ~signature)
       ~signer_kind:(fun e -> kind_of e.Log.etype) entries)
  |> fun () -> ();
  if Log.length entries <> 3 then failf "log length";
  let seen = Log.max_seen_of ~gen:1 ~seq:9 entries in
  let older = { seen with Log.length = seen.Log.length - 1 } in
  (match Log.check_not_rollback ~seen ~observed:older with
  | Error Log.Rollback_length -> ()
  | Error e -> failf "rollback: wrong error %s" (Log.error_to_string e)
  | Ok () -> failf "a shorter log was accepted as a rollback");
  let forked = { seen with Log.head = String.make 32 '\255' } in
  (match Log.check_not_rollback ~seen ~observed:forked with
  | Error Log.Forked_head -> ()
  | _ -> failf "a forked head was accepted");

  (* --- §5.2 step 5 backup path: ARCH opens the same group -------------- *)
  let find_wrap kid =
    let rec go = function
      | [] -> failf "no mKEM recipient entry for the kid"
      | N.Mkem m :: rest ->
          if String.equal m.grp grp then
            match List.assoc_opt kid m.entries with
            | Some ct -> ct
            | None -> go rest
          else go rest
      | _ :: rest -> go rest
    in
    go body.recipients
  in
  let unwrap ss kid =
    let ct = find_wrap kid in
    let key =
      Nmcore.Mkem.wrap_key ~ss ~grp_id:grp ~ctx_obj:(Nmcbor.Text "mail/body")
        ~obj_id:body_id
    in
    match
      Nmcore.Aes_gcm.open_ ~key ~nonce:zeros12 ~aad:(T.aad_of_header body.header) ct
    with
    | Ok dek -> dek
    | Error `Auth -> failf "wrapped DEK did not authenticate"
  in
  let arch_ss =
    match mkem "ARCH decap" (Nmcore.Mkem.decap ~sk:arch_sk ~header) with
    | [ ss ] -> ss
    | l -> failf "ARCH decap returned %d shares" (List.length l)
  in
  let dek_from_arch = unwrap arch_ss (Nmcore.Mkem.derive_kid ~rho_id ~pk:arch_pk) in
  let dek_from_device = unwrap dev_ss dev_kid in
  if dek_from_arch <> dek_body then failf "ARCH recovered a different DEK";
  if dek_from_device <> dek_body then failf "device recovered a different DEK";

  (* --- P16: the GC-invisible arena must be leak-free after the whole flow --- *)
  Nmbuf.check_leaks ();
  let nb = Nmbuf.stats () in
  Printf.printf
    "integration: nmbuf %d alloc(s) / %d free(s), live %d, high-water %d (%s)\n%!"
    nb.Nmbuf.allocs nb.frees nb.live_bytes nb.high_water Nmbuf.backend_name;

  (* --- summary -------------------------------------------------------- *)
  Printf.printf
    "integration: Root/device/ingest certs OK | %d-window chain | mKEM N=2 OK | \
     meta+body sealed/opened | evidence+2 checkpoints+inclusion OK | %d-entry log OK | \
     ARCH backup DEK matches\n%!"
    (List.length device_chain.windows) (Log.length entries)

let () =
  (try run () with Failure message ->
    Printf.eprintf "integration: FAIL: %s\n%!" message;
    exit 1);
  exit 0

