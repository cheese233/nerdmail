(** Tests for the extracted verified core (lib/nmverified_ocaml).

    Three kinds of test:

    1. the worked examples of spec §2 and the constant table, as concrete values
       (these also validate the extraction of numerals and arithmetic);
    2. property tests: the extracted function and an independent OCaml
       transcription must agree on pseudo-random inputs (fixed seeds, so runs are
       reproducible).  This is the guard against extraction mistakes;
    3. the certificate rule matrix R1-R11 of spec §6.3 with positive and negative
       cases, the Root -> device -> agent inheritance chain, and grant-deadline
       containment of spec §6.3 R10.

    The certificate values are the spec §2 example session
    (2026-11-08 08:18:35 UTC, s = 15,608,491). *)

open NmTime
open NmPerms
open NmCert

let check_int = Alcotest.(check int)
let check_bool = Alcotest.(check bool)

(* -------------------------------------------------------------------------- *)
(* Constructors                                                               *)
(* -------------------------------------------------------------------------- *)

let mk_perms ?(ri = false) ?(rb = false) ?(v = false) ?(se = false)
    ?(sn = false) ?(sw = false) ?(dr = false) ?(ig = false) ?(dn = false)
    ?(ad = false) ?(del = 0) ?hf ?ss () =
  { read_inbound = ri; read_body = rb; vault = v; search = se; send = sn;
    state_write = sw; draft = dr; ingest = ig; dns = dn; admin = ad;
    delegate = del; hist_from_e = hf; since_s = ss }

let mk_cert ?(role = Device) ?(is_root = false) ?(parent_hash = "")
    ?(parent_ok = true) ?(sig_ok = true) ?(grant_hash = None)
    ?(grant_ok = false) ?(grant_not_after = None) ?(holder_sig = "")
    ?(holder_kem = "") ?(k = 11) ?(w_first = 0) ?(w_last = 0)
    ?(anchor_slot = 0) ?(perms = full_perms) ?(pk_root = None) () =
  { role; is_root; parent_hash; parent_ok; sig_ok; grant_hash; grant_ok;
    grant_not_after; holder_sig; holder_kem; k; w_first; w_last;
    anchor_slot; perms; pk_root }

(* The worked example of spec §2. *)
let s = 15_608_491
let genesis = 1_606_824_023
let p11 = 2_048
let p6 = 64

let device_cert =
  mk_cert ~k:11 ~w_first:7621 ~w_last:7669 ~anchor_slot:s ~perms:full_perms ()

let agent_cert =
  mk_cert ~role:Agent ~k:6 ~w_first:243_882 ~w_last:243_883
    ~anchor_slot:s ~perms:agent_read_perms ~grant_ok:true
    ~grant_hash:(Some "grant") ~grant_not_after:(Some 15_615_680) ()

(* ingest certificate under the same device: two k=11 windows (4096 slots) *)
let ingest_cert =
  mk_cert ~role:Ingest ~k:11 ~w_first:7621 ~w_last:7622 ~anchor_slot:s
    ~perms:ingest_perms ()

(* Device presets are not usable as an agent grant: they keep vault / search. *)
let readonly_device =
  mk_cert ~k:11 ~w_first:7621 ~w_last:7669 ~anchor_slot:s
    ~perms:readonly_perms ()

(* A device that may delegate but has no read.body and no ingest right. *)
let perms_meta_write = mk_perms ~ri:true ~del:1 ()

let meta_device =
  mk_cert ~k:11 ~w_first:7621 ~w_last:7669 ~anchor_slot:s
    ~perms:perms_meta_write ()

let perms_no_ingest =
  mk_perms ~ri:true ~rb:true ~v:true ~se:true ~sn:true ~sw:true ~dr:true
    ~ig:false ~dn:true ~ad:true ~del:1 ()

let no_ingest_device =
  mk_cert ~k:11 ~w_first:7621 ~w_last:7669 ~anchor_slot:s
    ~perms:perms_no_ingest ()

(* -------------------------------------------------------------------------- *)
(* 1. spec §2 examples, constants and expressions                             *)
(* -------------------------------------------------------------------------- *)

let test_examples =
  let cases =
    [ "align_down 15709291 11", (fun () -> check_int "align_down" 15_708_160 (align_down 15_709_291 11));
      "win 15608491 11", (fun () -> check_int "win" 7_621 (win s 11));
      "win 15708160 11", (fun () -> check_int "win last" 7_670 (win 15_708_160 11));
      "window_count 11", (fun () -> check_int "window_count" 49 (window_count 11 s 15_708_160));
      "align_down 15615691 6", (fun () -> check_int "align_down agent" 15_615_680 (align_down 15_615_691 6));
      "win 15608491 6", (fun () -> check_int "win agent" 243_882 (win s 6));
      "not_after_of 6 243883", (fun () -> check_int "agent not_after" 15_608_576 (not_after_of 6 243_883));
      "expired before", (fun () -> check_bool "not expired" false (expired s 15_608_576));
      "expired at deadline", (fun () -> check_bool "expired" true (expired 15_608_576 15_608_576));
      "start_of 11 7621", (fun () -> check_int "start device" 15_607_808 (start_of 11 7621));
      "start_of 6 243882", (fun () -> check_int "start agent" 15_608_448 (start_of 6 243_882));
      "device lifetime ok", (fun () -> check_bool "lifetime_ok" true (lifetime_ok coq_MAX_DEV 11 7621 7669));
      "device lifetime value", (fun () -> check_int "lifetime" 100_352 (not_after_of 11 7669 - start_of 11 7621));
      "pow2", (fun () -> check_int "pow2 11" 2_048 (pow2 11)) ]
  in
  List.map (fun (name, f) -> Alcotest.test_case name `Quick f) cases

let test_constants =
  let cases =
    [ "GENESIS_TIME", (fun () -> check_int "genesis" genesis coq_GENESIS_TIME);
      "SECONDS_PER_SLOT", (fun () -> check_int "slot" 12 coq_SECONDS_PER_SLOT);
      "SLOTS_PER_EPOCH", (fun () -> check_int "epoch" 32 coq_SLOTS_PER_EPOCH);
      "K_AGENT", (fun () -> check_int "k_agent" 6 coq_K_AGENT);
      "AGENT_SPAN", (fun () -> check_int "agent_span" 2 coq_AGENT_SPAN);
      "K_DEV", (fun () -> check_int "k_dev" 11 coq_K_DEV);
      "K_VAULT", (fun () -> check_int "k_vault" 16 coq_K_VAULT);
      "MAX_DEV", (fun () -> check_int "max_dev" 262_144 coq_MAX_DEV);
      "MAX_INGEST", (fun () -> check_int "max_ingest" 8_192 coq_MAX_INGEST);
      "G_REV", (fun () -> check_int "g_rev" 65_536 coq_G_REV);
      "G_PUB", (fun () -> check_int "g_pub" 65_536 coq_G_PUB);
      "DELTA", (fun () -> check_int "delta" 32 coq_DELTA);
      "ROOT_K", (fun () -> check_int "root k" 32 coq_ROOT_K);
      "root start", (fun () -> check_int "root start" 0 (start root));
      "root not_after", (fun () -> check_int "root not_after" 4_294_967_296 (not_after root));
      "slot_at", (fun () -> check_int "slot_at 1794125915" 15_608_491 (slot_at 1_794_125_915));
      "slot_at genesis", (fun () -> check_int "slot_at genesis" 0 (slot_at genesis)) ]
  in
  List.map (fun (name, f) -> Alcotest.test_case name `Quick f) cases

(* -------------------------------------------------------------------------- *)
(* 2. Property tests: extracted code vs an independent transcription          *)
(* -------------------------------------------------------------------------- *)

let rng = lazy (Random.State.make [| 0x5EED_C0DE |])

let rand st lo hi = lo + Random.State.int st (hi - lo + 1)

let ref_align_down t k =
  let p = 1 lsl k in
  (t / p) * p

let ref_win s k = s lsr k

let ref_window_count k s na =
  let p = 1 lsl k in
  let hi = (max 0 (na - 1)) / p in
  let lo = s / p in
  max 0 (hi - lo) + 1

let ref_start_of k w = w lsl k
let ref_not_after_of k w = (w + 1) lsl k

let ref_lifetime_ok mx k wf wl =
  let na = ref_not_after_of k wl in
  let st = ref_start_of k wf in
  max 0 (na - st) <= mx

let test_time_properties () =
  let st = Lazy.force rng in
  for _ = 1 to 2_000 do
    let t = rand st 0 40_000_000 in
    let k = rand st 0 20 in
    check_int "align_down" (ref_align_down t k) (align_down t k);
    check_bool "align_down <= t" true (align_down t k <= t);
    check_bool "align_down next window" true (t < align_down t k + pow2 k);
    check_int "align_down idempotent" (align_down t k) (align_down (align_down t k) k);
    check_int "win" (ref_win t k) (win t k);
    check_int "start_of" (ref_start_of k t) (start_of k t);
    check_int "not_after_of" (ref_not_after_of k t) (not_after_of k t);
    check_bool "start <= not_after" true (start_of k t <= not_after_of k t);
    let s' = rand st 0 40_000_000 in
    check_bool "win mono" true (if t <= s' then win t k <= win s' k else true);
    let na = rand st 0 40_000_000 in
    check_int "window_count" (ref_window_count k t na) (window_count k t na);
    let wl = rand st 0 200_000 in
    let wf = rand st 0 200_000 in
    let mx = rand st 0 262_144 in
    check_bool "lifetime_ok" (ref_lifetime_ok mx k wf wl = true)
      (lifetime_ok mx k wf wl);
    let now = rand st genesis (genesis + 1_000_000_000) in
    check_int "slot_at" ((now - genesis) / 12) (slot_at now);
    check_bool "expired" (na <= t) (expired t na)
  done

let test_valid_at_properties () =
  let st = Lazy.force rng in
  for _ = 1 to 1_000 do
    let k = rand st 0 20 in
    let wf = rand st 0 400_000 in
    let wl = wf + rand st 0 100 in
    let cert = mk_cert ~k ~w_first:wf ~w_last:wl ~anchor_slot:s () in
    let at = rand st 0 40_000_000 in
    let revoked = Random.State.bool st in
    let expected =
      start cert <= at && at < not_after cert && not revoked
    in
    check_bool "valid_at" expected (valid_at cert at revoked)
  done

let ref_lower_bound_sub a b =
  match b with
  | None -> true
  | Some b -> (match a with None -> false | Some a -> b <= a)

let ref_subset p q =
  ((not p.read_inbound) || q.read_inbound)
  && ((not p.read_body) || q.read_body)
  && ((not p.vault) || q.vault)
  && ((not p.search) || q.search)
  && ((not p.send) || q.send)
  && ((not p.state_write) || q.state_write)
  && ((not p.draft) || q.draft)
  && ((not p.ingest) || q.ingest)
  && ((not p.dns) || q.dns)
  && ((not p.admin) || q.admin)
  && p.delegate <= q.delegate
  && ref_lower_bound_sub p.hist_from_e q.hist_from_e
  && ref_lower_bound_sub p.since_s q.since_s

let ref_agent_perms_ok p =
  (not p.vault) && (not p.search) && (not p.send) && (not p.ingest)
  && (not p.dns) && (not p.admin) && (not p.state_write)
  && p.delegate = 0

let rand_opt st =
  if Random.State.bool st then None else Some (rand st 0 1_000)

let rand_perms st =
  mk_perms ~ri:(Random.State.bool st) ~rb:(Random.State.bool st)
    ~v:(Random.State.bool st) ~se:(Random.State.bool st)
    ~sn:(Random.State.bool st) ~sw:(Random.State.bool st)
    ~dr:(Random.State.bool st) ~ig:(Random.State.bool st)
    ~dn:(Random.State.bool st) ~ad:(Random.State.bool st)
    ~del:(rand st 0 300) ?hf:(rand_opt st) ?ss:(rand_opt st) ()

let test_perm_properties () =
  let st = Lazy.force rng in
  for _ = 1 to 2_000 do
    let a = rand_perms st in
    let b = rand_perms st in
    let c = rand_perms st in
    check_bool "subset reference" (ref_subset a b) (subset a b);
    check_bool "subset refl" true (subset a a);
    check_bool "agent_perms_ok reference"
      (ref_agent_perms_ok a) (agent_perms_ok a);
    if subset a b && subset b c then
      check_bool "subset trans" true (subset a c);
    if subset a b && subset b a then
      check_bool "subset antisym" true (a = b)
  done

(* -------------------------------------------------------------------------- *)
(* 3. Permission lattice: concrete cases                                      *)
(* -------------------------------------------------------------------------- *)

let test_perm_concrete =
  let cases =
    [ "readonly subset full", (fun () -> check_bool "subset" true (subset readonly_perms full_perms));
      "metadata subset readonly", (fun () -> check_bool "subset" true (subset metadata_perms readonly_perms));
      "agent read subset full", (fun () -> check_bool "subset" true (subset agent_read_perms full_perms));
      "full not subset metadata", (fun () -> check_bool "subset" false (subset full_perms metadata_perms));
      "agent perms ok", (fun () -> check_bool "agent" true (agent_perms_ok agent_read_perms));
      "readonly is not agent ok", (fun () -> check_bool "agent" false (agent_perms_ok readonly_perms));
      "full is not agent ok", (fun () -> check_bool "agent" false (agent_perms_ok full_perms));
      "delegate monotone", (fun () -> check_bool "delegate" true (subset (mk_perms ~del:1 ()) (mk_perms ~del:3 ())));
      "delegate not monotone", (fun () -> check_bool "delegate" false (subset (mk_perms ~del:3 ()) (mk_perms ~del:1 ())));
      "lower bound omitted is top", (fun () -> check_bool "hist" true (subset (mk_perms ?hf:(Some 7) ()) (mk_perms ())));
      "lower bound None needs None", (fun () -> check_bool "hist" false (subset (mk_perms ()) (mk_perms ?hf:(Some 7) ())));
      "lower bound may grow", (fun () -> check_bool "hist" true (subset (mk_perms ?hf:(Some 9) ()) (mk_perms ?hf:(Some 7) ())));
      "lower bound may not shrink", (fun () -> check_bool "hist" false (subset (mk_perms ?hf:(Some 5) ()) (mk_perms ?hf:(Some 7) ())));
      "since_s direction", (fun () -> check_bool "since" true (subset (mk_perms ?ss:(Some 100) ()) (mk_perms ?ss:(Some 10) ())));
      "ingest perms", (fun () -> check_bool "ingest" true (ingest_only ingest_perms));
      "ingest perms not empty", (fun () -> check_bool "ingest" false (ingest_only (mk_perms ())));
      "full is not ingest", (fun () -> check_bool "ingest" false (ingest_only full_perms));
      "role_eqb same", (fun () -> check_bool "role" true (role_eqb Device Device));
      "role_eqb diff", (fun () -> check_bool "role" false (role_eqb Device Agent)) ]
  in
  List.map (fun (name, f) -> Alcotest.test_case name `Quick f) cases

(* -------------------------------------------------------------------------- *)
(* 4. Certificate rules R1-R11                                                *)
(* -------------------------------------------------------------------------- *)

let expect name expected parent child =
  Alcotest.test_case name `Quick (fun () ->
      check_bool name expected (check parent child))

let test_rules_positive =
  [ expect "root -> device" true root device_cert;
    expect "root -> readonly device" true root readonly_device;
    expect "device -> agent" true device_cert agent_cert;
    expect "device -> ingest" true device_cert ingest_cert;
    expect "device -> metadata-write agent" true meta_device
      (mk_cert ~role:Agent ~k:6 ~w_first:243_882 ~w_last:243_883
         ~anchor_slot:s ~perms:(mk_perms ~ri:true ~del:0 ()) ~grant_ok:true
         ~grant_not_after:(Some 15_615_680) ()) ]

let test_rules_negative =
  let device_with ?(parent_ok = true) ?(sig_ok = true) ?(k = 11)
      ?(w_first = 7621) ?(w_last = 7669) ?(anchor_slot = s)
      ?(perms = full_perms) () =
    mk_cert ~k ~w_first ~w_last ~anchor_slot ~perms ~parent_ok ~sig_ok ()
  in
  let agent_with ?(role = Agent) ?(k = 6) ?(w_first = 243_882)
      ?(w_last = 243_883) ?(anchor_slot = s) ?(perms = agent_read_perms)
      ?(grant_ok = true) ?(grant_not_after = Some 15_615_680) () =
    mk_cert ~role ~k ~w_first ~w_last ~anchor_slot ~perms ~grant_ok
      ~grant_not_after ~grant_hash:(Some "grant") ()
  in
  [ (* R1 / R2 *)
    expect "R1 parent hash mismatch" false root (device_with ~parent_ok:false ());
    expect "R2 bad signature" false root (device_with ~sig_ok:false ());
    (* R3: delegation budget *)
    expect "R3 device delegate 255" false root (device_with ~perms:(mk_perms ~del:255 ~ri:true ()) ());
    (* R4 / R5: window order and containment *)
    expect "R4 inverted window" false root (device_with ~w_first:7669 ~w_last:7621 ());
    expect "R5 child outlives parent" false device_cert
      (agent_with ~w_first:243_882 ~w_last:250_000 ~grant_not_after:(Some 20_000_000) ());
    (* R7: anchor rules *)
    expect "R7 anchor after window start" false root
      (device_with ~anchor_slot:15_609_856 ());
    expect "R7 anchor decreases" false device_cert
      (mk_cert ~role:Agent ~k:6 ~w_first:243_882 ~w_last:243_883
         ~anchor_slot:15_600_000 ~perms:agent_read_perms ~grant_ok:true
         ~grant_not_after:(Some 15_615_680) ());
    (* R9: device rules *)
    expect "R9 device k=10" false root (device_with ~k:10 ());
    expect "R9 device k=12" false root (device_with ~k:12 ());
    expect "R9 device lifetime too long" false root
      (device_with ~w_first:7621 ~w_last:7749 ());
    expect "R9 device under device" false device_cert
      (device_with ~perms:readonly_perms ());
    (* R10: agent rules *)
    expect "R10 agent under root" false root (agent_with ());
    expect "R10 agent k=7" false device_cert
      (agent_with ~k:7 ~w_first:121_936 ~w_last:121_936 ());
    expect "R10 agent span 3 windows" false device_cert
      (agent_with ~w_first:243_882 ~w_last:243_884 ~grant_not_after:(Some 15_615_680) ());
    expect "R10 agent without grant" false device_cert
      (agent_with ~grant_ok:false ());
    expect "R10 agent past grant deadline" false device_cert
      (agent_with ~grant_not_after:(Some 15_608_575) ());
    expect "R10 agent with vault" false device_cert
      (agent_with ~perms:(mk_perms ~ri:true ~rb:true ~v:true ~del:0 ()) ());
    expect "R6 agent reads body where parent cannot" false meta_device
      (mk_cert ~role:Agent ~k:6 ~w_first:243_882 ~w_last:243_883
         ~anchor_slot:s ~perms:(mk_perms ~ri:true ~rb:true ~del:0 ())
         ~grant_ok:true ~grant_not_after:(Some 15_615_680) ());
    (* R11: ingest rules *)
    expect "R11 ingest k=6" false device_cert
      (mk_cert ~role:Ingest ~k:6 ~w_first:243_882 ~w_last:243_883
         ~anchor_slot:s ~perms:ingest_perms ());
    expect "R11 ingest lifetime too long" false device_cert
      (mk_cert ~role:Ingest ~k:11 ~w_first:7621 ~w_last:7625
         ~anchor_slot:s ~perms:ingest_perms ());
    expect "R11 ingest with read body" false device_cert
      (mk_cert ~role:Ingest ~k:11 ~w_first:7621 ~w_last:7622
         ~anchor_slot:s ~perms:(mk_perms ~ig:true ~rb:true ()) ());
    expect "R11 ingest with pk_root" false device_cert
      (mk_cert ~role:Ingest ~k:11 ~w_first:7621 ~w_last:7622
         ~anchor_slot:s ~perms:ingest_perms ~pk_root:(Some "mth") ());
    expect "R3 ingest parent lacks ingest" false no_ingest_device
      (mk_cert ~role:Ingest ~k:11 ~w_first:7621 ~w_last:7622
         ~anchor_slot:s ~perms:ingest_perms ());
    (* parent/child swapped *)
    expect "swapped chain" false agent_cert device_cert ]

(* -------------------------------------------------------------------------- *)
(* 5. Inheritance along the Root -> device -> agent chain                     *)
(* -------------------------------------------------------------------------- *)

let test_inheritance =
  let cases =
    [ "chain links", (fun () ->
          check_bool "root->device" true (check root device_cert);
          check_bool "device->agent" true (check device_cert agent_cert));
      "window containment", (fun () ->
          check_bool "root start <= device start" true
            (start root <= start device_cert);
          check_bool "device start <= agent start" true
            (start device_cert <= start agent_cert);
          check_bool "agent not_after <= device not_after" true
            (not_after agent_cert <= not_after device_cert);
          check_bool "device not_after <= root not_after" true
            (not_after device_cert <= not_after root));
      "validity at s", (fun () ->
          check_bool "device valid" true (valid_at device_cert s false);
          check_bool "agent valid" true (valid_at agent_cert s false));
      "child expires first", (fun () ->
          let t = not_after agent_cert in
          check_bool "agent expired" false (valid_at agent_cert t false);
          check_bool "device still valid" true (valid_at device_cert t false));
      "child starts later", (fun () ->
          check_bool "agent not yet valid" false
            (valid_at agent_cert (start agent_cert - 1) false);
          check_bool "device already valid" true
            (valid_at device_cert (start agent_cert - 1) false));
      "expiry boundary", (fun () ->
          check_bool "device valid before deadline" true
            (valid_at device_cert (not_after device_cert - 1) false);
          check_bool "device expired at deadline" false
            (valid_at device_cert (not_after device_cert) false);
          check_bool "agent expired at parent deadline" false
            (valid_at agent_cert (not_after device_cert) false));
      "revocation wins", (fun () ->
          check_bool "agent revoked" false (valid_at agent_cert s true);
          check_bool "device revoked" false (valid_at device_cert s true)) ]
  in
  List.map (fun (name, f) -> Alcotest.test_case name `Quick f) cases

(* -------------------------------------------------------------------------- *)
(* 6. Grant deadline containment (spec §6.3 R10)                              *)
(* -------------------------------------------------------------------------- *)

let test_grant =
  let grant_deadline = 15_615_680 in
  let cases =
    [ "agent inside grant", (fun () ->
          check_bool "grant data present" true
            (grant_not_after agent_cert = Some grant_deadline);
          check_bool "certificate ends before grant" true
            (not_after agent_cert <= grant_deadline));
      "grant contains every valid slot", (fun () ->
          List.iter
            (fun t ->
              if t < not_after agent_cert then
                check_bool "s < grant deadline" true (t < grant_deadline))
            [ start agent_cert; s; not_after agent_cert - 1 ]);
      "no slot after the grant", (fun () ->
          check_bool "agent invalid past grant" false
            (let t = grant_deadline in
             valid_at agent_cert t false));
      "grant deadline is enforced by check", (fun () ->
          let too_early =
            mk_cert ~role:Agent ~k:6 ~w_first:243_882 ~w_last:243_883
              ~anchor_slot:s ~perms:agent_read_perms ~grant_ok:true
              ~grant_not_after:(Some (not_after agent_cert - 1)) ()
          in
          check_bool "deadline before not_after rejected" false
            (check device_cert too_early));
      "agent certificates never outlive the grant", (fun () ->
          let g = match grant_not_after agent_cert with
            | Some g -> g
            | None -> Alcotest.fail "agent certificate has no grant deadline"
          in
          for t = start agent_cert to not_after agent_cert - 1 do
            if valid_at agent_cert t false then
              check_bool "s < g" true (t < g)
          done) ]
  in
  List.map (fun (name, f) -> Alcotest.test_case name `Quick f) cases

(* -------------------------------------------------------------------------- *)

let () =
  Alcotest.run "nmverified"
    [ ("spec §2 examples", test_examples);
      ("constants", test_constants);
      ("time algebra (property)", [ Alcotest.test_case "time" `Quick test_time_properties ]);
      ("valid_at (property)", [ Alcotest.test_case "valid_at" `Quick test_valid_at_properties ]);
      ("permission lattice (property)", [ Alcotest.test_case "subset" `Quick test_perm_properties ]);
      ("permission lattice", test_perm_concrete);
      ("certificate rules (positive)", test_rules_positive);
      ("certificate rules (negative)", test_rules_negative);
      ("inheritance", test_inheritance);
      ("grant deadline", test_grant) ]
