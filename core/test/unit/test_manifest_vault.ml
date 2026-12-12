(* Unit tests for Manifest (§16.1), Vault / Root hierarchy / DKIM selectors
   (§5.1, §8.1, §12.1), and Receive verification grading (§10.2–§10.3). *)

module M = Nmproto.Manifest
module V = Nmproto.Vault
module G = Nmproto.Verify_grade

let rs = String.init 32 (fun i -> Char.chr ((i * 13 + 7) land 0xff))
let zero32 = String.make 32 '\000'
let one32 = String.make 32 '\001'
let obj_id = String.init 16 (fun i -> Char.chr (i + 1))

let test_vault_and_root () =
  let rk = V.derive_root_keys ~rs ~gen:0 in
  Alcotest.(check int) "ik_seed 32 B" 32 (String.length rk.ik_seed);
  Alcotest.(check int) "ik_pub 32 B" 32 (String.length rk.ik_pub);
  Alcotest.(check int) "arch_pk 1186 B" 1186 (String.length rk.arch_pk);
  Alcotest.(check int) "arch_kid 16 B" 16 (String.length rk.arch_kid);
  Alcotest.(check int) "rho 32 B" 32 (String.length rk.rho);
  Alcotest.(check int) "rho_id 8 B" 8 (String.length rk.rho_id);
  (* Different gen produces different rho/rho_id but same IK *)
  let rk1 = V.derive_root_keys ~rs ~gen:1 in
  Alcotest.(check string) "IK invariant across gen" rk.ik_pub rk1.ik_pub;
  Alcotest.(check bool) "rho changes with gen" true (rk.rho <> rk1.rho);
  Alcotest.(check bool) "rho_id changes with gen" true (rk.rho_id <> rk1.rho_id);
  (* Vault kid & DEK wrap/unwrap *)
  let vkey = String.init 32 (fun i -> Char.chr ((i * 5 + 3) land 0xff)) in
  let kid = V.vault_kid ~epoch:238 ~vv:1 ~vault_key:vkey in
  Alcotest.(check int) "vault kid 16 B" 16 (String.length kid);
  let kid2 = V.vault_kid ~epoch:238 ~vv:2 ~vault_key:vkey in
  Alcotest.(check bool) "vv changes vault kid" true (kid <> kid2);
  let nonce = String.make 12 '\042' in
  let aad = Nmcore.Sha256.digest "header-bytes" in
  let dek = String.init 32 (fun i -> Char.chr (255 - i)) in
  let ct = V.wrap_dek ~vault_key:vkey ~obj_id ~nonce ~aad ~dek in
  Alcotest.(check int) "wrapped DEK 48 B" 48 (String.length ct);
  (match V.unwrap_dek ~vault_key:vkey ~obj_id ~nonce ~aad ~ct with
   | Ok got -> Alcotest.(check string) "unwrapped DEK matches" dek got
   | Error `Auth -> Alcotest.fail "unwrap_dek failed");
  (match V.unwrap_dek ~vault_key:vkey ~obj_id ~nonce ~aad:(aad ^ "x") ~ct with
   | Error `Auth -> ()
   | Ok _ -> Alcotest.fail "tampered AAD must fail");
  (* DKIM selectors (§12.1) *)
  let sel_e = V.selector_ed ~gen:0 ~cert_hash:one32 ~ed_pub:rk.ik_pub in
  let sel_r = V.selector_rsa ~gen:0 ~cert_hash:one32 ~rsa_spki:"rsa-spki-der" in
  Alcotest.(check int) "sel_ed length (nm + 8 + e = 11)" 11 (String.length sel_e);
  Alcotest.(check int) "sel_rsa length (nm + 8 + r = 11)" 11 (String.length sel_r);
  Alcotest.(check string) "sel_ed prefix" "nm" (String.sub sel_e 0 2);
  Alcotest.(check char) "sel_ed suffix" 'e' sel_e.[10];
  Alcotest.(check char) "sel_rsa suffix" 'r' sel_r.[10];
  Alcotest.(check bool) "sel_ed != sel_rsa" true (sel_e <> sel_r)

let sample_manifest rk : M.t =
  let rho0, rid0 = V.derive_rho ~rs ~gen:0 in
  let rho1, rid1 = V.derive_rho ~rs ~gen:1 in
  {
    v = 3;
    gen = 1;
    seq = 4;
    not_after_slot = 15_708_160;
    ik_pub = rk.V.ik_pub;
    archive = { kid = rk.arch_kid; pk = rk.arch_pk };
    mkem =
      {
        kem_id = 0xFF01;
        current = rid1;
        rhos =
          [
            { gen = 0; rho_id = rid0; rho = rho0 };
            { gen = 1; rho_id = rid1; rho = rho1 };
          ];
      };
    release_pin =
      {
        sigstore_identity = "https://github.com/cheese233/nerdmail/.github/workflows/release.yml";
        release_key_pub = one32;
        min_version = "3.0.0";
        nmcore_exports_hash = zero32;
      };
    suites = [ 0x0001; 0x0002 ];
    certs = [ "cert-cbor-0" ];
    grants = [];
    vault = [ { e = 238; vv = 1; kid = obj_id } ];
    dkim =
      [
        {
          cert_hash = one32;
          sel_ed = "nmaaaaaaaa" ^ "e";
          sel_rsa = "nmbbbbbbbb" ^ "r";
          state = M.Active;
        };
      ];
    dns_trust = { root_ksk = [ "ksk-20326" ] };
    lc_trust = { epoch = 487_765; root = one32; slot = 15_608_480 };
    log_head = zero32;
  }

let test_manifest () =
  let rk = V.derive_root_keys ~rs ~gen:1 in
  let m = sample_manifest rk in
  let signed =
    match M.sign ~ik_seed:rk.ik_seed m with
    | Ok s -> s
    | Error e -> Alcotest.fail (M.error_to_string e)
  in
  let wire = M.encode_signed signed in
  let decoded =
    match M.decode_signed wire with
    | Ok s -> s
    | Error e -> Alcotest.fail (M.error_to_string e)
  in
  Alcotest.(check bool) "roundtrip equal" true (decoded = signed);
  (match M.verify ~expected_ik_pub:rk.ik_pub decoded with
   | Ok () -> ()
   | Error e -> Alcotest.fail (M.error_to_string e));
  (* Wrong IK rejected *)
  (match M.verify ~expected_ik_pub:one32 decoded with
   | Error M.Bad_signature -> ()
   | _ -> Alcotest.fail "wrong IK must fail");
  (* Tampered seq rejected *)
  let tampered = { decoded with base = { decoded.base with seq = 5 } } in
  (match M.verify ~expected_ik_pub:rk.ik_pub tampered with
   | Error M.Bad_signature -> ()
   | _ -> Alcotest.fail "tampered manifest must fail");
  (* Monotonicity / anti-rollback *)
  let next_seq = { m with seq = 5 } in
  let next_gen = { m with gen = 2; seq = 0 } in
  let prev_seq = { m with seq = 3 } in
  let prev_gen = { m with gen = 0; seq = 99 } in
  Alcotest.(check bool) "same ok" true (M.check_monotonic ~prev:m ~next:m = Ok ());
  Alcotest.(check bool) "seq+1 ok" true (M.check_monotonic ~prev:m ~next:next_seq = Ok ());
  Alcotest.(check bool) "gen+1 ok" true (M.check_monotonic ~prev:m ~next:next_gen = Ok ());
  Alcotest.(check bool) "seq rollback" true
    (M.check_monotonic ~prev:m ~next:prev_seq = Error M.Rollback);
  Alcotest.(check bool) "gen rollback" true
    (M.check_monotonic ~prev:m ~next:prev_gen = Error M.Rollback);
  (* Historical RHO lookup *)
  let _, rid0 = V.derive_rho ~rs ~gen:0 in
  Alcotest.(check bool) "historical rho found" true (M.find_rho m ~rho_id:rid0 <> None);
  Alcotest.(check bool) "unknown rho absent" true
    (M.find_rho m ~rho_id:(String.make 8 '\255') = None)

let test_verify_grade () =
  let tv =
    G.check_time ~t_lo:1000 ~t_hi:1050 ~s_recv:1010 ~anchor_canonical:true
      ~ingest_cert_valid:true
  in
  Alcotest.(check bool) "time ok" true tv.ok;
  Alcotest.(check bool) "not wide" false tv.wide_window;
  let tv_wide =
    G.check_time ~t_lo:1000 ~t_hi:2000 ~s_recv:1010 ~anchor_canonical:true
      ~ingest_cert_valid:true
  in
  Alcotest.(check bool) "wide window ok" true tv_wide.ok;
  Alcotest.(check bool) "wide window flagged" true tv_wide.wide_window;
  let tv_stale =
    G.check_time ~t_lo:1000 ~t_hi:1050 ~s_recv:1033 ~anchor_canonical:true
      ~ingest_cert_valid:true
  in
  Alcotest.(check bool) "exceeds delta fails" false tv_stale.ok;
  (* §10.3 5-level grading *)
  let check_g name want got =
    Alcotest.(check string) name (G.grade_to_string want) (G.grade_to_string got)
  in
  check_g "independent" G.Independent_verified
    (G.evaluate ~raw_hash_ok:true ~dkim_ok:true ~dmarc_aligned:true ~dnssec:G.Secure
       ~time_ok:true ~ingest_cert_valid:true ~anchor_present:true ~dns_split:false);
  check_g "platform attested" G.Platform_attested
    (G.evaluate ~raw_hash_ok:true ~dkim_ok:true ~dmarc_aligned:true ~dnssec:G.Insecure
       ~time_ok:true ~ingest_cert_valid:true ~anchor_present:true ~dns_split:false);
  check_g "weak (split)" G.Weak_attested
    (G.evaluate ~raw_hash_ok:true ~dkim_ok:true ~dmarc_aligned:true ~dnssec:G.Insecure
       ~time_ok:true ~ingest_cert_valid:true ~anchor_present:true ~dns_split:true);
  check_g "weak (no anchor)" G.Weak_attested
    (G.evaluate ~raw_hash_ok:true ~dkim_ok:true ~dmarc_aligned:true ~dnssec:G.Insecure
       ~time_ok:false ~ingest_cert_valid:true ~anchor_present:false ~dns_split:false);
  check_g "unaligned" G.Unaligned
    (G.evaluate ~raw_hash_ok:true ~dkim_ok:true ~dmarc_aligned:false ~dnssec:G.Secure
       ~time_ok:true ~ingest_cert_valid:true ~anchor_present:true ~dns_split:false);
  check_g "failed (bogus)" G.Failed
    (G.evaluate ~raw_hash_ok:true ~dkim_ok:true ~dmarc_aligned:true ~dnssec:G.Bogus
       ~time_ok:true ~ingest_cert_valid:true ~anchor_present:true ~dns_split:false);
  check_g "failed (raw_hash)" G.Failed
    (G.evaluate ~raw_hash_ok:false ~dkim_ok:true ~dmarc_aligned:true ~dnssec:G.Secure
       ~time_ok:true ~ingest_cert_valid:true ~anchor_present:true ~dns_split:false)

let () =
  Alcotest.run "manifest_vault_grade"
    [
      ("vault", [ Alcotest.test_case "root hierarchy, vault wrap, DKIM selectors" `Quick test_vault_and_root ]);
      ("manifest", [ Alcotest.test_case "encode/sign/verify/rollback/rho" `Quick test_manifest ]);
      ("grade", [ Alcotest.test_case "§10.2 time check & §10.3 grading" `Quick test_verify_grade ]);
    ]
