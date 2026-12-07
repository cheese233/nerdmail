(* Unit tests for lib/nmlc: Coq NmLc rules, BLS12-381, SSZ, and Ethereum Beacon
   Chain Light Client across pre-Electra (Deneb) and Electra forks (§15.2). *)

module Fp = Nmlc.Bls12_381_fp
module Bls = Nmlc.Bls12_381
module Ssz = Nmlc.Ssz
module Lc = Nmlc.Light_client

let of_hex s =
  match Nmcore.Bytes_util.hex_decode s with
  | Ok v -> v
  | Error `Hex -> Alcotest.fail "bad hex"

let hex = Nmcore.Bytes_util.hex_encode

(* Build a valid SSZ Merkle tree of [depth] with [leaf] at [index], returning
   (root, branch).  Sibling nodes are deterministic non-zero hashes. *)
let make_merkle_proof ~depth ~index ~leaf : string * string list =
  let rec go i cur acc =
    if i = depth then (cur, List.rev acc)
    else
      let sib = Nmcore.Sha256.digest (Printf.sprintf "sib-%d-%d" depth i) in
      let bit = (index lsr i) land 1 in
      let next = if bit = 1 then Ssz.hash_pair sib cur else Ssz.hash_pair cur sib in
      go (i + 1) next (sib :: acc)
  in
  go 0 leaf []

(* ------------------------------------------------------------------ *)
(* 1. Coq NmLc verified rules                                          *)
(* ------------------------------------------------------------------ *)

let test_nmlc_rules () =
  (* Fork gindex tables (§15.2) *)
  Alcotest.(check int) "Deneb FINALIZED_ROOT" 105 (NmLc.finalized_root_gindex NmLc.Deneb);
  Alcotest.(check int) "Deneb CURRENT_SC" 54 (NmLc.current_sync_committee_gindex NmLc.Deneb);
  Alcotest.(check int) "Deneb NEXT_SC" 55 (NmLc.next_sync_committee_gindex NmLc.Deneb);
  Alcotest.(check int) "Deneb BLOCK_ROOTS" 37 (NmLc.block_roots_gindex NmLc.Deneb);
  Alcotest.(check int) "Deneb HISTORICAL_SUMMARIES" 59
    (NmLc.historical_summaries_gindex NmLc.Deneb);
  Alcotest.(check int) "Electra FINALIZED_ROOT" 169 (NmLc.finalized_root_gindex NmLc.Electra);
  Alcotest.(check int) "Electra CURRENT_SC" 86 (NmLc.current_sync_committee_gindex NmLc.Electra);
  Alcotest.(check int) "Electra NEXT_SC" 87 (NmLc.next_sync_committee_gindex NmLc.Electra);
  Alcotest.(check int) "Electra BLOCK_ROOTS" 69 (NmLc.block_roots_gindex NmLc.Electra);
  Alcotest.(check int) "Electra HISTORICAL_SUMMARIES" 91
    (NmLc.historical_summaries_gindex NmLc.Electra);
  (* Supermajority: >= 342/512 *)
  Alcotest.(check bool) "341 < supermajority" false (NmLc.has_supermajority 341);
  Alcotest.(check bool) "342 == supermajority" true (NmLc.has_supermajority 342);
  Alcotest.(check bool) "512 == supermajority" true (NmLc.has_supermajority 512);
  (* Weak subjectivity (~2 weeks = 100,800 slots) *)
  Alcotest.(check bool) "within WS" true (NmLc.within_weak_subjectivity 200_000 100_000);
  Alcotest.(check bool) "expired WS" false (NmLc.within_weak_subjectivity 200_801 100_000);
  (* Clock drift (<= 4 slots) *)
  Alcotest.(check bool) "drift 4 ok" true (NmLc.clock_drift_ok 1000 1004);
  Alcotest.(check bool) "drift 5 warn" false (NmLc.clock_drift_ok 1000 1005);
  Alcotest.(check bool) "drift -4 ok" true (NmLc.clock_drift_ok 1004 1000);
  (* block_roots window *)
  Alcotest.(check bool) "in window" true (NmLc.in_block_roots_window 100_000 91_808);
  Alcotest.(check bool) "too old" false (NmLc.in_block_roots_window 100_000 91_807);
  Alcotest.(check bool) "not strictly before" false (NmLc.in_block_roots_window 100_000 100_000)

(* ------------------------------------------------------------------ *)
(* 2. BLS12-381 verification & aggregation                             *)
(* ------------------------------------------------------------------ *)

let test_bls12_381 () =
  (* Field sanity *)
  let a = Fp.of_int 7 and b = Fp.of_int 13 in
  Alcotest.(check bool) "Fp mul" true (Fp.equal (Fp.mul a b) (Fp.of_int 91));
  Alcotest.(check bool) "Fp inv" true (Fp.equal (Fp.mul a (Fp.inv_exn a)) Fp.one);
  (* Official-style BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_ sign & verify *)
  let sk1 = of_hex "2524131211100f0e0d0c0b0a09080706050403020100fefdfcfbfaf9f8f7f6f5" in
  let pk1 =
    match Bls.sk_to_pk ~sk:sk1 with
    | Ok p -> p
    | Error e -> Alcotest.fail (Bls.error_to_string e)
  in
  Alcotest.(check int) "pk1 48 B" 48 (String.length pk1);
  let msg = "test-message" in
  let sig1 =
    match Bls.sign ~sk:sk1 ~msg with
    | Ok s -> s
    | Error e -> Alcotest.fail (Bls.error_to_string e)
  in
  Alcotest.(check int) "sig1 96 B" 96 (String.length sig1);
  Alcotest.(check bool) "verify valid" true (Bls.verify ~pk:pk1 ~msg ~signature:sig1);
  Alcotest.(check bool) "verify wrong msg" false
    (Bls.verify ~pk:pk1 ~msg:"wrong-message" ~signature:sig1);
  (* Multi-signer FastAggregateVerify (3 signers) *)
  let sk2 = of_hex "0000000000000000000000000000000000000000000000000000000000000002" in
  let sk3 = of_hex "0000000000000000000000000000000000000000000000000000000000000003" in
  let pk2 = Result.get_ok (Bls.sk_to_pk ~sk:sk2) in
  let pk3 = Result.get_ok (Bls.sk_to_pk ~sk:sk3) in
  let sig2 = Result.get_ok (Bls.sign ~sk:sk2 ~msg) in
  let sig3 = Result.get_ok (Bls.sign ~sk:sk3 ~msg) in
  let agg_sig = Result.get_ok (Bls.aggregate_sigs [ sig1; sig2; sig3 ]) in
  Alcotest.(check bool) "fast_aggregate_verify 3 signers" true
    (Bls.fast_aggregate_verify ~pks:[ pk1; pk2; pk3 ] ~msg ~signature:agg_sig);
  Alcotest.(check bool) "fast_aggregate_verify missing signer" false
    (Bls.fast_aggregate_verify ~pks:[ pk1; pk2 ] ~msg ~signature:agg_sig);
  Alcotest.(check bool) "fast_aggregate_verify empty pks" false
    (Bls.fast_aggregate_verify ~pks:[] ~msg ~signature:agg_sig);
  (* Infinity pk rejected *)
  let inf_pk = "\xc0" ^ String.make 47 '\000' in
  Alcotest.(check bool) "infinity pk rejected" false
    (Bls.verify ~pk:inf_pk ~msg ~signature:sig1);
  (* Flipped signature bit rejected *)
  let bad_sig = Bytes.of_string agg_sig in
  Bytes.set bad_sig 95 (Char.chr (Char.code (Bytes.get bad_sig 95) lxor 1));
  Alcotest.(check bool) "flipped sig rejected" false
    (Bls.fast_aggregate_verify ~pks:[ pk1; pk2; pk3 ] ~msg
       ~signature:(Bytes.unsafe_to_string bad_sig))

(* ------------------------------------------------------------------ *)
(* 3. Full Light Client flow on Deneb and Electra + R8 integration     *)
(* ------------------------------------------------------------------ *)

let run_fork_flow (fork : Lc.fork) =
  let gvr = Nmcore.Sha256.digest "mainnet-genesis-validators-root" in
  let fork_version =
    match fork with Lc.Electra -> "\x05\x00\x00\x00" | _ -> "\x04\x00\x00\x00"
  in
  (* Build a 3-member test committee (using ~min_participants:2 for fast unit test;
     supermajority >= 342/512 is verified separately in test_nmlc_rules and below). *)
  let sks =
    [
      of_hex "0000000000000000000000000000000000000000000000000000000000000011";
      of_hex "0000000000000000000000000000000000000000000000000000000000000022";
      of_hex "0000000000000000000000000000000000000000000000000000000000000033";
    ]
  in
  let pks = List.map (fun sk -> Result.get_ok (Bls.sk_to_pk ~sk)) sks in
  let agg_pk = Result.get_ok (Bls.aggregate_pks pks) in
  let sc = { Ssz.pubkeys = pks; aggregate_pubkey = agg_pk } in
  let sc_root = Ssz.hash_tree_root_sync_committee sc in
  (* Bootstrap header at slot 15_600_000 *)
  let bs_state_root, bs_sc_branch =
    make_merkle_proof
      ~depth:(NmLc.current_sync_committee_depth fork)
      ~index:(NmLc.current_sync_committee_index fork)
      ~leaf:sc_root
  in
  let bs_header =
    {
      Ssz.slot = 15_600_000;
      proposer_index = 42;
      parent_root = Nmcore.Sha256.digest "bs-parent";
      state_root = bs_state_root;
      body_root = Nmcore.Sha256.digest "bs-body";
    }
  in
  let trusted_root = Ssz.hash_tree_root_header bs_header in
  let store =
    match
      Lc.initialize_store ~genesis_validators_root:gvr ~trusted_block_root:trusted_root
        ~fork
        {
          header = bs_header;
          current_sync_committee = sc;
          current_sync_committee_branch = bs_sc_branch;
        }
    with
    | Ok s -> s
    | Error e -> Alcotest.fail (Lc.error_to_string e)
  in
  (* Finalized header at slot 15_600_128, attested header at 15_600_192, sig slot 15_600_193 *)
  (* Build a recent block_roots proof for target_slot = 15_600_100 inside finalized.state_root *)
  let target_slot = 15_600_100 in
  let target_block_root = Nmcore.Sha256.digest "canonical-block-15600100" in
  let block_roots_root, slot_branch =
    make_merkle_proof ~depth:13
      ~index:(NmLc.block_roots_slot_index target_slot)
      ~leaf:target_block_root
  in
  let fin_state_root, br_state_branch =
    make_merkle_proof
      ~depth:(NmLc.block_roots_depth fork)
      ~index:(NmLc.block_roots_index_in_state fork)
      ~leaf:block_roots_root
  in
  let fin_header =
    {
      Ssz.slot = 15_600_128;
      proposer_index = 43;
      parent_root = Nmcore.Sha256.digest "fin-parent";
      state_root = fin_state_root;
      body_root = Nmcore.Sha256.digest "fin-body";
    }
  in
  let fin_root = Ssz.hash_tree_root_header fin_header in
  let att_state_root, fin_branch =
    make_merkle_proof
      ~depth:(NmLc.finalized_root_depth fork)
      ~index:(NmLc.finalized_root_index fork)
      ~leaf:fin_root
  in
  let att_header =
    {
      Ssz.slot = 15_600_192;
      proposer_index = 44;
      parent_root = Nmcore.Sha256.digest "att-parent";
      state_root = att_state_root;
      body_root = Nmcore.Sha256.digest "att-body";
    }
  in
  let domain =
    Ssz.compute_domain ~domain_type:Ssz.domain_sync_committee ~fork_version
      ~genesis_validators_root:gvr
  in
  let signing_root =
    Ssz.compute_signing_root ~object_root:(Ssz.hash_tree_root_header att_header) ~domain
  in
  (* Signers 0 and 2 sign (bits = 0b00000101 = 0x05) *)
  let sig0 = Result.get_ok (Bls.sign ~sk:(List.nth sks 0) ~msg:signing_root) in
  let sig2 = Result.get_ok (Bls.sign ~sk:(List.nth sks 2) ~msg:signing_root) in
  let agg_sig = Result.get_ok (Bls.aggregate_sigs [ sig0; sig2 ]) in
  let bits = "\x05" ^ String.make 63 '\000' in
  let update =
    {
      Lc.attested_header = att_header;
      next_sync_committee = None;
      next_sync_committee_branch = [];
      finalized_header = Some fin_header;
      finalized_branch = fin_branch;
      sync_aggregate = { sync_committee_bits = bits; sync_committee_signature = agg_sig };
      signature_slot = 15_600_193;
      fork;
      fork_version;
    }
  in
  (* Default supermajority check rejects 2 participants *)
  (match Lc.process_update ~current_slot:15_600_194 store update with
   | Error (Lc.Insufficient_participation 2) -> ()
   | _ -> Alcotest.fail "default supermajority must reject 2 participants");
  (* With min_participants=2, update succeeds *)
  let store' =
    match Lc.process_update ~min_participants:2 ~current_slot:15_600_194 store update with
    | Ok s -> s
    | Error e -> Alcotest.fail (Lc.error_to_string e)
  in
  Alcotest.(check int) "finalized slot advanced" 15_600_128 store'.finalized_header.slot;
  Alcotest.(check int) "optimistic slot advanced" 15_600_192 store'.optimistic_header.slot;
  Alcotest.(check bool) "clock drift ok" true (Lc.clock_drift_ok store' ~local_slot:15_600_194);
  Alcotest.(check bool) "clock drift warn" false (Lc.clock_drift_ok store' ~local_slot:15_600_200);
  (* Verify recent block_roots proof *)
  let proof =
    Lc.Recent_block_roots
      {
        target_slot;
        block_root = target_block_root;
        block_roots_root;
        state_branch = br_state_branch;
        slot_branch;
      }
  in
  (match Lc.verify_block_root_proof store' proof with
   | Ok () -> ()
   | Error e -> Alcotest.fail (Lc.error_to_string e));
  (* Wire into Nmproto.Lc_fresh.cert_predicate (R8!) *)
  let canonical =
    Lc.r8_canonical_predicate store' ~proof_for:(fun ~slot ~root ->
        if slot = target_slot && root = target_block_root then Some proof else None)
  in
  let r8 =
    Nmproto.Lc_fresh.cert_predicate ~k:11 ~first_seen_slot:15_600_192 ~canonical
  in
  Alcotest.(check bool) "R8 canonical + fresh passes" true
    (r8 ~slot:target_slot ~root:target_block_root);
  Alcotest.(check bool) "R8 wrong root fails" false
    (r8 ~slot:target_slot ~root:(String.make 32 '\000'))

let test_historical_summary_proof () =
  (* Verify historical_summaries proof on Electra *)
  let fork = Lc.Electra in
  let capella_start = 6_209_536 in
  let target_slot = capella_start + (3 * 8192) + 42 in
  let block_root = Nmcore.Sha256.digest "historical-block-root" in
  let block_summary_root, slot_branch =
    make_merkle_proof ~depth:13 ~index:(target_slot mod 8192) ~leaf:block_root
  in
  let summary_root, block_summary_branch =
    make_merkle_proof ~depth:1 ~index:0 ~leaf:block_summary_root
  in
  let summaries_data_root, summary_branch =
    make_merkle_proof ~depth:24 ~index:3 ~leaf:summary_root
  in
  let summaries_length = 10 in
  let summaries_list_root = Ssz.mix_in_length summaries_data_root summaries_length in
  let fin_state_root, state_branch =
    make_merkle_proof
      ~depth:(NmLc.historical_summaries_depth fork)
      ~index:(NmLc.historical_summaries_index_in_state fork)
      ~leaf:summaries_list_root
  in
  let dummy_sc = { Ssz.pubkeys = []; aggregate_pubkey = String.make 48 '\000' } in
  let fin_header =
    {
      Ssz.slot = capella_start + (10 * 8192) + 100;
      proposer_index = 1;
      parent_root = String.make 32 '\001';
      state_root = fin_state_root;
      body_root = String.make 32 '\002';
    }
  in
  let store =
    {
      Lc.genesis_validators_root = String.make 32 '\000';
      finalized_header = fin_header;
      optimistic_header = fin_header;
      current_sync_committee = dummy_sc;
      next_sync_committee = None;
      fork;
    }
  in
  let proof =
    Lc.Historical_summary
      {
        target_slot;
        capella_start_slot = capella_start;
        block_root;
        block_summary_root;
        summary_root;
        summaries_list_root;
        summaries_data_root;
        summaries_length;
        state_branch;
        summary_branch;
        block_summary_branch;
        slot_branch;
      }
  in
  (match Lc.verify_block_root_proof store proof with
   | Ok () -> ()
   | Error e -> Alcotest.fail (Lc.error_to_string e));
  (* Altair store rejects historical_summaries *)
  let altair_store = { store with fork = Lc.Altair } in
  match Lc.verify_block_root_proof altair_store proof with
  | Error Lc.Unsupported_fork_for_historical -> ()
  | _ -> Alcotest.fail "Altair must reject historical_summaries"

let () =
  Alcotest.run "nmlc"
    [
      ("coq-rules", [ Alcotest.test_case "NmLc gindex, supermajority, WS, drift" `Quick test_nmlc_rules ]);
      ("bls12-381", [ Alcotest.test_case "sign, verify, fast_aggregate_verify, negatives" `Quick test_bls12_381 ]);
      ( "light-client",
        [
          Alcotest.test_case "Deneb bootstrap + update + block_roots + R8" `Quick
            (fun () -> run_fork_flow Lc.Deneb);
          Alcotest.test_case "Electra bootstrap + update + block_roots + R8" `Quick
            (fun () -> run_fork_flow Lc.Electra);
          Alcotest.test_case "Electra historical_summaries proof" `Quick
            test_historical_summary_proof;
        ] );
    ]
