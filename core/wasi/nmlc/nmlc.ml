(* nmlc: client-side Ethereum Beacon Chain Light Client WASI command
   (docs/CRYPTO-CORE.md §3.0, §4, §15.2), built to dist/nmlc.wasm.

   Processes public consensus data only: BLS12-381 sync committee signature
   verification, SSZ Merkle branches, per-fork gindex dispatch (Altair..Electra),
   and canonical block-root proofs. *)

module Bls = Nmlc.Bls12_381
module Ssz = Nmlc.Ssz
module Lc = Nmlc.Light_client

let hex_encode = Nmcore.Bytes_util.hex_encode

let hex_decode s =
  match Nmcore.Bytes_util.hex_decode s with
  | Ok b -> Ok b
  | Error `Hex -> Error "payload is not hexadecimal"

let bool_out b = if b then "\001" else "\000"

let int_arg s =
  match int_of_string_opt s with Some n when n >= 0 -> Ok n | _ -> Error "bad integer"

let parse_request raw =
  match Nmcbor.decode raw with
  | Error _ -> Error "request is not valid canonical CBOR"
  | Ok (Nmcbor.Map _ as value) -> (
      match Nmcbor.map_bindings value with
      | Ok bs when List.length bs = 2 -> (
          match
            ( Nmcbor.map_get ~key:(Nmcbor.Text "op") value,
              Nmcbor.map_get ~key:(Nmcbor.Text "args") value )
          with
          | Ok (Nmcbor.Text op), Ok (Nmcbor.Array args) ->
              let rec conv acc = function
                | [] -> Ok (op, List.rev acc)
                | Nmcbor.Bytes b :: rest -> conv (b :: acc) rest
                | _ -> Error "args must be an array of bstr"
              in
              conv [] args
          | _ -> Error "invalid op/args")
      | _ -> Error "request must have exactly keys op and args")
  | Ok _ -> Error "request must be a CBOR map"

let encode_ok out =
  hex_encode
    (Nmcbor.encode
       (Nmcbor.Map
          [ (Nmcbor.Text "ok", Nmcbor.Bool true); (Nmcbor.Text "out", Nmcbor.Bytes out) ]))

let encode_err msg =
  hex_encode
    (Nmcbor.encode
       (Nmcbor.Map
          [ (Nmcbor.Text "ok", Nmcbor.Bool false); (Nmcbor.Text "err", Nmcbor.Text msg) ]))

let decode_bytes_array cbor_bytes =
  match Nmcbor.decode cbor_bytes with
  | Ok (Nmcbor.Array items) ->
      let rec go acc = function
        | [] -> Ok (List.rev acc)
        | Nmcbor.Bytes b :: tl -> go (b :: acc) tl
        | _ -> Error "branch element must be bstr"
      in
      go [] items
  | _ -> Error "expected CBOR array of bstr"

let selftest () =
  let sk =
    match
      Nmcore.Bytes_util.hex_decode
        "0000000000000000000000000000000000000000000000000000000000000007"
    with
    | Ok s -> s
    | Error `Hex -> ""
  in
  let msg = "nmlc-selftest" in
  let bls_ok =
    match (Bls.sk_to_pk ~sk, Bls.sign ~sk ~msg) with
    | Ok pk, Ok signature ->
        Bls.verify ~pk ~msg ~signature
        && not (Bls.verify ~pk ~msg:"tampered" ~signature)
    | _ -> false
  in
  let leaf = Nmcore.Sha256.digest "leaf" in
  let sib = Nmcore.Sha256.digest "sib" in
  let root = Ssz.hash_pair leaf sib in
  let ssz_ok =
    Ssz.is_valid_merkle_branch ~leaf ~branch:[ sib ] ~depth:1 ~index:0 ~root
    && not (Ssz.is_valid_merkle_branch ~leaf ~branch:[ sib ] ~depth:1 ~index:1 ~root)
  in
  let gindex_ok =
    NmLc.finalized_root_gindex NmLc.Electra = 169
    && NmLc.current_sync_committee_gindex NmLc.Electra = 86
    && NmLc.next_sync_committee_gindex NmLc.Electra = 87
    && NmLc.has_supermajority 342
    && not (NmLc.has_supermajority 341)
  in
  bls_ok && ssz_ok && gindex_ok

let dispatch op args : (string, string) result =
  match op with
  | "bls_verify" -> (
      match args with
      | [ pk; msg; signature ] -> Ok (bool_out (Bls.verify ~pk ~msg ~signature))
      | _ -> Error "ERR_INPUT")
  | "bls_fast_aggregate_verify" -> (
      match args with
      | msg :: signature :: pks ->
          Ok (bool_out (Bls.fast_aggregate_verify ~pks ~msg ~signature))
      | _ -> Error "ERR_INPUT")
  | "bls_sk_to_pk" -> (
      match args with
      | [ sk ] -> (
          match Bls.sk_to_pk ~sk with
          | Ok pk -> Ok pk
          | Error e -> Error (Bls.error_to_string e))
      | _ -> Error "ERR_INPUT")
  | "bls_sign" -> (
      match args with
      | [ sk; msg ] -> (
          match Bls.sign ~sk ~msg with
          | Ok s -> Ok s
          | Error e -> Error (Bls.error_to_string e))
      | _ -> Error "ERR_INPUT")
  | "bls_hash_to_g2" -> (
      match args with
      | [ dst; msg ] -> Ok (Bls.hash_to_g2 ~dst msg)
      | _ -> Error "ERR_INPUT")
  | "ssz_verify_branch" -> (
      match args with
      | leaf :: root :: depth_s :: index_s :: branch -> (
          match (int_arg depth_s, int_arg index_s) with
          | Ok depth, Ok index ->
              Ok (bool_out (Ssz.is_valid_merkle_branch ~leaf ~branch ~depth ~index ~root))
          | _ -> Error "ERR_INPUT")
      | _ -> Error "ERR_INPUT")
  | "lc_gindex" -> (
      match args with
      | [ fork_s ] -> (
          match Lc.fork_of_string fork_s with
          | None -> Error "ERR_INPUT"
          | Some f ->
              Ok
                (Nmcbor.encode
                   (Nmcbor.Map
                      [
                        (Nmcbor.Text "finalized_root", Nmcbor.Int (NmLc.finalized_root_gindex f));
                        (Nmcbor.Text "current_sc", Nmcbor.Int (NmLc.current_sync_committee_gindex f));
                        (Nmcbor.Text "next_sc", Nmcbor.Int (NmLc.next_sync_committee_gindex f));
                        (Nmcbor.Text "block_roots", Nmcbor.Int (NmLc.block_roots_gindex f));
                        ( Nmcbor.Text "historical_summaries",
                          Nmcbor.Int (NmLc.historical_summaries_gindex f) );
                      ])))
      | _ -> Error "ERR_INPUT")
  | "lc_verify_block_root" -> (
      match args with
      | [
          fork_s;
          fin_slot_s;
          fin_state_root;
          target_slot_s;
          block_root;
          block_roots_root;
          state_branch_cbor;
          slot_branch_cbor;
        ] -> (
          match
            ( Lc.fork_of_string fork_s,
              int_arg fin_slot_s,
              int_arg target_slot_s,
              decode_bytes_array state_branch_cbor,
              decode_bytes_array slot_branch_cbor )
          with
          | Some fork, Ok fin_slot, Ok target_slot, Ok state_branch, Ok slot_branch ->
              let dummy_sc =
                { Ssz.pubkeys = []; aggregate_pubkey = String.make 48 '\000' }
              in
              let header =
                {
                  Ssz.slot = fin_slot;
                  proposer_index = 0;
                  parent_root = String.make 32 '\000';
                  state_root = fin_state_root;
                  body_root = String.make 32 '\000';
                }
              in
              let st =
                {
                  Lc.genesis_validators_root = String.make 32 '\000';
                  finalized_header = header;
                  optimistic_header = header;
                  current_sync_committee = dummy_sc;
                  next_sync_committee = None;
                  fork;
                }
              in
              let proof =
                Lc.Recent_block_roots
                  { target_slot; block_root; block_roots_root; state_branch; slot_branch }
              in
              let ok =
                match Lc.verify_block_root_proof st proof with Ok () -> true | Error _ -> false
              in
              Ok (bool_out ok)
          | _ -> Error "ERR_INPUT")
      | _ -> Error "ERR_INPUT")
  | "lc_verify_historical_block_root" -> (
      match args with
      | [
          fork_s;
          fin_slot_s;
          fin_state_root;
          target_slot_s;
          capella_start_slot_s;
          block_root;
          block_summary_root;
          summary_root;
          summaries_list_root;
          summaries_data_root;
          summaries_length_s;
          state_branch_cbor;
          summary_branch_cbor;
          block_summary_branch_cbor;
          slot_branch_cbor;
        ] -> (
          match
            ( Lc.fork_of_string fork_s,
              int_arg fin_slot_s,
              int_arg target_slot_s,
              int_arg capella_start_slot_s,
              int_arg summaries_length_s,
              decode_bytes_array state_branch_cbor,
              decode_bytes_array summary_branch_cbor,
              decode_bytes_array block_summary_branch_cbor,
              decode_bytes_array slot_branch_cbor )
          with
          | ( Some fork,
              Ok fin_slot,
              Ok target_slot,
              Ok capella_start_slot,
              Ok summaries_length,
              Ok state_branch,
              Ok summary_branch,
              Ok block_summary_branch,
              Ok slot_branch ) ->
              let dummy_sc =
                { Ssz.pubkeys = []; aggregate_pubkey = String.make 48 '\000' }
              in
              let header =
                {
                  Ssz.slot = fin_slot;
                  proposer_index = 0;
                  parent_root = String.make 32 '\000';
                  state_root = fin_state_root;
                  body_root = String.make 32 '\000';
                }
              in
              let st =
                {
                  Lc.genesis_validators_root = String.make 32 '\000';
                  finalized_header = header;
                  optimistic_header = header;
                  current_sync_committee = dummy_sc;
                  next_sync_committee = None;
                  fork;
                }
              in
              let proof =
                Lc.Historical_summary
                  {
                    target_slot;
                    capella_start_slot;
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
              let ok =
                match Lc.verify_block_root_proof st proof with Ok () -> true | Error _ -> false
              in
              Ok (bool_out ok)
          | _ -> Error "ERR_INPUT")
      | _ -> Error "ERR_INPUT")
  | "lc_bootstrap" -> (
      match args with
      | [
          fork_s;
          genesis_validators_root;
          trusted_block_root;
          slot_s;
          proposer_s;
          parent_root;
          state_root;
          body_root;
          sc_pubkeys_cbor;
          sc_agg_pk;
          sc_branch_cbor;
        ] -> (
          match
            ( Lc.fork_of_string fork_s,
              int_arg slot_s,
              int_arg proposer_s,
              decode_bytes_array sc_pubkeys_cbor,
              decode_bytes_array sc_branch_cbor )
          with
          | Some fork, Ok slot, Ok proposer_index, Ok pubkeys, Ok branch ->
              let header =
                { Ssz.slot; proposer_index; parent_root; state_root; body_root }
              in
              let sc = { Ssz.pubkeys; aggregate_pubkey = sc_agg_pk } in
              let bs =
                {
                  Lc.header;
                  current_sync_committee = sc;
                  current_sync_committee_branch = branch;
                }
              in
              (match
                 Lc.initialize_store ~genesis_validators_root ~trusted_block_root ~fork bs
               with
              | Error e -> Error (Lc.error_to_string e)
              | Ok st ->
                  Ok
                    (Nmcbor.encode
                       (Nmcbor.Map
                          [
                            (Nmcbor.Text "fork", Nmcbor.Text (Lc.fork_to_string st.fork));
                            (Nmcbor.Text "finalized_slot", Nmcbor.Int st.finalized_header.slot);
                            (Nmcbor.Text "finalized_state_root", Nmcbor.Bytes st.finalized_header.state_root);
                            (Nmcbor.Text "optimistic_slot", Nmcbor.Int st.optimistic_header.slot);
                          ])))
          | _ -> Error "ERR_INPUT")
      | _ -> Error "ERR_INPUT")
  | "lc_process_update" -> (
      match args with
      | [
          fork_s;
          current_slot_s;
          genesis_validators_root;
          fin_slot_s;
          fin_state_root;
          sc_pubkeys_cbor;
          sc_agg_pk;
          att_slot_s;
          att_proposer_s;
          att_parent_root;
          att_state_root;
          att_body_root;
          sig_bits;
          sig_bytes;
          sig_slot_s;
          fork_version;
        ] -> (
          match
            ( Lc.fork_of_string fork_s,
              int_arg current_slot_s,
              int_arg fin_slot_s,
              int_arg att_slot_s,
              int_arg att_proposer_s,
              int_arg sig_slot_s,
              decode_bytes_array sc_pubkeys_cbor )
          with
          | ( Some fork,
              Ok current_slot,
              Ok fin_slot,
              Ok att_slot,
              Ok att_proposer,
              Ok sig_slot,
              Ok pubkeys ) ->
              let fin_hdr =
                {
                  Ssz.slot = fin_slot;
                  proposer_index = 0;
                  parent_root = String.make 32 '\000';
                  state_root = fin_state_root;
                  body_root = String.make 32 '\000';
                }
              in
              let st =
                {
                  Lc.genesis_validators_root;
                  finalized_header = fin_hdr;
                  optimistic_header = fin_hdr;
                  current_sync_committee = { Ssz.pubkeys; aggregate_pubkey = sc_agg_pk };
                  next_sync_committee = None;
                  fork;
                }
              in
              let u =
                {
                  Lc.attested_header =
                    {
                      Ssz.slot = att_slot;
                      proposer_index = att_proposer;
                      parent_root = att_parent_root;
                      state_root = att_state_root;
                      body_root = att_body_root;
                    };
                  next_sync_committee = None;
                  next_sync_committee_branch = [];
                  finalized_header = None;
                  finalized_branch = [];
                  sync_aggregate =
                    { sync_committee_bits = sig_bits; sync_committee_signature = sig_bytes };
                  signature_slot = sig_slot;
                  fork;
                  fork_version;
                }
              in
              (match Lc.process_update ~current_slot st u with
              | Error e -> Error (Lc.error_to_string e)
              | Ok st2 ->
                  Ok
                    (Nmcbor.encode
                       (Nmcbor.Map
                          [
                            (Nmcbor.Text "fork", Nmcbor.Text (Lc.fork_to_string st2.fork));
                            (Nmcbor.Text "finalized_slot", Nmcbor.Int st2.finalized_header.slot);
                            (Nmcbor.Text "optimistic_slot", Nmcbor.Int st2.optimistic_header.slot);
                            (Nmcbor.Text "optimistic_state_root", Nmcbor.Bytes st2.optimistic_header.state_root);
                          ])))
          | _ -> Error "ERR_INPUT")
      | _ -> Error "ERR_INPUT")
  | _ -> Error "ERR_UNSUPPORTED"

let () =
  let cmd = if Array.length Sys.argv >= 2 then Sys.argv.(1) else "version" in
  match cmd with
  | "version" ->
      List.iter print_endline
        [
          "impl nmlc-wasm";
          "abi 3";
          "profile light-client";
          "forks altair bellatrix capella deneb electra";
          "ops 11";
          "op bls_verify";
          "op bls_fast_aggregate_verify";
          "op bls_sk_to_pk";
          "op bls_sign";
          "op bls_hash_to_g2";
          "op ssz_verify_branch";
          "op lc_gindex";
          "op lc_verify_block_root";
        ];
      flush stdout;
      exit 0
  | "selftest" ->
      let ok = selftest () in
      print_endline (if ok then "selftest ok" else "selftest failed");
      flush stdout;
      exit (if ok then 0 else 1)
  | "invoke" ->
      let hex_in =
        if Array.length Sys.argv >= 3 && Sys.argv.(2) <> "-" then Sys.argv.(2)
        else In_channel.input_all stdin
      in
      let trimmed = String.trim hex_in in
      (match hex_decode trimmed with
      | Error e ->
          print_endline (encode_err e);
          flush stdout;
          exit 1
      | Ok raw -> (
          match parse_request raw with
          | Error e ->
              print_endline (encode_err e);
              flush stdout;
              exit 1
          | Ok (op, args) -> (
              match dispatch op args with
              | Ok out ->
                  print_endline (encode_ok out);
                  flush stdout;
                  exit 0
              | Error e ->
                  print_endline (encode_err e);
                  flush stdout;
                  exit 0)))
  | _ ->
      Printf.eprintf "nmlc: unknown command %s\n" cmd;
      exit 2
