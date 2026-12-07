(* Ethereum Beacon Chain Light Client (docs/CRYPTO-CORE.md §15.2). *)

type fork = NmLc.fork = Altair | Bellatrix | Capella | Deneb | Electra

let fork_of_string s =
  match String.lowercase_ascii (String.trim s) with
  | "altair" -> Some Altair
  | "bellatrix" -> Some Bellatrix
  | "capella" -> Some Capella
  | "deneb" -> Some Deneb
  | "electra" -> Some Electra
  | _ -> None

let fork_to_string = function
  | Altair -> "altair"
  | Bellatrix -> "bellatrix"
  | Capella -> "capella"
  | Deneb -> "deneb"
  | Electra -> "electra"

type sync_aggregate = {
  sync_committee_bits : string;
  sync_committee_signature : string;
}

type bootstrap = {
  header : Ssz.beacon_block_header;
  current_sync_committee : Ssz.sync_committee;
  current_sync_committee_branch : string list;
}

type update = {
  attested_header : Ssz.beacon_block_header;
  next_sync_committee : Ssz.sync_committee option;
  next_sync_committee_branch : string list;
  finalized_header : Ssz.beacon_block_header option;
  finalized_branch : string list;
  sync_aggregate : sync_aggregate;
  signature_slot : int;
  fork : fork;
  fork_version : string;
}

type store = {
  genesis_validators_root : string;
  finalized_header : Ssz.beacon_block_header;
  optimistic_header : Ssz.beacon_block_header;
  current_sync_committee : Ssz.sync_committee;
  next_sync_committee : Ssz.sync_committee option;
  fork : fork;
}

type block_root_proof =
  | Recent_block_roots of {
      target_slot : int;
      block_root : string;
      block_roots_root : string;
      state_branch : string list;
      slot_branch : string list;
    }
  | Historical_summary of {
      target_slot : int;
      capella_start_slot : int;
      block_root : string;
      block_summary_root : string;
      summary_root : string;
      summaries_list_root : string;
      summaries_data_root : string;
      summaries_length : int;
      state_branch : string list;
      summary_branch : string list;
      block_summary_branch : string list;
      slot_branch : string list;
    }

type error =
  | Bad_length of string
  | Trust_root_mismatch
  | Invalid_merkle_branch of string
  | Insufficient_participation of int
  | Invalid_slot_order
  | Period_mismatch
  | Invalid_bls_signature
  | Weak_subjectivity_expired
  | Out_of_block_roots_window
  | Unsupported_fork_for_historical

let error_to_string = function
  | Bad_length f -> "light_client: bad byte length for " ^ f
  | Trust_root_mismatch -> "light_client: bootstrap header root does not match trusted root"
  | Invalid_merkle_branch f -> "light_client: invalid SSZ Merkle branch for " ^ f
  | Insufficient_participation n ->
      Printf.sprintf "light_client: sync committee participation %d below supermajority" n
  | Invalid_slot_order -> "light_client: invalid update slot ordering"
  | Period_mismatch -> "light_client: signature_slot period does not match store sync committees"
  | Invalid_bls_signature -> "light_client: BLS sync aggregate signature invalid"
  | Weak_subjectivity_expired -> "light_client: offline beyond weak subjectivity period; re-bootstrap required"
  | Out_of_block_roots_window -> "light_client: target slot outside finalized block_roots window"
  | Unsupported_fork_for_historical -> "light_client: historical_summaries requires Capella or later"

let popcount_byte b =
  let rec go acc x = if x = 0 then acc else go (acc + (x land 1)) (x lsr 1) in
  go 0 (b land 0xff)

let count_participants (bits : string) : int =
  let acc = ref 0 in
  for i = 0 to String.length bits - 1 do
    acc := !acc + popcount_byte (Char.code (String.unsafe_get bits i))
  done;
  !acc

let participating_pubkeys (bits : string) (pubkeys : string list) : string list =
  let n_bits = String.length bits * 8 in
  let rec go i acc = function
    | [] -> List.rev acc
    | pk :: rest ->
        let included =
          if i < n_bits then
            let byte = Char.code (String.unsafe_get bits (i lsr 3)) in
            (byte lsr (i land 7)) land 1 = 1
          else false
        in
        go (i + 1) (if included then pk :: acc else acc) rest
  in
  go 0 [] pubkeys

let initialize_store ~genesis_validators_root ~trusted_block_root ~fork (bs : bootstrap) :
    (store, error) result =
  if String.length genesis_validators_root <> 32 then Error (Bad_length "genesis_validators_root")
  else if String.length trusted_block_root <> 32 then Error (Bad_length "trusted_block_root")
  else
    let header_root = Ssz.hash_tree_root_header bs.header in
    if not (Nmcore.Bytes_util.equal_ct header_root trusted_block_root) then
      Error Trust_root_mismatch
    else
      let sc_root = Ssz.hash_tree_root_sync_committee bs.current_sync_committee in
      let depth = NmLc.current_sync_committee_depth fork in
      let index = NmLc.current_sync_committee_index fork in
      if
        not
          (Ssz.is_valid_merkle_branch ~leaf:sc_root
             ~branch:bs.current_sync_committee_branch ~depth ~index
             ~root:bs.header.state_root)
      then Error (Invalid_merkle_branch "current_sync_committee")
      else
        Ok
          {
            genesis_validators_root;
            finalized_header = bs.header;
            optimistic_header = bs.header;
            current_sync_committee = bs.current_sync_committee;
            next_sync_committee = None;
            fork;
          }

let within_weak_subjectivity (st : store) ~current_slot : bool =
  current_slot >= 0
  && st.finalized_header.slot >= 0
  && NmLc.within_weak_subjectivity current_slot st.finalized_header.slot

let clock_drift_ok (st : store) ~local_slot : bool =
  local_slot >= 0
  && st.optimistic_header.slot >= 0
  && NmLc.clock_drift_ok st.optimistic_header.slot local_slot

let process_update ?min_participants ~current_slot (st : store) (u : update) :
    (store, error) result =
  if String.length u.fork_version <> 4 then Error (Bad_length "fork_version")
  else if String.length u.sync_aggregate.sync_committee_signature <> 96 then
    Error (Bad_length "sync_committee_signature")
  else if not (within_weak_subjectivity st ~current_slot) then
    Error Weak_subjectivity_expired
  else
    let fin_slot =
      match u.finalized_header with Some fh -> fh.slot | None -> 0
    in
    if not (NmLc.update_slots_valid u.signature_slot u.attested_header.slot fin_slot) then
      Error Invalid_slot_order
    else
      let participants = count_participants u.sync_aggregate.sync_committee_bits in
      let participation_ok =
        match min_participants with
        | None -> NmLc.has_supermajority participants
        | Some min_p -> participants >= min_p && participants >= NmLc.coq_MIN_SYNC_COMMITTEE_PARTICIPANTS
      in
      if not participation_ok then Error (Insufficient_participation participants)
      else
        let store_period = NmLc.sync_committee_period st.finalized_header.slot in
        let sig_period = NmLc.sync_committee_period u.signature_slot in
        let has_next = st.next_sync_committee <> None in
        if not (NmLc.period_matches_store store_period u.signature_slot has_next) then
          Error Period_mismatch
        else
          let committee =
            if sig_period = store_period then st.current_sync_committee
            else
              match st.next_sync_committee with
              | Some nsc -> nsc
              | None -> assert false
          in
          let pks =
            participating_pubkeys u.sync_aggregate.sync_committee_bits committee.pubkeys
          in
          let domain =
            Ssz.compute_domain ~domain_type:Ssz.domain_sync_committee
              ~fork_version:u.fork_version
              ~genesis_validators_root:st.genesis_validators_root
          in
          let signing_root =
            Ssz.compute_signing_root
              ~object_root:(Ssz.hash_tree_root_header u.attested_header)
              ~domain
          in
          if
            not
              (Bls12_381.fast_aggregate_verify ~pks ~msg:signing_root
                 ~signature:u.sync_aggregate.sync_committee_signature)
          then Error Invalid_bls_signature
          else
            (* Verify finalized header Merkle branch if present *)
            let finalized_ok =
              match u.finalized_header with
              | None -> Ok st.finalized_header
              | Some fh ->
                  let leaf = Ssz.hash_tree_root_header fh in
                  let depth = NmLc.finalized_root_depth u.fork in
                  let index = NmLc.finalized_root_index u.fork in
                  if
                    Ssz.is_valid_merkle_branch ~leaf ~branch:u.finalized_branch ~depth
                      ~index ~root:u.attested_header.state_root
                  then
                    Ok
                      (if fh.slot > st.finalized_header.slot then fh
                       else st.finalized_header)
                  else Error (Invalid_merkle_branch "finalized_header")
            in
            match finalized_ok with
            | Error e -> Error e
            | Ok new_finalized ->
                (* Verify next sync committee Merkle branch if present *)
                let next_sc_res =
                  match u.next_sync_committee with
                  | None -> Ok st.next_sync_committee
                  | Some nsc ->
                      let leaf = Ssz.hash_tree_root_sync_committee nsc in
                      let depth = NmLc.next_sync_committee_depth u.fork in
                      let index = NmLc.next_sync_committee_index u.fork in
                      if
                        Ssz.is_valid_merkle_branch ~leaf
                          ~branch:u.next_sync_committee_branch ~depth ~index
                          ~root:u.attested_header.state_root
                      then Ok (Some nsc)
                      else Error (Invalid_merkle_branch "next_sync_committee")
                in
                (match next_sc_res with
                | Error e -> Error e
                | Ok new_next_sc ->
                    let new_opt =
                      if u.attested_header.slot > st.optimistic_header.slot then
                        u.attested_header
                      else st.optimistic_header
                    in
                    let advanced_period =
                      NmLc.sync_committee_period new_finalized.slot > store_period
                    in
                    let cur_sc, nxt_sc =
                      if advanced_period then
                        match st.next_sync_committee with
                        | Some promoted -> (promoted, new_next_sc)
                        | None -> (st.current_sync_committee, new_next_sc)
                      else (st.current_sync_committee, new_next_sc)
                    in
                    Ok
                      {
                        st with
                        finalized_header = new_finalized;
                        optimistic_header = new_opt;
                        current_sync_committee = cur_sc;
                        next_sync_committee = nxt_sc;
                        fork = u.fork;
                      })

let verify_block_root_proof (st : store) (proof : block_root_proof) : (unit, error) result =
  match proof with
  | Recent_block_roots
      { target_slot; block_root; block_roots_root; state_branch; slot_branch } ->
      if String.length block_root <> 32 || String.length block_roots_root <> 32 then
        Error (Bad_length "block_root")
      else if
        target_slot < 0
        || not (NmLc.in_block_roots_window st.finalized_header.slot target_slot)
      then Error Out_of_block_roots_window
      else
        let state_depth = NmLc.block_roots_depth st.fork in
        let state_index = NmLc.block_roots_index_in_state st.fork in
        if
          not
            (Ssz.is_valid_merkle_branch ~leaf:block_roots_root ~branch:state_branch
               ~depth:state_depth ~index:state_index ~root:st.finalized_header.state_root)
        then Error (Invalid_merkle_branch "block_roots")
        else
          let slot_index = NmLc.block_roots_slot_index target_slot in
          (* SLOTS_PER_HISTORICAL_ROOT = 8192 = 2^13 *)
          if
            not
              (Ssz.is_valid_merkle_branch ~leaf:block_root ~branch:slot_branch ~depth:13
                 ~index:slot_index ~root:block_roots_root)
          then Error (Invalid_merkle_branch "block_roots_slot")
          else Ok ()
  | Historical_summary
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
      } ->
      if not (NmLc.has_execution_payload st.fork) then
        Error Unsupported_fork_for_historical
      else if
        String.length block_root <> 32
        || String.length block_summary_root <> 32
        || String.length summary_root <> 32
        || String.length summaries_list_root <> 32
        || String.length summaries_data_root <> 32
      then Error (Bad_length "historical_summary")
      else if target_slot < capella_start_slot || target_slot >= st.finalized_header.slot then
        Error Out_of_block_roots_window
      else
        (* 1. summaries_list_root = mix_in_length(summaries_data_root, summaries_length) *)
        let expected_list_root = Ssz.mix_in_length summaries_data_root summaries_length in
        if not (Nmcore.Bytes_util.equal_ct expected_list_root summaries_list_root) then
          Error (Invalid_merkle_branch "historical_summaries_length")
        else
          (* 2. summaries_list_root in finalized.state_root *)
          let st_depth = NmLc.historical_summaries_depth st.fork in
          let st_index = NmLc.historical_summaries_index_in_state st.fork in
          if
            not
              (Ssz.is_valid_merkle_branch ~leaf:summaries_list_root ~branch:state_branch
                 ~depth:st_depth ~index:st_index ~root:st.finalized_header.state_root)
          then Error (Invalid_merkle_branch "historical_summaries_state")
          else
            (* 3. summary_root at summary_idx in summaries_data_root *)
            let summary_idx = NmLc.historical_summary_index capella_start_slot target_slot in
            if summary_idx >= summaries_length then Error Out_of_block_roots_window
            else if
              not
                (Ssz.is_valid_merkle_branch ~leaf:summary_root ~branch:summary_branch
                   ~depth:(List.length summary_branch) ~index:summary_idx
                   ~root:summaries_data_root)
            then Error (Invalid_merkle_branch "historical_summary_entry")
            else
              (* 4. block_summary_root is field 0 of HistoricalSummary { block_summary_root; state_summary_root } *)
              if
                not
                  (Ssz.is_valid_merkle_branch ~leaf:block_summary_root
                     ~branch:block_summary_branch ~depth:1 ~index:0 ~root:summary_root)
              then Error (Invalid_merkle_branch "block_summary_root")
              else
                (* 5. block_root at target_slot mod 8192 in block_summary_root (depth 13) *)
                let slot_index = NmLc.block_roots_slot_index target_slot in
                if
                  not
                    (Ssz.is_valid_merkle_branch ~leaf:block_root ~branch:slot_branch
                       ~depth:13 ~index:slot_index ~root:block_summary_root)
                then Error (Invalid_merkle_branch "historical_block_root_slot")
                else Ok ()

let r8_canonical_predicate (st : store) ~proof_for ~slot ~root : bool =
  match proof_for ~slot ~root with
  | None -> false
  | Some proof -> (
      let matches_target =
        match proof with
        | Recent_block_roots r ->
            r.target_slot = slot && Nmcore.Bytes_util.equal_ct r.block_root root
        | Historical_summary h ->
            h.target_slot = slot && Nmcore.Bytes_util.equal_ct h.block_root root
      in
      matches_target
      && match verify_block_root_proof st proof with Ok () -> true | Error _ -> false)
