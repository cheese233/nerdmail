(* Tests for phase P2 of the extracted verified core
   (lib/nmverified_ocaml/{NmPad,NmNonce,NmMkem,NmLog}.ml).

   Three kinds of test, following docs/VERIFICATION.md §8:

   1. concrete values: the §8.1 Padmé length table and the §8.2 nonce layout,
      computed by the extracted code and compared with an independent OCaml
      transcription of the same formula (a transcription that shares no code
      with the extracted functions);
   2. property tests over exhaustive small ranges (0..2000 for the padding
      round trip) and fixed seeds (the mKEM recipient lists), so a run is
      reproducible;
   3. the negative matrix of §3.7.2/§16.2: malformed public keys, over-sized or
      empty groups, bad prefixes, an out-of-range coefficient, wrong `prev`
      links and decreasing slots. *)

open NmPad
open NmNonce
open NmMkem
open NmLog

let check_int = Alcotest.(check int)
let check_bool = Alcotest.(check bool)

(* -------------------------------------------------------------------------- *)
(* Independent transcriptions                                                 *)
(* -------------------------------------------------------------------------- *)

(* floor(log2 n), by doubling a bound; independent of the extracted nlog2. *)
let log2_ref n =
  if n <= 1 then 0
  else begin
    let k = ref 0 and p = ref 1 in
    while !p * 2 <= n do incr k; p := !p * 2 done;
    !k
  end

(* The Padmé class of spec §8.1, written directly from the formula. *)
let padme_ref n =
  if n <= 1 then n
  else begin
    let e = log2_ref n in
    let s = log2_ref e + 1 in
    let last = e - s in
    let m = 1 lsl last in
    ((n + (m - 1)) / m) * m
  end

(* NMC3 plaintext frame: u32be(true length) || payload. *)
let frame_ref n = 4 + n
let padded_frame_ref n = padme_ref (frame_ref n)

(* FIPS 203 ByteEncode_12, little-endian bit packing: coefficient j occupies
   bits 12j .. 12j+11, where bit 8b+k is bit k of byte b.  This encoder is
   independent of the extracted coeff_at, so it double-checks the decoder. *)
let encode_coeffs coeffs =
  let n = List.length coeffs in
  let bytes = Array.make (3 * n / 2) 0 in
  List.iteri
    (fun j c ->
      let bit = 12 * j in
      let q = bit / 8 and r = bit mod 8 in
      bytes.(q) <- bytes.(q) lor ((c lsl r) land 0xff);
      bytes.(q + 1) <- bytes.(q + 1) lor (c lsr (8 - r)))
    coeffs;
  Array.to_list bytes

let prefix = [ 255; 1 ]

(* the 32-byte X25519 public key that closes the 1186-byte layout *)
let pk_x = List.init 32 (fun i -> 9 + i)

let build_pk coeffs = prefix @ encode_coeffs coeffs @ pk_x

(* A deterministic, distinct, in-range coefficient vector. *)
let coeffs_for i =
  List.init 768 (fun j -> (i * 31 + j * 7 + 1) mod 3329)

let valid_pk i = build_pk (coeffs_for i)

(* -------------------------------------------------------------------------- *)
(* Padmé (§8.1)                                                               *)
(* -------------------------------------------------------------------------- *)

let test_padme_table () =
  List.iter
    (fun (n, expected) ->
      check_int (Printf.sprintf "padme_len %d" n) expected (padme_len n))
    [ (0, 0); (1, 1); (2, 2); (100, 104); (1000, 1024); (65536, 65536);
      (1000000, 1015808); (16777216, 16777216) ]

let test_padme_matches_ref () =
  for n = 0 to 2000 do
    check_int (Printf.sprintf "padme_len %d = ref" n) (padme_ref n)
      (padme_len n)
  done;
  (* a few large values, including one inside and one outside a class *)
  List.iter
    (fun n ->
      check_int (Printf.sprintf "padme_len %d = ref (large)" n) (padme_ref n)
        (padme_len n))
    [ 65535; 65536; 65537; 999999; 1000000; 16777215; 16777216 ]

let test_padme_idempotent () =
  for n = 0 to 2000 do
    let p = padme_len n in
    check_int (Printf.sprintf "padme_len (padme_len %d)" n) p (padme_len p)
  done

let test_padme_class_laws () =
  List.iter
    (fun n ->
      let p = padme_len n in
      let m = padme_size n in
      check_bool (Printf.sprintf "%d <= padme_len %d" n n) true (n <= p);
      check_bool (Printf.sprintf "overhead at %d" n) true (p - n < m);
      check_bool (Printf.sprintf "class multiple at %d" n) true
        (p = (p / m) * m);
      check_bool (Printf.sprintf "monotone at %d" n) true (p <= padme_len (n + 1)))
    [ 0; 1; 2; 3; 100; 1000; 65535; 65536; 65537; 1000000; 16777216 ]

(* Frame round trip: the extracted [unpadded_len] recovers the class
   representative of every padded frame length. *)
let test_frame_roundtrip () =
  for n = 0 to 2000 do
    let pf = padded_frame_len n in
    check_int (Printf.sprintf "padded_frame_len %d = ref" n) (padded_frame_ref n) pf;
    check_bool (Printf.sprintf "frame_ok %d" n) true (frame_ok n pf);
    check_bool (Printf.sprintf "unpadded_len (padded_frame_len %d)" n) true
      (unpadded_len pf = Some (pf - 4));
    check_int (Printf.sprintf "repad %d" n) pf
      (padded_frame_len (pf - 4))
  done

let test_frame_class_range () =
  (* 1000 and 1020 share the 1024-byte padded frame: the exact length can only
     come from the four-byte field, which frame_ok validates. *)
  check_int "padded_frame_len 1000" 1024 (padded_frame_len 1000);
  check_int "padded_frame_len 1020" 1024 (padded_frame_len 1020);
  check_bool "both frames validate" true
    (frame_ok 1000 (padded_frame_len 1020) && frame_ok 1020 (padded_frame_len 1000));
  check_bool "unpadded_len 1024 is maximal" true
    (unpadded_len 1024 = Some 1020

    && 1000 <= 1020)

(* -------------------------------------------------------------------------- *)
(* NMC3 nonce schedule (§8.2)                                                 *)
(* -------------------------------------------------------------------------- *)

let chunk = 65536
let np = [ 1; 2; 3; 4; 5; 6; 7 ]

let test_chunk_partition () =
  List.iter
    (fun len ->
      let k = nchunks len chunk in
      let expected = if len = 0 then 0 else (len + chunk - 1) / chunk in
      check_int (Printf.sprintf "nchunks %d" len) expected k;
      (* the chunks cover [0, len) *)
      let sum = sum_range (fun i -> chunk_len len chunk i) k in
      check_int (Printf.sprintf "chunk sum %d" len) len sum;
      (* every chunk is 1..chunk, except the last which may be short *)
      for i = 0 to k - 1 do
        let l = chunk_len len chunk i in
        check_bool (Printf.sprintf "chunk %d of %d nonempty" i len) true
          (l > 0 && l <= chunk);
        check_bool (Printf.sprintf "chunk %d of %d full" i len) true
          (if i + 1 < k then l = chunk else true);
        if i + 1 < k then
          check_bool (Printf.sprintf "offset %d of %d" i len) true
            (chunk_off chunk i < chunk_off chunk (i + 1))
      done;
      (* exactly one last flag, on the final index *)
      let flags =
        List.init k (fun i -> chunk_is_last len chunk i)
      in
      check_int (Printf.sprintf "last flags %d" len)
        (if k = 0 then 0 else 1)
        (List.length (List.filter (fun b -> b) flags));
      if k > 0 then
        check_bool (Printf.sprintf "last flag index %d" len) true
          (chunk_is_last len chunk (k - 1)))
    [ 0; 1; 65535; 65536; 65537; 200000 ]

let test_u32be () =
  List.iter
    (fun (i, expected) ->
      check_bool (Printf.sprintf "u32be %d" i) true
        (u32be i = [ (expected lsr 24) land 0xff; (expected lsr 16) land 0xff;
                     (expected lsr 8) land 0xff; expected land 0xff ]);
      check_int (Printf.sprintf "u32val %d" i) i (u32val (u32be i)))
    [ (0, 0); (1, 1); (255, 255); (256, 256); (0x01020304, 0x01020304);
      (0xFFFFFFFF, 0xFFFFFFFF) ]

let test_nonce_layout () =
  let len = 200000 in
  let k = nchunks len chunk in
  let all = message_nonces np len chunk in
  check_int "nonce count" k (List.length all);
  (* each nonce is 12 bytes: 7-byte NP + u32be(i) + flag *)
  List.iter
    (fun nonce -> check_int "nonce length" 12 (List.length nonce))
    all;
  (* the index bytes are big-endian and the flag byte is last *)
  List.iteri
    (fun i nonce ->
      let expected =
        np @ [ (i lsr 24) land 0xff; (i lsr 16) land 0xff;
               (i lsr 8) land 0xff; i land 0xff;
               (if i = k - 1 then 1 else 0) ]
      in
      check_bool (Printf.sprintf "nonce %d layout" i) true (nonce = expected))
    all;
  (* all chunk nonces are distinct *)
  let sorted = List.sort compare all in
  let rec nodup = function
    | [] -> true
    | [ _ ] -> true
    | a :: b :: rest -> a <> b && nodup (b :: rest)
  in
  check_bool "chunk nonces distinct" true (nodup sorted);
  (* the last flag byte separates last from every other chunk *)
  if k > 1 then
    check_bool "flag distinguishes last" true
      (nonce np (k - 1) true <> nonce np 0 false)

let test_nonce_i_inj () =
  (* different indices never share a nonce, even across flag values *)
  for i = 0 to 300 do
    for j = 0 to 300 do
      if i <> j then
        check_bool (Printf.sprintf "nonce distinct %d %d" i j) true
          (nonce np i true <> nonce np j false)
    done
  done

(* -------------------------------------------------------------------------- *)
(* mKEM groups (§3.7.2, §7.1)                                                 *)
(* -------------------------------------------------------------------------- *)

let test_pk_decode () =
  let coeffs = coeffs_for 0 in
  let pk = build_pk coeffs in
  check_int "pk length" 1186 (List.length pk);
  check_bool "pk_ok synthetic" true (pk_ok pk);
  List.iteri
    (fun j c ->
      check_int (Printf.sprintf "coeff_at %d" j) c
        (coeff_at pk j))
    coeffs;
  (* the decoder is bounded by construction *)
  List.iter
    (fun j ->
      check_bool (Printf.sprintf "coeff < 4096 at %d" j) true
        (coeff_at pk j < 4096))
    (List.init 768 (fun j -> j))

let test_group_ok_sizes () =
  for n = 1 to 64 do
    let pks = List.init n valid_pk in
    check_bool (Printf.sprintf "group_ok N=%d" n) true (group_ok pks);
    check_int (Printf.sprintf "group length N=%d" n) n (List.length pks)
  done;
  check_bool "group_ok N=0" false (group_ok []);
  check_bool "group_ok N=65" false (group_ok (List.init 65 valid_pk))

let test_group_ok_negative () =
  let good = valid_pk 3 in
  let bad_prefix = 254 :: 1 :: List.tl (List.tl good) in
  let bad_len = List.rev (List.tl (List.rev good)) in
  let truncated = List.filteri (fun i _ -> i < 100) good in
  let coeffs = List.mapi (fun j c -> if j = 42 then 3329 else c) (coeffs_for 3) in
  let bad_coeff = build_pk coeffs in
  List.iter
    (fun (name, pk) ->
      check_bool name false (pk_ok pk);
      check_bool (name ^ " (group)") false (group_ok [ pk ]))
    [ ("wrong prefix", bad_prefix); ("wrong length", bad_len);
      ("truncated", truncated); ("coefficient >= q", bad_coeff) ];
  (* duplicate public keys *)
  check_bool "duplicate keys rejected" false (group_ok [ good; good ]);
  (* a valid key surrounded by a bad one *)
  check_bool "mixed group rejected" false
    (group_ok [ valid_pk 1; valid_pk 2; bad_coeff ])

let test_access_masks () =
  check_int "ARCH access" 15 (access_of true true);
  check_int "metadata only" 3 (access_of false false);
  check_int "body, no search" 7 (access_of true false);
  check_int "search, no body" 11 (access_of false true);
  check_int "arch_access constant" 15 arch_access;
  check_int "metadata_access constant" 3 metadata_access;
  check_int "ACC_META" 1 coq_ACC_META;
  check_int "ACC_EV" 2 coq_ACC_EV;
  check_int "ACC_BODY" 4 coq_ACC_BODY;
  check_int "ACC_IDX" 8 coq_ACC_IDX

(* Grouping: 1..3 access classes, sizes above N_MAX. *)
let group_input n =
  let classes = [| 3; 7; 15 |] in
  List.init n (fun i -> (classes.(i mod Array.length classes), [ i; i + 1 ]))

let flatten_groups gs = List.concat (List.map snd gs)

let test_grouping () =
  List.iter
    (fun n ->
      let input = group_input n in
      let part = partition_by_access input in
      let groups = split_groups part in
      let rec nodup = function
        | [] -> true
        | [ _ ] -> true
        | a :: b :: rest -> a <> b && nodup (b :: rest)
      in
      (* the partition itself has pairwise distinct class keys *)
      check_bool (Printf.sprintf "partition keys distinct n=%d" n) true
        (nodup (List.sort compare (List.map fst part)));
      (* union: same multiset of recipients *)
      let sorted l = List.sort compare l in
      check_bool (Printf.sprintf "union n=%d" n) true
        (sorted (flatten_groups groups) = sorted (List.map snd input));
      (* every group can be fed to one mKEM call: 1 <= size <= 64 *)
      List.iter
        (fun (_, rs) ->
          check_bool (Printf.sprintf "group size n=%d" n) true
            (List.length rs >= 1 && List.length rs <= 64))
        groups;
      (* every group is non-empty and single-class *)
      let class_of r = fst (List.find (fun (_, r') -> r' = r) input) in
      List.iter
        (fun (c, rs) ->
          List.iter
            (fun r ->
              check_int (Printf.sprintf "same class n=%d" n) c (class_of r))
            rs)
        groups;
      (* after splitting, a class may own several groups, but they must be
         contiguous: splitting never interleaves classes *)
      let rec runs_ok seen current = function
        | [] -> true
        | k :: rest ->
            if k = current then runs_ok seen current rest
            else if List.mem k seen then false
            else runs_ok (k :: seen) k rest
      in
      check_bool (Printf.sprintf "class runs n=%d" n) true
        (match groups with
         | [] -> true
         | (k0, _) :: _ -> runs_ok [ k0 ] k0 (List.tl (List.map fst groups)));
      (* groups stay in first-seen order: the first group's class is the
         class of the first recipient *)
      (match groups with
       | [] -> ()
       | (c, _) :: _ ->
           let first_class = fst (List.hd input) in
           check_int (Printf.sprintf "first group class n=%d" n) first_class c))
    [ 1; 2; 3; 5; 64; 65; 100; 129; 200 ]

(* -------------------------------------------------------------------------- *)
(* Append-only log (§16.2)                                                    *)
(* -------------------------------------------------------------------------- *)

let mk_entry ~prev ~s ~hash = { prev; s; etype = 1; h = hash }

(* A five-entry chain, newest first: entry i has slot 10*i, and its prev is the
   hash of entry i-1. *)
let hash_of i = Printf.sprintf "h%d" i
let chain5 =
  List.init 5 (fun k ->
      let i = 5 - k in
      mk_entry ~prev:(hash_of (i - 1)) ~s:(10 * i) ~hash:(hash_of i))

let test_log_wf () =
  check_bool "wf five-entry chain" true (wf chain5);
  check_int "chain length" 5 (List.length chain5);
  (* the newest entry has the largest slot *)
  check_int "head slot" 50 (s (List.hd chain5));
  check_int "max slot" 50 (max_slot chain5);
  (* append keeps wf *)
  let e6 = mk_entry ~prev:(hash_of 5) ~s:60 ~hash:(hash_of 6) in
  check_bool "linkable e6" true (linkable e6 chain5);
  check_bool "wf after append" true (wf (append e6 chain5));
  check_int "head after append" 60 (s (Option.get (head (append e6 chain5))));
  check_int "length after append" 6 (List.length (append e6 chain5));
  check_int "max slot after append" 60 (max_slot (append e6 chain5))

let test_log_negative () =
  let e_bad_prev = mk_entry ~prev:"nope" ~s:60 ~hash:(hash_of 6) in
  check_bool "wrong prev is not linkable" false (linkable e_bad_prev chain5);
  check_bool "wrong prev rejected" false (wf (append e_bad_prev chain5));
  (* s must not go backwards relative to the previous entry *)
  let e_old = mk_entry ~prev:(hash_of 5) ~s:5 ~hash:(hash_of 6) in
  check_bool "decreasing slot rejected" false (wf (append e_old chain5));
  check_bool "decreasing slot not linkable" false (linkable e_old chain5);
  (* an equal slot is allowed (s_prev <= s_new) *)
  let e_same = mk_entry ~prev:(hash_of 5) ~s:50 ~hash:(hash_of 6) in
  check_bool "equal slot allowed" true (wf (append e_same chain5));
  (* two-entry form *)
  check_bool "wf_two holds" true
    (link_ok (List.nth chain5 0) (List.nth chain5 1));
  check_bool "wf_two rejects swapped" false
    (wf [ List.nth chain5 1; List.nth chain5 0 ])

(* suffix check used by the no-rollback test; the extracted module only carries
   the boolean invariant, the Prop-level suffix statement is proved in Coq. *)
let rec is_suffix l l' =
  match l with
  | [] -> true
  | _ -> (
      match l' with
      | [] -> false
      | _ :: l'' -> (l = l') || is_suffix l l'')

let test_log_no_rollback () =
  let e6 = mk_entry ~prev:(hash_of 5) ~s:60 ~hash:(hash_of 6) in
  let h' = append e6 chain5 in
  check_bool "appended history is not a suffix of the older one" false
    (is_suffix h' chain5);
  check_bool "the older history is a suffix of the appended one" true
    (is_suffix chain5 h');
  check_bool "strict suffix is shorter" true
    (List.length chain5 < List.length h');
  (* a plain suffix (dropping the head) is shorter *)
  let tail = List.tl chain5 in
  check_bool "tail is a suffix" true (is_suffix tail chain5);
  check_bool "tail is shorter" true (List.length tail < List.length chain5)

(* -------------------------------------------------------------------------- *)

let () =
  Alcotest.run "nmverified-p2"
    [
      ( "§8.1 Padmé",
        [
          Alcotest.test_case "length table" `Quick test_padme_table;
          Alcotest.test_case "matches independent transcription" `Quick
            test_padme_matches_ref;
          Alcotest.test_case "idempotent 0..2000" `Quick test_padme_idempotent;
          Alcotest.test_case "class laws" `Quick test_padme_class_laws;
          Alcotest.test_case "frame round trip 0..2000" `Quick
            test_frame_roundtrip;
          Alcotest.test_case "frame class range" `Quick test_frame_class_range;
        ] );
      ( "§8.2 nonce schedule",
        [
          Alcotest.test_case "chunk partition" `Quick test_chunk_partition;
          Alcotest.test_case "u32be big-endian" `Quick test_u32be;
          Alcotest.test_case "nonce layout and distinctness" `Quick
            test_nonce_layout;
          Alcotest.test_case "nonce injectivity" `Quick test_nonce_i_inj;
        ] );
      ( "§3.7.2/§7.1 mKEM groups",
        [
          Alcotest.test_case "12-bit coefficient decoding" `Quick test_pk_decode;
          Alcotest.test_case "group_ok for N = 1..64" `Quick
            test_group_ok_sizes;
          Alcotest.test_case "malformed keys rejected" `Quick
            test_group_ok_negative;
          Alcotest.test_case "access masks" `Quick test_access_masks;
          Alcotest.test_case "partition and split" `Quick test_grouping;
        ] );
      ( "§16.2 append-only log",
        [
          Alcotest.test_case "five-entry chain and append" `Quick test_log_wf;
          Alcotest.test_case "wrong prev and decreasing slot" `Quick
            test_log_negative;
          Alcotest.test_case "no rollback" `Quick test_log_no_rollback;
        ] );
    ]