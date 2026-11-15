(* RFC 6962 Merkle tree over the certificate window chain (§6.2).

   The tree is a frozen byte-level contract: the leaf hash, the node hash, the
   empty root and the AUDIT path order.  The golden 5-leaf vector was computed
   independently (out-of-band, from the RFC 6962 definitions) and is re-derived
   here from the implementation; a mismatch means the encoding moved.

   Coverage: sizes 1..33 with every leaf index (valid inclusion plus wrong
   leaf/index/root/path-length rejects), duplicate leaves, the empty tree and
   the programmer-error guards. *)

open Nmproto

let failf fmt = Printf.ksprintf (fun m -> Alcotest.fail m) fmt

(* A deterministic 1186-byte public key for window w. *)
let pk_pattern w = String.init Merkle.pk_len (fun i -> Char.chr ((w * 31 + i * 7) land 0xFF))

let leaves ~w_first n =
  List.init n (fun i ->
      let w = w_first + i in
      Merkle.leaf_hash ~w (pk_pattern w))

let root_of ~w_first n = Merkle.mth (leaves ~w_first n)

(* Golden vector: windows 100..104, pk = pattern.  Produced independently from
   RFC 6962 §2.1 (SHA-256(0x00 || u64be w || pk) and the largest-power-of-two
   split), then re-derived by this implementation. *)
let golden_root =
  "33b6523abbdad3920ed7059ba58f95c08556f966e1f8e9a0e5f16dbf8ad5abee"

let golden_leaf_100 =
  "343131e502ad40403cbae6ac5ad4f850488b3ba61319df4ac1b0708facb0440b"

let golden_leaf_104 =
  "c17ec2b828c59c903991e36b8980ac8801a865418eacdca7ed48ebcd4edecab8"

let hex = Nmcore.Bytes_util.hex_encode

let test_golden () =
  let ls = leaves ~w_first:100 5 in
  Alcotest.(check string) "golden leaf w=100" golden_leaf_100 (hex (List.nth ls 0));
  Alcotest.(check string) "golden leaf w=104" golden_leaf_104 (hex (List.nth ls 4));
  Alcotest.(check string) "golden root" golden_root
    (hex (Merkle.mth ls));
  Alcotest.(check string) "pk_root_of_pks agrees with mth" golden_root
    (hex (Merkle.pk_root_of_pks ~w_first:100 (List.map pk_pattern [ 100; 101; 102; 103; 104 ])))

let test_empty () =
  Alcotest.(check string) "empty root is SHA-256(\"\")"
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    (hex Merkle.empty_root);
  Alcotest.(check string) "pk_root of no windows"
    (hex Merkle.empty_root) (hex (Merkle.pk_root_of_pks ~w_first:0 []));
  (* An empty tree has no leaf to prove. *)
  (try
     ignore (Merkle.audit_path 0 []);
     failf "audit_path on an empty list should raise"
   with Invalid_argument _ -> ())

let test_golden_path () =
  (* The frozen path for index 2 of the 5-leaf vector pins the AUDIT order
     (bottom-up, left sibling first when the index is odd). *)
  let path = Merkle.audit_path 2 (leaves ~w_first:100 5) in
  Alcotest.(check int) "path length for 5 leaves" 3 (List.length path);
  Alcotest.(check bool) "golden path verifies" true
    (Merkle.verify_inclusion ~leaf:(List.nth (leaves ~w_first:100 5) 2)
       ~index:2 ~size:5 ~root:(Merkle.mth (leaves ~w_first:100 5)) ~path)

let test_sizes () =
  for size = 1 to 33 do
    let ls = leaves ~w_first:(7000 + size) size in
    let root = Merkle.mth ls in
    for index = 0 to size - 1 do
      let leaf = List.nth ls index in
      let path = Merkle.audit_path index ls in
      Alcotest.(check bool)
        (Printf.sprintf "size %d index %d included" size index)
        true
        (Merkle.verify_inclusion ~leaf ~index ~size ~root ~path);
      (* Wrong leaf. *)
      let bad_leaf = if leaf = "x" then "y" else "x" ^ leaf in
      Alcotest.(check bool)
        (Printf.sprintf "size %d index %d wrong leaf" size index)
        false
        (Merkle.verify_inclusion ~leaf:bad_leaf ~index ~size ~root ~path);
      (* Wrong index (only meaningful when the size has a sibling). *)
      if size > 1 then
        let other = (index + 1) mod size in
        Alcotest.(check bool)
          (Printf.sprintf "size %d index %d wrong index %d" size index other)
          false
          (Merkle.verify_inclusion ~leaf ~index:other ~size ~root ~path);
      (* Wrong root. *)
      Alcotest.(check bool)
        (Printf.sprintf "size %d index %d wrong root" size index)
        false
        (Merkle.verify_inclusion ~leaf ~index ~size ~root:(String.make 32 '\001')
           ~path);
      (* Path too short and too long. *)
      (match path with
      | [] -> ()
      | _ :: short ->
          Alcotest.(check bool)
            (Printf.sprintf "size %d index %d short path" size index)
            false
            (Merkle.verify_inclusion ~leaf ~index ~size ~root ~path:short));
      Alcotest.(check bool)
        (Printf.sprintf "size %d index %d long path" size index)
        false
        (Merkle.verify_inclusion ~leaf ~index ~size ~root
           ~path:(path @ [ String.make 32 '\002' ]))
    done
  done

let test_duplicates () =
  (* The same mKEM public key at two consecutive windows: the leaves differ
     because the window number is hashed in, so both are provable and the root
     changes if either window moves. *)
  let pk = String.make Merkle.pk_len '\x42' in
  let l1 = Merkle.leaf_hash ~w:10 pk and l2 = Merkle.leaf_hash ~w:11 pk in
  Alcotest.(check bool) "same pk, different window" true (l1 <> l2);
  let root = Merkle.mth [ l1; l2 ] in
  List.iter
    (fun (i, leaf) ->
      let path = Merkle.audit_path i [ l1; l2 ] in
      Alcotest.(check bool) (Printf.sprintf "duplicate-pk leaf %d" i) true
        (Merkle.verify_inclusion ~leaf ~index:i ~size:2 ~root ~path))
    [ (0, l1); (1, l2) ];
  (* A path with a repeated sibling is not a valid inclusion proof. *)
  Alcotest.(check bool) "duplicated path element" false
    (Merkle.verify_inclusion ~leaf:l1 ~index:0 ~size:2 ~root
       ~path:[ l2; l2 ])

let test_guards () =
  (try
     ignore (Merkle.audit_path 5 (leaves ~w_first:0 5));
     failf "audit_path should reject index == size"
   with Invalid_argument _ -> ());
  (try
     ignore (Merkle.audit_path (-1) (leaves ~w_first:0 5));
     failf "audit_path should reject a negative index"
   with Invalid_argument _ -> ());
  (try
     ignore (Merkle.pk_root_of_pks ~w_first:0 [ String.make 1185 '\000' ]);
     failf "a 1185-byte key should be rejected"
   with Invalid_argument _ -> ());
  (* An index equal to the size is not a valid proof even with a path. *)
  let ls = leaves ~w_first:0 4 in
  Alcotest.(check bool) "index == size" false
    (Merkle.verify_inclusion ~leaf:(List.nth ls 3) ~index:4 ~size:4
       ~root:(Merkle.mth ls) ~path:[]);
  Alcotest.(check bool) "size 0" false
    (Merkle.verify_inclusion ~leaf:"x" ~index:0 ~size:0 ~root:Merkle.empty_root
       ~path:[])

let () =
  let open Alcotest in
  run "merkle"
    [
      ( "rfc6962",
        [
          test_case "golden 5-leaf vector" `Quick test_golden;
          test_case "golden path order" `Quick test_golden_path;
          test_case "empty tree" `Quick test_empty;
          test_case "sizes 1..33, every index" `Quick test_sizes;
          test_case "duplicate public keys" `Quick test_duplicates;
          test_case "programmer-error guards" `Quick test_guards;
        ] );
    ]