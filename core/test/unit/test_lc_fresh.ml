(* §2 F(k) and §6.3 R8: the exact clamp values for k = 6, 11, 16, the clamp
   boundaries, the R8 freshness boundary and the not-in-the-future rule.
   All arithmetic is the extracted Nmverified.NmTime function. *)

open Nmproto

let raises_invalid f =
  try
    ignore (f ());
    false
  with Invalid_argument _ -> true

let h32 i = String.init 32 (fun j -> Char.chr ((i * 29 + j) land 0xFF))

let test_clamp () =
  List.iter
    (fun (k, v) -> Alcotest.(check int) (Printf.sprintf "F(%d)" k) v (Lc_fresh.f k))
    [
      (0, 256);
      (1, 256);
      (5, 256);
      (6, 256); (* exact lower bound: 2^8 *)
      (7, 512);
      (11, 8192); (* 2^13 *)
      (12, 16384);
      (13, 32768); (* exact upper bound: 2^15 *)
      (14, 32768); (* 2^16 clamped *)
      (16, 32768);
      (32, 32768);
    ];
  Alcotest.(check int) "f_min" 256 Lc_fresh.f_min;
  Alcotest.(check int) "f_max" 32768 Lc_fresh.f_max;
  Alcotest.(check bool) "negative k raises" true (raises_invalid (fun () -> Lc_fresh.f (-1)));
  Alcotest.(check bool) "k above the Root model raises" true
    (raises_invalid (fun () -> Lc_fresh.f 33))

let test_monotone () =
  for k = 0 to Lc_fresh.max_k - 1 do
    Alcotest.(check bool)
      (Printf.sprintf "F(%d) <= F(%d)" k (k + 1))
      true
      (Lc_fresh.f k <= Lc_fresh.f (k + 1))
  done

let test_r8 () =
  let check k label first_seen anchor_slot expected =
    Alcotest.(check bool) label expected
      (Lc_fresh.anchor_fresh ~k ~first_seen_slot:first_seen ~anchor_slot)
  in
  (* k = 6: F = 256 *)
  check 6 "k=6 at the boundary" 1000 744 true;
  check 6 "k=6 one slot stale" 1000 743 false;
  check 6 "k=6 same slot" 1000 1000 true;
  (* k = 11: F = 8192 *)
  check 11 "k=11 at the boundary" 20000 (20000 - 8192) true;
  check 11 "k=11 one slot stale" 20000 (20000 - 8193) false;
  (* k = 16: F = 32768 *)
  check 16 "k=16 at the boundary" 40000 (40000 - 32768) true;
  check 16 "k=16 one slot stale" 40000 (40000 - 32769) false;
  (* impossible k / negative slots are simply not fresh *)
  check 33 "k out of range" 100 100 false;
  check (-1) "negative k" 100 100 false;
  check 6 "negative anchor slot" 100 (-1) false;
  (* the not-in-the-future half *)
  Alcotest.(check bool) "anchor == first_seen" true
    (Lc_fresh.anchor_not_future ~first_seen_slot:1000 ~anchor_slot:1000);
  Alcotest.(check bool) "anchor in the future" false
    (Lc_fresh.anchor_not_future ~first_seen_slot:1000 ~anchor_slot:1001);
  (* a future anchor is never fresh even though nat subtraction would truncate *)
  check 6 "future anchor" 1000 1001 false

let test_check () =
  let root = h32 1 in
  (match Lc_fresh.check ~k:11 ~first_seen_slot:20000 ~anchor_slot:19000 ~root with
  | Ok () -> ()
  | Error e -> Alcotest.fail ("fresh anchor rejected: " ^ Lc_fresh.error_to_string e));
  let expect expected label f =
    match f () with
    | Error e when e = expected -> ()
    | Error e ->
        Alcotest.fail
          (Printf.sprintf "%s: got %s" label (Lc_fresh.error_to_string e))
    | Ok () -> Alcotest.fail (label ^ ": accepted")
  in
  expect Lc_fresh.Anchor_stale "stale" (fun () ->
      Lc_fresh.check ~k:6 ~first_seen_slot:1000 ~anchor_slot:700 ~root);
  expect Lc_fresh.Anchor_future "future" (fun () ->
      Lc_fresh.check ~k:6 ~first_seen_slot:1000 ~anchor_slot:1001 ~root);
  expect Lc_fresh.Anchor_length "short root" (fun () ->
      Lc_fresh.check ~k:6 ~first_seen_slot:1000 ~anchor_slot:1000
        ~root:(String.make 31 'a'));
  expect Lc_fresh.Bad_slot "negative slot" (fun () ->
      Lc_fresh.check ~k:6 ~first_seen_slot:(-1) ~anchor_slot:0 ~root);
  expect Lc_fresh.Bad_k "bad k" (fun () ->
      Lc_fresh.check ~k:33 ~first_seen_slot:1000 ~anchor_slot:1000 ~root)

let test_predicate () =
  (* The adapter only adds the caller's canonicality proof to the arithmetic:
     first_seen 8692 = 500 + F(11). *)
  let canonical ~slot ~root = slot = 500 && String.equal root (h32 2) in
  let p = Lc_fresh.cert_predicate ~k:11 ~first_seen_slot:8692 ~canonical in
  Alcotest.(check bool) "canonical and fresh" true (p ~slot:500 ~root:(h32 2));
  Alcotest.(check bool) "not canonical (slot)" false (p ~slot:501 ~root:(h32 2));
  Alcotest.(check bool) "not canonical (root)" false
    (p ~slot:500 ~root:(h32 3));
  let stale = Lc_fresh.cert_predicate ~k:11 ~first_seen_slot:8693 ~canonical in
  Alcotest.(check bool) "canonical but one slot stale" false
    (stale ~slot:500 ~root:(h32 2));
  let q =
    Lc_fresh.cert_predicate ~k:6 ~first_seen_slot:1000
      ~canonical:(fun ~slot:_ ~root:_ -> true)
  in
  Alcotest.(check bool) "fresh but not canonical" false (q ~slot:1001 ~root:(h32 2))

let () =
  let open Alcotest in
  run "lc_fresh"
    [
      ( "arithmetic",
        [
          test_case "clamp values" `Quick test_clamp;
          test_case "monotone" `Quick test_monotone;
        ] );
      ( "r8",
        [
          test_case "boundaries" `Quick test_r8;
          test_case "check errors" `Quick test_check;
          test_case "cert predicate" `Quick test_predicate;
        ] );
    ]