(* RFC 8949 §4.2.1 deterministic CBOR: known-answer and rejection tests.

   Sources for the Appendix A examples: RFC 8949 Appendix A (the "Examples of
   Encoded CBOR Data Items" table), https://www.rfc-editor.org/rfc/rfc8949#appendix-A
   (BSD-1-Clause / IETF Trust legal provisions, see test/vectors/README.md). *)

module Cbor = Nmcbor

let hex_chars = "0123456789abcdef"

let to_hex s =
  let out = Bytes.create (2 * String.length s) in
  String.iteri
    (fun i c ->
      let v = Char.code c in
      Bytes.set out (2 * i) hex_chars.[v lsr 4];
      Bytes.set out ((2 * i) + 1) hex_chars.[v land 0xF])
    s;
  Bytes.to_string out

let of_hex s =
  let n = String.length s in
  if n land 1 <> 0 then Alcotest.fail "bad test hex";
  let v c =
    match c with
    | '0' .. '9' -> Char.code c - Char.code '0'
    | 'a' .. 'f' -> Char.code c - Char.code 'a' + 10
    | 'A' .. 'F' -> Char.code c - Char.code 'A' + 10
    | _ -> Alcotest.fail "bad test hex"
  in
  String.init (n / 2) (fun i -> Char.chr ((v s.[2 * i] lsl 4) lor v s.[(2 * i) + 1]))

let check_encode name expected_hex (v : Cbor.t) =
  Alcotest.(check string) name expected_hex (to_hex (Cbor.encode v))

let check_error name expected (bytes : string) =
  match Cbor.decode bytes with
  | Ok _ -> Alcotest.fail (name ^ ": expected a decode error, got a value")
  | Error e -> Alcotest.(check bool) name true (e = expected)

(* ---------------- RFC 8949 Appendix A: deterministic examples ------------- *)

let appendix_a () =
  check_encode "0" "00" (Cbor.Int 0);
  check_encode "1" "01" (Cbor.Int 1);
  check_encode "10" "0a" (Cbor.Int 10);
  check_encode "23" "17" (Cbor.Int 23);
  check_encode "24" "1818" (Cbor.Int 24);
  check_encode "25" "1819" (Cbor.Int 25);
  check_encode "100" "1864" (Cbor.Int 100);
  check_encode "1000" "1903e8" (Cbor.Int 1000);
  check_encode "1000000" "1a000f4240" (Cbor.Int 1_000_000);
  check_encode "-1" "20" (Cbor.Int (-1));
  check_encode "-10" "29" (Cbor.Int (-10));
  check_encode "-100" "3863" (Cbor.Int (-100));
  check_encode "-1000" "3903e7" (Cbor.Int (-1000));
  check_encode "hello" "6568656c6c6f" (Cbor.Text "hello");
  check_encode "h'01020304'" "4401020304" (Cbor.Bytes "\x01\x02\x03\x04");
  check_encode "[]" "80" (Cbor.Array []);
  check_encode "[1, 2, 3]" "83010203" (Cbor.Array [ Cbor.Int 1; Cbor.Int 2; Cbor.Int 3 ]);
  check_encode "{}" "a0" (Cbor.Map []);
  check_encode "{\"a\": 1, \"b\": 2}" "a2616101616202"
    (Cbor.Map [ (Cbor.Text "a", Cbor.Int 1); (Cbor.Text "b", Cbor.Int 2) ]);
  (* RFC 8949 Appendix A also pins the nested array 1, [2, 3], [4, 5]. *)
  check_encode "[1, [2, 3], [4, 5]]" "8301820203820405"
    (Cbor.Array
       [
         Cbor.Int 1;
         Cbor.Array [ Cbor.Int 2; Cbor.Int 3 ];
         Cbor.Array [ Cbor.Int 4; Cbor.Int 5 ];
       ]);
  (* The 64-bit head: 2^32 and the largest accepted integer. *)
  check_encode "2^32" "1b0000000100000000" (Cbor.Int 4_294_967_296);
  check_encode "max_int (2^62 - 1)" "1b3fffffffffffffff" (Cbor.Int max_int);
  check_encode "min_int + 1 (-2^62 + 1)" "3b3ffffffffffffffe" (Cbor.Int (min_int + 1));
  (* Text with multi-byte UTF-8 (U+00E9, U+4E16). *)
  check_encode "text utf8" "62c3a9" (Cbor.Text "\xc3\xa9");
  check_encode "text cjk" "63e4b896" (Cbor.Text "\xe4\xb8\x96");
  (* false / true / null are the only simple values in the model. *)
  check_encode "false" "f4" (Cbor.Bool false);
  check_encode "true" "f5" (Cbor.Bool true);
  check_encode "null" "f6" Cbor.Null

(* Every appendix example must decode back to its value. *)
let appendix_a_roundtrip () =
  let cases =
    [
      (Cbor.Int 0, "00");
      (Cbor.Int 23, "17");
      (Cbor.Int 24, "1818");
      (Cbor.Int 1_000_000, "1a000f4240");
      (Cbor.Int (-1000), "3903e7");
      (Cbor.Text "hello", "6568656c6c6f");
      (Cbor.Bytes "\x01\x02\x03\x04", "4401020304");
      (Cbor.Array [], "80");
      (Cbor.Array [ Cbor.Int 1; Cbor.Int 2; Cbor.Int 3 ], "83010203");
      (Cbor.Map [], "a0");
      (Cbor.Map [ (Cbor.Text "a", Cbor.Int 1); (Cbor.Text "b", Cbor.Int 2) ], "a2616101616202");
    ]
  in
  List.iter
    (fun (v, h) ->
      Alcotest.(check bool) "re-encode" true (Cbor.encode v = of_hex h);
      match Cbor.decode (of_hex h) with
      | Error e -> Alcotest.fail ("decode failed: " ^ Cbor.error_to_string e)
      | Ok v' -> Alcotest.(check bool) "decoded value" true (Cbor.equal v v'))
    cases

(* ---------------- Canonical map ordering ---------------------------------- *)

let canonical_map_order () =
  (* {"b": 1, "a": 2} must encode a2 6161 02 6162 01: the keys are sorted by
     their *encoded* bytes, not by insertion order. *)
  check_encode "unsorted input is sorted on encode" "a2616102616201"
    (Cbor.Map [ (Cbor.Text "b", Cbor.Int 1); (Cbor.Text "a", Cbor.Int 2) ]);
  (* The decoded map is returned in the same canonical order. *)
  (match Cbor.decode (of_hex "a2616102616201") with
  | Ok (Cbor.Map [ (Cbor.Text "a", Cbor.Int 2); (Cbor.Text "b", Cbor.Int 1) ]) -> ()
  | Ok _ -> Alcotest.fail "decoded map is not in canonical order"
  | Error e -> Alcotest.fail (Cbor.error_to_string e));
  (* Bytewise ordering beats numeric ordering: 100 (18 64) < 10 (0a)?  No:
     0x18 0x64 sorts after 0x0a because 0x0a < 0x18.  This is the documented
     RFC 8949 example: 10 (0a) < 100 (1864) < -1 (20). *)
  check_encode "int keys sort by encoding" "a30a011864022003"
    (Cbor.Map
       [
         (Cbor.Int 100, Cbor.Int 2);
         (Cbor.Int (-1), Cbor.Int 3);
         (Cbor.Int 10, Cbor.Int 1);
       ]);
  (* A shorter key that is a prefix of a longer one sorts first. *)
  check_encode "prefix key sorts first" "a261610062616102"
    (Cbor.Map [ (Cbor.Text "aa", Cbor.Int 2); (Cbor.Text "a", Cbor.Int 0) ])

let map_key_rejections () =
  (* {"a": 1, "a": 2} — duplicate encoded key. *)
  check_error "duplicate map key (decode)" Cbor.Duplicate_key (of_hex "a2616101616102");
  (* {"b": 1, "a": 2} — descending encoded keys. *)
  check_error "unsorted map keys (decode)" Cbor.Unsorted_keys (of_hex "a2616201616102");
  (* Duplicate keys are also refused by the encoder: canonical encoding of a
     map with two equal keys is undefined. *)
  (match
     Cbor.encode
       (Cbor.Map [ (Cbor.Text "a", Cbor.Int 1); (Cbor.Text "a", Cbor.Int 2) ])
   with
  | _ -> Alcotest.fail "encoder accepted duplicate map keys"
  | exception Invalid_argument _ -> ())

(* ---------------- Strictness: integers, lengths, strings ------------------ *)

let strictness () =
  (* Non-minimal integer encodings: 0x1800 and 0x190018 (RFC 8949 §3.1). *)
  check_error "0x1800 is non-minimal" Cbor.Non_minimal (of_hex "1800");
  check_error "0x190018 is non-minimal" Cbor.Non_minimal (of_hex "190018");
  check_error "0x1a0000ffff is non-minimal" Cbor.Non_minimal (of_hex "1a0000ffff");
  (* Indefinite lengths (major type 2/3/4/5 with additional info 31). *)
  check_error "indefinite bytes" Cbor.Indefinite_length (of_hex "5f4101ff");
  check_error "indefinite text" Cbor.Indefinite_length (of_hex "7f6161ff");
  check_error "indefinite array" Cbor.Indefinite_length (of_hex "9f01ff");
  check_error "indefinite map" Cbor.Indefinite_length (of_hex "bf0102ff");
  check_error "stray break" Cbor.Indefinite_length (of_hex "ff");
  (* Trailing bytes. *)
  check_error "trailing bytes" Cbor.Trailing_bytes (of_hex "0000");
  check_error "trailing bytes after map" Cbor.Trailing_bytes (of_hex "a000");
  (* Truncated input. *)
  check_error "empty input" Cbor.Truncated "";
  check_error "truncated text" Cbor.Truncated (of_hex "6568");
  check_error "truncated array" Cbor.Truncated (of_hex "830102");
  (* Tags and floats are outside the model. *)
  check_error "tag 1" Cbor.Unsupported (of_hex "c100");
  check_error "float16" Cbor.Unsupported (of_hex "f93c00");
  check_error "float64" Cbor.Unsupported (of_hex "fb3ff199999999999a");
  check_error "undefined" Cbor.Unsupported (of_hex "f7");
  (* Integers outside |v| < 2^62. *)
  check_error "2^62" Cbor.Int_out_of_range (of_hex "1b4000000000000000");
  check_error "2^64-1" Cbor.Int_out_of_range (of_hex "1bffffffffffffffff");
  (* The encoder refuses out-of-range integers too.  2^62 is not representable
     as an OCaml int (max_int is 2^62 - 1), so the bound that can actually be
     violated is the lower one, min_int = -2^62. *)
  (match Cbor.encode (Cbor.Int min_int) with
  | _ -> Alcotest.fail "encoder accepted -2^62"
  | exception Invalid_argument _ -> ())

let utf8_rejections () =
  (* 0x80 is a lone continuation byte. *)
  check_error "lone continuation" Cbor.Invalid_utf8 (of_hex "6180");
  (* C0 80 is an overlong encoding of NUL. *)
  check_error "overlong 2-byte" Cbor.Invalid_utf8 (of_hex "62c080");
  (* E0 80 80 is an overlong 3-byte form. *)
  check_error "overlong 3-byte" Cbor.Invalid_utf8 (of_hex "63e08080");
  (* ED A0 80 encodes a UTF-16 surrogate (U+D800). *)
  check_error "surrogate" Cbor.Invalid_utf8 (of_hex "63eda080");
  (* F4 90 80 80 is above U+10FFFF. *)
  check_error "above U+10FFFF" Cbor.Invalid_utf8 (of_hex "64f4908080");
  (* F5 starts an invalid 4-byte sequence. *)
  check_error "invalid 4-byte lead" Cbor.Invalid_utf8 (of_hex "61f5");
  (* The encoder refuses to emit invalid UTF-8 text. *)
  (match Cbor.encode (Cbor.Text "\x80") with
  | _ -> Alcotest.fail "encoder accepted invalid UTF-8"
  | exception Invalid_argument _ -> ());
  (* Boundary forms that are valid. *)
  (match Cbor.decode (of_hex "62c280") with
  | Ok (Cbor.Text "\xc2\x80") -> ()
  | _ -> Alcotest.fail "U+0080 should decode");
  (match Cbor.decode (of_hex "64f48fbfbf") with
  | Ok (Cbor.Text "\xf4\x8f\xbf\xbf") -> ()
  | _ -> Alcotest.fail "U+10FFFF should decode")

let limits () =
  (* 16 nested arrays are accepted, 17 are rejected. *)
  let nested n =
    let v = ref (Cbor.Int 0) in
    for _ = 1 to n do
      v := Cbor.Array [ !v ]
    done;
    !v
  in
  let enc16 = Cbor.encode (nested 16) in
  (match Cbor.decode enc16 with
  | Ok v -> Alcotest.(check bool) "16 deep round-trips" true (Cbor.equal v (nested 16))
  | Error e -> Alcotest.fail ("16 deep rejected: " ^ Cbor.error_to_string e));
  check_error "17 deep" Cbor.Too_deep (Cbor.encode (nested 17));
  (* A lower depth limit is configurable. *)
  (match Cbor.decode ~max_depth:2 (Cbor.encode (nested 3)) with
  | Error Cbor.Too_deep -> ()
  | _ -> Alcotest.fail "max_depth = 2 should reject a 3-deep value");
  (* Size limit: default 16 MiB, and configurable.  A byte string of
     default_max_bytes - 5 bytes encodes to exactly the default limit (five
     bytes of head), so it is the largest accepted input. *)
  let limit = Cbor.default_max_bytes in
  let big = Cbor.Bytes (String.make (limit - 5) 'x') in
  let enc = Cbor.encode big in
  Alcotest.(check int) "encoded size is the limit" limit (String.length enc);
  (match Cbor.decode enc with
  | Ok v -> Alcotest.(check bool) "16 MiB byte string" true (Cbor.equal v big)
  | Error e -> Alcotest.fail ("16 MiB rejected: " ^ Cbor.error_to_string e));
  (match Cbor.decode ~max_bytes:(limit - 1) enc with
  | Error Cbor.Too_large -> ()
  | _ -> Alcotest.fail "max_bytes = limit - 1 should reject the limit input");
  check_error "trailing byte past the limit" Cbor.Too_large (enc ^ "x");
  (match Cbor.decode ~max_bytes:16 (String.make 17 '\000') with
  | Error Cbor.Too_large -> ()
  | _ -> Alcotest.fail "max_bytes = 16 should reject a 17-byte input")

(* ---------------- Helpers ------------------------------------------------ *)

let helpers () =
  let m = Cbor.Map [ (Cbor.Text "a", Cbor.Int 1); (Cbor.Text "b", Cbor.Int 2) ] in
  Alcotest.(check (option int)) "map_find a" (Some 1)
    (match Cbor.map_find ~key:(Cbor.Text "a") m with Some (Cbor.Int n) -> Some n | _ -> None);
  Alcotest.(check (option int)) "map_find missing" None
    (match Cbor.map_find ~key:(Cbor.Text "z") m with Some (Cbor.Int n) -> Some n | _ -> None);
  Alcotest.(check bool) "map_mem b" true (Cbor.map_mem ~key:(Cbor.Text "b") m);
  Alcotest.(check bool) "map_mem z" false (Cbor.map_mem ~key:(Cbor.Text "z") m);
  (match Cbor.map_bindings m with
  | Ok [ (Cbor.Text "a", Cbor.Int 1); (Cbor.Text "b", Cbor.Int 2) ] -> ()
  | _ -> Alcotest.fail "map_bindings");
  (match Cbor.map_bindings (Cbor.Array []) with
  | Error Cbor.Not_a_map -> ()
  | _ -> Alcotest.fail "map_bindings on a non-map");
  Alcotest.(check bool) "equal" true (Cbor.equal (Cbor.Int 3) (Cbor.Int 3));
  Alcotest.(check bool) "not equal" false (Cbor.equal (Cbor.Int 3) (Cbor.Int 4));
  Alcotest.(check bool) "bytes vs text differ" false
    (Cbor.equal (Cbor.Bytes "a") (Cbor.Text "a"))

(* ---------------- Round-trip property on a random corpus ------------------ *)

let rng = lazy (Random.State.make [| 0x4e4d4333 |])

let rand st n = Random.State.int st n
let pick st l = List.nth l (rand st (List.length l))

let rand_text st =
  let unit_choices =
    [
      (1, fun () -> String.make 1 (Char.chr (rand st 0x80)));
      (2, fun () -> "\xc2" ^ String.make 1 (Char.chr (0x80 + rand st 0x40)));
      (3, fun () -> "\xe4\xb8" ^ String.make 1 (Char.chr (0x80 + rand st 0x40)));
    ]
  in
  let n = rand st 8 in
  let b = Buffer.create 16 in
  for _ = 1 to n do
    let _, f = pick st unit_choices in
    Buffer.add_string b (f ())
  done;
  Buffer.contents b

let rand_bytes st = String.init (rand st 12) (fun _ -> Char.chr (rand st 256))

let rec rand_value st depth =
  if depth <= 0 then rand_scalar st
  else
    match rand st 8 with
    | 0 | 1 | 2 | 3 -> rand_scalar st
    | 4 -> Cbor.Array (List.init (rand st 4) (fun _ -> rand_value st (depth - 1)))
    | 5 ->
        let k = rand st 4 in
        (* Generate keys that are already in canonical (encoded-bytewise)
           order, so the value itself is canonical and `equal` can compare the
           association lists directly. *)
        let keys =
          List.init k (fun _ -> rand_scalar st)
          |> List.sort_uniq compare
          |> List.sort (fun a b -> String.compare (Cbor.encode a) (Cbor.encode b))
        in
        Cbor.Map (List.map (fun key -> (key, rand_value st (depth - 1))) keys)
    | _ -> Cbor.Array (List.init (rand st 3) (fun _ -> rand_value st (depth - 1)))

and rand_scalar st =
  match rand st 7 with
  | 0 -> Cbor.Null
  | 1 -> Cbor.Bool (rand st 2 = 0)
  | 2 -> Cbor.Int (rand st 1000 - 500)
  | 3 -> Cbor.Int ((1 lsl 62) - 1 - rand st 1000)
  | 4 -> Cbor.Int (-((1 lsl 62) - 1 - rand st 1000))
  | 5 -> Cbor.Bytes (rand_bytes st)
  | _ -> Cbor.Text (rand_text st)

let roundtrip_property () =
  let st = Lazy.force rng in
  for i = 1 to 2_000 do
    let v = rand_value st 4 in
    let enc = Cbor.encode v in
    match Cbor.decode enc with
    | Error e ->
        Alcotest.fail
          (Printf.sprintf "case %d: decode failed: %s" i (Cbor.error_to_string e))
    | Ok v' ->
        Alcotest.(check bool) (Printf.sprintf "case %d: value" i) true (Cbor.equal v v');
        Alcotest.(check string) (Printf.sprintf "case %d: re-encode" i) enc
          (Cbor.encode v')
  done

let () =
  Alcotest.run "nmcbor"
    [
      ( "rfc8949-appendix-a",
        [
          Alcotest.test_case "deterministic examples" `Quick appendix_a;
          Alcotest.test_case "round trip" `Quick appendix_a_roundtrip;
        ] );
      ( "canonical",
        [
          Alcotest.test_case "map ordering" `Quick canonical_map_order;
          Alcotest.test_case "map key rejection" `Quick map_key_rejections;
        ] );
      ( "strict",
        [
          Alcotest.test_case "integers, lengths, trailing" `Quick strictness;
          Alcotest.test_case "UTF-8" `Quick utf8_rejections;
          Alcotest.test_case "depth and size limits" `Quick limits;
          Alcotest.test_case "helpers" `Quick helpers;
        ] );
      ("property", [ Alcotest.test_case "random round trip" `Quick roundtrip_property ]);
    ]