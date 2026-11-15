(* Byte-level Padmé framing (§8.1) on top of the extracted NmPad rules.

   The arithmetic (class length, padded length, frame_ok, unpadded_len) is
   proved in Coq and extracted; this suite pins the hand-written byte layer: the
   u32be length, the zero fill and the zero-tail check.  It also drives the
   extracted frame predicate from the negative side: wrong class length,
   non-zero padding, truncation and an embedded length that overruns the
   payload must all be rejected. *)

open Nmcore

let failf fmt = Printf.ksprintf (fun m -> Alcotest.fail m) fmt

let pad = Nmproto.Padme.pad
let unpad = Nmproto.Padme.unpad

let bytes_of_int_range lo n = String.init n (fun i -> Char.chr ((lo + i) land 0xFF))

let expect_pad_error frame =
  match unpad frame with
  | Ok pt -> failf "unpad accepted a frame (%d bytes of plaintext)" (String.length pt)
  | Error _ -> ()

let test_roundtrip () =
  for n = 0 to 300 do
    let pt = bytes_of_int_range (n land 0xFF) n in
    let frame = pad pt in
    let expected_len = NmPad.padded_frame_len n in
    Alcotest.(check int) (Printf.sprintf "padded length n=%d" n) expected_len
      (String.length frame);
    (* The frame is exactly u32be n || pt || zero padding. *)
    Alcotest.(check string) (Printf.sprintf "u32be prefix n=%d" n)
      (Bytes_util.u32_be n)
      (String.sub frame 0 4);
    Alcotest.(check string) (Printf.sprintf "payload at offset 4 n=%d" n) pt
      (String.sub frame 4 (String.length pt));
    let tail = String.sub frame (4 + n) (String.length frame - 4 - n) in
    Alcotest.(check bool) (Printf.sprintf "zero tail n=%d" n) true
      (String.for_all (fun c -> c = '\000') tail);
    match unpad frame with
    | Ok back -> Alcotest.(check string) (Printf.sprintf "roundtrip n=%d" n) pt back
    | Error _ -> failf "roundtrip n=%d rejected" n
  done

let test_large () =
  List.iter
    (fun n ->
      let pt = bytes_of_int_range 0x5A n in
      let frame = pad pt in
      Alcotest.(check int) (Printf.sprintf "padded length n=%d" n)
        (NmPad.padded_frame_len n) (String.length frame);
      match unpad frame with
      | Ok back -> Alcotest.(check string) (Printf.sprintf "roundtrip n=%d" n) pt back
      | Error _ -> failf "large roundtrip n=%d rejected" n)
    [ 65535; 65536; 65537; 1024 * 1024 ]

let test_rejections () =
  (* Truncated / too short for the u32 length. *)
  expect_pad_error "";
  expect_pad_error "a";
  expect_pad_error "abc";
  (* The empty frame is legal and means the empty plaintext. *)
  (match unpad (pad "") with
  | Ok "" -> ()
  | Ok _ -> failf "empty frame did not decode to the empty string"
  | Error _ -> failf "empty frame rejected");
  (* Wrong class length: remove one padding byte from a frame that has some.
     n = 11 gives frame_len 15 and Padme class 16, so there is one pad byte. *)
  let pt = bytes_of_int_range 0x10 11 in
  let frame = pad pt in
  Alcotest.(check bool) "11-byte frame has padding" true (String.length frame > 15);
  expect_pad_error (String.sub frame 0 (String.length frame - 1));
  (* Non-zero padding tail. *)
  let bad = Bytes.of_string frame in
  Bytes.set bad (Bytes.length bad - 1) '\001';
  expect_pad_error (Bytes.to_string bad);
  (* Embedded length overruns the payload. *)
  let bad = Bytes.of_string frame in
  let n = String.length pt + 1000 in
  Bytes.blit_string (Bytes_util.u32_be n) 0 bad 0 4;
  expect_pad_error (Bytes.to_string bad);
  (* Embedded length 0 with a non-empty frame: wrong class for the claimed
     length (padme_len 4 = 4), so the class check rejects it. *)
  expect_pad_error (Bytes_util.u32_be 0 ^ String.make 10 '\000');
  (* A frame claiming 100 bytes but carrying only the four-byte header. *)
  expect_pad_error (Bytes_util.u32_be 100)

let () =
  let open Alcotest in
  run "padme"
    [
      ( "frame",
        [
          test_case "roundtrip 0..300" `Quick test_roundtrip;
          test_case "large frames" `Quick test_large;
          test_case "rejections" `Quick test_rejections;
        ] );
    ]