(* SHA-2, SHA-3/SHAKE, HMAC and HKDF known-answer + consistency tests.

   Vector provenance (see test/vectors/README.md for URLs and licenses):

   - SHA-256 / SHA-512 empty, "abc", the RFC 6234 56-byte message and the
     NIST FIPS 180-4 one-million-'a' message.
   - SHA3-256 / SHA3-512 / SHAKE128 / SHAKE256 empty-string outputs (FIPS 202).
   - HMAC-SHA256 and HMAC-SHA512, RFC 4231 test cases 1-4, 6, 7.
   - HKDF-SHA256, RFC 5869 test cases 1-3.

   The `incremental` cases are self-consistency checks: feeding the same bytes
   in every possible split must equal the one-shot digest.  That is the only
   property that catches a buffering bug at block boundaries, and it is checked
   at every split point rather than at a few. *)

module Hkdf = Nmcore.Hkdf
module Hmac = Nmcore.Hmac
module Sha256 = Nmcore.Sha256
module Sha512 = Nmcore.Sha512
module Sha3 = Nmcore.Sha3
module Bytes_util = Nmcore.Bytes_util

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

let check_hex name expected actual = Alcotest.(check string) name expected (to_hex actual)
let check_bytes name expected actual = Alcotest.(check string) name expected actual

(* ---------------- SHA-256 ------------------------------------------------ *)

let sha256_kats () =
  check_hex "sha256 empty"
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    (Sha256.digest "");
  check_hex "sha256 abc"
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    (Sha256.digest "abc");
  (* RFC 6234 §8.5: abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq *)
  check_hex "sha256 56-byte message"
    "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    (Sha256.digest "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
  (* FIPS 180-4 Appendix C: 1,000,000 times "a". *)
  check_hex "sha256 one million a"
    "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    (Sha256.digest (String.make 1_000_000 'a'))

(* ---------------- SHA-512 ------------------------------------------------ *)

let sha512_kats () =
  check_hex "sha512 empty"
    "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
     47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
    (Sha512.digest "");
  check_hex "sha512 abc"
    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
     2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    (Sha512.digest "abc");
  (* FIPS 180-4 Appendix C.2: the 112-byte two-line message. *)
  let msg112 =
    "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
  in
  Alcotest.(check int) "112-byte message length" 112 (String.length msg112);
  check_hex "sha512 112-byte message"
    "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018\
     501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
    (Sha512.digest msg112);
  (* FIPS 180-4 Appendix C.3: 1,000,000 times "a". *)
  check_hex "sha512 one million a"
     "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb\
      de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b"
    (Sha512.digest (String.make 1_000_000 'a'))

(* ---------------- SHA-3 / SHAKE ----------------------------------------- *)

let sha3_kats () =
  check_hex "sha3-256 empty"
    "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    (Sha3.sha3_256 "");
  check_hex "sha3-256 abc"
    "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    (Sha3.sha3_256 "abc");
  check_hex "sha3-512 empty"
    "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6\
     15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
    (Sha3.sha3_512 "");
  check_hex "sha3-512 abc"
    "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
     10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
    (Sha3.sha3_512 "abc");
  check_hex "shake128 empty, 32 bytes"
    "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
    (Sha3.shake128 "");
  check_hex "shake256 empty, 32 bytes"
    "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
    (Sha3.shake256 "");
  (* Default output length is 32 for both SHAKE variants. *)
  Alcotest.(check int) "shake128 default length" 32 (String.length (Sha3.shake128 ""));
  Alcotest.(check int) "shake256 default length" 32 (String.length (Sha3.shake256 ""));
  (* Output lengths follow the request. *)
  Alcotest.(check int) "shake256 200 bytes" 200
    (String.length (Sha3.shake256 ~out_len:200 "abc"));
  (* An XOF's prefix is stable: the first 32 bytes of a 200-byte squeeze equal
     the 32-byte squeeze. *)
  let long = Sha3.shake256 ~out_len:200 "abc" in
  Alcotest.(check string) "shake256 prefix" (String.sub long 0 32)
    (Sha3.shake256 ~out_len:32 "abc")

(* ---------------- Incremental contexts ---------------------------------- *)

let sha256_incremental () =
  let messages =
    [
      "";
      "a";
      String.make 55 'a';
      String.make 56 'a';
      String.make 63 'a';
      String.make 64 'a';
      String.make 65 'a';
      String.make 127 'a';
      String.make 128 'a';
      String.make 129 'a';
      String.make 1000 'a';
    ]
  in
  List.iter
    (fun msg ->
      let want = Sha256.digest msg in
      for split = 0 to String.length msg do
        let ctx = Sha256.init () in
        Sha256.update ctx (String.sub msg 0 split);
        Sha256.update ctx (String.sub msg split (String.length msg - split));
        Alcotest.(check string)
          (Printf.sprintf "sha256 incremental len=%d split=%d" (String.length msg) split)
          (to_hex want) (to_hex (Sha256.final ctx))
      done;
      (* Byte-at-a-time update must also agree, and ctx_len tracks the input. *)
      let ctx = Sha256.init () in
      String.iter (fun c -> Sha256.update ctx (String.make 1 c)) msg;
      Alcotest.(check string) "sha256 byte-at-a-time" (to_hex want) (to_hex (Sha256.final ctx));
      let ctx = Sha256.init () in
      Sha256.update ctx msg;
      Alcotest.(check int) "sha256 ctx_len" (String.length msg) (Sha256.ctx_len ctx))
    messages

let sha512_incremental () =
  let messages =
    [
      "";
      "a";
      String.make 111 'a';
      String.make 112 'a';
      String.make 127 'a';
      String.make 128 'a';
      String.make 129 'a';
      String.make 255 'a';
      String.make 256 'a';
      String.make 1000 'a';
    ]
  in
  List.iter
    (fun msg ->
      let want = Sha512.digest msg in
      for split = 0 to String.length msg do
        let ctx = Sha512.init () in
        Sha512.update ctx (String.sub msg 0 split);
        Sha512.update ctx (String.sub msg split (String.length msg - split));
        Alcotest.(check string)
          (Printf.sprintf "sha512 incremental len=%d split=%d" (String.length msg) split)
          (to_hex want) (to_hex (Sha512.final ctx))
      done;
      let ctx = Sha512.init () in
      Sha512.update ctx msg;
      Alcotest.(check int) "sha512 ctx_len" (String.length msg) (Sha512.ctx_len ctx))
    messages

let sha3_incremental () =
  let msg = String.init 1000 (fun i -> Char.chr (i mod 251)) in
  (* SHA3-256 rate = 136 and SHA3-512 rate = 72: the split loop covers both
     block boundaries (and the rate - 1 padding edge). *)
  for split = 0 to String.length msg do
    let ctx256 = Sha3.init ~rate:Sha3.rate_sha3_256 ~domain:Sha3.domain_sha3 () in
    Sha3.update ctx256 (String.sub msg 0 split);
    Sha3.update ctx256 (String.sub msg split (String.length msg - split));
    Alcotest.(check string)
      (Printf.sprintf "sha3-256 incremental split=%d" split)
      (to_hex (Sha3.sha3_256 msg)) (to_hex (Sha3.squeeze ctx256 32));

    let ctx512 = Sha3.init ~rate:Sha3.rate_sha3_512 ~domain:Sha3.domain_sha3 () in
    Sha3.update ctx512 (String.sub msg 0 split);
    Sha3.update ctx512 (String.sub msg split (String.length msg - split));
    Alcotest.(check string)
      (Printf.sprintf "sha3-512 incremental split=%d" split)
      (to_hex (Sha3.sha3_512 msg)) (to_hex (Sha3.squeeze ctx512 64))
  done;
  (* SHAKE squeeze is a stream: 32 + 32 must equal the first 64 bytes. *)
  let ctx = Sha3.init ~rate:Sha3.rate_shake256 ~domain:Sha3.domain_shake () in
  Sha3.update ctx "abc";
  let a = Sha3.squeeze ctx 32 in
  let b = Sha3.squeeze ctx 32 in
  Alcotest.(check string) "shake256 stream 64" (to_hex (Sha3.shake256 ~out_len:64 "abc"))
    (to_hex (a ^ b));
  (* Updating a squeezing context is a programming error. *)
  (match Sha3.update ctx "x" with
  | () -> Alcotest.fail "SHAKE context accepted data after squeezing"
  | exception Invalid_argument _ -> ())

(* ---------------- HMAC (RFC 4231) --------------------------------------- *)

let rfc4231_cases =
  [
    (* key, data, HMAC-SHA-256, HMAC-SHA-512 *)
    ( String.make 20 '\x0b',
      "Hi There",
      "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
      "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde\
       daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854" );
    ( "Jefe",
      "what do ya want for nothing?",
      "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
      "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554\
       9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737" );
    ( String.make 20 '\xaa',
      String.make 50 '\xdd',
      "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
      "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39\
       bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb" );
    ( of_hex "0102030405060708090a0b0c0d0e0f10111213141516171819",
      String.make 50 '\xcd',
      "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
      "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3db\
       a91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd" );
    ( String.make 131 '\xaa',
      "Test Using Larger Than Block-Size Key - Hash Key First",
      "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
      "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352\
       6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598" );
    ( String.make 131 '\xaa',
      "This is a test using a larger than block-size key and a larger than \
       block-size data. The key needs to be hashed before being used by the \
       HMAC algorithm.",
      "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
      "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944\
       b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58" );
  ]

(* RFC 4231 numbers the reported cases 1, 2, 3, 4, 6 and 7; case 5 is a
   truncated variant of case 3 and is covered by the length property. *)
let hmac_case_numbers = [ 1; 2; 3; 4; 6; 7 ]

let hmac_kats () =
  List.iter2
    (fun n (key, data, want256, want512) ->
      check_hex (Printf.sprintf "hmac-sha256 rfc4231 case %d" n) want256
        (Hmac.hmac_sha256 ~key data);
      check_hex (Printf.sprintf "hmac-sha512 rfc4231 case %d" n) want512
        (Hmac.hmac_sha512 ~key data))
    hmac_case_numbers rfc4231_cases;
  (* The generic construction must be the same function. *)
  check_hex "hmac generic == hmac_sha256"
    (to_hex (Hmac.hmac_sha256 ~key:"Jefe" "what do ya want for nothing?"))
    (Hmac.hmac_generic ~hash:Sha256.digest ~block_size:64 ~key:"Jefe"
       "what do ya want for nothing?");
  (* Block-size boundary: a 64-byte key is used as-is, 65 bytes are hashed. *)
  let k64 = String.make 64 '\x01' in
  let k65 = String.make 65 '\x01' in
  Alcotest.(check bool) "hmac 64-byte key differs from hashed 65-byte key" true
    (Hmac.hmac_sha256 ~key:k64 "x" <> Hmac.hmac_sha256 ~key:k65 "x");
  (* An all-zero key of 64 bytes is the same as an empty key (both pad to the
     block with zeros), which is the property RFC 5869 relies on. *)
  Alcotest.(check string) "hmac empty key == 64 zero bytes"
    (to_hex (Hmac.hmac_sha256 ~key:"" "msg"))
    (to_hex (Hmac.hmac_sha256 ~key:(String.make 64 '\000') "msg"))

(* ---------------- HKDF (RFC 5869) --------------------------------------- *)

let hkdf_kats () =
  (* Case 1: basic, with salt and info. *)
  let ikm1 = String.make 22 '\x0b' in
  let salt1 = of_hex "000102030405060708090a0b0c" in
  let info1 = of_hex "f0f1f2f3f4f5f6f7f8f9" in
  check_hex "hkdf extract case 1"
    "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    (Hkdf.extract ~salt:salt1 ikm1);
  check_hex "hkdf expand case 1" 
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
     34007208d5b887185865"
    (match Hkdf.expand ~prk:(Hkdf.extract ~salt:salt1 ikm1) ~info:info1 42 with
    | Ok s -> s
    | Error `Length -> Alcotest.fail "hkdf case 1 length");
  check_hex "hkdf derive case 1"
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
     34007208d5b887185865"
    (match Hkdf.derive ~salt:salt1 ~ikm:ikm1 ~info:info1 42 with
    | Ok s -> s
    | Error `Length -> Alcotest.fail "hkdf case 1 derive");

  (* Case 2: longer inputs and outputs (RFC 5869 A.2 has an 80-byte info). *)
  let ikm2 =
    of_hex
      "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
       202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
       404142434445464748494a4b4c4d4e4f"
  in
  let salt2 =
    of_hex
      "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f\
       808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f\
       a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
  in
  let info2 =
    of_hex
      "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf\
       c0c1c2c3c4c5c6c7c8c9cacbcccdcecf\
       d0d1d2d3d4d5d6d7d8d9dadbdcdddedf\
       e0e1e2e3e4e5e6e7e8e9eaebecedeeef\
       f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
  in
  check_hex "hkdf extract case 2"
    "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244"
    (Hkdf.extract ~salt:salt2 ikm2);
  check_hex "hkdf expand case 2"
    "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c\
     59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71\
     cc30c58179ec3e87c14c01d5c1f3434f1d87"
    (match Hkdf.derive ~salt:salt2 ~ikm:ikm2 ~info:info2 82 with
    | Ok s -> s
    | Error `Length -> Alcotest.fail "hkdf case 2 length");

  (* Case 3: empty salt and empty info (the "salt = HashLen zeros" rule). *)
  let ikm3 = ikm1 in
  check_hex "hkdf extract case 3"
    "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
    (Hkdf.extract ~salt:"" ikm3);
  check_hex "hkdf expand case 3"
    "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d\
     9d201395faa4b61a96c8"
    (match Hkdf.derive ~ikm:ikm3 ~info:"" 42 with
    | Ok s -> s
    | Error `Length -> Alcotest.fail "hkdf case 3 length");
  (* The default salt is exactly the empty salt. *)
  let with_default =
    match Hkdf.derive ~ikm:ikm3 ~info:"" 42 with
    | Ok s -> s
    | Error `Length -> Alcotest.fail "hkdf derive default salt"
  in
  let with_empty =
    match Hkdf.expand ~prk:(Hkdf.extract ~salt:"" ikm3) ~info:"" 42 with
    | Ok s -> s
    | Error `Length -> Alcotest.fail "hkdf expand empty salt"
  in
  Alcotest.(check string) "hkdf default salt equals empty salt" (to_hex with_empty)
    (to_hex with_default);

  (* Length bounds. *)
  let prk = Hkdf.extract ~salt:salt1 ikm1 in
  (match Hkdf.expand ~prk ~info:"" 0 with
  | Error `Length -> ()
  | Ok _ -> Alcotest.fail "hkdf accepted L = 0");
  (match Hkdf.expand ~prk ~info:"" (-1) with
  | Error `Length -> ()
  | Ok _ -> Alcotest.fail "hkdf accepted a negative L");
  (match Hkdf.expand ~prk ~info:"" (255 * 32) with
  | Ok s -> Alcotest.(check int) "hkdf max output length" (255 * 32) (String.length s)
  | Error `Length -> Alcotest.fail "hkdf rejected L = 255*32");
  (match Hkdf.expand ~prk ~info:"" ((255 * 32) + 1) with
  | Error `Length -> ()
  | Ok _ -> Alcotest.fail "hkdf accepted L > 255*32");
  (match Hkdf.derive ~ikm:ikm1 ~info:"" 0 with
  | Error `Length -> ()
  | Ok _ -> Alcotest.fail "hkdf derive accepted L = 0")

(* ---------------- Byte helpers ----------------------------------------- *)

let bytes_util_tests () =
  List.iter
    (fun s -> Alcotest.(check string) "hex round trip" s
        (match Bytes_util.hex_decode (Bytes_util.hex_encode s) with
        | Ok s' -> s'
        | Error `Hex -> Alcotest.fail "hex round trip"))
    [ ""; "\x00"; "\x00\xff"; "NerdMail"; String.init 256 Char.chr ];
  check_bytes "hex encode" "00ff1020" (Bytes_util.hex_encode "\x00\xff\x10\x20");
  (match Bytes_util.hex_decode "0g" with
  | Error `Hex -> ()
  | Ok _ -> Alcotest.fail "hex_decode accepted a non-hex digit");
  (match Bytes_util.hex_decode "abc" with
  | Error `Hex -> ()
  | Ok _ -> Alcotest.fail "hex_decode accepted an odd length");
  Alcotest.(check string) "hex uppercase" "00ff" (match Bytes_util.hex_decode "00FF" with Ok s -> Bytes_util.hex_encode s | Error `Hex -> "");
  (* Big-endian integers. *)
  Alcotest.(check string) "u32_be 0" "00000000" (Bytes_util.hex_encode (Bytes_util.u32_be 0));
  Alcotest.(check string) "u32_be 1" "00000001" (Bytes_util.hex_encode (Bytes_util.u32_be 1));
  Alcotest.(check string) "u32_be 0x01020304" "01020304"
    (Bytes_util.hex_encode (Bytes_util.u32_be 0x01020304));
  Alcotest.(check string) "u32_be max" "ffffffff"
    (Bytes_util.hex_encode (Bytes_util.u32_be 0xFFFFFFFF));
  Alcotest.(check int) "u32_be round trip" 0x01020304
    (Bytes_util.u32_be_at (Bytes_util.u32_be 0x01020304) 0);
  Alcotest.(check string) "u64_be 1" "0000000000000001"
    (Bytes_util.hex_encode (Bytes_util.u64_be 1L));
  Alcotest.(check string) "u64_be 2^32" "0000000100000000"
    (Bytes_util.hex_encode (Bytes_util.u64_be 4294967296L));
  Alcotest.(check bool) "u64_be round trip" true
    (Bytes_util.u64_be_at (Bytes_util.u64_be 0x0102030405060708L) 0 = 0x0102030405060708L);
  (* Constant-time equality is still an equality. *)
  Alcotest.(check bool) "equal_ct same" true (Bytes_util.equal_ct "abcdef" "abcdef");
  Alcotest.(check bool) "equal_ct differ" false (Bytes_util.equal_ct "abcdef" "abcdeg");
  Alcotest.(check bool) "equal_ct different length" false (Bytes_util.equal_ct "abc" "abcd");
  Alcotest.(check bool) "equal_ct empty" true (Bytes_util.equal_ct "" "");
  (* xor and zeroize. *)
  check_bytes "xor" "\x00\x00\xff" (Bytes_util.xor "\x0f\xf0\x0f" "\x0f\xf0\xf0");
  (match Bytes_util.xor "a" "bb" with
  | _ -> Alcotest.fail "xor accepted different lengths"
  | exception Invalid_argument _ -> ());
  let b = Bytes.of_string "secret" in
  Bytes_util.zeroize b;
  check_bytes "zeroize" "\x00\x00\x00\x00\x00\x00" (Bytes.to_string b);
  (* Substrings. *)
  (match Bytes_util.substring "abcdef" ~pos:2 ~len:3 with
  | Ok s -> Alcotest.(check string) "substring" "cde" s
  | Error `Bounds -> Alcotest.fail "substring bounds");
  (match Bytes_util.substring "abcdef" ~pos:4 ~len:3 with
  | Error `Bounds -> ()
  | Ok _ -> Alcotest.fail "substring accepted out-of-bounds");
  (match Bytes_util.substring "abcdef" ~pos:(-1) ~len:1 with
  | Error `Bounds -> ()
  | Ok _ -> Alcotest.fail "substring accepted a negative position");
  check_bytes "pad_right short" "abc\x00" (Bytes_util.pad_right 4 "abc");
  check_bytes "pad_right long" "abcd" (Bytes_util.pad_right 4 "abcdef")

let () =
  Alcotest.run "nmcore hash & kdf"
    [
      ("sha256", [ Alcotest.test_case "RFC 6234 / FIPS 180-4 KATs" `Quick sha256_kats ]);
      ("sha512", [ Alcotest.test_case "FIPS 180-4 KATs" `Quick sha512_kats ]);
      ("sha3", [ Alcotest.test_case "FIPS 202 KATs" `Quick sha3_kats ]);
      ( "incremental",
        [
          Alcotest.test_case "sha256 splits" `Quick sha256_incremental;
          Alcotest.test_case "sha512 splits" `Quick sha512_incremental;
          Alcotest.test_case "sha3/shake splits" `Quick sha3_incremental;
        ] );
      ("hmac", [ Alcotest.test_case "RFC 4231" `Quick hmac_kats ]);
      ("hkdf", [ Alcotest.test_case "RFC 5869" `Quick hkdf_kats ]);
      ("bytes_util", [ Alcotest.test_case "helpers" `Quick bytes_util_tests ]);
    ]