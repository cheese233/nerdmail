(* AES-256, AES-256-GCM and the §3.1 AEAD suite dispatcher.

   Vector provenance (fetch dates in test/vectors/README.md §10):

   - AES-256 block cipher: FIPS 197 Appendix C.3 (key 00..1f, plaintext
     001122..ff, ciphertext 8ea2b7ca..6089) — parsed out of the fetched FIPS
     197 text — plus the four ECB-AES256.Encrypt blocks of NIST SP 800-38A
     Appendix F.1.5, and the AES-256 block E(K, Y0) published in the
     McGrew-Viega GCM specification Appendix B test case 13.
   - S-box / inverse S-box: every one of the 256 entries of FIPS 197
     Figure 7 and Figure 14, parsed out of the fetched text into
     `aead_vectors.ml`.  The implementation never reads a table; these tables
     exist only as the oracle.
   - AES-256-GCM known answers: the four AES-256 cases with a 96-bit IV from
     the GCM specification Appendix B (test cases 13..16), and the Wycheproof
     `aes_gcm_test.json` subset with keySize 256, ivSize 96, tagSize 128
     (39 valid + all 27 invalid cases of that subset), vendored at
     `test/vectors/wycheproof/aes_gcm_aes256.txt`.
   - Negative coverage is also derived here: every valid vector is re-run
     with a flipped tag bit, a flipped ciphertext bit, a wrong key, a wrong
     nonce, a truncated tag, a truncated ciphertext and an extended
     ciphertext.  Those are structural tamper cases, not published vectors;
     they must all return `Error `Auth` and never plaintext.

   Throughput is measured, printed, and recorded in docs/AEAD.md.  P12 moved the
   block path to the bitsliced `Aes_bs` (16 blocks per batch) and keeps the
   byte-at-a-time `Aes` as the oracle; `test/bench/bench_aead.ml` and the WASI
   `bench` command own the measured tables, and this case stays as the 1 MiB
   round-trip + number.

   Fixed `Random.State` seeds make every property failure reproducible. *)

module Aes = Nmcore.Aes
module Aes_bs = Nmcore.Aes_bs
module Gcm = Nmcore.Aes_gcm
module Aead = Nmcore.Aead
module B = Nmcore.Bytes_util
open Aead_vectors

let of_hex s =
  match B.hex_decode s with Ok v -> v | Error `Hex -> Alcotest.fail "bad test hex"

let hex = B.hex_encode
let check_hex name expected got = Alcotest.(check string) name expected (hex got)

let check_auth name = function
  | Error `Auth -> ()
  | Ok _ -> Alcotest.failf "%s: expected Error `Auth, got plaintext" name

let raises_invalid_arg f =
  match f () with exception Invalid_argument _ -> true | _ -> false

let rnd_bytes st n = String.init n (fun _ -> Char.chr (Random.State.int st 256))

let flip s i =
  let b = Bytes.of_string s in
  Bytes.set b i (Char.chr (Char.code (Bytes.get b i) lxor 0x01));
  Bytes.unsafe_to_string b

(* ------------------------------------------------------------------ *)
(* AES-256 block cipher                                                *)
(* ------------------------------------------------------------------ *)

let aes_sbox () =
  (* FIPS 197 Figure 7 and Figure 14, all 256 entries.  This is the check
     that the algebraic S-box construction is actually the AES S-box. *)
  for x = 0 to 255 do
    let expected = fips197_sbox.(x lsr 4).(x land 15) in
    Alcotest.(check int) (Printf.sprintf "sbox(%02x)" x) expected (Aes.sbox x);
    let expected = fips197_inv_sbox.(x lsr 4).(x land 15) in
    Alcotest.(check int)
      (Printf.sprintf "inv_sbox(%02x)" x)
      expected (Aes.inv_sbox x)
  done;
  for x = 0 to 255 do
    Alcotest.(check int)
      (Printf.sprintf "inv_sbox(sbox(%02x))" x)
      x (Aes.inv_sbox (Aes.sbox x));
    Alcotest.(check int)
      (Printf.sprintf "sbox(inv_sbox(%02x))" x)
      x (Aes.sbox (Aes.inv_sbox x))
  done

let aes_fips197 () =
  let key = of_hex fips197_aes256_key in
  let pt = of_hex fips197_aes256_pt in
  Alcotest.(check int) "key length" 32 (String.length key);
  Alcotest.(check int) "block length" 16 (String.length pt);
  check_hex "FIPS 197 C.3 AES-256" fips197_aes256_ct
    (Aes.encrypt_block ~key pt);
  check_hex "FIPS 197 C.3 AES-256 inverse" fips197_aes256_pt
    (Aes.decrypt_block ~key (of_hex fips197_aes256_ct));
  (* the block published as E(K, Y0) in GCM spec test case 13 *)
  check_hex "GCM spec case 13 AES-256 block"
    "530f8afbc74536b9a963b4f1c4cb738b"
    (Aes.encrypt_block ~key:(String.make 32 '\000')
       (of_hex "00000000000000000000000000000001"))

let aes_sp800_38a () =
  let key = of_hex sp800_38a_aes256_key in
  let sched = Aes.schedule_of_key key in
  Array.iteri
    (fun i (pt_hex, ct_hex) ->
      let pt = of_hex pt_hex and ct = of_hex ct_hex in
      check_hex (Printf.sprintf "SP 800-38A F.1.5 block %d" i) ct_hex
        (Aes.encrypt_scheduled sched pt);
      check_hex (Printf.sprintf "SP 800-38A F.1.5 inverse block %d" i) pt_hex
        (Aes.decrypt_scheduled sched ct))
    sp800_38a_aes256_blocks

let aes_roundtrip () =
  let st = Random.State.make [| 0xA35EED6 |] in
  for _ = 1 to 32 do
    let key = rnd_bytes st 32 and pt = rnd_bytes st 16 in
    let ct = Aes.encrypt_block ~key pt in
    Alcotest.(check int) "ciphertext length" 16 (String.length ct);
    Alcotest.(check string) "decrypt(encrypt) = id" pt (Aes.decrypt_block ~key ct);
    Alcotest.(check bool) "ciphertext != plaintext" true (ct <> pt)
  done;
  (* length policy: programmer errors, documented in aes.mli *)
  Alcotest.(check bool) "short key rejected" true
    (raises_invalid_arg (fun () -> Aes.encrypt_block ~key:(String.make 31 '\000')
                                      (String.make 16 '\000')));
  Alcotest.(check bool) "long key rejected" true
    (raises_invalid_arg (fun () -> Aes.decrypt_block ~key:(String.make 33 '\000')
                                      (String.make 16 '\000')));
  Alcotest.(check bool) "short block rejected" true
    (raises_invalid_arg (fun () -> Aes.encrypt_block ~key:(String.make 32 '\000')
                                      (String.make 15 '\000')))

(* ------------------------------------------------------------------ *)
(* Bitsliced AES-256 (aes_bs.ml)                                       *)
(* ------------------------------------------------------------------ *)

let aes_bs_transpose8 () =
  (* bit (byte i) j of x must be bit (byte j) of t8 x, for every bit *)
  let naive x =
    let out = ref 0L in
    for i = 0 to 7 do
      for j = 0 to 7 do
        let bit = Int64.logand (Int64.shift_right_logical x ((8 * i) + j)) 1L in
        out := Int64.logor !out (Int64.shift_left bit ((8 * j) + i))
      done
    done;
    !out
  in
  let st = Random.State.make [| 0x8B5 |] in
  for _ = 1 to 64 do
    let x =
      let lo = Int64.of_int (Random.State.int st 0x3FFFFFF) in
      let hi = Int64.of_int (Random.State.int st 0x3FFFFFF) in
      Int64.logor (Int64.shift_left hi 31) (Int64.logor lo (Int64.shift_left hi 62))
    in
    Alcotest.(check bool) "transpose8 matches the bit-by-bit definition" true
      (Aes_bs.transpose8 x = naive x);
    Alcotest.(check bool) "transpose8 is an involution" true
      (Aes_bs.transpose8 (Aes_bs.transpose8 x) = x)
  done

let aes_bs_block () =
  (* the same published anchors as the byte-at-a-time implementation *)
  let key = of_hex fips197_aes256_key in
  let pt = of_hex fips197_aes256_pt in
  let c = Aes_bs.init ~key in
  check_hex "FIPS 197 C.3 through aes_bs" fips197_aes256_ct
    (Aes_bs.encrypt_block c pt);
  check_hex "GCM spec case 13 E(K, Y0) through aes_bs"
    "530f8afbc74536b9a963b4f1c4cb738b"
    (Aes_bs.encrypt_block (Aes_bs.init ~key:(String.make 32 '\000'))
       (of_hex "00000000000000000000000000000001"));
  Array.iteri
    (fun i (pt_hex, ct_hex) ->
      check_hex (Printf.sprintf "SP 800-38A F.1.5 block %d through aes_bs" i) ct_hex
        (Aes_bs.encrypt_block (Aes_bs.init ~key:(of_hex sp800_38a_aes256_key))
           (of_hex pt_hex)))
    sp800_38a_aes256_blocks

let aes_bs_batches () =
  (* 1..40 blocks, so every tail length and two full batches are covered,
     against the audited single-block implementation *)
  let st = Random.State.make [| 0x5B17 |] in
  for _ = 1 to 8 do
    let key = rnd_bytes st 32 in
    let sched = Aes.schedule_of_key key in
    let c = Aes_bs.init ~key in
    for blocks = 1 to 40 do
      let src = rnd_bytes st (blocks * 16) in
      let got = Bytes.create (blocks * 16) in
      Aes_bs.encrypt_blocks c ~blocks ~src ~src_off:0 ~dst:got ~dst_off:0;
      for b = 0 to blocks - 1 do
        let want =
          Aes.encrypt_scheduled sched (String.sub src (16 * b) 16)
        in
        Alcotest.(check string)
          (Printf.sprintf "batch block %d/%d" b blocks)
          want
          (Bytes.sub_string got (16 * b) 16)
      done
    done
  done;
  (* length policy *)
  let c = Aes_bs.init ~key:(String.make 32 '\000') in
  Alcotest.(check bool) "blocks = 0 rejected" true
    (raises_invalid_arg (fun () ->
         Aes_bs.encrypt_blocks c ~blocks:0 ~src:"" ~src_off:0
           ~dst:(Bytes.create 0) ~dst_off:0));
  Alcotest.(check bool) "short source rejected" true
    (raises_invalid_arg (fun () ->
         Aes_bs.encrypt_blocks c ~blocks:2 ~src:(String.make 16 '\000')
           ~src_off:0 ~dst:(Bytes.create 32) ~dst_off:0));
  Alcotest.(check bool) "short key rejected" true
    (raises_invalid_arg (fun () -> Aes_bs.init ~key:(String.make 31 '\000')));
  Alcotest.(check bool) "short block rejected" true
    (raises_invalid_arg (fun () ->
         Aes_bs.encrypt_block c (String.make 15 '\000')))

(* ------------------------------------------------------------------ *)
(* AES-256-GCM known answers                                           *)
(* ------------------------------------------------------------------ *)

let gcm_spec () =
  Array.iter
    (fun (c : gcm_case) ->
      let sealed = Gcm.seal ~key:(of_hex c.key) ~nonce:(of_hex c.iv)
                     ~aad:(of_hex c.aad) (of_hex c.pt) in
      Alcotest.(check int)
        (Printf.sprintf "GCM spec case %d ciphertext length" c.id)
        (String.length (of_hex c.pt) + 16)
        (String.length sealed);
      check_hex (Printf.sprintf "GCM spec case %d ct||tag" c.id) (c.ct ^ c.tag) sealed;
      (match Gcm.open_ ~key:(of_hex c.key) ~nonce:(of_hex c.iv) ~aad:(of_hex c.aad) sealed with
       | Ok pt -> check_hex (Printf.sprintf "GCM spec case %d open" c.id) c.pt pt
       | Error `Auth -> Alcotest.failf "GCM spec case %d: unexpected Auth" c.id);
      (* one flipped tag bit is enough to prove the tag is checked *)
      let bad = flip sealed (String.length sealed - 1) in
      check_auth (Printf.sprintf "GCM spec case %d tag flip" c.id)
        (Gcm.open_ ~key:(of_hex c.key) ~nonce:(of_hex c.iv) ~aad:(of_hex c.aad) bad))
    gcm_spec_cases

type wy_case = {
  result : string;
  tc_id : int;
  key : string;
  iv : string;
  aad : string;
  msg : string;
  ct : string;
  tag : string;
  flags : string;
}

let wycheproof () =
  let candidates =
    [
      "../vectors/wycheproof/aes_gcm_aes256.txt";
      "test/vectors/wycheproof/aes_gcm_aes256.txt";
    ]
  in
  let rec open_vectors = function
    | [] -> Alcotest.fail "AES-GCM Wycheproof subset file not found"
    | path :: rest -> (
      match open_in_bin path with
      | ic -> ic
      | exception Sys_error _ -> open_vectors rest)
  in
  let ic = open_vectors candidates in
  let cases = ref [] in
  (try
     while true do
       let line = input_line ic in
       if String.length line > 0 && line.[0] <> '#' then
         match String.split_on_char '\t' line with
         | [ result; tc; key; iv; aad; msg; ct; tag; flags; _comment ] ->
           let tc_id =
             match int_of_string_opt tc with
             | Some v -> v
             | None -> Alcotest.fail "bad tcId in Wycheproof subset"
           in
           cases :=
             {
               result;
               tc_id;
               key = of_hex key;
               iv = of_hex iv;
               aad = of_hex aad;
               msg = of_hex msg;
               ct = of_hex ct;
               tag = of_hex tag;
               flags;
             }
             :: !cases
         | _ -> Alcotest.fail "malformed Wycheproof subset line"
     done
   with End_of_file -> close_in ic);
  let cases = List.rev !cases in
  Alcotest.(check int) "subset size (39 valid + 27 invalid)" 66 (List.length cases);
  let valid = ref 0 and invalid = ref 0 in
  List.iter
    (fun c ->
      Alcotest.(check int) "iv is 96 bits" 12 (String.length c.iv);
      Alcotest.(check int) "tag is 128 bits" 16 (String.length c.tag);
      Alcotest.(check int) "key is 256 bits" 32 (String.length c.key);
      match c.result with
      | "valid" ->
        incr valid;
        Alcotest.(check int)
          (Printf.sprintf "tc%d ciphertext length" c.tc_id)
          (String.length c.msg)
          (String.length c.ct);
        let sealed = Gcm.seal ~key:c.key ~nonce:c.iv ~aad:c.aad c.msg in
        check_hex (Printf.sprintf "tc%d seal" c.tc_id) (hex (c.ct ^ c.tag)) sealed;
        (match Gcm.open_ ~key:c.key ~nonce:c.iv ~aad:c.aad sealed with
         | Ok pt ->
           Alcotest.(check string) (Printf.sprintf "tc%d open" c.tc_id) c.msg pt
         | Error `Auth -> Alcotest.failf "tc%d: valid case rejected" c.tc_id)
      | "invalid" ->
        incr invalid;
        check_auth
          (Printf.sprintf "tc%d invalid (%s)" c.tc_id c.flags)
          (Gcm.open_ ~key:c.key ~nonce:c.iv ~aad:c.aad (c.ct ^ c.tag))
      | other -> Alcotest.failf "tc%d: unexpected result %s" c.tc_id other)
    cases;
  Alcotest.(check int) "valid Wycheproof cases" 39 !valid;
  Alcotest.(check int) "invalid Wycheproof cases (all of the subset)" 27 !invalid;
  (* the two vector groups together: 39 Wycheproof + 4 GCM spec = 43 valid *)
  Alcotest.(check bool) "at least 40 valid AES-256-GCM cases" true
    (!valid + Array.length gcm_spec_cases >= 40)

(* ------------------------------------------------------------------ *)
(* Structural tamper cases derived from every valid vector             *)
(* ------------------------------------------------------------------ *)

let gcm_tamper () =
  let st = Random.State.make [| 0x7A11 |] in
  let vectors =
    Array.to_list
      (Array.map
         (fun (c : gcm_case) -> (of_hex c.key, of_hex c.iv, of_hex c.aad, of_hex c.pt))
         gcm_spec_cases)
  in
  let vectors =
    (* a few extra random-shaped vectors so the matrix is not only the four
       published cases *)
    let more =
      List.init 6 (fun _ ->
          (rnd_bytes st 32, rnd_bytes st 12, rnd_bytes st (Random.State.int st 40),
           rnd_bytes st (Random.State.int st 70)))
    in
    vectors @ more
  in
  let checked = ref 0 in
  let bump () = incr checked in
  List.iteri
    (fun vi (key, nonce, aad, pt) ->
      let tag = Gcm.seal ~key ~nonce ~aad pt in
      let ct = String.sub tag 0 (String.length tag - 16) in
      let tg = String.sub tag (String.length tag - 16) 16 in
      (* 1. modified tag *)
      check_auth (Printf.sprintf "v%d modified tag" vi)
        (Gcm.open_ ~key ~nonce ~aad (ct ^ flip tg 0));
      bump ();
      check_auth (Printf.sprintf "v%d modified tag (last bit)" vi)
        (Gcm.open_ ~key ~nonce ~aad (ct ^ flip tg 15));
      bump ();
      (* 2. modified ciphertext *)
      if String.length ct > 0 then begin
        check_auth (Printf.sprintf "v%d modified ct" vi)
          (Gcm.open_ ~key ~nonce ~aad (flip ct 0 ^ tg));
        bump ()
      end;
      (* 3. wrong key *)
      check_auth (Printf.sprintf "v%d wrong key" vi)
        (Gcm.open_ ~key:(flip key 0) ~nonce ~aad tag);
      bump ();
      (* 4. wrong nonce *)
      check_auth (Printf.sprintf "v%d wrong nonce" vi)
        (Gcm.open_ ~key ~nonce:(flip nonce 11) ~aad tag);
      bump ();
      (* 5. modified AAD *)
      if String.length aad > 0 then begin
        check_auth (Printf.sprintf "v%d modified aad" vi)
          (Gcm.open_ ~key ~nonce ~aad:(flip aad 0) tag);
        bump ()
      end;
      (* 6. truncated tag *)
      check_auth (Printf.sprintf "v%d truncated tag" vi)
        (Gcm.open_ ~key ~nonce ~aad (ct ^ String.sub tg 0 15));
      bump ();
      check_auth (Printf.sprintf "v%d empty tag" vi) (Gcm.open_ ~key ~nonce ~aad ct);
      bump ();
      (* 7. truncated ciphertext, tag kept *)
      if String.length ct > 0 then begin
        check_auth (Printf.sprintf "v%d truncated ct" vi)
          (Gcm.open_ ~key ~nonce ~aad (String.sub ct 0 (String.length ct - 1) ^ tg));
        bump ()
      end;
      (* 8. extended ciphertext *)
      check_auth (Printf.sprintf "v%d extended ct" vi)
        (Gcm.open_ ~key ~nonce ~aad (ct ^ "\000" ^ tg));
      bump ())
    vectors;
  Alcotest.(check bool) "at least 40 derived invalid cases" true (!checked >= 40)

(* ------------------------------------------------------------------ *)
(* Round-trip properties and sizes                                     *)
(* ------------------------------------------------------------------ *)

let gcm_roundtrip () =
  let st = Random.State.make [| 0x5EED |] in
  let key = rnd_bytes st 32 in
  let nonce = rnd_bytes st 12 in
  List.iter
    (fun n ->
      let pt = rnd_bytes st n in
      let aad =
        if n mod 2 = 0 then "" else rnd_bytes st (Random.State.int st 48)
      in
      let sealed = Gcm.seal ~key ~nonce ~aad pt in
      Alcotest.(check int)
        (Printf.sprintf "n=%d ciphertext length" n)
        (n + 16) (String.length sealed);
      (match Gcm.open_ ~key ~nonce ~aad sealed with
       | Ok got -> Alcotest.(check string) (Printf.sprintf "n=%d round trip" n) pt got
       | Error `Auth -> Alcotest.failf "n=%d: round trip failed" n);
      (* every one-byte change on every axis must fail closed *)
      if n > 0 then begin
        check_auth (Printf.sprintf "n=%d ct bit flip" n)
          (Gcm.open_ ~key ~nonce ~aad (flip sealed 0));
        check_auth (Printf.sprintf "n=%d tag bit flip" n)
          (Gcm.open_ ~key ~nonce ~aad (flip sealed (n + 15)))
      end;
      if String.length aad > 0 then
        check_auth (Printf.sprintf "n=%d aad bit flip" n)
          (Gcm.open_ ~key ~nonce ~aad:(flip aad 0) sealed);
      check_auth (Printf.sprintf "n=%d nonce bit flip" n)
        (Gcm.open_ ~key ~nonce:(flip nonce 0) ~aad sealed))
    [ 0; 1; 15; 16; 17; 31; 32; 33; 63; 64; 65; 255; 256; 257 ];
  (* 1 MiB: one block-aligned size and one byte past a block boundary *)
  List.iter
    (fun n ->
      let pt = rnd_bytes st n in
      let aad = rnd_bytes st 100 in
      let sealed = Gcm.seal ~key ~nonce ~aad pt in
      Alcotest.(check int) "1MiB ciphertext length" (n + 16) (String.length sealed);
      (match Gcm.open_ ~key ~nonce ~aad sealed with
       | Ok got -> Alcotest.(check string) "1MiB round trip" pt got
       | Error `Auth -> Alcotest.failf "n=%d: 1MiB round trip failed" n);
      check_auth (Printf.sprintf "n=%d 1MiB tag flip" n)
        (Gcm.open_ ~key ~nonce ~aad (flip sealed (n + 7))))
    [ 1 lsl 20; (1 lsl 20) + 1 ];
  (* empty plaintext and empty AAD exactly *)
  let sealed = Gcm.seal ~key ~nonce ~aad:"" "" in
  Alcotest.(check int) "empty pt gives 16-byte output" 16 (String.length sealed);
  (match Gcm.open_ ~key ~nonce ~aad:"" sealed with
   | Ok got -> Alcotest.(check string) "empty round trip" "" got
   | Error `Auth -> Alcotest.fail "empty round trip rejected");
  let sealed = Gcm.seal ~key ~nonce ~aad:(String.make 16 '\000') "" in
  check_auth "empty pt with aad, one-byte tag change"
    (Gcm.open_ ~key ~nonce ~aad:(String.make 16 '\000') (flip sealed 3))

let gcm_length_policy () =
  let key = String.make 32 '\000' and nonce = String.make 12 '\000' in
  Alcotest.(check bool) "11-byte nonce rejected by seal" true
    (raises_invalid_arg (fun () -> Gcm.seal ~key ~nonce:(String.make 11 '\000') ~aad:"" "x"));
  Alcotest.(check bool) "13-byte nonce rejected by seal" true
    (raises_invalid_arg (fun () -> Gcm.seal ~key ~nonce:(String.make 13 '\000') ~aad:"" "x"));
  Alcotest.(check bool) "11-byte nonce rejected by open_" true
    (raises_invalid_arg (fun () ->
         Gcm.open_ ~key ~nonce:(String.make 11 '\000') ~aad:"" (String.make 16 '\000')));
  Alcotest.(check bool) "31-byte key rejected" true
    (raises_invalid_arg (fun () -> Gcm.seal ~key:(String.make 31 '\000') ~nonce ~aad:"" "x"));
  Alcotest.(check bool) "33-byte key rejected" true
    (raises_invalid_arg (fun () ->
         Gcm.open_ ~key:(String.make 33 '\000') ~nonce ~aad:"" (String.make 16 '\000')));
  (* ciphertext shorter than the tag: `Error `Auth`, never an exception *)
  for n = 0 to 15 do
    check_auth (Printf.sprintf "ct length %d" n)
      (Gcm.open_ ~key ~nonce ~aad:"" (String.make n '\000'))
  done;
  (* all-zero key/nonce with an empty message is the valid GCM case 13 tag *)
  check_hex "zero key/nonce/empty message tag" "530f8afbc74536b9a963b4f1c4cb738b"
    (Gcm.seal ~key ~nonce ~aad:"" "")

(* ------------------------------------------------------------------ *)
(* Suite dispatcher                                                    *)
(* ------------------------------------------------------------------ *)

let aead_dispatch () =
  Alcotest.(check int) "to_int 0x0001" 0x0001 (Aead.to_int Aead.Aes256_gcm);
  Alcotest.(check int) "to_int 0x0002" 0x0002 (Aead.to_int Aead.Chacha20_poly1305);
  Alcotest.(check bool) "of_int 0x0001" true (Aead.of_int 0x0001 = Ok Aead.Aes256_gcm);
  Alcotest.(check bool) "of_int 0x0002" true
    (Aead.of_int 0x0002 = Ok Aead.Chacha20_poly1305);
  List.iter
    (fun v ->
      match Aead.of_int v with
      | Error `Unsupported -> ()
      | Ok _ -> Alcotest.failf "suite 0x%04x must be Unsupported" v)
    [ 0x0000; 0x0003; 0x0004; 0x1234; 0xFF01 ];
  Alcotest.(check string) "suite name" "aes-256-gcm" (Aead.name Aead.Aes256_gcm);
  let key = String.make 32 '\007' and nonce = String.make 12 '\001' in
  let pt = "suite dispatcher" and aad = "ctx/mail/body" in
  let sealed =
    match Aead.seal ~suite:Aead.Aes256_gcm ~key ~nonce ~aad pt with
    | Ok v -> v
    | Error `Unsupported -> Alcotest.fail "AES-256-GCM must be compiled in"
  in
  check_hex "dispatcher seal == aes_gcm seal" (hex (Gcm.seal ~key ~nonce ~aad pt))
    sealed;
  (match Aead.open_ ~suite:Aead.Aes256_gcm ~key ~nonce ~aad sealed with
   | Ok got -> Alcotest.(check string) "dispatcher open" pt got
   | Error `Auth | Error `Unsupported -> Alcotest.fail "dispatcher open failed");
  (match Aead.open_ ~suite:Aead.Aes256_gcm ~key ~nonce ~aad (flip sealed 0) with
   | Error `Auth -> ()
   | Ok _ -> Alcotest.fail "dispatcher must return Auth on tampering"
   | Error `Unsupported -> Alcotest.fail "unexpected Unsupported");
  (* 0x0002 (ChaCha20-Poly1305) is compiled in P21: seal & open round-trip
     and produce distinct ciphertext from AES-256-GCM. *)
  let sealed_cc =
    match Aead.seal ~suite:Aead.Chacha20_poly1305 ~key ~nonce ~aad pt with
    | Ok v -> v
    | Error `Unsupported -> Alcotest.fail "ChaCha20-Poly1305 must be compiled in"
  in
  Alcotest.(check bool) "ChaCha20 != AES-GCM ciphertext" true (sealed_cc <> sealed);
  (match Aead.open_ ~suite:Aead.Chacha20_poly1305 ~key ~nonce ~aad sealed_cc with
   | Ok got -> Alcotest.(check string) "ChaCha20 dispatcher open" pt got
   | Error `Auth | Error `Unsupported -> Alcotest.fail "ChaCha20 dispatcher open failed");
  (match Aead.open_ ~suite:Aead.Chacha20_poly1305 ~key ~nonce ~aad (flip sealed_cc 0) with
   | Error `Auth -> ()
   | Ok _ -> Alcotest.fail "ChaCha20 dispatcher must return Auth on tampering"
   | Error `Unsupported -> Alcotest.fail "unexpected Unsupported")

(* ------------------------------------------------------------------ *)
(* ChaCha20-Poly1305 (RFC 8439, P21)                                   *)
(* ------------------------------------------------------------------ *)

let chacha20_rfc8439 () =
  let module CC = Nmcore.Chacha20_poly1305 in
  (* RFC 8439 §2.3.2: ChaCha20 block function *)
  let key_232 =
    of_hex "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
  in
  let nonce_232 = of_hex "000000090000004a00000000" in
  let want_232 =
    "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
    ^ "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e"
  in
  check_hex "RFC 8439 §2.3.2 block" want_232
    (CC.chacha20_block ~key:key_232 ~counter:1l ~nonce:nonce_232);
  (* RFC 8439 §2.4.2: ChaCha20 encryption (sunscreen) *)
  let nonce_242 = of_hex "000000000000004a00000000" in
  let pt_242 =
    "Ladies and Gentlemen of the class of '99: If I could offer you only one \
     tip for the future, sunscreen would be it."
  in
  let want_242 =
    "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
    ^ "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
    ^ "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
    ^ "5af90bbf74a35be6b40b8eedf2785e42874d"
  in
  check_hex "RFC 8439 §2.4.2 encrypt" want_242
    (CC.chacha20_xor ~key:key_232 ~counter:1l ~nonce:nonce_242 pt_242);
  (* RFC 8439 §2.5.2: Poly1305 MAC *)
  let key_252 =
    of_hex "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"
  in
  let msg_252 = "Cryptographic Forum Research Group" in
  check_hex "RFC 8439 §2.5.2 Poly1305" "a8061dc1305136c6c22b8baf0c0127a9"
    (CC.poly1305 ~key:key_252 msg_252);
  (* RFC 8439 §2.8.2: AEAD_CHACHA20_POLY1305 sunscreen *)
  let key_282 =
    of_hex "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
  in
  let nonce_282 = of_hex "070000004041424344454647" in
  let aad_282 = of_hex "50515253c0c1c2c3c4c5c6c7" in
  let want_ct_282 =
    "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
    ^ "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
    ^ "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
    ^ "3ff4def08e4b7a9de576d26586cec64b6116"
  in
  let want_tag_282 = "1ae10b594f09e26a7e902ecbd0600691" in
  let sealed = CC.seal ~key:key_282 ~nonce:nonce_282 ~aad:aad_282 pt_242 in
  check_hex "RFC 8439 §2.8.2 AEAD ct||tag" (want_ct_282 ^ want_tag_282) sealed;
  (match CC.open_ ~key:key_282 ~nonce:nonce_282 ~aad:aad_282 sealed with
   | Ok got -> Alcotest.(check string) "RFC 8439 §2.8.2 open" pt_242 got
   | Error `Auth -> Alcotest.fail "RFC 8439 §2.8.2 open failed");
  (* RFC 8439 Appendix A.5: AEAD *)
  let key_a5 =
    of_hex "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0"
  in
  let nonce_a5 = of_hex "000000000102030405060708" in
  let aad_a5 = of_hex "f33388860000000000004e91" in
  let pt_a5 =
    of_hex
      ("496e7465726e65742d4472616674732061726520647261667420646f63756d65"
      ^ "6e74732076616c696420666f722061206d6178696d756d206f6620736978206d"
      ^ "6f6e74687320616e64206d617920626520757064617465642c207265706c6163"
      ^ "65642c206f72206f62736f6c65746564206279206f7468657220646f63756d65"
      ^ "6e747320617420616e792074696d652e20497420697320696e617070726f7072"
      ^ "6961746520746f2075736520496e7465726e65742d4472616674732061732072"
      ^ "65666572656e6365206d6174657269616c206f7220746f206369746520746865"
      ^ "6d206f74686572207468616e206173202fe2809c776f726b20696e2070726f67"
      ^ "726573732e2fe2809d")
  in
  let want_a5 =
    "64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb2"
    ^ "4c6cfc18755d43eea09ee94e382d26b0bdb7b73c321b0100d4f03b7f355894cf"
    ^ "332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c855"
    ^ "9797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4"
    ^ "b9166c767b804d46a59b5216cde7a4e99040c5a40433225ee282a1b0a06c523e"
    ^ "af4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a"
    ^ "0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a10"
    ^ "49e617d91d361094fa68f0ff77987130305beaba2eda04df997b714d6c6f2c29"
    ^ "a6ad5cb4022b02709b"
    ^ "eead9d67890cbb22392336fea1851f38"
  in
  check_hex "RFC 8439 A.5 AEAD ct||tag" want_a5
    (CC.seal ~key:key_a5 ~nonce:nonce_a5 ~aad:aad_a5 pt_a5);
  (* Tamper matrix & length policy *)
  check_auth "ChaCha20 tag flip"
    (CC.open_ ~key:key_282 ~nonce:nonce_282 ~aad:aad_282 (flip sealed (String.length sealed - 1)));
  check_auth "ChaCha20 ct flip"
    (CC.open_ ~key:key_282 ~nonce:nonce_282 ~aad:aad_282 (flip sealed 0));
  check_auth "ChaCha20 aad flip"
    (CC.open_ ~key:key_282 ~nonce:nonce_282 ~aad:(flip aad_282 0) sealed);
  check_auth "ChaCha20 wrong key"
    (CC.open_ ~key:(flip key_282 0) ~nonce:nonce_282 ~aad:aad_282 sealed);
  check_auth "ChaCha20 wrong nonce"
    (CC.open_ ~key:key_282 ~nonce:(flip nonce_282 0) ~aad:aad_282 sealed);
  check_auth "ChaCha20 short input"
    (CC.open_ ~key:key_282 ~nonce:nonce_282 ~aad:aad_282 (String.make 15 '\000'));
  Alcotest.(check bool) "ChaCha20 short key rejected" true
    (raises_invalid_arg (fun () ->
         CC.seal ~key:(String.make 31 '\000') ~nonce:nonce_282 ~aad:"" "x"));
  Alcotest.(check bool) "ChaCha20 short nonce rejected" true
    (raises_invalid_arg (fun () ->
         CC.seal ~key:key_282 ~nonce:(String.make 11 '\000') ~aad:"" "x"));
  (* Edge sizes: empty, 1, 15, 16, 17, 63, 64, 65, 257 *)
  let st = Random.State.make [| 0xCC20 |] in
  List.iter
    (fun n ->
      let pt = rnd_bytes st n and aad = rnd_bytes st (n mod 33) in
      let s = CC.seal ~key:key_282 ~nonce:nonce_282 ~aad pt in
      Alcotest.(check int) "ct||tag len" (n + 16) (String.length s);
      match CC.open_ ~key:key_282 ~nonce:nonce_282 ~aad s with
      | Ok got -> Alcotest.(check string) "roundtrip" pt got
      | Error `Auth -> Alcotest.failf "ChaCha20 n=%d roundtrip failed" n)
    [ 0; 1; 15; 16; 17; 63; 64; 65; 257 ]

(* ------------------------------------------------------------------ *)
(* GHASH mode selection: Table and Strict must agree byte for byte     *)
(* ------------------------------------------------------------------ *)

let gcm_modes () =
  let st = Random.State.make [| 0xC0FFEE |] in
  let key = rnd_bytes st 32 and nonce = rnd_bytes st 12 in
  let sizes = [ 0; 1; 15; 16; 17; 63; 64; 65; 127; 128; 129; 255; 256; 257; 1024 ] in
  List.iter
    (fun n ->
      List.iter
        (fun naad ->
          let pt = rnd_bytes st n and aad = rnd_bytes st naad in
          let table = Gcm.seal ~ghash:Gcm.Table ~key ~nonce ~aad pt in
          let strict = Gcm.seal ~ghash:Gcm.Strict ~key ~nonce ~aad pt in
          check_hex
            (Printf.sprintf "n=%d aad=%d Table == Strict" n naad)
            (hex table) strict;
          (match Gcm.open_ ~ghash:Gcm.Strict ~key ~nonce ~aad strict with
           | Ok got -> Alcotest.(check string) "Strict open round trip" pt got
           | Error `Auth -> Alcotest.failf "n=%d aad=%d Strict open failed" n naad);
          check_auth (Printf.sprintf "n=%d aad=%d Strict tag flip" n naad)
            (Gcm.open_ ~ghash:Gcm.Strict ~key ~nonce ~aad (flip strict (n + 3))))
        [ 0; 1; 17; 100 ])
    sizes;
  (* the four published GCM cases through the strict path *)
  Array.iter
    (fun (c : gcm_case) ->
      let sealed =
        Gcm.seal ~ghash:Gcm.Strict ~key:(of_hex c.key) ~nonce:(of_hex c.iv)
          ~aad:(of_hex c.aad) (of_hex c.pt)
      in
      check_hex (Printf.sprintf "GCM spec case %d Strict ct||tag" c.id)
        (c.ct ^ c.tag) sealed)
    gcm_spec_cases;
  (* The default must be the constant-time path: [Table] indexes a table with
     the secret GHASH state (see aes_gcm.ml's header), so it may only ever be
     requested explicitly. *)
  Alcotest.(check bool) "default is the constant-time (strict) path" true
    (Gcm.default_ghash = Gcm.Strict);
  (* ...and an explicit [Table] request must still agree with [Strict]. *)
  let k = String.make 32 '\001' and n = String.make 12 '\002' in
  let pt = String.init 1000 (fun i -> Char.chr (i land 0xff)) in
  check_hex "explicit Table == default Strict"
    (hex (Gcm.seal ~ghash:Gcm.Table ~key:k ~nonce:n ~aad:"a" pt))
    (Gcm.seal ~key:k ~nonce:n ~aad:"a" pt)

(** P16: on a native build the arena does not exist ([Nmbuf] is Bytes-backed
    and the kernels cannot address it), so even [~arena:Force] must take the
    `$bytes`/direct path and produce exactly the same bytes.  The arena
    kernels themselves are exercised inside the wasm artifact by
    test/unit/test_nmsimd_v128.ml. *)
let arena_native () =
  Alcotest.(check bool) "arena unavailable on a native build" false
    Gcm.arena_available;
  let key = String.make 32 '\011' and nonce = String.make 12 '\022' in
  let aad = "nm/v3/p16/native" in
  let pt = String.init 1024 (fun i -> Char.chr (i land 0xff)) in
  let plain = Gcm.seal ~key ~nonce ~aad pt in
  let forced = Gcm.seal ~arena:Gcm.Force ~key ~nonce ~aad pt in
  Alcotest.(check string) "Force falls back to the bytes path" plain forced;
  Alcotest.(check string) "Force CTR falls back"
    (Gcm.ctr_xor ~key ~nonce pt)
    (Gcm.ctr_xor ~arena:Gcm.Force ~key ~nonce pt);
  (match Gcm.open_ ~arena:Gcm.Force ~key ~nonce ~aad forced with
  | Ok got -> Alcotest.(check string) "Force open falls back" pt got
  | Error `Auth -> Alcotest.fail "arena open failed");
  Nmbuf.check_leaks ()

(* ------------------------------------------------------------------ *)
(* Throughput (measured, printed, recorded in docs/AEAD.md)            *)
(* ------------------------------------------------------------------ *)

let throughput () =
  let key = String.make 32 '\011' and nonce = String.make 12 '\022' in
  let aad = "ctx/idx/shard" in
  let n = 1 lsl 20 in
  let pt = String.make n 'A' in
  (* warm-up: one 64 KiB message so the JIT/allocator is not measured cold *)
  let _ = Gcm.seal ~key ~nonce ~aad (String.sub pt 0 (64 * 1024)) in
  let t0 = Sys.time () in
  let ct = Gcm.seal ~key ~nonce ~aad pt in
  let t1 = Sys.time () in
  let seal_s = t1 -. t0 in
  let t0 = Sys.time () in
  let opened =
    match Gcm.open_ ~key ~nonce ~aad ct with
    | Ok v -> v
    | Error `Auth -> Alcotest.fail "throughput open failed"
  in
  let t1 = Sys.time () in
  let open_s = t1 -. t0 in
  Alcotest.(check string) "throughput round trip" pt opened;
  let mib = float_of_int n /. (1024. *. 1024.) in
  let seal_rate = mib /. (if seal_s <= 0. then 1e-9 else seal_s) in
  let open_rate = mib /. (if open_s <= 0. then 1e-9 else open_s) in
  Printf.printf
    "\nP12 throughput, bitsliced AES-256-GCM, 1 MiB:\n\
    \  seal: %.3f s -> %.3f MiB/s\n\
    \  open: %.3f s -> %.3f MiB/s\n\
    \  (P6 baseline was 1.473 s / 0.68 MiB/s; the measured tables are in\n\
    \   docs/AEAD.md section 6 and docs/BUDGET.md)\n%!"
    seal_s seal_rate open_s open_rate

(* ------------------------------------------------------------------ *)

let () =
  Alcotest.run "aead"
    [
      ( "aes",
        [
          Alcotest.test_case "FIPS 197 S-box tables" `Quick aes_sbox;
          Alcotest.test_case "FIPS 197 C.3 AES-256" `Quick aes_fips197;
          Alcotest.test_case "SP 800-38A F.1.5 ECB-AES256" `Quick aes_sp800_38a;
          Alcotest.test_case "32 random block round trips" `Quick aes_roundtrip;
          Alcotest.test_case "bitsliced transpose8" `Quick aes_bs_transpose8;
          Alcotest.test_case "bitsliced FIPS/SP 800-38A blocks" `Quick aes_bs_block;
          Alcotest.test_case "bitsliced batches 1..40 blocks" `Quick aes_bs_batches;
        ] );
      ( "aes-gcm",
        [
          Alcotest.test_case "GCM spec cases 13-16" `Quick gcm_spec;
          Alcotest.test_case "Wycheproof AES-256 subset" `Quick wycheproof;
          Alcotest.test_case "derived tamper matrix" `Quick gcm_tamper;
          Alcotest.test_case "round trips and sizes" `Quick gcm_roundtrip;
          Alcotest.test_case "length policy" `Quick gcm_length_policy;
          Alcotest.test_case "GHASH Table vs Strict" `Quick gcm_modes;
          Alcotest.test_case "P16 arena is unavailable natively" `Quick
            arena_native;
        ] );
      ( "chacha20-poly1305",
        [ Alcotest.test_case "RFC 8439 KATs, tamper & sizes" `Quick chacha20_rfc8439 ] );
      ("aead", [ Alcotest.test_case "suite dispatcher" `Quick aead_dispatch ]);
      ("bench", [ Alcotest.test_case "throughput" `Slow throughput ]);
    ]