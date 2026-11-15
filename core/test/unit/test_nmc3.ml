(* NMC3 container tests (docs/CRYPTO-CORE.md §8, docs/NMC3.md).

   The suite covers:
     - round trips over the byte sizes and chunk sizes the plan calls out,
       including the suite deferral (0x0002 must be `Suite_unsupported`);
     - the §8.1 tamper matrix, truncation at every region boundary and
       trailing-byte rejection: every failure is a distinct error and never
       yields plaintext;
     - the try-all recipient rule (forged/duplicate/unknown entries) and the
       reporter-reorder invariance of the unauthenticated recipients array;
     - the commit binding (header fields are bound, recipients are not);
     - the §8.2 nonce schedule cross-checked against the extracted NmNonce;
     - one self-generated, frozen wire vector under test/vectors/nmc3/.

   `Det` is `Crypto.Default` with a deterministic `random`, because Nmcore has
   no CSPRNG and `Default.random` raises.  The deterministic stream is test
   scaffolding only; the P10 ABI injects a real source. *)

open Nmcore

let failf fmt = Printf.ksprintf (fun m -> Alcotest.fail m) fmt

module N = Nmproto.Nmc3

module Det = struct
  include Nmproto.Crypto.Default

  let random n = String.init n (fun i -> Char.chr ((0x37 + (i * 0x2B)) land 0xFF))
end

module T = N.Make (Det)

let suite = Aead.Aes256_gcm
let hex = Bytes_util.hex_decode
let hex_of = Bytes_util.hex_encode

let unhex h = match hex h with Ok s -> s | Error `Hex -> failf "bad hex"

let bytes_of_int_range lo n = String.init n (fun i -> Char.chr ((lo + i) land 0xFF))

let flip s off =
  let b = Bytes.of_string s in
  Bytes.set b off (Char.chr (Char.code (Bytes.get b off) lxor 0x01));
  Bytes.to_string b

let u32_at s off =
  (Char.code s.[off] lsl 24)
  lor (Char.code s.[off + 1] lsl 16)
  lor (Char.code s.[off + 2] lsl 8)
  lor Char.code s.[off + 3]

let u16_at s off = (Char.code s.[off] lsl 8) lor Char.code s.[off + 1]

(* ------------------------------------------------------------------ *)
(* Fixed test inputs                                                   *)
(* ------------------------------------------------------------------ *)

let dek = bytes_of_int_range 0x00 32
let salt = bytes_of_int_range 0x40 32
let obj_id = bytes_of_int_range 0xA0 16
let ctx = "mail/body"
let signer = bytes_of_int_range 0x10 16
let origin = N.Ingest signer
let s_created = 1_700_000_000
let grp = bytes_of_int_range 0x30 16
let kid1 = bytes_of_int_range 0x50 16
let kid2 = bytes_of_int_range 0x60 16
let sym_kid = bytes_of_int_range 0x70 16
let unknown_kid = bytes_of_int_range 0x90 16
let ss1 = Sha256.digest "nerdmail/p8/ss/1"
let ss2 = Sha256.digest "nerdmail/p8/ss/2"
let vault_key = bytes_of_int_range 0x80 32
let zeros12 = String.make 12 '\000'

let shares = [ (kid1, ss1); (kid2, ss2) ]

let ss_for g kid =
  if g = grp then List.assoc_opt kid shares else None

let vault_key_of kid = if kid = sym_kid then Some vault_key else None

let stub_sign msg = Sha256.digest msg ^ Sha256.digest (msg ^ "\001")

(* The verifier is a stub: it checks the signature bytes but ignores the
   origin, which is fine for wire tests (the origin is a CBOR field, not a
   crypto input).  A separate case checks that the origin reaches the call. *)
let stub_verify _origin msg signature = signature = stub_sign msg

let mixed =
  [ N.Mkem_t { grp; shares }; N.Sym_t { kid = sym_kid; vault_key } ]

let expect_ok = function
  | Ok x -> x
  | Error e -> failf "unexpected %s" (N.error_to_string e)

let same_error expected e =
  Alcotest.(check bool)
    (Printf.sprintf "expected %s, got %s" (N.error_to_string expected)
       (N.error_to_string e))
    true (e = expected)

let do_seal ?(chunk = 65536) ?(targets = mixed) ?(origin = origin)
    ?(plaintext = "hello") ?(suite = suite) () =
  T.seal ~dek ~suite ~ctx ~obj_id ~chunk ~s_created ~origin ~salt
    ~recipients:targets ~plaintext ~sign:stub_sign

let do_open ?(ctx = ctx) ?(obj_id = obj_id) t =
  T.open_ t ~ctx ~obj_id ~ss_for ~vault_key:vault_key_of ~verify:stub_verify

let roundtrip ?chunk ?targets ?origin ?(suite = suite) plaintext =
  let t = expect_ok (do_seal ?chunk ?targets ?origin ~plaintext ~suite ()) in
  let pt = expect_ok (do_open t) in
  Alcotest.(check string) "plaintext" plaintext pt;
  t

let obj_bytes t = expect_ok (T.serialise t)

(* Object region arithmetic, mirroring the parser (used only by the tests). *)
let header_len b = u16_at b 4
let header_start = 6
let rcp_start b = 6 + header_len b
let payload_start b = rcp_start b + 4 + u32_at b (rcp_start b)
(* Position of the u16 trailer-length field and of the trailer CBOR. *)
let len_pos b = String.length b - 2 - N.trailer_len
let trailer_start b = String.length b - N.trailer_len

let find_sub hay needle =
  let hn = String.length hay and nn = String.length needle in
  let rec loop i =
    if i + nn > hn then None
    else if String.sub hay i nn = needle then Some i
    else loop (i + 1)
  in
  loop 0

let expect_parse_error b =
  match T.parse b with
  | Ok _ -> Alcotest.fail "malformed object parsed successfully"
  | Error _ -> ()

(* Open a (possibly mutated) serialisation and require [expected] from either
   the parser or the open path, never plaintext. *)
let expect_wire_failure ?(ctx = ctx) ?(obj_id = obj_id) expected b =
  match T.parse b with
  | Error e -> same_error expected e
  | Ok t -> (
      match T.open_ t ~ctx ~obj_id ~ss_for ~vault_key:vault_key_of ~verify:stub_verify with
      | Error e -> same_error expected e
      | Ok pt -> failf "tampered object opened to %d bytes" (String.length pt))

let expect_open_failure ?(ctx = ctx) ?(obj_id = obj_id) expected t =
  match
    T.open_ t ~ctx ~obj_id ~ss_for ~vault_key:vault_key_of ~verify:stub_verify
  with
  | Error e -> same_error expected e
  | Ok pt -> failf "object opened to %d bytes, expected an error" (String.length pt)

(* ------------------------------------------------------------------ *)
(* Round trips                                                         *)
(* ------------------------------------------------------------------ *)

let test_roundtrip () =
  List.iter
    (fun n ->
      let pt = bytes_of_int_range (n land 0xFF) n in
      let t = roundtrip pt in
      (* The wire form is deterministic: serialise, parse and re-open. *)
      let b = obj_bytes t in
      let t2 = expect_ok (T.parse b) in
      Alcotest.(check string) (Printf.sprintf "re-serialise n=%d" n) b
        (obj_bytes t2);
      Alcotest.(check string) (Printf.sprintf "re-open n=%d" n) pt
        (expect_ok (do_open t2)))
    [ 0; 1; 65535; 65536; 65537; 200_000 ]

let test_chunks () =
  let run chunk sizes =
    List.iter
      (fun n ->
        let pt = bytes_of_int_range 0x21 n in
        let t = roundtrip ~chunk pt in
        let padded_len = NmPad.padded_frame_len n in
        let expected_chunks = NmNonce.nchunks padded_len chunk in
        (* The payload length is exactly framed_len + 16 per chunk. *)
        Alcotest.(check int)
          (Printf.sprintf "chunk=%d n=%d payload length" chunk n)
          (padded_len + (Aead.tag_size * expected_chunks))
          (String.length t.payload))
      sizes
  in
  run 1 [ 0; 1; 5; 17 ];
  run 16 [ 0; 1; 17; 32; 33 ];
  run 65536 [ 0; 65536; 65537 ]

let test_suites () =
  (* ChaCha20-Poly1305 (0x0002) is registered but deferred: sealing must fail
     closed, not mis-encrypt. *)
  (match do_seal ~suite:Aead.Chacha20_poly1305 () with
  | Error e -> same_error N.Suite_unsupported e
  | Ok _ -> Alcotest.fail "sealed with the deferred ChaCha suite");
  (* An object whose header carries suite 2 parses (the registry knows it) but
     opening rejects it before any key derivation. *)
  let t = roundtrip "suite check" in
  let t_chacha = { t with header = { t.header with suite = Aead.Chacha20_poly1305 } } in
  let b = obj_bytes t_chacha in
  let parsed = expect_ok (T.parse b) in
  Alcotest.(check int) "suite parsed" 2 (Aead.to_int parsed.header.suite);
  expect_open_failure N.Suite_unsupported parsed;
  (* 0x0003 and unknown values are rejected by the header decoder. *)
  let h = t.header in
  let cbor = T.header_to_cbor h in
  let set_suite n =
    match cbor with
    | Nmcbor.Map kvs ->
        Nmcbor.Map
          (List.map (fun (k, v) -> if k = Nmcbor.Int 2 then (k, Nmcbor.Int n) else (k, v)) kvs)
    | _ -> assert false
  in
  (match T.header_of_cbor (set_suite 3) with
  | Error e -> same_error N.Suite_unsupported e
  | Ok _ -> Alcotest.fail "accepted reserved suite 0x0003");
  (match T.header_of_cbor (set_suite 0x1234) with
  | Error e -> same_error N.Suite_unsupported e
  | Ok _ -> Alcotest.fail "accepted unknown suite 0x1234")

let test_sym_only () =
  let targets = [ N.Sym_t { kid = sym_kid; vault_key } ] in
  List.iter
    (fun n ->
      let pt = bytes_of_int_range 0x11 n in
      ignore (roundtrip ~targets pt))
    [ 0; 1; 1000 ];
  let t = expect_ok (do_seal ~targets ~plaintext:"sym only" ()) in
  (* An unknown vault kid is ignored. *)
  (match
     T.open_ t ~ctx ~obj_id ~ss_for
       ~vault_key:(fun _ -> None)
       ~verify:stub_verify
   with
  | Error e -> same_error N.No_dek e
  | Ok _ -> Alcotest.fail "opened without a vault key");
  (* A wrong vault key fails authentication, so there is no DEK candidate. *)
  (match
     T.open_ t ~ctx ~obj_id ~ss_for
       ~vault_key:(fun _ -> Some (bytes_of_int_range 0xCC 32))
       ~verify:stub_verify
   with
  | Error e -> same_error N.No_dek e
  | Ok _ -> Alcotest.fail "opened with the wrong vault key")

let test_mkem_only () =
  let targets = [ N.Mkem_t { grp; shares } ] in
  ignore (roundtrip ~targets "mkem only");
  let t = expect_ok (do_seal ~targets ~plaintext:"mkem only" ()) in
  (* No shared secret for the group => no DEK candidate. *)
  (match
     T.open_ t ~ctx ~obj_id
       ~ss_for:(fun _ _ -> None)
       ~vault_key:vault_key_of ~verify:stub_verify
   with
  | Error e -> same_error N.No_dek e
  | Ok _ -> Alcotest.fail "opened without a shared secret");
  (* Only the second kid is available; the second entry must be reached. *)
  let only_kid2 _ kid = if kid = kid2 then Some ss2 else None in
  (match
     T.open_ t ~ctx ~obj_id ~ss_for:only_kid2 ~vault_key:vault_key_of
       ~verify:stub_verify
   with
  | Ok pt -> Alcotest.(check string) "second entry" "mkem only" pt
  | Error e -> failf "second entry not tried: %s" (N.error_to_string e));
  (* A wrong shared secret is a failed unwrap, not a crash. *)
  (match
     T.open_ t ~ctx ~obj_id
       ~ss_for:(fun _ _ -> Some (bytes_of_int_range 0xDD 32))
       ~vault_key:vault_key_of ~verify:stub_verify
   with
  | Error e -> same_error N.No_dek e
  | Ok _ -> Alcotest.fail "opened with the wrong shared secret")

let test_mixed () = ignore (roundtrip (bytes_of_int_range 0x33 12345))

let test_empty_targets () =
  let t = expect_ok (do_seal ~targets:[] ~plaintext:"nobody" ()) in
  let b = obj_bytes t in
  Alcotest.(check int) "no recipients on the wire" 0 (List.length t.recipients);
  ignore (expect_ok (T.parse b));
  expect_open_failure N.No_dek (expect_ok (T.parse b))

(* ------------------------------------------------------------------ *)
(* Tamper matrix                                                       *)
(* ------------------------------------------------------------------ *)

let test_tamper_wire () =
  let t = roundtrip ~targets:mixed "tamper me" in
  let b = obj_bytes t in
  let n = String.length b in
  let hs = header_start and hl = header_len b in
  let ps = payload_start b and ts = trailer_start b and lp = len_pos b in
  (* magic *)
  expect_wire_failure N.Magic (flip b 0);
  (* A header byte: the last byte of field 10 (s_created).  Because the
     recipient wraps are AAD-bound to the full header (§8.1), a third-party
     header edit fails at step 3 (No_dek) before the commit can be evaluated;
     the Commit path is exercised separately by rewrapping a recipient entry. *)
  expect_wire_failure N.No_dek (flip b (hs + hl - 1));
  (* the commit itself: changing it changes the header, hence the AAD *)
  (match find_sub (String.sub b hs hl) t.header.commit with
  | Some off -> expect_wire_failure N.No_dek (flip b (hs + off))
  | None -> failf "commit not found in the header bytes");
  (* an AAD-covered field: same outcome, also before decryption *)
  expect_wire_failure N.No_dek (flip b (hs + hl - 1));
  (* payload ciphertext and tag *)
  expect_wire_failure N.Auth (flip b ps);
  expect_wire_failure N.Auth (flip b (ps + String.length t.payload - 1));
  (* trailer digest and signature *)
  expect_wire_failure N.Digest (flip b (ts + 4));
  expect_wire_failure N.Sig (flip b (ts + 39));
  (* trailer length field, immediately before the trailer *)
  expect_wire_failure N.Malformed (flip b lp);
  (* appended trailing bytes *)
  expect_parse_error (b ^ "\000");
  expect_parse_error (b ^ String.make 16 '\000');
  (* truncation at every region boundary *)
  List.iter
    (fun k -> expect_parse_error (String.sub b 0 k))
    [ 0; 1; 3; 4; 5; 6; hs + hl; rcp_start b; rcp_start b + 1; ps; ps + 1; lp;
      ts; ts + 1; ts + 50; ts + 100; n - 2; n - 1 ]

let test_tamper_recipients () =
  let targets = [ N.Mkem_t { grp; shares } ] in
  let t = expect_ok (do_seal ~targets ~plaintext:"recipients" ()) in
  let rebuild rs = expect_ok (T.parse (obj_bytes { t with recipients = rs })) in
  (* group id *)
  let grp_bad =
    List.map
      (function
        | N.Mkem { grp; entries } -> N.Mkem { grp = flip grp 0; entries }
        | r -> r)
      t.recipients
  in
  expect_open_failure N.No_dek (rebuild grp_bad);
  (* kid *)
  let kid_bad =
    List.map
      (function
        | N.Mkem { grp; entries } ->
            N.Mkem
              {
                grp;
                entries =
                  List.map
                    (fun (kid, ct) -> (flip kid 0, ct))
                    entries;
              }
        | r -> r)
      t.recipients
  in
  expect_open_failure N.No_dek (rebuild kid_bad);
  (* wrapped-DEK ciphertext *)
  let ct_bad =
    List.map
      (function
        | N.Mkem { grp; entries } ->
            N.Mkem
              {
                grp;
                entries =
                  List.map
                    (fun (kid, ct) -> (kid, flip ct 0))
                    entries;
              }
        | r -> r)
      t.recipients
  in
  expect_open_failure N.No_dek (rebuild ct_bad);
  (* sym nonce / ciphertext on a sym-only object *)
  let sym_t = expect_ok (do_seal ~targets:[ N.Sym_t { kid = sym_kid; vault_key } ] ~plaintext:"sym tamper" ()) in
  let sym_ct_bad =
    List.map
      (function
        | N.Sym { kid; nonce; ct } -> N.Sym { kid; nonce; ct = flip ct 0 }
        | r -> r)
      sym_t.recipients
  in
  expect_open_failure N.No_dek
    (expect_ok (T.parse (obj_bytes { sym_t with recipients = sym_ct_bad })));
  let sym_nonce_bad =
    List.map
      (function
        | N.Sym { kid; nonce; ct } -> N.Sym { kid; nonce = flip nonce 0; ct }
        | r -> r)
      sym_t.recipients
  in
  expect_open_failure N.No_dek
    (expect_ok (T.parse (obj_bytes { sym_t with recipients = sym_nonce_bad })))

let test_recipients_reorder () =
  let pt = "reorder" in
  let t = roundtrip ~targets:mixed pt in
  let b = obj_bytes t in
  (* Reverse the recipient array in the wire bytes and reopen. *)
  let reversed = { t with recipients = List.rev t.recipients } in
  let b2 = obj_bytes reversed in
  Alcotest.(check bool) "wire bytes differ" true (b <> b2);
  let t2 = expect_ok (T.parse b2) in
  Alcotest.(check string) "reordered recipients" pt (expect_ok (do_open t2));
  (* Reorder the mKEM entries inside the group. *)
  let entries_rev =
    List.map
      (function
        | N.Mkem { grp; entries } -> N.Mkem { grp; entries = List.rev entries }
        | r -> r)
      t.recipients
  in
  let t3 = expect_ok (T.parse (obj_bytes { t with recipients = entries_rev })) in
  Alcotest.(check string) "reordered mkem entries" pt (expect_ok (do_open t3));
  (* The header (and therefore the commit) is untouched by recipient edits. *)
  Alcotest.(check string) "commit unchanged" t.header.commit t3.header.commit

let test_try_all () =
  let targets = [ N.Mkem_t { grp; shares } ] in
  let pt = "try all" in
  let t = expect_ok (do_seal ~targets ~plaintext:pt ()) in
  (* A forged extra entry with the same kid and a garbage ciphertext must not
     shadow the real entry, even when it is tried first. *)
  let forged =
    List.map
      (function
        | N.Mkem { grp; entries } ->
            N.Mkem { grp; entries = (kid1, String.make 48 '\000') :: entries }
        | r -> r)
      t.recipients
  in
  let t_forged = expect_ok (T.parse (obj_bytes { t with recipients = forged })) in
  Alcotest.(check string) "forged entry skipped" pt (expect_ok (do_open t_forged));
  (* Duplicate kid entries are all tried. *)
  let dup =
    List.map
      (function
        | N.Mkem { grp; entries } ->
            N.Mkem
              { grp; entries = entries @ [ (kid1, Sha256.digest "garbage" ^ String.make 16 '\000') ] }
        | r -> r)
      t.recipients
  in
  let t_dup = expect_ok (T.parse (obj_bytes { t with recipients = dup })) in
  Alcotest.(check string) "duplicate kid tried" pt (expect_ok (do_open t_dup));
  (* An entry with an unknown grp/kid is ignored. *)
  let unknown =
    t.recipients
    @ [
        N.Mkem
          {
            grp = bytes_of_int_range 0xE0 16;
            entries = [ (unknown_kid, String.make 48 '\001') ];
          };
      ]
  in
  let t_unknown = expect_ok (T.parse (obj_bytes { t with recipients = unknown })) in
  Alcotest.(check string) "unknown entry ignored" pt (expect_ok (do_open t_unknown))

let test_commit_binding () =
  let pt = "commit binding" in
  let targets = [ N.Sym_t { kid = sym_kid; vault_key } ] in
  let t = roundtrip ~targets pt in
  (* Rewrap the single sym entry under a modified header but keep the stale
     commit: this is the DEK-holder path that the commit check exists for. *)
  let rewrap header =
    let aad = T.aad_of_header header in
    let key =
      Det.domain_kdf ~label:"vault/wrap" [ Nmcbor.Bytes header.obj_id ] vault_key 32
    in
    let nonce = String.make 12 '\001' in
    let ct = Det.aead_seal ~suite ~key ~nonce ~aad dek in
    { t with header; recipients = [ N.Sym { kid = sym_kid; nonce; ct } ] }
  in
  (* ctx (field 3) without re-deriving the commit *)
  let t_ctx =
    expect_ok
      (T.parse (obj_bytes (rewrap { t.header with ctx = "mail/meta" })))
  in
  expect_open_failure ~ctx:"mail/meta" N.Commit t_ctx;
  (* s_created (field 10) without re-deriving the commit *)
  let t_time =
    expect_ok
      (T.parse (obj_bytes (rewrap { t.header with s_created = s_created + 1 })))
  in
  expect_open_failure N.Commit t_time;
  (* The recipients are outside the AAD and the commit: appending one opens
     fine and the commit bytes do not change. *)
  let t_mixed = roundtrip ~targets:mixed pt in
  let extra =
    t_mixed.recipients
    @ [ N.Sym { kid = unknown_kid; nonce = zeros12; ct = String.make 48 '\000' } ]
  in
  let t_extra =
    expect_ok (T.parse (obj_bytes { t_mixed with recipients = extra }))
  in
  Alcotest.(check string) "commit unchanged by recipients" t_mixed.header.commit
    t_extra.header.commit;
  Alcotest.(check string) "opens with an extra recipient" pt
    (expect_ok (do_open t_extra));
  (* Removing the real recipient changes DEK availability only. *)
  let t_lost =
    expect_ok
      (T.parse
         (obj_bytes
            {
              t_mixed with
              recipients =
                [
                  N.Sym
                    {
                      kid = unknown_kid;
                      nonce = zeros12;
                      ct = String.make 48 '\000';
                    };
                ];
            }))
  in
  Alcotest.(check string) "commit independent of recipients" t_mixed.header.commit
    t_lost.header.commit;
  expect_open_failure N.No_dek t_lost

let test_open_checks () =
  let t = roundtrip "context checks" in
  (match do_open ~ctx:"idx/delta" t with
  | Error e -> same_error N.Ctx e
  | Ok _ -> Alcotest.fail "accepted the wrong ctx");
  (match do_open ~obj_id:(flip obj_id 0) t with
  | Error e -> same_error N.Obj_id e
  | Ok _ -> Alcotest.fail "accepted the wrong obj_id");
  ({ t with header = { t.header with v = 2 } } |> expect_open_failure N.Version);
  (* The origin reaches the verify callback. *)
  let seen = ref None in
  let verify origin msg signature =
    seen := Some origin;
    signature = stub_sign msg
  in
  ignore
    (expect_ok
       (T.open_ t ~ctx ~obj_id ~ss_for ~vault_key:vault_key_of ~verify));
  Alcotest.(check bool) "origin passed to verify" true
    (match !seen with Some (N.Ingest s) -> s = signer | _ -> false);
  (* Cert origin round-trips too. *)
  let cert_origin = N.Cert (bytes_of_int_range 0x20 16) in
  let t_cert = roundtrip ~origin:cert_origin "cert origin" in
  Alcotest.(check bool) "cert origin" true
    (match t_cert.header.origin with N.Cert s -> s = N.origin_signer cert_origin | _ -> false)

(* ------------------------------------------------------------------ *)
(* Header / trailer helpers and parser strictness                      *)
(* ------------------------------------------------------------------ *)

let test_helpers () =
  let h =
    {
      N.v = 3;
      suite = Aead.Aes256_gcm;
      ctx;
      chunk = 65536;
      obj_id;
      salt;
      commit = Sha256.digest "commit";
      origin = N.Ingest signer;
      s_created;
    }
  in
  let back = expect_ok (T.header_of_cbor (T.header_to_cbor h)) in
  Alcotest.(check bool) "header roundtrip" true (back = h);
  Alcotest.(check bool) "cert origin roundtrip" true
    (T.origin_of_cbor (T.origin_to_cbor (N.Cert (bytes_of_int_range 0x66 16)))
    = Ok (N.Cert (bytes_of_int_range 0x66 16)));
  let tr = { N.digest = Sha256.digest "digest"; signature = String.make 64 '\007' } in
  Alcotest.(check int) "trailer canonical length" N.trailer_len
    (String.length (T.encode_trailer tr));
  Alcotest.(check bool) "trailer roundtrip" true
    (T.trailer_of_cbor (T.trailer_to_cbor tr) = Ok tr);
  (* The no-commit encoding is not a valid stored header. *)
  (match T.decode_header (T.encode_header_no_commit h) with
  | Error e -> same_error N.Malformed e
  | Ok _ -> Alcotest.fail "accepted a header without the commit field");
  (* AAD and commit are exactly §8.2's expressions. *)
  Alcotest.(check string) "aad"
    (Det.sha256 (T.encode_header h))
    (T.aad_of_header h);
  Alcotest.(check string) "commit"
    (Det.hmac_sha256 ~key:(Sha256.digest "k_commit") (T.encode_header_no_commit h))
    (T.commit_of_header ~k_commit:(Sha256.digest "k_commit") h);
  (* Extra / missing integer keys are rejected. *)
  let with_extra =
    match T.header_to_cbor h with
    | Nmcbor.Map kvs -> Nmcbor.Map (kvs @ [ (Nmcbor.Int 11, Nmcbor.Int 0) ])
    | _ -> assert false
  in
  (match T.header_of_cbor with_extra with
  | Error e -> same_error N.Malformed e
  | Ok _ -> Alcotest.fail "accepted an unknown header key");
  let set_pad pad =
    match T.header_to_cbor h with
    | Nmcbor.Map kvs ->
        Nmcbor.Map
          (List.map (fun (k, v) -> if k = Nmcbor.Int 9 then (k, Nmcbor.Text pad) else (k, v)) kvs)
    | _ -> assert false
  in
  (match T.header_of_cbor (set_pad "iso7816") with
  | Error e -> same_error N.Malformed e
  | Ok _ -> Alcotest.fail "accepted a non-Padme padding field");
  (* Canonical-order and duplicate-key enforcement in the header bytes.  Byte 0
     is the map head (0xaa); entry 1 occupies 1..2 and entry 2 occupies 3..4. *)
  let canonical = T.encode_header h in
  let swapped = Bytes.of_string canonical in
  Bytes.set swapped 1 '\002';
  Bytes.set swapped 2 '\001';
  Bytes.set swapped 3 '\001';
  Bytes.set swapped 4 '\003';
  (match T.decode_header (Bytes.to_string swapped) with
  | Error e -> same_error N.Malformed e
  | Ok _ -> Alcotest.fail "accepted a non-canonical header map");
  let duplicate = Bytes.of_string canonical in
  Bytes.set duplicate 3 '\001';
  (match T.decode_header (Bytes.to_string duplicate) with
  | Error e -> same_error N.Malformed e
  | Ok _ -> Alcotest.fail "accepted a duplicate header key");
  (* An unknown trailer key is rejected. *)
  (match
     T.trailer_of_cbor
       (Nmcbor.Map
          [ (Nmcbor.Int 1, Nmcbor.Bytes (Sha256.digest "d"));
            (Nmcbor.Int 2, Nmcbor.Bytes (String.make 64 '\000'));
            (Nmcbor.Int 3, Nmcbor.Int 0) ])
   with
  | Error e -> same_error N.Malformed e
  | Ok _ -> Alcotest.fail "accepted an unknown trailer key")

let test_parse_strictness () =
  expect_parse_error "";
  expect_parse_error "NMC3";
  expect_parse_error (String.make 200 '\000');
  let t = roundtrip "strict" in
  let b = obj_bytes t in
  expect_parse_error (flip b 0);
  expect_parse_error ("XNMC" ^ String.sub b 4 (String.length b - 4));
  (* A header with chunk = 0 serialises but is rejected on parse. *)
  let bad_chunk = { t with header = { t.header with chunk = 0 } } in
  (match T.parse (obj_bytes bad_chunk) with
  | Error e -> same_error N.Malformed e
  | Ok _ -> Alcotest.fail "accepted chunk = 0");
  (* A caller-built [t] that bypasses the parser is still checked by open_. *)
  expect_open_failure N.Malformed bad_chunk;
  expect_open_failure N.Malformed
    { t with trailer = { t.trailer with signature = String.make 32 '\000' } };
  let bad_version = { t with header = { t.header with v = 2 } } in
  (match T.parse (obj_bytes bad_version) with
  | Error e -> same_error N.Version e
  | Ok _ -> Alcotest.fail "accepted version 2")

(* ------------------------------------------------------------------ *)
(* §8.2 nonce schedule cross-check                                     *)
(* ------------------------------------------------------------------ *)

let test_nonce_schedule () =
  let plaintext = bytes_of_int_range 0x44 200_000 in
  let chunk = 65536 in
  let t = roundtrip ~chunk plaintext in
  let h = t.header in
  let prk = Det.hkdf_extract ~salt:h.salt dek in
  let fields =
    [ Nmcbor.Int (Det.suite_to_int h.suite); Nmcbor.Text h.ctx; Nmcbor.Bytes h.obj_id ]
  in
  let k_enc =
    match Det.expand ~prk ~label:"nmc/enc" fields 32 with
    | Ok s -> s
    | Error _ -> failf "expand nmc/enc"
  in
  let np =
    match Det.expand ~prk ~label:"nmc/nonce" fields 7 with
    | Ok s -> s
    | Error _ -> failf "expand nmc/nonce"
  in
  let padded = Nmproto.Padme.pad plaintext in
  let total = String.length padded in
  let n = NmNonce.nchunks total chunk in
  let prefix = List.init 7 (fun k -> Char.code np.[k]) in
  let aad = T.aad_of_header h in
  Alcotest.(check int) "payload length" (total + (Aead.tag_size * n))
    (String.length t.payload);
  let last_flags = ref 0 in
  let off = ref 0 in
  for i = 0 to n - 1 do
    let is_last = NmNonce.chunk_is_last total chunk i in
    if is_last then incr last_flags;
    let nonce_list = NmNonce.nonce prefix i is_last in
    let nonce = String.init 12 (fun k -> Char.chr (List.nth nonce_list k)) in
    let len = NmNonce.chunk_len total chunk i in
    let pt = String.sub padded (NmNonce.chunk_off chunk i) len in
    let ct = Det.aead_seal ~suite:h.suite ~key:k_enc ~nonce ~aad pt in
    Alcotest.(check string)
      (Printf.sprintf "chunk %d nonce/ct matches the extracted schedule" i)
      ct (String.sub t.payload !off (String.length ct));
    off := !off + String.length ct
  done;
  Alcotest.(check int) "exactly one last flag" 1 !last_flags;
  Alcotest.(check bool) "last chunk is last" true (NmNonce.chunk_is_last total chunk (n - 1));
  Alcotest.(check bool) "earlier chunks are not last" true
    (List.for_all (fun i -> not (NmNonce.chunk_is_last total chunk i)) (List.init (n - 1) Fun.id))

(* ------------------------------------------------------------------ *)
(* Frozen self-generated vector                                        *)
(* ------------------------------------------------------------------ *)

let golden_plaintext = "NerdMail NMC3 golden vector v1. Frozen.\n"

let golden_object () =
  expect_ok
    (do_seal ~targets:mixed ~plaintext:golden_plaintext ())

let golden_header_text =
  String.concat "\n"
    [
      "# NMC3 deterministic golden vector — self-generated by test_nmc3.ml.";
      "#";
      "# There are no official NMC3 vectors.  This file pins this";
      "# implementation's wire bytes so a second implementation (or a later";
      "# refactor) must reproduce them exactly.  Regenerate only with an";
      "# intentional format change, and update docs/NMC3.md.";
      "#";
      "# Fixed inputs: dek 00..1f, salt 40..5f, obj_id a0..af, ctx mail/body,";
      "# s_created 1700000000, origin ingest(signer 10..1f), one mKEM group";
      "# (grp 30..3f; kid1 50..5f with ss1 = SHA-256(+ss/1), kid2 60..6f with";
      "# ss2 = SHA-256(+ss/2)), one vault recipient (kid 70..7f, key 80..9f),";
      "# deterministic Crypto.random (test-only).  The signature is a test";
      "# stub: SHA-256(msg) || SHA-256(msg || 0x01).";
      "#";
    ]

let render_golden () =
  let t = golden_object () in
  let b = obj_bytes t in
  golden_header_text ^ "\nobject=" ^ hex_of b ^ "\n"

let vector_paths =
  [ "../vectors/nmc3/nmc3_aes_gcm.hex"; "test/vectors/nmc3/nmc3_aes_gcm.hex" ]

let read_file path =
  let ic = open_in_bin path in
  let n = in_channel_length ic in
  let s = really_input_string ic n in
  close_in ic;
  s

(* `dune runtest` runs with cwd test/unit (the deps are materialised next to
   the build tree); `dune exec` runs with cwd at the project root. *)
let read_vector () =
  let rec loop = function
    | [] -> failf "vector not found in %s" (String.concat ", " vector_paths)
    | p :: rest -> (
        match read_file p with s -> s | exception Sys_error _ -> loop rest)
  in
  loop vector_paths

let test_golden () =
  match Sys.getenv_opt "NMC3_VECTOR_OUT" with
  | Some path -> (
      let rendered = render_golden () in
      match open_out_bin path with
      | oc ->
          output_string oc rendered;
          close_out oc;
          Alcotest.(check bool) "vector written" true true
      | exception Sys_error _ -> failf "cannot write %s" path)
  | None -> (
      let expected = read_vector () in
      Alcotest.(check string) "golden wire bytes reproduced" expected (render_golden ());
      let object_hex =
        match
          List.find_opt
            (fun l -> String.length l > 7 && String.sub l 0 7 = "object=")
            (String.split_on_char '\n' expected)
        with
        | Some l -> String.sub l 7 (String.length l - 7)
        | None -> failf "no object= line in the vector file"
      in
      let wire = unhex object_hex in
      let t = expect_ok (T.parse wire) in
      Alcotest.(check string) "vector re-serialises" object_hex (hex_of (obj_bytes t));
      Alcotest.(check string) "vector plaintext" golden_plaintext (expect_ok (do_open t));
      Alcotest.(check int) "vector version" 3 t.header.v;
      Alcotest.(check int) "vector suite" 0x0001 (Aead.to_int t.header.suite);
      Alcotest.(check string) "vector ctx" ctx t.header.ctx;
      Alcotest.(check string) "vector obj_id" (hex_of obj_id) (hex_of t.header.obj_id);
      Alcotest.(check bool) "vector has two recipients" true
        (List.length t.recipients = 2))

(* ------------------------------------------------------------------ *)
(* Optional timings (run with NMC3_TIMINGS=1)                          *)
(* ------------------------------------------------------------------ *)

let test_timings () =
  match Sys.getenv_opt "NMC3_TIMINGS" with
  | None -> ()
  | Some _ ->
      let mib = 1024 * 1024 in
      let run label n =
        let plaintext = String.make n 'x' in
        let t0 = Sys.time () in
        let t = expect_ok (do_seal ~plaintext ()) in
        let t1 = Sys.time () in
        let pt = expect_ok (do_open t) in
        let t2 = Sys.time () in
        Alcotest.(check int) "timing roundtrip length" n (String.length pt);
        let seal = t1 -. t0 and open_ = t2 -. t1 in
        Printf.eprintf
          "P8 timing: %-24s %6.3f s seal / %6.3f s open (%6.3f MiB/s seal, \
           %6.3f MiB/s open)\n"
          label seal open_
          (float_of_int n /. (1024.0 *. 1024.0) /. seal)
          (float_of_int n /. (1024.0 *. 1024.0) /. open_)
      in
      run "1 MiB" mib;
      run "25 MiB" (25 * mib)

let () =
  let open Alcotest in
  run "nmc3"
    [
      ( "roundtrip",
        [
          test_case "sizes" `Quick test_roundtrip;
          test_case "chunk sizes" `Quick test_chunks;
          test_case "sym-only recipients" `Quick test_sym_only;
          test_case "mkem-only recipients" `Quick test_mkem_only;
          test_case "mixed recipients" `Quick test_mixed;
          test_case "empty target list" `Quick test_empty_targets;
        ] );
      ( "suites",
        [ test_case "aes-256-gcm / deferred chacha" `Quick test_suites ] );
      ( "tamper",
        [
          test_case "wire matrix" `Quick test_tamper_wire;
          test_case "recipients" `Quick test_tamper_recipients;
          test_case "reordering" `Quick test_recipients_reorder;
          test_case "try-all entries" `Quick test_try_all;
          test_case "commit binding" `Quick test_commit_binding;
          test_case "open checks" `Quick test_open_checks;
        ] );
      ( "format",
        [
          test_case "header/trailer helpers" `Quick test_helpers;
          test_case "parser strictness" `Quick test_parse_strictness;
        ] );
      ( "schedule",
        [ test_case "extracted nonce schedule" `Quick test_nonce_schedule ] );
      ("vector", [ test_case "frozen golden object" `Quick test_golden ]);
      ("bench", [ test_case "timings (NMC3_TIMINGS=1)" `Slow test_timings ]);
    ]
