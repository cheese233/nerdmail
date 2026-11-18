(* The wasm-side vector harness for the P15 hand-written SIMD module.

   It is a bytecode program linked with wasi/nmsimd/nmsimd.wat
   (scripts/check-nmsimd-v128.sh) and run under wasmtime, so every crypto call
   below runs *inside the wasm artifact* with the v128 kernel in the hot path:

     1. the AES S-box, all 256 values, through the int32 ABI export;
     2. FIPS 197 C.3 AES-256 block, through the bulk CTR kernel with the
        plaintext block as the counter block (src = zeros);
     3. NIST SP 800-38A F.5.5 CTR-AES256, through the bulk CTR kernel;
     4. the four GCM-spec AES-256 cases (13..16): seal, open, tag flip;
     5. the whole Wycheproof AES-256-GCM subset (39 valid + all 27 invalid),
        read from the vendored table (not retyped);
     6. the derived structural tamper matrix (>= 112 cases);
     7. payload sizes 0/1/15/16/17/32/64/257/1 MiB/1 MiB+1: seal/open, and the
        bulk CTR streams against the direct OCaml bitslice;
     8. an end-to-end NMC3 round trip (seal -> group -> per-recipient wrap ->
        open) plus its tag/commit tamper checks, because no other wasm test
        exercises NMC3;
     9. bulk strict GHASH against the independent table implementation.

   Everything is byte-compared against independent code or published vectors;
   the tables are shared with the native suite (test/unit/aead_vectors.ml is
   copied to aead_vectors_v128.ml by the enabled-if rule in ./dune). *)

module Aes = Nmcore.Aes
module Aes_bs = Nmcore.Aes_bs
module Gcm = Nmcore.Aes_gcm
module Aead = Nmcore.Aead

let hex s =
  let n = String.length s / 2 in
  String.init n (fun i ->
      let d c =
        match c with
        | '0' .. '9' -> Char.code c - Char.code '0'
        | 'a' .. 'f' -> Char.code c - Char.code 'a' + 10
        | 'A' .. 'F' -> Char.code c - Char.code 'A' + 10
        | _ -> invalid_arg "hex"
      in
      Char.chr ((d s.[2 * i] lsl 4) lor d s.[(2 * i) + 1]))

let to_hex s =
  String.concat ""
    (List.init (String.length s) (fun i ->
         Printf.sprintf "%02x" (Char.code s.[i])))

let fails = ref 0

let check name got want =
  if got <> want then begin
    incr fails;
    Printf.printf "FAIL %s\n  got  %s\n  want %s\n" name (to_hex got)
      (to_hex want)
  end

let check_int name got want =
  if got <> want then begin
    incr fails;
    Printf.printf "FAIL %s: got %d want %d\n" name got want
  end

let check_auth name = function
  | Error `Auth -> ()
  | Ok _ ->
      incr fails;
      Printf.printf "FAIL %s: expected Error `Auth, got plaintext\n" name

let check_reject name = function
  | Error _ -> ()
  | Ok _ ->
      incr fails;
      Printf.printf "FAIL %s: expected an error, got plaintext\n" name

let flip s i =
  let b = Bytes.of_string s in
  Bytes.set b i (Char.chr (Char.code (Bytes.get b i) lxor 0x01));
  Bytes.unsafe_to_string b

let mk n f = String.init n (fun i -> Char.chr (f i land 0xFF))

let rnd st n = mk n (fun _ -> Random.State.int st 256)

let rk_of key = Aes_bs.v128_round_keys (Aes_bs.init ~key)

(* ---- 1. the AES S-box, all 256 values, through int32 in/out ---- *)
external subword4 : int32 -> int32 = "caml_nmsimd_abi_subword4"

let sbox_test () =
  let bad = ref 0 in
  let pack sb =
    let b = Int32.of_int sb in
    Int32.logor b
      (Int32.logor (Int32.shift_left b 8)
         (Int32.logor (Int32.shift_left b 16) (Int32.shift_left b 24)))
  in
  for b = 0 to 255 do
    let want = pack (Aes.sbox b) in
    if not (Int32.equal (subword4 (pack b)) want) then incr bad
  done;
  if !bad <> 0 then begin
    fails := !fails + !bad;
    Printf.printf "FAIL sbox (%d values)\n" !bad
  end

(* ---- 2. FIPS 197 C.3 block through the bulk CTR kernel ---- *)
let be32_of_block (b : string) (off : int) : int32 =
  let at i = Int32.of_int (Char.code b.[off + i]) in
  Int32.logor (Int32.shift_left (at 0) 24)
    (Int32.logor (Int32.shift_left (at 1) 16)
       (Int32.logor (Int32.shift_left (at 2) 8) (at 3)))

let aes_block_via_bulk key block =
  let out = Bytes.create 16 in
  Nmsimd.ctr_xor ~round_keys:(rk_of key) ~iv:block
    ~src:(String.make 16 '\000') ~dst:out ~first:(be32_of_block block 12)
    ~len:16;
  Bytes.to_string out

let fips197_c3 () =
  let key = hex Aead_vectors_v128.fips197_aes256_key in
  let pt = hex Aead_vectors_v128.fips197_aes256_pt in
  check "fips197-c3" (aes_block_via_bulk key pt)
    (hex Aead_vectors_v128.fips197_aes256_ct)

(* ---- 3. SP 800-38A F.5.5 CTR-AES256 ---- *)
let sp800_38a_ctr () =
  let key = hex "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4" in
  let nonce = hex "f0f1f2f3f4f5f6f7f8f9fafb" in
  let src =
    hex
      ("6bc1bee22e409f96e93d7e117393172a"
      ^ "ae2d8a571e03ac9c9eb76fac45af8e51"
      ^ "30c81c46a35ce411e5fbc1191a0a52ef"
      ^ "f69f2445df4f9b17ad2b417be66c3710")
  in
  let want =
    hex
      ("601ec313775789a5b7a7f504bbf3d228"
      ^ "f443e3ca4d62b59aca84e990cacaf5c5"
      ^ "2b0930daa23de94ce87017ba2d84988d"
      ^ "dfc9c58db67aada613c2dd08457941a6")
  in
  let dst = Bytes.create 64 in
  Nmsimd.ctr_xor ~round_keys:(rk_of key) ~iv:(nonce ^ "\000\000\000\001") ~src
    ~dst ~first:(Int32.of_string "0xfcfdfeff") ~len:64;
  check "sp800-38a-ctr" (Bytes.to_string dst) want

(* ---- 4. GCM spec cases 13..16 ---- *)
let gcm_spec () =
  Array.iter
    (fun (c : Aead_vectors_v128.gcm_case) ->
      let key = hex c.key and nonce = hex c.iv and aad = hex c.aad in
      let pt = hex c.pt in
      let sealed = Gcm.seal ~key ~nonce ~aad pt in
      check (Printf.sprintf "gcm-spec-%d" c.id) sealed (hex (c.ct ^ c.tag));
      (match Gcm.open_ ~key ~nonce ~aad sealed with
      | Ok got -> check (Printf.sprintf "gcm-spec-%d-open" c.id) got pt
      | Error `Auth ->
          incr fails;
          Printf.printf "FAIL gcm-spec-%d-open (auth)\n" c.id);
      check_auth
        (Printf.sprintf "gcm-spec-%d-tagflip" c.id)
        (Gcm.open_ ~key ~nonce ~aad (flip sealed (String.length sealed - 1))))
    Aead_vectors_v128.gcm_spec_cases

(* ---- 5. the whole Wycheproof AES-256 subset (39 valid + 27 invalid) ---- *)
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

let read_all_lines ic =
  let b = Buffer.create 8192 in
  (try
     while true do
       Buffer.add_string b (input_line ic);
       Buffer.add_char b '\n'
     done
   with End_of_file -> ());
  Buffer.contents b

let wycheproof () =
  let candidates =
    [ "test/vectors/wycheproof/aes_gcm_aes256.txt";
      "../vectors/wycheproof/aes_gcm_aes256.txt";
      "vectors/wycheproof/aes_gcm_aes256.txt" ]
  in
  (* The WASI build gets the vendored table on stdin (check-nmsimd-v128.sh
     redirects test/vectors/wycheproof/aes_gcm_aes256.txt into wasmtime), so
     the same table is reused rather than retyped. *)
  let rec read_vectors = function
    | [] -> ( try In_channel.input_all stdin with _ -> "")
    | path :: rest -> (
        match open_in_bin path with
        | ic ->
            let s = read_all_lines ic in
            close_in ic;
            s
        | exception Sys_error _ -> read_vectors rest)
  in
  let content = read_vectors candidates in
  if content = "" then begin
    incr fails;
    Printf.printf "FAIL wycheproof: no subset table\n"
  end
  else begin
    let cases = ref [] in
    List.iter
      (fun line ->
        if String.length line > 0 && line.[0] <> '#' then
          match String.split_on_char '\t' line with
          | [ result; tc; key; iv; aad; msg; ct; tag; flags; _comment ] ->
              cases :=
                {
                  result;
                  tc_id = int_of_string tc;
                  key = hex key;
                  iv = hex iv;
                  aad = hex aad;
                  msg = hex msg;
                  ct = hex ct;
                  tag = hex tag;
                  flags;
                }
                :: !cases
          | _ ->
              incr fails;
              Printf.printf "FAIL wycheproof: malformed line\n")
      (String.split_on_char '\n' content);
    let cases = List.rev !cases in
    check_int "wycheproof-subset-size" (List.length cases) 66;
      let valid = ref 0 and invalid = ref 0 in
      List.iter
        (fun c ->
          check_int (Printf.sprintf "tc%d-iv" c.tc_id) (String.length c.iv) 12;
          check_int (Printf.sprintf "tc%d-tag" c.tc_id) (String.length c.tag) 16;
          check_int (Printf.sprintf "tc%d-key" c.tc_id) (String.length c.key) 32;
          match c.result with
          | "valid" ->
              incr valid;
              check_int
                (Printf.sprintf "tc%d-ctlen" c.tc_id)
                (String.length c.msg) (String.length c.ct);
              let sealed = Gcm.seal ~key:c.key ~nonce:c.iv ~aad:c.aad c.msg in
              check (Printf.sprintf "tc%d-seal" c.tc_id) sealed
                (c.ct ^ c.tag);
              (match Gcm.open_ ~key:c.key ~nonce:c.iv ~aad:c.aad sealed with
              | Ok got -> check (Printf.sprintf "tc%d-open" c.tc_id) got c.msg
              | Error `Auth ->
                  incr fails;
                  Printf.printf "FAIL tc%d-open (valid rejected)\n" c.tc_id)
          | "invalid" ->
              incr invalid;
              check_auth
                (Printf.sprintf "tc%d-invalid" c.tc_id)
                (Gcm.open_ ~key:c.key ~nonce:c.iv ~aad:c.aad (c.ct ^ c.tag))
          | _ ->
              incr fails;
              Printf.printf "FAIL tc%d: bad result\n" c.tc_id)
        cases;
      check_int "wycheproof-valid" !valid 39;
      check_int "wycheproof-invalid" !invalid 27
  end

(* ---- 6. derived structural tamper matrix (>= 112 cases) ---- *)
let gcm_tamper () =
  let st = Random.State.make [| 0x7A11 |] in
  let vectors =
    Array.to_list
      (Array.map
         (fun (c : Aead_vectors_v128.gcm_case) ->
           (hex c.key, hex c.iv, hex c.aad, hex c.pt))
         Aead_vectors_v128.gcm_spec_cases)
  in
  let more =
    List.init 12 (fun _ ->
        (rnd st 32, rnd st 12, rnd st (1 + Random.State.int st 40),
         rnd st (1 + Random.State.int st 70)))
  in
  let checked = ref 0 in
  let bump () = incr checked in
  List.iteri
    (fun vi (key, nonce, aad, pt) ->
      let tag = Gcm.seal ~key ~nonce ~aad pt in
      let ct = String.sub tag 0 (String.length tag - 16) in
      let tg = String.sub tag (String.length tag - 16) 16 in
      check_auth (Printf.sprintf "v%d-tag0" vi)
        (Gcm.open_ ~key ~nonce ~aad (ct ^ flip tg 0));
      bump ();
      check_auth (Printf.sprintf "v%d-tag15" vi)
        (Gcm.open_ ~key ~nonce ~aad (ct ^ flip tg 15));
      bump ();
      if String.length ct > 0 then begin
        check_auth (Printf.sprintf "v%d-ct" vi)
          (Gcm.open_ ~key ~nonce ~aad (flip ct 0 ^ tg));
        bump ()
      end;
      check_auth (Printf.sprintf "v%d-key" vi)
        (Gcm.open_ ~key:(flip key 0) ~nonce ~aad tag);
      bump ();
      check_auth (Printf.sprintf "v%d-nonce" vi)
        (Gcm.open_ ~key ~nonce:(flip nonce 11) ~aad tag);
      bump ();
      if String.length aad > 0 then begin
        check_auth (Printf.sprintf "v%d-aad" vi)
          (Gcm.open_ ~key ~nonce ~aad:(flip aad 0) tag);
        bump ()
      end;
      check_auth (Printf.sprintf "v%d-trunc-tag" vi)
        (Gcm.open_ ~key ~nonce ~aad (ct ^ String.sub tg 0 15));
      bump ();
      check_auth (Printf.sprintf "v%d-empty-tag" vi)
        (Gcm.open_ ~key ~nonce ~aad ct);
      bump ();
      if String.length ct > 0 then begin
        check_auth (Printf.sprintf "v%d-trunc-ct" vi)
          (Gcm.open_ ~key ~nonce ~aad
             (String.sub ct 0 (String.length ct - 1) ^ tg));
        bump ()
      end;
      check_auth (Printf.sprintf "v%d-ext-ct" vi)
        (Gcm.open_ ~key ~nonce ~aad (ct ^ "\000" ^ tg));
      bump ())
    (vectors @ more);
  if !checked < 112 then begin
    incr fails;
    Printf.printf "FAIL derived-tamper-count: %d < 112\n" !checked
  end
  else Printf.printf "OK derived tamper cases (%d)\n%!" !checked

(* ---- 7. payload sizes: seal/open and bulk CTR vs the direct bitslice ---- *)
let direct_ctr key nonce n =
  let out = Bytes.create n in
  let data = mk n (fun i -> ((i * 13) + 5)) in
  if n > 0 then begin
    let pad = Bytes.make 256 '\000' in
    for b = 0 to 15 do
      Bytes.blit_string nonce 0 pad (16 * b) 12
    done;
    let c = Aes_bs.init ~key in
    let ctr = ref 1l in
    let i = ref 0 in
    while !i < n do
      for b = 0 to 15 do
        ctr := Int32.add !ctr 1l;
        Bytes.set_int32_be pad ((16 * b) + 12) !ctr
      done;
      let ks = Bytes.create 256 in
      Aes_bs.encrypt_blocks c ~blocks:16 ~src:(Bytes.unsafe_to_string pad)
        ~src_off:0 ~dst:ks ~dst_off:0;
      let take = min 256 (n - !i) in
      for k = 0 to take - 1 do
        Bytes.set out (!i + k)
          (Char.chr
             (Char.code (String.unsafe_get data (!i + k))
             lxor Char.code (Bytes.get ks k)))
      done;
      i := !i + take
    done
  end;
  Bytes.to_string out

let bulk_ctr key nonce n =
  let out = Bytes.create n in
  Nmsimd.ctr_xor ~round_keys:(rk_of key) ~iv:(nonce ^ "\000\000\000\001")
    ~src:(mk n (fun i -> ((i * 13) + 5))) ~dst:out ~first:2l ~len:n;
  Bytes.to_string out

let payload_sizes () =
  let key = mk 32 (fun i -> ((i * 37) + 11)) in
  let nonce = mk 12 (fun i -> ((i * 7) + 3)) in
  let aad = "nm/v3/p15/wasm" in
  List.iter
    (fun n ->
      let pt = mk n (fun i -> ((i * 29) + 1)) in
      let sealed = Gcm.seal ~key ~nonce ~aad pt in
      check_int (Printf.sprintf "size-%d-len" n) (String.length sealed) (n + 16);
      (match Gcm.open_ ~key ~nonce ~aad sealed with
      | Ok got -> check (Printf.sprintf "size-%d-open" n) got pt
      | Error `Auth ->
          incr fails;
          Printf.printf "FAIL size-%d-open (auth)\n" n);
      check (Printf.sprintf "size-%d-ctr" n) (bulk_ctr key nonce n)
        (direct_ctr key nonce n);
      if n > 0 then
        check_auth (Printf.sprintf "size-%d-tagflip" n)
          (Gcm.open_ ~key ~nonce ~aad (flip sealed (String.length sealed - 1))))
    [ 0; 1; 15; 16; 17; 32; 64; 257; 1 lsl 20; (1 lsl 20) + 1 ]

(* ---- 9. bulk strict GHASH against the independent table path ---- *)
let ghash_diff aad ct =
  let h = "\x66\xe9\x4b\xd4\xef\x8a\x2c\x3b\x88\x4c\xfa\x59\xca\x34\x2b\x2e" in
  let out = Bytes.create 16 in
  Nmsimd.ghash ~h ~aad ~ct ~out;
  check
    (Printf.sprintf "ghash-%d-%d" (String.length aad) (String.length ct))
    (Bytes.to_string out)
    (Gcm.ghash_bytes ~ghash:Gcm.Table ~h ~aad ~ct ())

(* ---- 8. NMC3 end-to-end inside wasm ---- *)
module Det = struct
  include Nmproto.Crypto.Default

  let random n = mk n (fun i -> ((0x37 + (i * 0x2B)) + i))
end

module N = Nmproto.Nmc3
module T = N.Make (Det)

let nmc3_roundtrip () =
  let dek = mk 32 (fun i -> i) in
  let salt = mk 32 (fun i -> 0x40 + i) in
  let obj_id = mk 16 (fun i -> 0xA0 + i) in
  let ctx = "mail/body" in
  let s_created = 1_000_000_000 in
  let grp = mk 16 (fun i -> 0x30 + i) in
  let kid1 = mk 16 (fun i -> 0x50 + i) in
  let kid2 = mk 16 (fun i -> 0x60 + i) in
  let sym_kid = mk 16 (fun i -> 0x70 + i) in
  let ss1 = Nmcore.Sha256.digest "nerdmail/p15/ss/1" in
  let vault_key = mk 32 (fun i -> 0x80 + i) in
  let shares = [ (kid1, ss1); (kid2, Nmcore.Sha256.digest "nmd/p15/ss/2") ] in
  let recipients =
    [ N.Mkem_t { grp; shares }; N.Sym_t { kid = sym_kid; vault_key } ]
  in
  let signer = mk 16 (fun i -> 0x10 + i) in
  let signature msg =
    Nmcore.Sha256.digest msg ^ Nmcore.Sha256.digest (msg ^ "\001")
  in
  let ss_for g kid = if g = grp then List.assoc_opt kid shares else None in
  let vault_key_of kid = if kid = sym_kid then Some vault_key else None in
  let verify _origin msg signature_ = signature_ = signature msg in
  let plaintext =
    "P15: NMC3 round trip sealed by the wasm artifact's AEAD, wrapped per \
     recipient and opened again here."
  in
  let t =
    T.seal ~dek ~suite:Aead.Aes256_gcm ~ctx ~obj_id ~chunk:64 ~s_created
      ~origin:(N.Ingest signer) ~salt ~recipients ~plaintext
      ~sign:signature
  in
  (match t with
  | Error e ->
      incr fails;
      Printf.printf "FAIL nmc3-seal (%s)\n" (N.error_to_string e)
  | Ok t ->
      let got =
        T.open_ t ~ctx ~obj_id ~ss_for ~vault_key:vault_key_of ~verify
      in
      (match got with
      | Ok pt -> check "nmc3-open-plaintext" pt plaintext
      | Error e ->
          incr fails;
          Printf.printf "FAIL nmc3-open (%s)\n" (N.error_to_string e));
      (* the serialised container must round trip byte for byte *)
      (match T.serialise t with
      | Error e ->
          incr fails;
          Printf.printf "FAIL nmc3-serialise (%s)\n" (N.error_to_string e)
      | Ok bytes ->
          let flipped = flip bytes (String.length bytes - 1) in
          (match T.parse flipped with
          | Error _ -> ()
          | Ok t2 ->
              check_reject "nmc3-tamper" (T.open_ t2 ~ctx ~obj_id ~ss_for
                ~vault_key:vault_key_of ~verify)));
      (* wrong mKEM shares *and* a wrong vault key: no recipient can produce a DEK *)
      check_reject "nmc3-wrong-ss"
        (T.open_ t ~ctx ~obj_id
           ~ss_for:(fun g kid ->
             if g = grp then
               Option.map (fun s -> flip s 0) (List.assoc_opt kid shares)
             else None)
           ~vault_key:(fun kid ->
             if kid = sym_kid then Some (mk 32 (fun i -> 0x90 + i)) else None)
           ~verify))

let () =
  Printf.printf "nmsimd backend = %s (bulk = %b)\n%!" Nmsimd.backend_name
    Nmsimd.bulk_available;
  if Nmsimd.backend_name <> "v128" || not Nmsimd.bulk_available then begin
    print_string "FAIL not built with NMSIMD_BACKEND=v128\n";
    exit 1
  end;
  sbox_test ();
  fips197_c3 ();
  sp800_38a_ctr ();
  gcm_spec ();
  wycheproof ();
  gcm_tamper ();
  payload_sizes ();
  List.iter
    (fun (a, c) -> ghash_diff a c)
    [ ("", ""); ("", mk 1 Fun.id); (mk 13 Fun.id, mk 16 (fun i -> i + 1));
      (mk 64 (fun i -> i * 3), mk 200 (fun i -> (i * 37) + 11)) ];
  nmc3_roundtrip ();
  if !fails = 0 then print_string "P15-CHECK-OK\n"
  else begin
    Printf.printf "P15-CHECK-FAILED (%d failures)\n" !fails;
    exit 1
  end