(* The wasm-side vector harness for the P18 C SIMD kernel.

   It is a bytecode program linked with wasi/nmsimd/_build/nmsimd.wasm - the
   C kernel (wasi/nmsimd/kernel.c) merged with the ABI shim
   (wasi/nmsimd/nmsimd.wat) by scripts/build-nmsimd-kernel.sh - and run under
   wasmtime (scripts/check-nmsimd-v128.sh), so every crypto call below runs
   *inside the wasm artifact* with the C kernel in the hot path:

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
     9. bulk strict GHASH against the independent table implementation;
    10. the opt-in four-block aggregated GHASH against the strict chain and
        against the table path, over random, all-zero, all-ones and
        4-block-boundary lengths.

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
      let sealed_a = Gcm.seal ~arena:Gcm.Force ~key ~nonce ~aad pt in
      check (Printf.sprintf "gcm-spec-%d-arena" c.id) sealed_a sealed;
      (match Gcm.open_ ~key ~nonce ~aad sealed with
      | Ok got -> check (Printf.sprintf "gcm-spec-%d-open" c.id) got pt
      | Error `Auth ->
          incr fails;
          Printf.printf "FAIL gcm-spec-%d-open (auth)\n" c.id);
      (match Gcm.open_ ~arena:Gcm.Force ~key ~nonce ~aad sealed with
      | Ok got -> check (Printf.sprintf "gcm-spec-%d-open-arena" c.id) got pt
      | Error `Auth ->
          incr fails;
          Printf.printf "FAIL gcm-spec-%d-open-arena (auth)\n" c.id);
      check_auth
        (Printf.sprintf "gcm-spec-%d-tagflip" c.id)
        (Gcm.open_ ~key ~nonce ~aad (flip sealed (String.length sealed - 1)));
      check_auth
        (Printf.sprintf "gcm-spec-%d-tagflip-arena" c.id)
        (Gcm.open_ ~arena:Gcm.Force ~key ~nonce ~aad
           (flip sealed (String.length sealed - 1))))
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
              let sealed_a =
                Gcm.seal ~arena:Gcm.Force ~key:c.key ~nonce:c.iv ~aad:c.aad
                  c.msg
              in
              check (Printf.sprintf "tc%d-seal-arena" c.tc_id) sealed_a sealed;
              (match Gcm.open_ ~key:c.key ~nonce:c.iv ~aad:c.aad sealed with
              | Ok got -> check (Printf.sprintf "tc%d-open" c.tc_id) got c.msg
              | Error `Auth ->
                  incr fails;
                  Printf.printf "FAIL tc%d-open (valid rejected)\n" c.tc_id);
              (match
                 Gcm.open_ ~arena:Gcm.Force ~key:c.key ~nonce:c.iv ~aad:c.aad
                   sealed
               with
              | Ok got ->
                  check (Printf.sprintf "tc%d-open-arena" c.tc_id) got c.msg
              | Error `Auth ->
                  incr fails;
                  Printf.printf "FAIL tc%d-open-arena (valid rejected)\n"
                    c.tc_id)
          | "invalid" ->
              incr invalid;
              check_auth
                (Printf.sprintf "tc%d-invalid" c.tc_id)
                (Gcm.open_ ~key:c.key ~nonce:c.iv ~aad:c.aad (c.ct ^ c.tag));
              check_auth
                (Printf.sprintf "tc%d-invalid-arena" c.tc_id)
                (Gcm.open_ ~arena:Gcm.Force ~key:c.key ~nonce:c.iv ~aad:c.aad
                   (c.ct ^ c.tag))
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
  (* Every derived tamper case runs twice: once through the `$bytes` seal/open
     and once through the arena kernels (the whole set, not a sample). *)
  let one openv label (key, nonce, aad, pt) =
    let tag = Gcm.seal ~key ~nonce ~aad pt in
    let tag_a = Gcm.seal ~arena:Gcm.Force ~key ~nonce ~aad pt in
    check (label ^ "-sealed-arena") tag_a tag;
    let ct = String.sub tag 0 (String.length tag - 16) in
    let tg = String.sub tag (String.length tag - 16) 16 in
    check_auth (label ^ "-tag0") (openv ~key ~nonce ~aad (ct ^ flip tg 0));
    bump ();
    check_auth (label ^ "-tag15") (openv ~key ~nonce ~aad (ct ^ flip tg 15));
    bump ();
    if String.length ct > 0 then begin
      check_auth (label ^ "-ct") (openv ~key ~nonce ~aad (flip ct 0 ^ tg));
      bump ()
    end;
    check_auth (label ^ "-key") (openv ~key:(flip key 0) ~nonce ~aad tag);
    bump ();
    check_auth (label ^ "-nonce") (openv ~key ~nonce:(flip nonce 11) ~aad tag);
    bump ();
    if String.length aad > 0 then begin
      check_auth (label ^ "-aad") (openv ~key ~nonce ~aad:(flip aad 0) tag);
      bump ()
    end;
    check_auth (label ^ "-trunc-tag")
      (openv ~key ~nonce ~aad (ct ^ String.sub tg 0 15));
    bump ();
    check_auth (label ^ "-empty-tag") (openv ~key ~nonce ~aad ct);
    bump ();
    if String.length ct > 0 then begin
      check_auth (label ^ "-trunc-ct")
        (openv ~key ~nonce ~aad (String.sub ct 0 (String.length ct - 1) ^ tg));
      bump ()
    end;
    check_auth (label ^ "-ext-ct") (openv ~key ~nonce ~aad (ct ^ "\000" ^ tg));
    bump ()
  in
  List.iteri
    (fun vi v ->
      one
        (fun ~key ~nonce ~aad ct -> Gcm.open_ ~key ~nonce ~aad ct)
        (Printf.sprintf "v%d" vi) v;
      one
        (fun ~key ~nonce ~aad ct ->
          Gcm.open_ ~arena:Gcm.Force ~key ~nonce ~aad ct)
        (Printf.sprintf "v%d-arena" vi) v)
    (vectors @ more);
  if !checked < 112 then begin
    incr fails;
    Printf.printf "FAIL derived-tamper-count: %d < 112\n" !checked
  end
  else Printf.printf "OK derived tamper cases (%d, bytes + arena)\n%!" !checked

(* ---- 6b. P16: the nmbuf arena and its kernels ------------------------- *)

(* The direct OCaml bitslice stream and the `$bytes` kernel stream, so the
   arena CTR below is compared against both. *)
let direct_ctr_data key nonce data =
  let n = String.length data in
  let out = Bytes.create n in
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

let direct_ctr key nonce n =
  direct_ctr_data key nonce (mk n (fun i -> ((i * 13) + 5)))

let bulk_ctr key nonce n =
  let out = Bytes.create n in
  Nmsimd.ctr_xor ~round_keys:(rk_of key) ~iv:(nonce ^ "\000\000\000\001")
    ~src:(mk n (fun i -> ((i * 13) + 5))) ~dst:out ~first:2l ~len:n;
  Bytes.to_string out

let arena_available () = Nmbuf.arena_enabled && Nmsimd.buf_available

let arena_stats_clean label =
  let s = Nmbuf.stats () in
  if s.live_blocks <> 0 || s.live_bytes <> 0 then begin
    incr fails;
    Printf.printf "FAIL %s: nmbuf leak: %d block(s) / %d byte(s)\n" label
      s.live_blocks s.live_bytes
  end

let arena_buffer_basics () =
  if not (arena_available ()) then begin
    incr fails;
    Printf.printf "FAIL arena: not available (nmbuf=%b nmsimd=%b)\n"
      Nmbuf.arena_enabled Nmsimd.buf_available
  end
  else begin
    let data = mk 100 Fun.id in
    let b = Nmbuf.of_bytes (Bytes.of_string data) in
    check_int "arena-length" (Nmbuf.length b) 100;
    check "arena-roundtrip" (Bytes.to_string (Nmbuf.to_bytes b)) data;
    check_int "arena-get" (Nmbuf.get_uint8 b 42) 42;
    Nmbuf.set_uint8 b 42 0xA5;
    check_int "arena-set" (Nmbuf.get_uint8 b 42) 0xA5;
    Nmbuf.set_uint8 b 42 42;
    let v = Nmbuf.sub b ~off:10 ~len:20 in
    let dst = Bytes.make 20 '\000' in
    Nmbuf.blit_out v ~src_off:0 ~dst ~dst_off:0 ~len:20;
    check "arena-view" (Bytes.to_string dst) (String.sub data 10 20);
    (match Nmbuf.release v with
    | Error Nmbuf.Not_owned -> ()
    | _ -> incr fails; print_string "FAIL arena: a view was released\n");
    (match Nmbuf.release b with
    | Ok () -> ()
    | Error e ->
        incr fails;
        Printf.printf "FAIL arena: release (%s)\n" (Nmbuf.error_message e));
    (match Nmbuf.release b with
    | Error Nmbuf.Released -> ()
    | _ -> incr fails; print_string "FAIL arena: double release accepted\n");
    (* a stale handle whose offset is reused by a new block must be refused *)
    let a = Nmbuf.create 64 in
    (match Nmbuf.release a with Ok () -> () | Error _ -> incr fails);
    let a2 = Nmbuf.create 64 in
    (match Nmbuf.release a with
    | Error _ -> ()
    | Ok () -> incr fails; print_string "FAIL arena: stale handle freed a new block\n");
    (match Nmbuf.release a2 with Ok () -> () | Error _ -> incr fails);
    arena_stats_clean "arena-basics";
    let s = Nmbuf.stats () in
    Printf.printf
      "OK nmbuf: %d alloc(s), %d free(s), live %d, %d page(s) grown, high-water \
       %d, arena %d B\n%!"
      s.Nmbuf.allocs s.frees s.live_bytes s.grown_pages s.high_water
      (Nmbuf.arena_bytes ())
  end

(* GCTR over the arena: round keys, J0 and the message staged once. *)
let arena_ctr key nonce n =
  let data = mk n (fun i -> ((i * 13) + 5)) in
  let rk = rk_of key in
  let out = Bytes.create n in
  if n > 0 then
    Nmbuf.with_buffers [ 1920; 16; n ] (fun bufs ->
        match bufs with
        | [ rkb; ivb; mb ] ->
            Nmbuf.blit_in rkb ~dst_off:0 ~src:rk ~src_off:0 ~len:1920;
            Nmbuf.blit_in ivb ~dst_off:0
              ~src:(Bytes.of_string (nonce ^ "\000\000\000\001"))
              ~src_off:0 ~len:16;
            Nmbuf.blit_in mb ~dst_off:0 ~src:(Bytes.unsafe_of_string data)
              ~src_off:0 ~len:n;
            Nmsimd.ctr_xor_buf ~rk:rkb ~iv:ivb ~src:mb ~dst:mb
              ~first_block:2l ~len:n;
            Nmbuf.blit_out mb ~src_off:0 ~dst:out ~dst_off:0 ~len:n
        | _ -> assert false);
  Bytes.to_string out

let arena_ghash h aad ct =
  let la = String.length aad and lc = String.length ct in
  let out = Bytes.create 16 in
  Nmbuf.with_buffers [ 16; la; lc; 16 ] (fun bufs ->
      match bufs with
      | [ hb; ab; cb; ob ] ->
          Nmbuf.blit_in hb ~dst_off:0 ~src:(Bytes.of_string h) ~src_off:0
            ~len:16;
          if la > 0 then
            Nmbuf.blit_in ab ~dst_off:0 ~src:(Bytes.unsafe_of_string aad)
              ~src_off:0 ~len:la;
          if lc > 0 then
            Nmbuf.blit_in cb ~dst_off:0 ~src:(Bytes.unsafe_of_string ct)
              ~src_off:0 ~len:lc;
          Nmsimd.ghash_buf ~h:hb ~aad:ab ~ct:cb ~out:ob;
          Nmbuf.blit_out ob ~src_off:0 ~dst:out ~dst_off:0 ~len:16
      | _ -> assert false);
  Bytes.to_string out

let arena_kernel_diff () =
  let key = mk 32 (fun i -> ((i * 37) + 11)) in
  let nonce = mk 12 (fun i -> ((i * 7) + 3)) in
  List.iter
    (fun n ->
      let direct = direct_ctr key nonce n in
      check (Printf.sprintf "arena-ctr-bytes-%d" n) (bulk_ctr key nonce n)
        direct;
      check (Printf.sprintf "arena-ctr-%d" n) (arena_ctr key nonce n) direct)
    [ 0; 1; 15; 16; 17; 31; 32; 33; 127; 128; 129; 1024; 65536;
      (1 lsl 20) + 1 ];
  let h = hex "66e94bd4ef8a2c3b884cfa59ca342b2e" in
  List.iter
    (fun (la, lc) ->
      let aad = mk la (fun i -> ((i * 5) + 1)) in
      let ct = mk lc (fun i -> ((i * 11) + 2)) in
      let want = Gcm.ghash_bytes ~ghash:Gcm.Table ~h ~aad ~ct () in
      check
        (Printf.sprintf "arena-ghash-bytes-%d-%d" la lc)
        (Gcm.ghash_bytes ~h ~aad ~ct ())
        want;
      check
        (Printf.sprintf "arena-ghash-%d-%d" la lc)
        (arena_ghash h aad ct) want)
    [ (0, 0); (0, 1); (13, 0); (16, 16); (17, 31); (64, 200); (1000, 1000);
      (31, 4096) ];
  arena_stats_clean "arena-kernels"

(* ---- 7. payload sizes: seal/open and bulk CTR vs the direct bitslice ---- *)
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
      (* the same vector through the arena kernels *)
      let sealed_a = Gcm.seal ~arena:Gcm.Force ~key ~nonce ~aad pt in
      check (Printf.sprintf "size-%d-arena" n) sealed_a sealed;
      (match Gcm.open_ ~arena:Gcm.Force ~key ~nonce ~aad sealed_a with
      | Ok got -> check (Printf.sprintf "size-%d-open-arena" n) got pt
      | Error `Auth ->
          incr fails;
          Printf.printf "FAIL size-%d-open-arena (auth)\n" n);
      (* direct OCaml bitslice vs the `$bytes` kernel vs the arena kernel *)
      check (Printf.sprintf "size-%d-ctr" n) (bulk_ctr key nonce n)
        (direct_ctr key nonce n);
      check (Printf.sprintf "size-%d-ctr-arena" n) (arena_ctr key nonce n)
        (direct_ctr key nonce n);
      if n > 0 then begin
        check_auth (Printf.sprintf "size-%d-tagflip" n)
          (Gcm.open_ ~key ~nonce ~aad (flip sealed (String.length sealed - 1)));
        check_auth (Printf.sprintf "size-%d-tagflip-arena" n)
          (Gcm.open_ ~arena:Gcm.Force ~key ~nonce ~aad
             (flip sealed (String.length sealed - 1)))
      end)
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

(* ---- 10. the aggregated GHASH: byte-identical to strict, and to table ---- *)

(* [Nmsimd.ghash_agg4] interleaves four GHASH chains (Z' = Z*H^4 ^ X1*H^4 ^
   X2*H^3 ^ X3*H^2 ^ X4*H).  It is opt-in, so before it can be offered it must
   be byte-identical to the shipped strict chain *and* to the independent table
   implementation, on random, all-zero, all-one and structured inputs whose
   lengths straddle the 4-block aggregation boundary. *)
let ghash_agg4_diff () =
  let h = hex "66e94bd4ef8a2c3b884cfa59ca342b2e" in
  let strict aad ct =
    let out = Bytes.create 16 in
    Nmsimd.ghash ~h ~aad ~ct ~out;
    Bytes.to_string out
  in
  let agg4 aad ct =
    let out = Bytes.create 16 in
    Nmsimd.ghash_agg4 ~h ~aad ~ct ~out;
    Bytes.to_string out
  in
  let table aad ct = Gcm.ghash_bytes ~ghash:Gcm.Table ~h ~aad ~ct () in
  let st = Random.State.make [| 0x4A64 |] in
  let rnd n = mk n (fun _ -> Random.State.int st 256) in
  let cases =
    (* structured: empty, sub-block, exactly four blocks, one past it *)
    [ ("", ""); ("", mk 1 Fun.id); (mk 1 Fun.id, ""); (mk 15 Fun.id, mk 15 Fun.id);
      (mk 16 Fun.id, mk 16 Fun.id); (mk 63 Fun.id, mk 65 (fun i -> i * 3));
      (mk 64 Fun.id, mk 64 Fun.id); (mk 65 Fun.id, mk 1 Fun.id);
      (String.make 96 '\255', String.make 96 '\255');
      (String.make 64 '\000', String.make 64 '\000');
      (mk 4096 (fun i -> (i * 37) + 11), mk 31 (fun i -> i + 1));
      (mk 1000 (fun i -> (i * 11) + 2), mk 1000 (fun i -> (i * 5) + 1)) ]
    (* random: every length 0..5 covers the 0..4-blocks-per-buffer boundary *)
    @ List.init 12 (fun k ->
          (rnd (16 * ((k * 7) mod 5)), rnd (17 * ((k * 3) mod 4) + (k mod 2))))
  in
  List.iteri
    (fun i (aad, ct) ->
      let s = strict aad ct in
      check (Printf.sprintf "agg4-vs-strict-%d" i) (agg4 aad ct) s;
      check (Printf.sprintf "agg4-vs-table-%d" i) (agg4 aad ct) (table aad ct))
    cases;
  Printf.printf "OK aggregated GHASH (%d cases, strict + table)\n%!"
    (List.length cases)

(* ---- 7b. the staging decision: whole-message arena vs per-kernel staging ---- *)

(* P16 chose `arena_threshold = 4096` from a measurement: below it the `$bytes`
   kernels read the GC arrays in place and the arena's staging cost dominated.
   P18 has no `$bytes` kernels left - the C kernel cannot read a GC array - so
   the only alternative to the whole-message arena path ([Force]) is the
   "legacy" path ([Never]) where `Nmsimd.ctr_xor` and `Nmsimd.ghash` each stage
   on their own: the 1920-byte round-key blob twice, the message in and out
   twice.  The numbers printed here are the measured justification for the
   threshold that replaced 4096 (docs/KERNEL.md §7). *)
let staging_measurement () =
  let key = mk 32 (fun i -> ((i * 37) + 11)) in
  let nonce = mk 12 (fun i -> ((i * 7) + 3)) in
  let aad = "nm/v3/p18/kernel" in
  let time_seal ~arena pt iters =
    let best = ref infinity in
    for _ = 1 to 3 do
      let t0 = Sys.time () in
      for _ = 1 to iters do
        ignore (Gcm.seal ~arena ~key ~nonce ~aad pt)
      done;
      let dt = Sys.time () -. t0 in
      if dt < !best then best := dt
    done;
    !best *. 1e9 /. float_of_int iters
  in
  List.iter
    (fun (n, iters) ->
      let pt = mk n (fun i -> ((i * 29) + 1)) in
      let never = time_seal ~arena:Gcm.Never pt iters in
      let force = time_seal ~arena:Gcm.Force pt iters in
      Printf.printf
        "P18 staging: seal %7d B  Never %10.1f ns  Force %10.1f ns  (%.2fx)\n%!"
        n never force (never /. force))
    [ (9, 20000); (1024, 4000); (4096, 2000); (65536, 200);
      ((1 lsl 20), 12) ]

(* ---- 7c. GHASH: strict vs four-block aggregated, measured ---- *)

(* The numbers P18's report quotes for GHASH.  Both variants are the same
   table-free multiply, so this also checks that the aggregation is a schedule
   change and not a shortcut: the rates should be of the same order. *)
let ghash_rate_measurement () =
  let h = "\x66\xe9\x4b\xd4\xef\x8a\x2c\x3b\x88\x4c\xfa\x59\xca\x34\x2b\x2e" in
  let out = Bytes.create 16 in
  List.iter
    (fun (n, reps) ->
      let ct = mk n (fun i -> ((i * 37) + 11)) in
      let rate f =
        let best = ref infinity in
        for _ = 1 to 3 do
          let t0 = Sys.time () in
          for _ = 1 to reps do f () done;
          let dt = Sys.time () -. t0 in
          if dt < !best then best := dt
        done;
        float_of_int (n * reps) *. 1e-6 /. !best
      in
      let strict =
        rate (fun () -> Nmsimd.ghash ~h ~aad:"" ~ct ~out)
      and agg4 =
        rate (fun () -> Nmsimd.ghash_agg4 ~h ~aad:"" ~ct ~out)
      in
      Printf.printf "P18 ghash: %8d B  strict %6.2f MiB/s  agg4 %6.2f MiB/s (%.2fx)\n%!"
        n strict agg4 (agg4 /. strict))
    [ (1 lsl 20, 4); (8 lsl 20, 2) ]

(* ---- 8. NMC3 end-to-end inside wasm ---- *)
module Det = struct
  include Nmproto.Crypto.Default

  let random n = mk n (fun i -> ((0x37 + (i * 0x2B)) + i))

  (* Route the NMC3 round trip's AEAD through the arena kernels too, so the
     integration flow exercises the P16 path (the native flow asserts clean
     stats; this is the wasm one). *)
  let aead_seal ~suite ~key ~nonce ~aad pt =
    match suite with
    | Nmcore.Aead.Aes256_gcm ->
        Nmcore.Aes_gcm.seal ~arena:Nmcore.Aes_gcm.Force ~key ~nonce ~aad pt
    | _ -> Nmproto.Crypto.Default.aead_seal ~suite ~key ~nonce ~aad pt

  let aead_open ~suite ~key ~nonce ~aad ct =
    match suite with
    | Nmcore.Aead.Aes256_gcm -> (
        match
          Nmcore.Aes_gcm.open_ ~arena:Nmcore.Aes_gcm.Force ~key ~nonce ~aad ct
        with
        | Ok pt -> Ok pt
        | Error `Auth -> Error `Auth)
    | _ -> Nmproto.Crypto.Default.aead_open ~suite ~key ~nonce ~aad ct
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

(* ---- P25: ChaCha20 Coq-generated v128 kernel vs scalar oracle + bench ---- *)
let chacha20_v128_check () =
  let module CC = Nmcore.Chacha20_poly1305 in
  let key242 = hex "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" in
  let nonce242 = hex "000000000000004a00000000" in
  let pt242 =
    "Ladies and Gentlemen of the class of '99: If I could offer you only one \
     tip for the future, sunscreen would be it."
  in
  let want242 =
    hex
      ("6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b"
      ^ "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8"
      ^ "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
      ^ "5af90bbf74a35be6b40b8eedf2785e42874d")
  in
  check "chacha20-rfc8439-2.4.2"
    (CC.chacha20_xor ~key:key242 ~counter:1l ~nonce:nonce242 pt242) want242;
  let key282 = hex "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f" in
  let nonce282 = hex "070000004041424344454647" in
  let aad282 = hex "50515253c0c1c2c3c4c5c6c7" in
  let sealed = CC.seal ~key:key282 ~nonce:nonce282 ~aad:aad282 pt242 in
  (match CC.open_ ~key:key282 ~nonce:nonce282 ~aad:aad282 sealed with
   | Ok got -> check "chacha20-rfc8439-2.8.2-open" got pt242
   | Error `Auth -> incr fails; print_string "FAIL chacha20-2.8.2-open\n");
  List.iter
    (fun n ->
      let pt = mk n (fun i -> (i * 29 + 7) land 0xff) in
      let got = CC.chacha20_xor ~key:key282 ~counter:7l ~nonce:nonce282 pt in
      let want = CC.chacha20_xor_scalar ~key:key282 ~counter:7l ~nonce:nonce282 pt in
      check (Printf.sprintf "chacha20-diff-%d" n) got want)
    [ 0; 1; 15; 63; 64; 65; 127; 128; 129; 4096 ];
  let len = 1 lsl 20 in
  let msg = String.make len 'C' in
  let t0 = Sys.time () in
  let _ = CC.chacha20_xor_scalar ~key:key282 ~counter:1l ~nonce:nonce282 msg in
  let t1 = Sys.time () in
  let _ = CC.chacha20_xor ~key:key282 ~counter:1l ~nonce:nonce282 msg in
  let t2 = Sys.time () in
  let scalar_s = max 1e-6 (t1 -. t0) in
  let simd_s = max 1e-6 (t2 -. t1) in
  Printf.printf
    "P25 chacha20 1 MiB: scalar %.2f MiB/s vs v128 %.2f MiB/s (%.2fx)\n%!"
    (1.0 /. scalar_s) (1.0 /. simd_s) (scalar_s /. simd_s)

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
  arena_buffer_basics ();
  arena_kernel_diff ();
  gcm_spec ();
  wycheproof ();
  gcm_tamper ();
  payload_sizes ();
  List.iter
    (fun (a, c) -> ghash_diff a c)
    [ ("", ""); ("", mk 1 Fun.id); (mk 13 Fun.id, mk 16 (fun i -> i + 1));
      (mk 64 (fun i -> i * 3), mk 200 (fun i -> (i * 37) + 11)) ];
  ghash_agg4_diff ();
  staging_measurement ();
  ghash_rate_measurement ();
  chacha20_v128_check ();
  nmc3_roundtrip ();
  arena_stats_clean "suite-end";
  (try
     Nmbuf.check_leaks ();
     let s = Nmbuf.stats () in
     Printf.printf "OK nmbuf clean: %d alloc(s), %d free(s), high-water %d\n%!"
       s.Nmbuf.allocs s.frees s.high_water
   with Failure msg ->
     incr fails;
     Printf.printf "FAIL %s\n" msg);
  if !fails = 0 then print_string "P18-CHECK-OK\n"
  else begin
    Printf.printf "P15-CHECK-FAILED (%d failures)\n" !fails;
    exit 1
  end