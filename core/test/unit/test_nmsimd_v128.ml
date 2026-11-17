(* The v128 kernel harness: everything the shared selftest
   (test/unit/test_nmsimd.ml) cannot reach, because it needs both the wasm
   runtime module and the *raw* wasm primitives.

   It is a bytecode program linked with wasi/nmsimd/nmsimd.wat
   (scripts/check-nmsimd-v128.sh) and run under wasmtime, so it only ever
   executes on the v128 backend:

     1. the AES S-box, all 256 values, through the int32 ABI export — this is
        the SubWord of the wasm key schedule and the circuit that
        lib/nmcore/aes_bs.ml inlines, driven from the same gate list;
     2. SP 800-38A F.5.5 (CTR-AES256), through the bulk CTR export;
     3. the GCM spec test case 15 AES-256 vector, through the full seal (bulk
        CTR + bulk strict GHASH), plus short-payload known answers (0/1/15/16/
        17/32 bytes) that pin the tail-block counter hand-off — an off-by-one
        there is invisible to a 16-byte vector and was caught by these;
     4. the bulk CTR against the direct OCaml bitslice for every length class
        (whole blocks, a partial tail, multi-group);
     5. the bulk strict GHASH against the independent table implementation.

   Note: a 32-bit word cannot cross an OCaml `int` in a wasm_of_ocaml build
   (it is a 31-bit i31), so the int32 values here stay in Int32 arithmetic. *)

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
  else Printf.printf "OK %s (%d bytes)\n%!" name (String.length got)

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
    let x = pack b in
    let want = pack (Nmcore.Aes.sbox b) in
    let got = subword4 x in
    if not (Int32.equal got want) then begin
      incr bad;
      Printf.printf "FAIL sbox %02x: got %lx want %lx\n" b got want
    end
  done;
  if !bad = 0 then print_string "OK sbox all 256 values\n"
  else (fails := !fails + !bad; Printf.printf "FAIL sbox %d values\n" !bad)

(* ---- 2. SP 800-38A F.5.5 CTR-AES256, through the bulk export ---- *)
let ctr_vector () =
  let key =
    hex "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"
  in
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
  let next =
    Nmsimd.ctr_xor ~key ~nonce ~src ~dst
      ~first:(Int32.of_string "0xfcfdfeff") ~nblocks:4
  in
  check "sp800-38a-ctr" (Bytes.to_string dst) want;
  if Int32.to_string next <> "-50462973" then begin
    incr fails;
    Printf.printf "FAIL next counter %ld\n" next
  end
  else print_string "OK next counter\n"

(* ---- 3. GCM spec test case 15 (AES-256), full seal ---- *)
let gcm_vector () =
  let key =
    hex "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308"
  in
  let nonce = hex "cafebabefacedbaddecaf888" in
  let aad = hex "feedfacedeadbeeffeedfacedeadbeefabaddad2" in
  let pt =
    hex
      ("d9313225f88406e5a55909c5aff5269a"
      ^ "86a7a9531534f7da2e4c303d8a318a72"
      ^ "1c3c0c95956809532fcf0e2449a6b525"
      ^ "b16aedf5aa0de657ba637b39")
  in
  let want =
    hex
      ("522dc1f099567d07f47f37a32a84427d"
      ^ "643a8cdcbfe5c0c97598a2bd2555d1aa"
      ^ "8cb08e48590dbb3da7b08b1056828838"
      ^ "c5f61e6393ba7a0abcc9f662"
      ^ "76fc6ece0f4e1768cddf8853bb2d551b")
  in
  check "gcm-spec-15" (Nmcore.Aes_gcm.seal ~key ~nonce ~aad pt) want

(* ---- 4. bulk CTR against the direct OCaml bitslice ---- *)
let ctr_diff n =
  let key = String.init 32 (fun i -> Char.chr (((i * 37) + 11) land 0xFF)) in
  let nonce = String.init 12 (fun i -> Char.chr (((i * 7) + 3) land 0xFF)) in
  let src = String.init n (fun i -> Char.chr (((i * 13) + 5) land 0xFF)) in
  let direct () =
    let out = Bytes.create n in
    let pad = Bytes.make 256 '\000' in
    for b = 0 to 15 do
      Bytes.blit_string nonce 0 pad (16 * b) 12
    done;
    let c = Nmcore.Aes_bs.init ~key in
    let ctr = ref 1l in
    let i = ref 0 in
    while !i < n do
      for b = 0 to 15 do
        ctr := Int32.add !ctr 1l;
        Bytes.set_int32_be pad ((16 * b) + 12) !ctr
      done;
      let ks = Bytes.create 256 in
      Nmcore.Aes_bs.encrypt_blocks c ~blocks:16
        ~src:(Bytes.unsafe_to_string pad) ~src_off:0 ~dst:ks ~dst_off:0;
      let take = min 256 (n - !i) in
      for k = 0 to take - 1 do
        Bytes.set out (!i + k)
          (Char.chr
             (Char.code src.[!i + k] lxor Char.code (Bytes.get ks k)))
      done;
      i := !i + take
    done;
    Bytes.to_string out
  in
  let bulk () =
    let full = n / 16 in
    let rem = n - (full * 16) in
    let out = Bytes.create n in
    let next =
      if full > 0 then
        Nmsimd.ctr_xor ~key ~nonce ~src ~dst:out ~first:2l ~nblocks:full
      else 2l
    in
    if rem > 0 then begin
      let tail = Bytes.create 16 in
      ignore
        (Nmsimd.ctr_xor ~key ~nonce ~src:(String.make 16 '\000') ~dst:tail
           ~first:next ~nblocks:1);
      for k = 0 to rem - 1 do
        let p = (full * 16) + k in
        Bytes.set out p
          (Char.chr (Char.code src.[p] lxor Char.code (Bytes.get tail k)))
      done
    end;
    Bytes.to_string out
  in
  check (Printf.sprintf "ctr-diff-%d" n) (bulk ()) (direct ())

(* ---- 5. bulk strict GHASH against the independent table path ---- *)
let ghash_diff aad ct =
  let h = "\x66\xe9\x4b\xd4\xef\x8a\x2c\x3b\x88\x4c\xfa\x59\xca\x34\x2b\x2e" in
  let bulk =
    let out = Bytes.create 16 in
    Nmsimd.ghash ~h ~aad ~ct ~out;
    Bytes.to_string out
  in
  check
    (Printf.sprintf "ghash-diff-%d-%d" (String.length aad) (String.length ct))
    bulk
    (Nmcore.Aes_gcm.ghash_bytes ~ghash:Nmcore.Aes_gcm.Table ~h ~aad ~ct ())

(* ---- 6. short payloads through the bulk CTR counter schedule ---- *)
(* [Aes_gcm.gctr] hands the tail block to the module with the *next* counter,
   so an off-by-one in that hand-off is invisible to a 16-byte vector.  These
   known answers were generated from the direct OCaml path in a native build
   and pin n < 16, the exact block, and n > 16, and the tag of every row. *)
let short_seal () =
  let key = String.init 32 (fun i -> Char.chr (((i * 37) + 11) land 0xFF)) in
  let nonce = String.init 12 (fun i -> Char.chr (((i * 7) + 3) land 0xFF)) in
  let aad = "nm/v3/p14/short" in
  let pt n = String.init n (fun i -> Char.chr (((i * 13) + 5) land 0xFF)) in
  List.iter
    (fun (n, want) ->
      let sealed = Nmcore.Aes_gcm.seal ~key ~nonce ~aad (pt n) in
      check (Printf.sprintf "short-seal-%d" n) sealed (hex want);
      match Nmcore.Aes_gcm.open_ ~key ~nonce ~aad sealed with
      | Ok got when got = pt n -> ()
      | Ok _ -> incr fails; Printf.printf "FAIL short-open-%d (wrong plaintext)\n" n
      | Error `Auth -> incr fails; Printf.printf "FAIL short-open-%d (auth)\n" n)
    [ (0, "253532dc244ddce2dde2c0ea44dd7fe4");
      (1, "e5d40979ceb358182bcb9b0db1938a6c6f");
      (15, "e5f5b7c2b11a13bced878083bad47edc1150de4519525e0a216386552a8195");
      (16,
       "e5f5b7c2b11a13bced878083bad47ee807b35009f9e4fb950c824a0836448560");
      (17,
       "e5f5b7c2b11a13bced878083bad47ee8358844173f109b8afa796bba17914dc2e2");
      (32,
       "e5f5b7c2b11a13bced878083bad47ee83592bbb309be18a0ab9590ea75579f263f4ed332d68af28c3c2e38586d802c1f")
    ]

let () =
  Printf.printf "nmsimd backend = %s (bulk = %b)\n%!" Nmsimd.backend_name
    Nmsimd.bulk_available;
  if Nmsimd.backend_name <> "v128" || not Nmsimd.bulk_available then begin
    print_string "FAIL not built with NMSIMD_BACKEND=v128\n";
    exit 1
  end;
  sbox_test ();
  ctr_vector ();
  gcm_vector ();
  short_seal ();
  List.iter ctr_diff [ 1; 16; 17; 32; 60; 256; 1000; 4113 ];
  let mk n f = String.init n (fun i -> Char.chr (f i land 0xFF)) in
  List.iter
    (fun (a, c) -> ghash_diff a c)
    [ ("", ""); ("", mk 1 Fun.id); (mk 13 Fun.id, mk 16 (fun i -> i + 1));
      (mk 64 (fun i -> i * 3), mk 200 (fun i -> (i * 37) + 11)) ];
  if !fails = 0 then print_string "P14-CHECK-OK\n"
  else print_string "P14-CHECK-FAILED\n";
  exit (if !fails = 0 then 0 else 1)