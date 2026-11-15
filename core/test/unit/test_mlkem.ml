(* FIPS 203 ML-KEM-768 tests: the vendored CCTV intermediate-value trace and
   pq-cryptography KAT vectors byte for byte, the modulus/strcmp/unlucky suites,
   every component algorithm, and 100 derandomised round trips.

   The vector files are parsed at test time (they are the vendored source of
   truth, see test/vectors/README.md); only the expected ML-KEM values are read
   from them. *)

open Nmcore

let q = Mlkem.Internal.q
let hex = Bytes_util.hex_decode

let failf fmt = Printf.ksprintf (fun msg -> Alcotest.fail msg) fmt

let read_file path =
  let ic = open_in_bin path in
  let n = in_channel_length ic in
  let s = really_input_string ic n in
  close_in ic;
  s

(* Lines are "key = value"; a leading '#' is a comment.  Value is either hex
   or a "{a, b, ...}" coefficient array, optionally followed by "= hex". *)
type entry = { hex : string option; coeffs : int array option }

let unhex h =
  match hex h with
  | Ok s -> s
  | Error `Hex -> failf "bad hex in vector file"

let parse_entries path =
  let tbl = Hashtbl.create 64 in
  let lines = String.split_on_char '\n' (read_file path) in
  List.iter
    (fun line ->
      let line = String.trim line in
      if String.length line > 0 && line.[0] <> '#' then begin
        match String.index_opt line '=' with
        | None -> ()
        | Some i ->
            let key = String.trim (String.sub line 0 i) in
            let rest = String.trim (String.sub line (i + 1) (String.length line - i - 1)) in
            let hex_of s = if String.length s mod 2 = 0 && String.for_all (fun c -> Bytes_util.hex_value c >= 0) s then Some s else None in
            let coeffs_of s =
              match String.index_opt s '{' with
              | None -> None
              | Some i -> (
                  match String.index_from_opt s i '}' with
                  | None -> failf "unterminated coefficient array"
                  | Some j ->
                      let body = String.sub s (i + 1) (j - i - 1) in
                      let parts = String.split_on_char ',' body in
                      let vals =
                        List.filter_map
                          (fun p ->
                            let p = String.trim p in
                            if p = "" then None
                            else
                              match int_of_string_opt p with
                              | Some v -> Some v
                              | None -> failf "bad coefficient %S" p)
                          parts
                      in
                      Some (Array.of_list vals))
            in
            let hex =
              match String.index_opt rest '=' with
              | Some j ->
                  let after = String.trim (String.sub rest (j + 1) (String.length rest - j - 1)) in
                  hex_of after
              | None -> hex_of rest
            in
            let coeffs = coeffs_of rest in
            if not (Hashtbl.mem tbl key) then Hashtbl.add tbl key { hex; coeffs }
      end)
    lines;
  tbl

let hget tbl key = match Hashtbl.find_opt tbl key with Some e -> e | None -> failf "missing vector key %S" key

let vhex tbl key =
  match (hget tbl key).hex with Some s -> s | None -> failf "%s is not hex" key

let vbytes tbl key = unhex (vhex tbl key)

let vcoeffs tbl key =
  match (hget tbl key).coeffs with
  | Some a -> a
  | None -> failf "%s is not a coefficient array" key

(* ------------------------------------------------------------------ *)
(* Vector paths                                                        *)
(* ------------------------------------------------------------------ *)

let intermediate = "../vectors/mlkem/cctv-ML-KEM-768-intermediate.txt"
let unlucky = "../vectors/mlkem/cctv-ML-KEM-768-unlucky.txt"
let strcmp_vec = "../vectors/mlkem/cctv-ML-KEM-768-strcmp.txt"
let modulus_subset = "../vectors/mlkem/cctv-ML-KEM-768-modulus-subset.txt"
let pqc_kat = "../vectors/mlkem/pqc-kat_MLKEM_768-count0-4.rsp"

(* ------------------------------------------------------------------ *)
(* Optional: the pq-crystals accumulated-vector hash                    *)
(* ------------------------------------------------------------------ *)

(* `ref/test/test_vectors.c` in pq-crystals/kyber (standard branch) draws
   d, z, m and an invalid ciphertext from one SHAKE128 stream seeded with the
   empty string, then hashes ek || dk || ct || K || K(rejection).  The C2SP
   CCTV ML-KEM README publishes the resulting digests.

   Finding recorded in docs/MKEM.md: the published digests were produced from
   the FIPS 203 *initial public draft*, whose K-PKE.KeyGen expanded G(d).  The
   final standard (Appendix C.2) added the module-rank byte, G(d || k).  With
   `MLKEM_ACCUM_IPD=1` this test reproduces the published
   f7db260e...548d3 for 10 000 vectors byte for byte, which localises the whole
   difference between our implementation and the pq-crystals reference to that
   one byte.  Without it, the same run produces this implementation's own
   final-standard digest (recorded below, not an official vector).

   Not part of the default gate: 10 000 vectors cost about 52 s. *)
let test_accumulated () =
  match Sys.getenv_opt "MLKEM_ACCUM_N" with
  | None -> ()
  | Some s -> (
      let count = match int_of_string_opt s with Some n -> n | None -> 0 in
      if count <= 0 then ()
      else
        let ipd = Sys.getenv_opt "MLKEM_ACCUM_IPD" = Some "1" in
        let expected =
          if ipd then
            match count with
            | 10000 ->
                Some
                  "f7db260e1137a742e05fe0db9525012812b004d29040a5b606aad3d134b548d3"
            | 1000000 ->
                Some
                  "70090cc5842aad0ec43d5042c783fae9bc320c047b5dafcb6e134821db02384d"
            | _ -> None
          else
            match count with
            | 10000 ->
                (* Generated by this implementation in final-standard mode;
                   pinned so a regression in the pipeline is caught. *)
                Some
                  "f959d18d3d1180121433bf0e05f11e7908cf9d03edc150b2b07cb90bef5bc1c1"
            | _ -> None
        in
        let rng = Sha3.init ~rate:Sha3.rate_shake128 ~domain:Sha3.domain_shake () in
        let reject = Sha3.init ~rate:Sha3.rate_shake128 ~domain:Sha3.domain_shake () in
        let draw n = Sha3.squeeze rng n in
        let keygen d z =
          if not ipd then Mlkem.keygen_derand ~d ~z
          else begin
            (* FIPS 203 ipd keygen, kept only to reproduce the published
               pq-crystals digest (see the comment above). *)
            let rho, sigma = Mlkem.Internal.g d in
            let a = Mlkem.Internal.matrix_from_rho rho in
            let s_hat =
              Array.init 3 (fun i ->
                  Mlkem.Internal.ntt (Mlkem.Internal.cbd 2 (Domain.prf sigma i)))
            in
            let e_hat =
              Array.init 3 (fun i ->
                  Mlkem.Internal.ntt
                    (Mlkem.Internal.cbd 2 (Domain.prf sigma (3 + i))))
            in
            let prod = Mlkem.Internal.matrix_mul_vec a s_hat in
            let t_hat =
              Array.init 3 (fun i -> Mlkem.Internal.poly_add prod.(i) e_hat.(i))
            in
            let ek = Mlkem.Internal.encode12_vec t_hat ^ rho in
            let dk =
              Mlkem.Internal.encode12_vec s_hat ^ ek ^ Mlkem.Internal.h ek ^ z
            in
            Ok (ek, dk)
          end
        in
        for _ = 1 to count do
          let d = draw 32 and z = draw 32 and m = draw 32 and bad_ct = draw 1088 in
          let ek, dk =
            match keygen d z with Ok x -> x | Error _ -> assert false
          in
          let kk, c =
            match Mlkem.encaps_derand ~ek ~m with
            | Ok x -> x
            | Error _ -> assert false
          in
          (match Mlkem.decaps ~dk ~c with
          | Ok k' -> if k' <> kk then failf "accumulated: decaps != encaps"
          | Error _ -> failf "accumulated: decaps errored");
          let k_rej =
            match Mlkem.decaps ~dk ~c:bad_ct with
            | Ok x -> x
            | Error _ -> failf "accumulated: rejection errored"
          in
          Sha3.update reject ek;
          Sha3.update reject dk;
          Sha3.update reject c;
          Sha3.update reject kk;
          Sha3.update reject k_rej
        done;
        let digest = Bytes_util.hex_encode (Sha3.squeeze reject 32) in
        match expected with
        | Some e ->
            Alcotest.(check string)
              (Printf.sprintf "%d accumulated pq-crystals vectors (%s)"
                 count
                 (if ipd then "ipd" else "final"))
              e digest
        | None ->
            Printf.eprintf "accumulated digest (%d, %s): %s\n" count
              (if ipd then "ipd" else "final") digest)

let bitrev7 i =
  let v = ref 0 in
  for b = 0 to 6 do
    if i land (1 lsl b) <> 0 then v := !v lor (1 lsl (6 - b))
  done;
  !v

let pow_mod b e =
  let r = ref 1 in
  for _ = 1 to e do
    r := !r * b mod q
  done;
  !r

let test_zeta_tables () =
  Alcotest.(check int) "zetas has 128 entries" 128 (Array.length Mlkem.Internal.zetas);
  Alcotest.(check int) "gammas has 128 entries" 128 (Array.length Mlkem.Internal.gammas);
  for i = 0 to 127 do
    Alcotest.(check int) (Printf.sprintf "zeta %d" i) (pow_mod 17 (bitrev7 i))
      Mlkem.Internal.zetas.(i);
    Alcotest.(check int) (Printf.sprintf "gamma %d" i)
      (pow_mod 17 ((2 * bitrev7 i) + 1))
      Mlkem.Internal.gammas.(i)
  done;
  (* Anchors quoted from FIPS 203 Appendix A. *)
  Alcotest.(check int) "zeta[0] = 1" 1 Mlkem.Internal.zetas.(0);
  Alcotest.(check int) "zeta[1] = 1729" 1729 Mlkem.Internal.zetas.(1);
  Alcotest.(check int) "zeta[127] = 2154" 2154 Mlkem.Internal.zetas.(127);
  Alcotest.(check int) "gamma[1] = -17" (q - 17) Mlkem.Internal.gammas.(1)

let random_poly seed =
  let d = Sha3.shake256 ~out_len:(2 * 256) (Printf.sprintf "poly-%d" seed) in
  Array.init 256 (fun i ->
      let b0 = Char.code d.[2 * i] and b1 = Char.code d.[(2 * i) + 1] in
      (((b0 lsl 8) lor b1) mod q))

let test_ntt_roundtrip () =
  for seed = 0 to 7 do
    let f = random_poly seed in
    let g = Mlkem.Internal.intt (Mlkem.Internal.ntt f) in
    Alcotest.(check (array int)) (Printf.sprintf "intt(ntt f) seed %d" seed) f g
  done;
  (* NTT is linear and maps the zero polynomial to zero. *)
  let z = Mlkem.Internal.poly_zero () in
  Alcotest.(check (array int)) "ntt 0 = 0" z (Mlkem.Internal.ntt z)

let schoolbook a b =
  let c = Array.make 256 0 in
  for i = 0 to 255 do
    for j = 0 to 255 do
      let t = a.(i) * b.(j) mod q in
      let k = i + j in
      if k < 256 then c.(k) <- Mlkem.Internal.add_mod c.(k) t
      else c.(k - 256) <- Mlkem.Internal.sub_mod c.(k - 256) t
    done
  done;
  c

let test_ntt_multiply () =
  for seed = 0 to 3 do
    let a = random_poly seed and b = random_poly (seed + 100) in
    let via_ntt = Mlkem.Internal.intt (Mlkem.Internal.mul_ntts (Mlkem.Internal.ntt a) (Mlkem.Internal.ntt b)) in
    let direct = schoolbook a b in
    Alcotest.(check (array int)) (Printf.sprintf "negacyclic product seed %d" seed)
      direct via_ntt
  done;
  (* BaseCaseMultiply against the definition. *)
  let a0 = 1234 and a1 = 2345 and b0 = 3456 and b1 = 456 in
  let c0, c1 = Mlkem.Internal.basemul a0 a1 b0 b1 17 in
  Alcotest.(check int) "basemul c0"
    (Mlkem.Internal.add_mod (Mlkem.Internal.mul_mod a0 b0)
       (Mlkem.Internal.mul_mod (Mlkem.Internal.mul_mod a1 b1) 17))
    c0;
  Alcotest.(check int) "basemul c1"
    (Mlkem.Internal.add_mod (Mlkem.Internal.mul_mod a0 b1) (Mlkem.Internal.mul_mod a1 b0))
    c1

let test_cbd () =
  for seed = 0 to 4 do
    let seed_bytes = Sha3.shake256 ~out_len:(64 * Mlkem.Internal.eta1) (Printf.sprintf "cbd-%d" seed) in
    let f = Mlkem.Internal.cbd Mlkem.Internal.eta1 seed_bytes in
    Alcotest.(check int) "cbd length" 256 (Array.length f);
    Array.iter
      (fun v ->
        let ok = (v >= 0 && v <= 2) || (v >= q - 2 && v <= q - 1) in
        if not ok then failf "cbd coefficient %d outside {-2..2} mod q" v)
      f;
    Alcotest.(check (array int)) "cbd deterministic" f (Mlkem.Internal.cbd Mlkem.Internal.eta1 seed_bytes)
  done;
  (* Empty-ish input: all-zero seed gives all-zero polynomial. *)
  let zeros = Mlkem.Internal.cbd Mlkem.Internal.eta1 (String.make 128 '\000') in
  Alcotest.(check (array int)) "cbd zero seed" (Mlkem.Internal.poly_zero ()) zeros

let test_compress () =
  for d = 1 to 11 do
    let top = 1 lsl d in
    for x = 0 to q - 1 do
      let c = Mlkem.Internal.compress d x in
      if c < 0 || c >= top then failf "compress %d %d = %d out of range" d x c;
      let y = Mlkem.Internal.decompress d c in
      if y < 0 || y >= q then failf "decompress %d %d = %d out of range" d c y;
      (* |x - decompress(compress x)| <= q / 2^(d+1) + 1 *)
      let err = let d = abs (x - y) in min d (q - d) in
      if err > q / (2 * top) + 1 then
        failf "compress/decompress error %d at d=%d x=%d (y=%d)" err d x y
    done;
    for y = 0 to top - 1 do
      let x = Mlkem.Internal.decompress d y in
      Alcotest.(check int) (Printf.sprintf "compress(decompress) d=%d y=%d" d y) y
        (Mlkem.Internal.compress d x)
    done
  done

let test_byte_encoding () =
  let mask d = (1 lsl d) - 1 in
  List.iter
    (fun d ->
      for seed = 0 to 2 do
        let f = Array.init 256 (fun i -> (i * (seed + 3)) land mask d) in
        let bytes = Mlkem.Internal.byte_encode d f in
        Alcotest.(check int) (Printf.sprintf "ByteEncode_%d length" d) (32 * d) (String.length bytes);
        let g = Mlkem.Internal.byte_decode d bytes in
        Alcotest.(check (array int)) (Printf.sprintf "ByteDecode_%d roundtrip" d) f g
      done)
    [ 1; 4; 10; 12 ];
  (* Little-endian bit packing: d = 12, first coefficient 0xABC, second 0x123
     packs as b0 b1 b2 = AB C1 23 -> AB, C1, 23. *)
  let f = Array.make 256 0 in
  f.(0) <- 0xABC;
  f.(1) <- 0x123;
  let b = Mlkem.Internal.byte_encode 12 f in
  Alcotest.(check string) "12-bit LE packing" "\xbc\x3a\x12" (String.sub b 0 3);
  (* FIPS 203 Algorithm 6: ByteDecode12 reduces mod q. *)
  let raw = Bytes.of_string (String.make 384 '\000') in
  Bytes.set raw 0 '\x01';
  Bytes.set raw 1 '\x0d'; (* 0x0d01 = 3329 = q *)
  let dec = Mlkem.Internal.byte_decode 12 (Bytes.unsafe_to_string raw) in
  Alcotest.(check int) "ByteDecode12(3329) = 0" 0 dec.(0);
  let raw_codec = Mlkem.Internal.byte_decode_raw 12 (Bytes.unsafe_to_string raw) in
  Alcotest.(check int) "raw 12-bit value" 3329 raw_codec.(0)

let test_sample_ntt () =
  let t = parse_entries intermediate in
  let rho = vbytes t "ρ" in
  let a00_hex = vbytes t "A[0, 0]" in
  let a00 = vcoeffs t "A[0, 0]" in
  let got = Mlkem.Internal.sample_ntt (rho ^ "\x00\x00") in
  Alcotest.(check (array int)) "SampleNTT(rho||0||0) = A[0,0]" a00 got;
  Alcotest.(check string) "A[0,0] encoding" a00_hex
    (Mlkem.Internal.byte_encode 12 got);
  (* Determinism and index sensitivity. *)
  Alcotest.(check (array int)) "SampleNTT deterministic"
    (Mlkem.Internal.sample_ntt (rho ^ "\x00\x00"))
    (Mlkem.Internal.sample_ntt (rho ^ "\x00\x00"));
  let a01 = Mlkem.Internal.sample_ntt (rho ^ "\x01\x00") in
  Alcotest.(check bool) "SampleNTT(rho||1||0) differs" true (a01 <> got);
  (* The matrix expansion uses rho || j || i for A[i,j]. *)
  let m = Mlkem.Internal.matrix_from_rho rho in
  Alcotest.(check (array int)) "A.(0).(0)" a00 m.(0).(0);
  Alcotest.(check (array int)) "A.(0).(1) = SampleNTT(rho||1||0)" a01 m.(0).(1)

(* ------------------------------------------------------------------ *)
(* K-PKE and ML-KEM against the CCTV intermediate trace                *)
(* ------------------------------------------------------------------ *)

let test_intermediate_trace () =
  let t = parse_entries intermediate in
  let d = vbytes t "d" in
  let ek = vbytes t "ek" in
  let dk = vbytes t "dk" in
  let m = vbytes t "m" in
  let k_expected = vbytes t "K" in
  let c = vbytes t "c" in
  let rho = vbytes t "ρ" in
  let sigma = vbytes t "σ" in
  (* Provenance: the CCTV intermediate trace was generated from the FIPS 203
     initial public draft, whose K-PKE.KeyGen expanded G(d), not the final
     G(d || k) (Appendix C.2 added the module-rank byte).  It therefore pins
     every component given (rho, sigma) and the ML-KEM Encaps/Decaps path, but
     not the final seed expansion; the pq-cryptography vectors below pin that. *)
  let rho0, sigma0 = Mlkem.Internal.g d in
  Alcotest.(check string) "CCTV rho = G(d)[0..32] (ipd convention)" rho rho0;
  Alcotest.(check string) "CCTV sigma = G(d)[32..64] (ipd convention)" sigma sigma0;
  (* K-PKE.KeyGen from the trace's (rho, sigma). *)
  let a = Mlkem.Internal.matrix_from_rho rho in
  let s_hat =
    Array.init 3 (fun i ->
        Mlkem.Internal.ntt (Mlkem.Internal.cbd 2 (Domain.prf sigma i)))
  in
  let e = Array.init 3 (fun i -> Mlkem.Internal.cbd 2 (Domain.prf sigma (3 + i))) in
  let e_hat = Array.map Mlkem.Internal.ntt e in
  let prod = Mlkem.Internal.matrix_mul_vec a s_hat in
  let t_hat =
    Array.init 3 (fun i -> Mlkem.Internal.poly_add prod.(i) e_hat.(i))
  in
  Alcotest.(check (array int)) "s[0] coefficients" (vcoeffs t "s[0]")
    (Mlkem.Internal.cbd 2 (Domain.prf sigma 0));
  Alcotest.(check (array int)) "NTT(s[0]) coefficients" (vcoeffs t "NTT(s[0])")
    s_hat.(0);
  Alcotest.(check string) "dkPKE = ByteEncode12(NTT(s))"
    (vbytes t "dkPKE") (Mlkem.Internal.encode12_vec s_hat);
  Alcotest.(check string) "ek = ByteEncode12(t_hat) || rho" ek
    (Mlkem.Internal.encode12_vec t_hat ^ rho);
  Alcotest.(check string) "H(ek)" (vbytes t "H(ek)") (Mlkem.Internal.h ek);
  (* Encaps/Decaps are untouched by the final document's keygen-only change,
     so the supplied ek/dk must reproduce K and c. *)
  (match Mlkem.encaps_derand ~ek ~m with
  | Error e -> failf "encaps_derand: %s" (Mlkem.error_to_string e)
  | Ok (kk, c2) ->
      Alcotest.(check string) "K = G(m||H(ek))[0..32]" k_expected kk;
      Alcotest.(check string) "ciphertext" c c2;
      match Mlkem.decaps ~dk ~c with
      | Error e -> failf "decaps: %s" (Mlkem.error_to_string e)
      | Ok k' -> Alcotest.(check string) "decaps K" k_expected k');
  (* u, v and the packed ciphertext components. *)
  let r = vbytes t "r" in
  let y = Array.init 3 (fun i -> Mlkem.Internal.cbd 2 (Domain.prf r i)) in
  let e1 = Array.init 3 (fun i -> Mlkem.Internal.cbd 2 (Domain.prf r (3 + i))) in
  let u_hat =
    Mlkem.Internal.matrix_transpose_mul_vec a (Array.map Mlkem.Internal.ntt y)
  in
  let u =
    Array.init 3 (fun i ->
        Mlkem.Internal.poly_add (Mlkem.Internal.intt u_hat.(i)) e1.(i))
  in
  Alcotest.(check string) "u encoding" (vbytes t "u")
    (Mlkem.Internal.encode12_vec u);
  Alcotest.(check (array int)) "u[0] coefficients" (vcoeffs t "u[0]") u.(0);
  let v =
    let e2 = Mlkem.Internal.cbd 2 (Domain.prf r 6) in
    let mu =
      Array.map (Mlkem.Internal.decompress 1) (Mlkem.Internal.byte_decode 1 m)
    in
    let tv =
      Mlkem.Internal.intt
        (Mlkem.Internal.dot t_hat (Array.map Mlkem.Internal.ntt y))
    in
    Mlkem.Internal.poly_add (Mlkem.Internal.poly_add tv e2) mu
  in
  Alcotest.(check (array int)) "v coefficients" (vcoeffs t "v") v;
  Alcotest.(check (array int)) "compress(v) coefficients"
    (vcoeffs t "compress(v)")
    (Array.map (Mlkem.Internal.compress 4) v);
  let c1, c2 =
    Mlkem.Internal.kpke_encrypt_parts ~rho ~t_hat ~m ~r_seed:r ~e2:None
  in
  Alcotest.(check string) "c1" (vbytes t "c1") c1;
  Alcotest.(check string) "c2" (vbytes t "c2") c2;
  Alcotest.(check string) "K-PKE roundtrip via dkPKE" m
    (Mlkem.Internal.kpke_decrypt (Mlkem.Internal.encode12_vec s_hat) c)

(* ------------------------------------------------------------------ *)
(* pq-cryptography KAT vectors (5 of the 100 official-style vectors)   *)
(* ------------------------------------------------------------------ *)

let parse_rsp path =
  let lines = String.split_on_char '\n' (read_file path) in
  let blocks = ref [] in
  let cur = ref [] in
  List.iter
    (fun line ->
      let line = String.trim line in
      if String.length line > 0 && line.[0] <> '#' then begin
        if String.length line >= 6 && String.sub line 0 6 = "count " then begin
          if !cur <> [] then blocks := List.rev !cur :: !blocks;
          cur := []
        end;
        match String.index_opt line '=' with
        | Some i ->
            let k = String.trim (String.sub line 0 i) in
            let v = String.trim (String.sub line (i + 1) (String.length line - i - 1)) in
            cur := (k, v) :: !cur
        | None -> ()
      end)
    lines;
  if !cur <> [] then blocks := List.rev !cur :: !blocks;
  List.rev_map (fun b -> (b : (string * string) list)) !blocks

let test_pqc_kat () =
  let blocks = parse_rsp pqc_kat in
  Alcotest.(check int) "five pq-cryptography vectors" 5 (List.length blocks);
  List.iteri
    (fun i b ->
      let get k = List.assoc k b in
      let d = unhex (get "d") in
      let z = unhex (get "z") in
      let msg = unhex (get "msg") in
      let pk = unhex (get "pk") in
      let sk = unhex (get "sk") in
      let ct = unhex (get "ct") in
      let ss = unhex (get "ss") in
      match Mlkem.keygen_derand ~d ~z with
      | Error e -> failf "vector %d keygen: %s" i (Mlkem.error_to_string e)
      | Ok (ek, dk) ->
          Alcotest.(check string) (Printf.sprintf "vector %d pk" i) pk ek;
          Alcotest.(check string) (Printf.sprintf "vector %d sk" i) sk dk;
          (match Mlkem.encaps_derand ~ek ~m:msg with
          | Error e -> failf "vector %d encaps: %s" i (Mlkem.error_to_string e)
          | Ok (kk, c) ->
              Alcotest.(check string) (Printf.sprintf "vector %d ct" i) ct c;
              Alcotest.(check string) (Printf.sprintf "vector %d ss" i) ss kk;
              (match Mlkem.decaps ~dk ~c with
              | Error e -> failf "vector %d decaps: %s" i (Mlkem.error_to_string e)
              | Ok k' -> Alcotest.(check string) (Printf.sprintf "vector %d ss (decaps)" i) ss k')))
    blocks

(* ------------------------------------------------------------------ *)
(* CCTV unlucky (long SampleNTT) and strcmp vectors                    *)
(* ------------------------------------------------------------------ *)

let test_unlucky () =
  let t = parse_entries unlucky in
  let ek = vbytes t "ek" and dk = vbytes t "dk" in
  let m = vbytes t "m" and kk = vbytes t "K" and c = vbytes t "c" in
  (* The unlucky d makes SampleNTT read more than 575 XOF bytes; encapsulating
     with the supplied ek exercises the same A expansion.  (As with the
     intermediate trace, the key generation itself is ipd-era and is covered by
     the pq-cryptography vectors instead.) *)
  match Mlkem.encaps_derand ~ek ~m with
  | Error e -> failf "unlucky encaps: %s" (Mlkem.error_to_string e)
  | Ok (k2, c2) ->
      Alcotest.(check string) "unlucky K" kk k2;
      Alcotest.(check string) "unlucky c" c c2;
      match Mlkem.decaps ~dk ~c with
      | Error e -> failf "unlucky decaps: %s" (Mlkem.error_to_string e)
      | Ok k' -> Alcotest.(check string) "unlucky decaps" kk k'

let test_strcmp () =
  let t = parse_entries strcmp_vec in
  let dk = vbytes t "dk" and c = vbytes t "c" and kk = vbytes t "K" in
  match Mlkem.decaps ~dk ~c with
  | Error e -> failf "strcmp decaps: %s" (Mlkem.error_to_string e)
  | Ok k' ->
      Alcotest.(check string) "strcmp vector K (implicit rejection)" kk k';
      (* The implicit-rejection value must be J(z || c), not a strcmp prefix
         match: recompute it from dk's z. *)
      let z = String.sub dk (768 * 3 + 64) 32 in
      Alcotest.(check string) "strcmp rejection is J(z||c)" kk (Mlkem.Internal.j (z ^ c))

(* ------------------------------------------------------------------ *)
(* Modulus check: vendored subset plus the full derived matrix         *)
(* ------------------------------------------------------------------ *)

let valid_ek () =
  (* A well-formed encapsulation key from the intermediate trace. *)
  vbytes (parse_entries intermediate) "ek"

let decode12_768 (s : string) : int array =
  Array.concat
    (List.init 3 (fun i -> Mlkem.Internal.byte_decode_raw 12 (String.sub s (384 * i) 384)))

let encode12_768 (a : int array) : string =
  let b = Bytes.create 1152 in
  for i = 0 to 2 do
    let chunk = Array.sub a (256 * i) 256 in
    Bytes.blit_string (Mlkem.Internal.byte_encode 12 chunk) 0 b (384 * i) 384
  done;
  Bytes.unsafe_to_string b

let set_raw_coeff (ek : string) (idx : int) (value : int) : string =
  assert (idx >= 0 && idx < 768);
  let body = String.sub ek 0 1152 in
  let rho = String.sub ek 1152 32 in
  let coeffs = decode12_768 body in
  coeffs.(idx) <- value;
  encode12_768 coeffs ^ rho

let test_modulus () =
  let ek = valid_ek () in
  (* The derived full matrix: every coefficient position with three invalid
     values (q itself, q+1 and 2^12-1). *)
  let positions = [ 0; 1; 127; 255; 256; 383; 511; 640; 767 ] in
  List.iter
    (fun idx ->
      List.iter
        (fun v ->
          let bad = set_raw_coeff ek idx v in
          Alcotest.(check int) (Printf.sprintf "ek length %d/%d" idx v) 1184
            (String.length bad);
          match Mlkem.encaps ~random:(fun _ -> assert false) ~ek:bad with
          | Error Mlkem.Encapsulation_key_modulus -> ()
          | Error e -> failf "position %d value %d: wrong error %s" idx v (Mlkem.error_to_string e)
          | Ok _ -> failf "position %d value %d accepted" idx v)
        [ q; q + 1; 4095 ])
    positions;
  (* Every position with q: the full derived 768-case matrix. *)
  for idx = 0 to 767 do
    let bad = set_raw_coeff ek idx q in
    match Mlkem.encaps ~random:(fun _ -> assert false) ~ek:bad with
    | Error Mlkem.Encapsulation_key_modulus -> ()
    | Error e -> failf "derived position %d: wrong error %s" idx (Mlkem.error_to_string e)
    | Ok _ -> failf "derived position %d accepted" idx
  done;
  (* The vendored CCTV subset: each line has exactly one coefficient >= q. *)
  let lines =
    String.split_on_char '\n' (read_file modulus_subset)
    |> List.filter (fun l -> String.length l > 0 && l.[0] <> '#')
  in
  Alcotest.(check int) "vendored modulus subset size" 15 (List.length lines);
  List.iteri
    (fun i line ->
      let bad = unhex (String.trim line) in
      Alcotest.(check int) (Printf.sprintf "vendored key %d length" i) 1184 (String.length bad);
      match Mlkem.encaps ~random:(fun _ -> assert false) ~ek:bad with
      | Error Mlkem.Encapsulation_key_modulus -> ()
      | Error e -> failf "vendored %d: wrong error %s" i (Mlkem.error_to_string e)
      | Ok _ -> failf "vendored %d accepted" i)
    lines;
  (* A valid key still passes. *)
  match Mlkem.encaps ~random:(fun n -> String.make n '\001') ~ek with
  | Ok _ -> ()
  | Error e -> failf "valid ek rejected: %s" (Mlkem.error_to_string e)

(* ------------------------------------------------------------------ *)
(* Round trips, implicit rejection, input checking                     *)
(* ------------------------------------------------------------------ *)

let seed_of tag i =
  Sha3.shake256 ~out_len:32 (Printf.sprintf "mlkem/%s/%d" tag i)

let test_roundtrips () =
  for i = 0 to 99 do
    let d = seed_of "d" i and z = seed_of "z" i in
    match Mlkem.keygen_derand ~d ~z with
    | Error e -> failf "roundtrip %d keygen: %s" i (Mlkem.error_to_string e)
    | Ok (ek, dk) ->
        Alcotest.(check int) (Printf.sprintf "ek %d length" i) 1184 (String.length ek);
        Alcotest.(check int) (Printf.sprintf "dk %d length" i) 2400 (String.length dk);
        let m = seed_of "m" i in
        (match Mlkem.encaps_derand ~ek ~m with
        | Error e -> failf "roundtrip %d encaps: %s" i (Mlkem.error_to_string e)
        | Ok (kk, c) ->
            Alcotest.(check int) (Printf.sprintf "ct %d length" i) 1088 (String.length c);
            (match Mlkem.decaps ~dk ~c with
            | Error e -> failf "roundtrip %d decaps: %s" i (Mlkem.error_to_string e)
            | Ok k' -> Alcotest.(check string) (Printf.sprintf "roundtrip %d K" i) kk k');
            (* Tampered ciphertext: implicit rejection, no error, wrong K. *)
            let bad = Bytes.of_string c in
            Bytes.set bad 100
              (Char.chr (Char.code (Bytes.get bad 100) lxor 0x01));
            let bad = Bytes.unsafe_to_string bad in
            match Mlkem.decaps ~dk ~c:bad with
            | Error e ->
                failf "tampered %d returned an error: %s" i (Mlkem.error_to_string e)
            | Ok k' ->
                Alcotest.(check bool) (Printf.sprintf "tampered %d K differs" i) true
                  (k' <> kk);
                let zeta = String.sub dk (768 * 3 + 64) 32 in
                Alcotest.(check string)
                  (Printf.sprintf "tampered %d is J(z||c)" i)
                  (Mlkem.Internal.j (zeta ^ bad)) k')
  done;
  (* Wrong decapsulation key. *)
  let d1 = seed_of "d" 1000 and z1 = seed_of "z" 1000 in
  let d2 = seed_of "d" 1001 and z2 = seed_of "z" 1001 in
  match (Mlkem.keygen_derand ~d:d1 ~z:z1, Mlkem.keygen_derand ~d:d2 ~z:z2) with
  | Ok (ek1, dk1), Ok (_, dk2) ->
      let kk, c = match Mlkem.encaps_derand ~ek:ek1 ~m:(seed_of "m" 1000) with Ok x -> x | Error _ -> assert false in
      (match Mlkem.decaps ~dk:dk2 ~c with
      | Error e -> failf "wrong-dk decaps errored: %s" (Mlkem.error_to_string e)
      | Ok k' -> Alcotest.(check bool) "wrong dk gives a rejection value" true (k' <> kk));
      (* Corrupted hash field -> explicit error. *)
      let bad_dk = Bytes.of_string dk1 in
      Bytes.set bad_dk (768 * 3 + 32) (Char.chr (Char.code (Bytes.get bad_dk (768 * 3 + 32)) lxor 1));
      (match Mlkem.decaps ~dk:(Bytes.unsafe_to_string bad_dk) ~c with
      | Error Mlkem.Decapsulation_key_hash -> ()
      | Ok _ -> failf "corrupted dk hash accepted"
      | Error e -> failf "corrupted dk hash: %s" (Mlkem.error_to_string e))
  | _ -> failf "wrong-dk setup failed";
  (* Length checks. *)
  (match Mlkem.encaps ~random:(fun _ -> String.make 32 '\000') ~ek:(String.make 1183 '\000') with
  | Error Mlkem.Encapsulation_key_length -> ()
  | Ok _ -> failf "short ek accepted"
  | Error e -> failf "short ek: %s" (Mlkem.error_to_string e));
  (match Mlkem.decaps ~dk:(String.make 2399 '\000') ~c:(String.make 1088 '\000') with
  | Error Mlkem.Decapsulation_key_length -> ()
  | Ok _ -> failf "short dk accepted"
  | Error e -> failf "short dk: %s" (Mlkem.error_to_string e));
  (match
     Mlkem.decaps
       ~dk:(match Mlkem.keygen_derand ~d:d1 ~z:z1 with Ok (_, dk) -> dk | Error _ -> assert false)
       ~c:(String.make 1087 '\000')
   with
  | Error Mlkem.Ciphertext_length -> ()
  | Ok _ -> failf "short ct accepted"
  | Error e -> failf "short ct: %s" (Mlkem.error_to_string e));
  (* The randomness callback is checked. *)
  (match Mlkem.keygen ~random:(fun _ -> String.make 31 '\000') with
  | Error Mlkem.Randomness_length -> ()
  | Ok _ -> failf "short randomness accepted"
  | Error e -> failf "short randomness: %s" (Mlkem.error_to_string e))

let () =
  let open Alcotest in
  run "mlkem"
    [
      ( "component",
        [
          test_case "zeta tables" `Quick test_zeta_tables;
          test_case "NTT roundtrip" `Quick test_ntt_roundtrip;
          test_case "NTT multiplication" `Quick test_ntt_multiply;
          test_case "CBD" `Quick test_cbd;
          test_case "compress/decompress" `Quick test_compress;
          test_case "ByteEncode/ByteDecode" `Quick test_byte_encoding;
          test_case "SampleNTT" `Quick test_sample_ntt;
        ] );
      ( "fips203-kat",
        [
          test_case "CCTV intermediate trace" `Quick test_intermediate_trace;
          test_case "pq-cryptography vectors" `Quick test_pqc_kat;
          test_case "CCTV unlucky SampleNTT" `Quick test_unlucky;
          test_case "CCTV strcmp ciphertext" `Quick test_strcmp;
          test_case "modulus check" `Quick test_modulus;
          test_case "pq-crystals accumulated hash (env)" `Quick test_accumulated;
        ] );
      ("roundtrip", [ test_case "100 derandomised round trips" `Quick test_roundtrips ]);
    ]





