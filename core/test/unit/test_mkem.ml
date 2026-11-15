(* §3.7 mMLKEM768-X25519 tests: key derivation, N = 1, 2, 3, 5, 64 round
   trips, the group preconditions, the §3.7.6 tamper/reorder/shadow matrix, the
   N = 1 K-PKE cross-check and the frozen self-KAT.

   There are no official mKEM vectors (the construction is from KKPP20 and the
   §3.7 instantiation is NerdMail-specific), so the self-KAT pins every value a
   second implementation must match; see docs/MKEM.md. *)

open Nmcore

let q = Mlkem.Internal.q
let hex = Bytes_util.hex_decode

let failf fmt = Printf.ksprintf (fun msg -> Alcotest.fail msg) fmt

let unhex h =
  match hex h with Ok s -> s | Error `Hex -> failf "bad hex"

let read_file path =
  let ic = open_in_bin path in
  let n = in_channel_length ic in
  let s = really_input_string ic n in
  close_in ic;
  s

(* ------------------------------------------------------------------ *)
(* Fixed, published test inputs (the self-KAT inputs)                  *)
(* ------------------------------------------------------------------ *)

let bytes_of_int_range lo n = String.init n (fun i -> Char.chr ((lo + i) land 0xFF))

let root_seed = bytes_of_int_range 0 32
let gen = 1
let rho, rho_id = Mkem.derive_rho ~root_seed ~gen

let ctx_obj =
  Nmcbor.Array
    [
      Nmcbor.Text "nm/v3/mkem";
      Nmcbor.Bytes (bytes_of_int_range 0xA0 16);
      Nmcbor.Int 0;
      Nmcbor.Int 12345;
    ]

let ctx_hex = Bytes_util.hex_encode (Nmcbor.encode ctx_obj)

let seed_of i = Sha3.sha3_256 (Printf.sprintf "nerdmail/p7/mkem/seed/%d" i)
let m_fixed = bytes_of_int_range 0xE0 32
let esk_fixed = bytes_of_int_range 0x60 32

let make_key i =
  match Mkem.kem_from_seed ~rho ~seed:(seed_of i) ~rho_id with
  | Ok (sk, pk) -> (sk, pk)
  | Error e -> failf "kem_from_seed %d: %s" i (Mkem.error_to_string e)

let n_of n =
  let rec loop i acc = if i = n then List.rev acc else loop (i + 1) ((make_key i) :: acc) in
  loop 0 []

(* stateful randomness callback: one 32-byte draw per call *)
let rng_of values =
  let remaining = ref values in
  fun n ->
    match !remaining with
    | [] -> failf "randomness callback exhausted"
    | v :: rest ->
        remaining := rest;
        if String.length v <> n then failf "randomness draw of %d bytes" n;
        v

(* ------------------------------------------------------------------ *)
(* Helpers over headers                                                *)
(* ------------------------------------------------------------------ *)

let first_ss (_hdr, ss) = match ss with (_, s) :: _ -> s | [] -> failf "no ss"

let decap_one sk hdr =
  match Mkem.decap ~sk ~header:hdr with
  | Ok [ s ] -> s
  | Ok _ -> failf "decap did not return exactly one shared secret"
  | Error e -> failf "decap: %s" (Mkem.error_to_string e)

let decap_all sk hdr =
  match Mkem.decap ~sk ~header:hdr with
  | Ok s -> s
  | Error e -> failf "decap: %s" (Mkem.error_to_string e)

let flip s off =
  let b = Bytes.of_string s in
  Bytes.set b off (Char.chr (Char.code (Bytes.get b off) lxor 0x01));
  Bytes.unsafe_to_string b

let decode12_768 (s : string) : int array =
  Array.concat
    (List.init 3 (fun i -> Mlkem.Internal.byte_decode_raw 12 (String.sub s (384 * i) 384)))

let encode12_768 (a : int array) : string =
  let b = Bytes.create 1152 in
  for i = 0 to 2 do
    Bytes.blit_string
      (Mlkem.Internal.byte_encode 12 (Array.sub a (256 * i) 256))
      0 b (384 * i) 384
  done;
  Bytes.unsafe_to_string b

let with_bad_coefficient pk =
  let body = String.sub pk 2 1152 in
  let coeffs = decode12_768 body in
  coeffs.(0) <- q;
  String.sub pk 0 2 ^ encode12_768 coeffs ^ String.sub pk 1154 32

let expect_error what expected = function
  | Error e when e = expected -> ()
  | Error e -> failf "%s: expected %s, got %s" what (Mkem.error_to_string expected)
      (Mkem.error_to_string e)
  | Ok _ -> failf "%s: expected %s, got success" what (Mkem.error_to_string expected)

(* ------------------------------------------------------------------ *)
(* Key derivation                                                      *)
(* ------------------------------------------------------------------ *)

let test_derive_rho () =
  Alcotest.(check int) "rho is 32 bytes" 32 (String.length rho);
  Alcotest.(check int) "rho_id is 8 bytes" 8 (String.length rho_id);
  let rho', rho_id' = Mkem.derive_rho ~root_seed ~gen in
  Alcotest.(check string) "deterministic rho" rho rho';
  Alcotest.(check string) "deterministic rho_id" rho_id rho_id';
  let rho2, _ = Mkem.derive_rho ~root_seed ~gen:(gen + 1) in
  Alcotest.(check bool) "generation changes rho" true (rho2 <> rho);
  (* rho_id = Hs("mkem-rho", rho)[0..8) *)
  Alcotest.(check string) "rho_id = Hs(mkem-rho, rho)[0..8)" rho_id
    (Mkem.Internal.derive_rho_id rho)

let test_kem_from_seed () =
  let sk, pk = make_key 0 in
  Alcotest.(check int) "pk is 1186 bytes" 1186 (String.length pk);
  Alcotest.(check string) "0xFF01 prefix" "\xff\x01" (String.sub pk 0 2);
  Alcotest.(check bool) "coefficients below q" true
    (Mlkem.Internal.coefficients_ok (String.sub pk 2 1152));
  Alcotest.(check string) "kid = Hs(kid, [0xFF01, rho_id, pk])[0..16)" sk.kid
    (Mkem.Internal.derive_kid ~rho_id ~pk);
  Alcotest.(check string) "stored rho_id" rho_id sk.rho_id;
  Alcotest.(check string) "stored seed" (seed_of 0) sk.seed;
  Alcotest.(check string) "stored pk" pk sk.pk;
  Alcotest.(check string) "H(pk)" (Domain.h_sha3 pk) sk.h_pk;
  (* (sigma, z, x) = KDF(seed, "mkem/kg", L = 96); sk_x = clamp(x),
     pk_x = X25519(sk_x, 9). *)
  let okm = Domain.kdf ~label:"mkem/kg" [] (seed_of 0) 96 in
  let x = String.sub okm 64 32 in
  Alcotest.(check string) "sk_x = clamp(x)" (X25519.clamp x) sk.sk_x;
  Alcotest.(check string) "pk_x" (X25519.public ~scalar:sk.sk_x)
    (String.sub pk 1154 32);
  (* Re-expansion is deterministic; a different seed gives a different key. *)
  let sk2, pk2 = make_key 0 in
  Alcotest.(check string) "re-expansion pk" pk pk2;
  Alcotest.(check string) "re-expansion kid" sk.kid sk2.kid;
  let _, pk3 = make_key 1 in
  Alcotest.(check bool) "different seed, different pk" true (pk3 <> pk);
  (* The seed must be 32 bytes and rho_id must match rho. *)
  (match Mkem.kem_from_seed ~rho ~seed:(String.make 31 '\000') ~rho_id with
  | Error Mkem.Seed_length -> ()
  | _ -> failf "short seed accepted");
  (match
     Mkem.kem_from_seed ~rho ~seed:(seed_of 0) ~rho_id:(String.make 8 '\000')
   with
  | Error Mkem.Rho_mismatch -> ()
  | _ -> failf "wrong rho_id accepted")

let test_kem_generate () =
  match
    Mkem.kem_generate ~rho ~rho_id ~random:(rng_of [ seed_of 7 ])
  with
  | Error e -> failf "kem_generate: %s" (Mkem.error_to_string e)
  | Ok (sk, pk) ->
      Alcotest.(check int) "generated pk length" 1186 (String.length pk);
      Alcotest.(check string) "generated seed" (seed_of 7) sk.seed;
      Alcotest.(check string) "kid" (Mkem.Internal.derive_kid ~rho_id ~pk) sk.kid;
      (match
         Mkem.kem_generate ~rho ~rho_id ~random:(fun _ -> String.make 31 '\000')
       with
      | Error Mkem.Randomness_length -> ()
      | _ -> failf "short randomness accepted")

let test_wrap_key () =
  let ss = bytes_of_int_range 0x10 32 in
  let g = rho_id ^ String.sub (Domain.h_sha3 "g") 0 8 in
  let k1 = Mkem.wrap_key ~ss ~grp_id:g ~ctx_obj ~obj_id:"obj-1" in
  let k2 = Mkem.wrap_key ~ss ~grp_id:g ~ctx_obj ~obj_id:"obj-1" in
  Alcotest.(check int) "wrap key is 32 bytes" 32 (String.length k1);
  Alcotest.(check string) "wrap key deterministic" k1 k2;
  Alcotest.(check bool) "obj_id separates" true
    (k1 <> Mkem.wrap_key ~ss ~grp_id:g ~ctx_obj ~obj_id:"obj-2");
  Alcotest.(check bool) "grp_id separates" true
    (k1 <> Mkem.wrap_key ~ss ~grp_id:(flip g 0) ~ctx_obj ~obj_id:"obj-1");
  Alcotest.(check bool) "ctx separates" true
    (k1 <> Mkem.wrap_key ~ss ~grp_id:g ~ctx_obj:(Nmcbor.Int 1) ~obj_id:"obj-1")

(* ------------------------------------------------------------------ *)
(* N-recipient round trips                                             *)
(* ------------------------------------------------------------------ *)

let roundtrip n =
  let keys = n_of n in
  let pks = List.map snd keys in
  let hdr, ss =
    match
      Mkem.Internal.encap_derand ~rho ~rho_id ~pks ~ctx:ctx_obj ~m:m_fixed
        ~esk:esk_fixed
    with
    | Ok x -> x
    | Error e -> failf "N=%d encap: %s" n (Mkem.error_to_string e)
  in
  Alcotest.(check int) (Printf.sprintf "N=%d entries" n) n (List.length hdr.entries);
  Alcotest.(check int) (Printf.sprintf "N=%d ss count" n) n (List.length ss);
  let gid = Mkem.grp_id hdr in
  List.iteri
    (fun i (sk, pk) ->
      Alcotest.(check string) (Printf.sprintf "N=%d kid %d" n i)
        (Mkem.Internal.derive_kid ~rho_id ~pk)
        (fst (List.nth hdr.entries i));
      let ss_i = snd (List.nth ss i) in
      let got = decap_one sk hdr in
      Alcotest.(check string) (Printf.sprintf "N=%d decap ss %d" n i) ss_i got;
      (* The wrapping key must agree between the encapsulating and the
         decapsulating side for the same (ss, grp_id, ctx, obj_id). *)
      let k_enc = Mkem.wrap_key ~ss:ss_i ~grp_id:gid ~ctx_obj ~obj_id:"obj" in
      let k_dec = Mkem.wrap_key ~ss:got ~grp_id:gid ~ctx_obj ~obj_id:"obj" in
      Alcotest.(check string) (Printf.sprintf "N=%d wrap %d" n i) k_enc k_dec)
    keys;
  (* Distinct recipients get distinct ss (their ss_x differs). *)
  if n >= 2 then
    Alcotest.(check bool) "per-recipient ss differ" true
      (List.length (List.sort_uniq String.compare (List.map snd ss)) = n);
  hdr

let test_roundtrips () =
  List.iter (fun n -> ignore (roundtrip n)) [ 1; 2; 3; 5; 64 ]

let test_group_preconditions () =
  let _, pk0 = make_key 0 in
  let _, pk1 = make_key 1 in
  (* N = 0 *)
  expect_error "N=0" Mkem.No_recipients
    (Mkem.Internal.encap_derand ~rho ~rho_id ~pks:[] ~ctx:ctx_obj ~m:m_fixed
       ~esk:esk_fixed);
  (* N > 64: cheap because the length check fires before distinctness. *)
  let too_many = List.init 65 (fun _ -> pk0) in
  expect_error "N=65" Mkem.Too_many_recipients
    (Mkem.Internal.encap_derand ~rho ~rho_id ~pks:too_many ~ctx:ctx_obj ~m:m_fixed
       ~esk:esk_fixed);
  (* duplicate *)
  expect_error "duplicate" Mkem.Duplicate_public_key
    (Mkem.Internal.encap_derand ~rho ~rho_id ~pks:[ pk0; pk0 ] ~ctx:ctx_obj
       ~m:m_fixed ~esk:esk_fixed);
  (* wrong length *)
  expect_error "length" Mkem.Public_key_length
    (Mkem.Internal.encap_derand ~rho ~rho_id ~pks:[ String.sub pk0 0 1185 ]
       ~ctx:ctx_obj ~m:m_fixed ~esk:esk_fixed);
  (* missing prefix *)
  let bad_prefix = "\x00\x01" ^ String.sub pk0 2 1184 in
  expect_error "prefix" Mkem.Public_key_prefix
    (Mkem.Internal.encap_derand ~rho ~rho_id ~pks:[ bad_prefix ] ~ctx:ctx_obj
       ~m:m_fixed ~esk:esk_fixed);
  (* coefficient >= q *)
  expect_error "coefficient" Mkem.Public_key_coefficient
    (Mkem.Internal.encap_derand ~rho ~rho_id ~pks:[ with_bad_coefficient pk0 ]
       ~ctx:ctx_obj ~m:m_fixed ~esk:esk_fixed);
  (* A standard ML-KEM ek (1184 bytes) is rejected by length. *)
  expect_error "ML-KEM ek" Mkem.Public_key_length
    (Mkem.Internal.encap_derand ~rho ~rho_id ~pks:[ String.sub pk0 2 1184 ]
       ~ctx:ctx_obj ~m:m_fixed ~esk:esk_fixed);
  (* X25519 all-zero output: a valid t_hat with pk_x = 0^32 aborts the group. *)
  let low_order = String.sub pk0 0 1154 ^ String.make 32 '\000' in
  expect_error "low-order pk_x" Mkem.Low_order_public_key
    (Mkem.Internal.encap_derand ~rho ~rho_id ~pks:[ low_order ] ~ctx:ctx_obj
       ~m:m_fixed ~esk:esk_fixed);
  (* Two recipients, one low order: the whole encapsulation aborts. *)
  expect_error "low-order second recipient" Mkem.Low_order_public_key
    (Mkem.Internal.encap_derand ~rho ~rho_id ~pks:[ pk0; low_order ]
       ~ctx:ctx_obj ~m:m_fixed ~esk:esk_fixed);
  (* rho_id mismatch is explicit. *)
  expect_error "rho_id mismatch" Mkem.Rho_mismatch
    (Mkem.Internal.encap_derand ~rho ~rho_id:(String.make 8 '\000') ~pks:[ pk0 ]
       ~ctx:ctx_obj ~m:m_fixed ~esk:esk_fixed);
  (* A well-formed group passes. *)
  match
    Mkem.Internal.encap_derand ~rho ~rho_id ~pks:[ pk0; pk1 ] ~ctx:ctx_obj
      ~m:m_fixed ~esk:esk_fixed
  with
  | Ok _ -> ()
  | Error e -> failf "valid group rejected: %s" (Mkem.error_to_string e)

(* ------------------------------------------------------------------ *)
(* The randomness path (no injection)                                  *)
(* ------------------------------------------------------------------ *)

let test_random_path () =
  let sk, pk = make_key 0 in
  let calls = ref 0 in
  let rng n =
    incr calls;
    if n <> 32 then failf "randomness draw of %d bytes" n;
    if !calls = 1 then m_fixed else esk_fixed
  in
  match Mkem.encap ~rho ~rho_id ~pks:[ pk ] ~ctx:ctx_obj ~random:rng with
  | Error e -> failf "encap: %s" (Mkem.error_to_string e)
  | Ok (hdr, ss) ->
      Alcotest.(check int) "two randomness draws (m and esk)" 2 !calls;
      Alcotest.(check string) "decap matches" (first_ss (hdr, ss))
        (decap_one sk hdr);
      (* The derandomised path with the same m and esk gives the same header. *)
      let hdr2, _ =
        match
          Mkem.Internal.encap_derand ~rho ~rho_id ~pks:[ pk ] ~ctx:ctx_obj
            ~m:m_fixed ~esk:esk_fixed
        with
        | Ok x -> x
        | Error e -> failf "encap_derand: %s" (Mkem.error_to_string e)
      in
      Alcotest.(check string) "same header bytes" 
        (Nmcbor.encode (Mkem.header_to_cbor hdr))
        (Nmcbor.encode (Mkem.header_to_cbor hdr2))

(* ------------------------------------------------------------------ *)
(* §3.7.6 tamper matrix                                                *)
(* ------------------------------------------------------------------ *)

let setup_two () =
  let keys = n_of 2 in
  let hdr, ss =
    match
      Mkem.Internal.encap_derand ~rho ~rho_id ~pks:(List.map snd keys)
        ~ctx:ctx_obj ~m:m_fixed ~esk:esk_fixed
    with
    | Ok x -> x
    | Error e -> failf "setup encap: %s" (Mkem.error_to_string e)
  in
  (keys, hdr, ss)

(* The §3.7.2 reject value for one header entry, recomputed from the secret key
   and the (possibly tampered) header fields. *)
let reject_value sk hdr c2 =
  let k_pq =
    Domain.jm "reject"
      [ Nmcbor.Bytes sk.Mkem.z;
        Nmcbor.Bytes hdr.Mkem.c1;
        Nmcbor.Bytes c2;
        hdr.Mkem.ctx ]
  in
  let ss_x = X25519.scalarmult ~scalar:sk.Mkem.sk_x ~u:hdr.Mkem.epk in
  Mkem.Internal.comb ~rho:sk.Mkem.rho ~k_pq ~ss_x ~c1:hdr.Mkem.c1 ~c2
    ~epk:hdr.Mkem.epk ~pk:sk.Mkem.pk ~ctx:hdr.Mkem.ctx

let test_tamper () =
  let (keys, hdr, ss) = setup_two () in
  let sk0, pk0 = List.nth keys 0 in
  let _, c2_0 = List.nth hdr.entries 0 in
  let good = first_ss (hdr, ss) in
  Alcotest.(check string) "baseline decap" good (decap_one sk0 hdr);
  (* c1 tamper -> implicit rejection *)
  let hdr_c1 = { hdr with c1 = flip hdr.c1 0 } in
  let s = decap_one sk0 hdr_c1 in
  Alcotest.(check bool) "c1 tamper changes ss" true (s <> good);
  Alcotest.(check string) "c1 tamper is implicit rejection" (reject_value sk0 hdr_c1 c2_0) s;
  (* c2 tamper -> implicit rejection *)
  let hdr_c2 =
    { hdr with entries = (fst (List.nth hdr.entries 0), flip c2_0 7) :: List.tl hdr.entries }
  in
  let s = decap_one sk0 hdr_c2 in
  Alcotest.(check bool) "c2 tamper changes ss" true (s <> good);
  Alcotest.(check string) "c2 tamper is implicit rejection" (reject_value sk0 hdr_c2 (flip c2_0 7)) s;
  (* ctx tamper -> implicit rejection *)
  let hdr_ctx = { hdr with ctx = Nmcbor.Array [ Nmcbor.Text "other" ] } in
  let s = decap_one sk0 hdr_ctx in
  Alcotest.(check bool) "ctx tamper changes ss" true (s <> good);
  Alcotest.(check string) "ctx tamper is implicit rejection" (reject_value sk0 hdr_ctx c2_0) s;
  (* epk tamper -> no implicit rejection: K_pq is unchanged, only ss_x moves *)
  let hdr_epk = { hdr with epk = flip hdr.epk 0 } in
  let s = decap_one sk0 hdr_epk in
  Alcotest.(check bool) "epk tamper changes ss" true (s <> good);
  let k_pq = Mkem.Internal.k_pq ~m:m_fixed ~c1:hdr.c1 ~ctx:hdr.ctx in
  let ss_x = X25519.scalarmult ~scalar:sk0.sk_x ~u:hdr_epk.epk in
  let expected =
    Mkem.Internal.comb ~rho ~k_pq ~ss_x ~c1:hdr.c1 ~c2:c2_0 ~epk:hdr_epk.epk
      ~pk:pk0 ~ctx:hdr.ctx
  in
  Alcotest.(check string) "epk tamper takes the accept path (not implicit rejection)"
    expected s;
  Alcotest.(check bool) "epk tamper does not change K_pq" true
    (k_pq = Mkem.Internal.k_pq ~m:m_fixed ~c1:hdr.c1 ~ctx:hdr.ctx);
  (* kem id and rho_id are explicit errors *)
  expect_error "wrong kem id" Mkem.Header_kem
    (Mkem.decap ~sk:sk0 ~header:{ hdr with kem = 0xFF02 });
  expect_error "rho_id mismatch" Mkem.Header_rho_mismatch
    (Mkem.decap ~sk:sk0 ~header:{ hdr with rho_id = String.make 8 '\000' })

let test_reorder_and_shadow () =
  let (keys, hdr, ss) = setup_two () in
  let sk0, _pk0 = List.nth keys 0 in
  let good = snd (List.nth ss 0) in
  (* Reordering the entries must not change any recipient's ss. *)
  let reversed = { hdr with entries = List.rev hdr.entries } in
  Alcotest.(check string) "reorder leaves ss unchanged" good (decap_one sk0 reversed);
  (* A forged entry with the same kid but a bogus c2 is tried, but cannot shadow
     the real one: both are returned, in header order. *)
  let bogus_c2 = String.make 128 '\x5a' in
  let forged = { hdr with entries = (sk0.kid, bogus_c2) :: hdr.entries } in
  let all = decap_all sk0 forged in
  Alcotest.(check int) "forged entry adds one ss" 2 (List.length all);
  Alcotest.(check string) "forged entry is the reject value" 
    (reject_value sk0 forged bogus_c2) (List.nth all 0);
  Alcotest.(check string) "real entry still returns its ss" good (List.nth all 1);
  (* Appending an entry for another recipient leaves this one unchanged. *)
  let _, pk1 = List.nth keys 1 in
  let appended = { hdr with entries = hdr.entries @ [ (Mkem.Internal.derive_kid ~rho_id ~pk:pk1, String.make 128 '\x11') ] } in
  Alcotest.(check string) "append leaves ss unchanged" good (decap_one sk0 appended)

(* ------------------------------------------------------------------ *)
(* N = 1 lattice cross-check against Mlkem's K-PKE                     *)
(* ------------------------------------------------------------------ *)

let test_kpke_crosscheck () =
  let sk, pk = make_key 0 in
  let hdr, ss =
    match
      Mkem.Internal.encap_derand ~rho ~rho_id ~pks:[ pk ] ~ctx:ctx_obj
        ~m:m_fixed ~esk:esk_fixed
    with
    | Ok x -> x
    | Error e -> failf "encap: %s" (Mkem.error_to_string e)
  in
  let sigma_r = Mkem.Internal.sigma_r_of ~m:m_fixed ~ctx:ctx_obj in
  Alcotest.(check string) "sigma_r = G_m(coins, m, ctx)[0..32)" sigma_r
    (String.sub (Domain.gm "coins" [ Nmcbor.Bytes m_fixed; ctx_obj ]) 0 32);
  let h_pk = Domain.h_sha3 pk in
  let t_hat = Mlkem.Internal.decode12_vec (String.sub pk 2 1152) in
  let e2 = Mlkem.Internal.cbd 2 (Domain.prf_e2 sigma_r h_pk) in
  let c1', c2' =
    Mlkem.Internal.kpke_encrypt_parts ~rho ~t_hat ~m:m_fixed ~r_seed:sigma_r
      ~e2:(Some e2)
  in
  Alcotest.(check string) "mKEM c1 = K-PKE c1 with r = sigma_r" c1' hdr.c1;
  Alcotest.(check string) "mKEM c2 = K-PKE c2 with the same e2" c2'
    (snd (List.nth hdr.entries 0));
  (* And the whole ML-KEM K-PKE ciphertext with the standard e2 also shares c1. *)
  let c1_std, _ = Mlkem.Internal.kpke_encrypt_parts ~rho ~t_hat ~m:m_fixed ~r_seed:sigma_r ~e2:None in
  Alcotest.(check string) "c1 independent of e2" c1_std hdr.c1;
  (* K_pq is the group-wide value. *)
  Alcotest.(check string) "K_pq" 
    (Domain.jm "K" [ Nmcbor.Bytes m_fixed; Nmcbor.Bytes (Domain.h_sha3 hdr.c1); ctx_obj ])
    (Mkem.Internal.k_pq ~m:m_fixed ~c1:hdr.c1 ~ctx:ctx_obj);
  ignore (sk, ss)

(* ------------------------------------------------------------------ *)
(* Header CBOR                                                         *)
(* ------------------------------------------------------------------ *)

let test_header_cbor () =
  let (_, hdr, _) = setup_two () in
  let encoded = Nmcbor.encode (Mkem.header_to_cbor hdr) in
  let decoded =
    match Nmcbor.decode encoded with
    | Ok v -> v
    | Error e -> failf "header decode: %s" (Nmcbor.error_to_string e)
  in
  (match Mkem.header_of_cbor decoded with
  | Error e -> failf "header_of_cbor: %s" (Mkem.error_to_string e)
  | Ok h2 ->
      Alcotest.(check int) "kem roundtrip" hdr.kem h2.kem;
      Alcotest.(check string) "rho_id roundtrip" hdr.rho_id h2.rho_id;
      Alcotest.(check bool) "ctx roundtrip" true (Nmcbor.equal hdr.ctx h2.ctx);
      Alcotest.(check string) "c1 roundtrip" hdr.c1 h2.c1;
      Alcotest.(check string) "epk roundtrip" hdr.epk h2.epk;
      Alcotest.(check int) "entries roundtrip" (List.length hdr.entries)
        (List.length h2.entries);
      Alcotest.(check string) "grp_id roundtrip" (Mkem.grp_id hdr) (Mkem.grp_id h2));
  (* Deterministic encoding: re-encoding is byte-identical. *)
  Alcotest.(check string) "deterministic" encoded
    (Nmcbor.encode (Mkem.header_to_cbor hdr));
  (* Strictness: exactly six keys, frozen lengths, at most 64 entries. *)
  let map = Mkem.header_to_cbor hdr in
  let without key =
    match map with
    | Nmcbor.Map kvs ->
        Nmcbor.Map (List.filter (fun (k, _) -> k <> Nmcbor.Text key) kvs)
    | _ -> assert false
  in
  expect_error "missing key" Mkem.Header_invalid (Mkem.header_of_cbor (without "epk"));
  let extra =
    match map with
    | Nmcbor.Map kvs -> Nmcbor.Map ((Nmcbor.Text "extra", Nmcbor.Int 1) :: kvs)
    | _ -> assert false
  in
  expect_error "extra key" Mkem.Header_invalid (Mkem.header_of_cbor extra);
  let wrong_kid =
    match map with
    | Nmcbor.Map kvs ->
        Nmcbor.Map
          (List.map
             (fun (k, v) ->
               if k = Nmcbor.Text "to" then
                 match v with
                 | Nmcbor.Array (e :: rest) ->
                     let e' =
                       match e with
                       | Nmcbor.Map ekvs ->
                           Nmcbor.Map
                             (List.map
                                (fun (ek, ev) ->
                                  if ek = Nmcbor.Text "kid" then
                                    (ek, Nmcbor.Bytes (String.make 15 '\000'))
                                  else (ek, ev))
                                ekvs)
                       | _ -> e
                     in
                     (k, Nmcbor.Array (e' :: rest))
                 | _ -> (k, v)
               else (k, v))
             kvs)
    | _ -> assert false
  in
  expect_error "bad kid length" Mkem.Header_invalid (Mkem.header_of_cbor wrong_kid);
  let too_many_entries =
    match map with
    | Nmcbor.Map kvs ->
        Nmcbor.Map
          (List.map
             (fun (k, v) ->
               if k = Nmcbor.Text "to" then
                 match v with
                 | Nmcbor.Array (e :: _) -> (k, Nmcbor.Array (List.init 65 (fun _ -> e)))
                 | _ -> (k, v)
               else (k, v))
             kvs)
    | _ -> assert false
  in
  expect_error "65 entries" Mkem.Header_invalid
    (Mkem.header_of_cbor too_many_entries);
  (* A non-map is rejected. *)
  expect_error "non-map" Mkem.Header_invalid (Mkem.header_of_cbor (Nmcbor.Int 7))

(* ------------------------------------------------------------------ *)
(* Frozen self-KAT (§3.7.6: no official mKEM vectors exist)            *)
(* ------------------------------------------------------------------ *)

let key_pairs = List.init 3 make_key
let pks = List.map snd key_pairs

let self_kat_header, self_kat_ss =
  match
    Mkem.Internal.encap_derand ~rho ~rho_id ~pks ~ctx:ctx_obj ~m:m_fixed
      ~esk:esk_fixed
  with
  | Ok x -> x
  | Error e -> failf "self-KAT encap: %s" (Mkem.error_to_string e)

(* Every value a second implementation must reproduce. *)
let render_self_kat () =
  let b = Buffer.create 16384 in
  let line k v = Buffer.add_string b (Printf.sprintf "%s = %s\n" k (Bytes_util.hex_encode v)) in
  let line_int k v = Buffer.add_string b (Printf.sprintf "%s = %d\n" k v) in
  Buffer.add_string b
    "# NerdMail mMLKEM768-X25519 self-KAT (§3.7.6).\n\
     # GENERATED BY THIS IMPLEMENTATION: there are no official mKEM vectors.\n\
     # Any change to these bytes, or to the derivation in lib/nmcore/mkem.ml,\n\
     # fails test/unit/test_mkem.ml.  See docs/MKEM.md for the procedure.\n\
     # All values are lowercase hex; CBOR values are the deterministic CBOR\n\
     # encoding (RFC 8949 §4.2.1).\n";
  line "root_seed" root_seed;
  line_int "gen" gen;
  line "rho" rho;
  line "rho_id" rho_id;
  line "ctx" (Nmcbor.encode ctx_obj);
  Buffer.add_string b (Printf.sprintf "ctx_note = CBOR([\"nm/v3/mkem\", h'A000..AF', 0, 12345])\n");
  List.iteri
    (fun i ((sk : Mkem.secret_key), pk) ->
      line (Printf.sprintf "seed_%d" i) sk.Mkem.seed;
      line (Printf.sprintf "pk_%d" i) pk;
      line (Printf.sprintf "kid_%d" i) sk.kid)
    key_pairs;
  line "m" m_fixed;
  line "esk" esk_fixed;
  line "c1" self_kat_header.c1;
  line "c1_sha3" (Domain.h_sha3 self_kat_header.c1);
  line "epk" self_kat_header.epk;
  line "k_pq" (Mkem.Internal.k_pq ~m:m_fixed ~c1:self_kat_header.c1 ~ctx:ctx_obj);
  List.iteri
    (fun i (kid_ss, c2) ->
      line (Printf.sprintf "c2_%d" i) c2;
      line (Printf.sprintf "ss_%d" i) kid_ss)
    (List.map2 (fun (_, c2) (_, ss) -> (ss, c2)) self_kat_header.entries self_kat_ss);
  line "grp_id" (Mkem.grp_id self_kat_header);
  line "header" (Nmcbor.encode (Mkem.header_to_cbor self_kat_header));
  Buffer.contents b

let self_kat_path = "../vectors/mkem_self_kat.txt"

let test_self_kat () =
  let rendered = render_self_kat () in
  match Sys.getenv_opt "MKEM_SELF_KAT_OUT" with
  | Some path -> (
      match open_out_bin path with
      | oc ->
          output_string oc rendered;
          close_out oc;
          Alcotest.(check bool) "self-KAT written" true true
      | exception Sys_error _ -> failf "cannot write %s" path)
  | None ->
      let expected = read_file self_kat_path in
      if rendered <> expected then begin
        (* Point at the first differing line to keep the failure readable. *)
        let a = String.split_on_char '\n' expected
        and b = String.split_on_char '\n' rendered in
        let rec diff i = function
          | [], [] -> failf "self-KAT mismatch (length)"
          | x :: xs, y :: ys when x = y -> diff (i + 1) (xs, ys)
          | x :: _, y :: _ -> failf "self-KAT line %d: expected %S, got %S" i x y
          | _ -> failf "self-KAT length mismatch at line %d" i
        in
        diff 1 (a, b)
      end else Alcotest.(check bool) "self-KAT reproduced" true true;
      (* Re-running the whole path must give the same header bytes. *)
      let hdr2 =
        match
          Mkem.Internal.encap_derand ~rho ~rho_id ~pks ~ctx:ctx_obj ~m:m_fixed
            ~esk:esk_fixed
        with
        | Ok (h, _) -> h
        | Error e -> failf "self-KAT re-run: %s" (Mkem.error_to_string e)
      in
      Alcotest.(check string) "self-KAT header stable"
        (Nmcbor.encode (Mkem.header_to_cbor self_kat_header))
        (Nmcbor.encode (Mkem.header_to_cbor hdr2))

(* ------------------------------------------------------------------ *)
(* Optional timings (run with MKEM_TIMINGS=1)                          *)
(* ------------------------------------------------------------------ *)

let time label iters f =
  let t0 = Sys.time () in
  for _ = 1 to iters do
    ignore (f ())
  done;
  let t1 = Sys.time () in
  Printf.eprintf "P7 timing: %-22s %8.3f ms/op (%d iterations)\n" label
    (1000.0 *. (t1 -. t0) /. float_of_int iters)
    iters

let test_timings () =
  match Sys.getenv_opt "MKEM_TIMINGS" with
  | None -> ()
  | Some _ ->
      let sk, pk = make_key 0 in
      let keys = n_of 64 in
      let pks64 = List.map snd keys in
      let hdr1, _ =
        match
          Mkem.Internal.encap_derand ~rho ~rho_id ~pks:[ pk ] ~ctx:ctx_obj
            ~m:m_fixed ~esk:esk_fixed
        with
        | Ok x -> x
        | Error _ -> assert false
      in
      let hdr64, _ =
        match
          Mkem.Internal.encap_derand ~rho ~rho_id ~pks:pks64 ~ctx:ctx_obj
            ~m:m_fixed ~esk:esk_fixed
        with
        | Ok x -> x
        | Error _ -> assert false
      in
      time "kem_from_seed" 20 (fun () -> make_key 3);
      time "encap N=1" 20 (fun () ->
          Mkem.Internal.encap_derand ~rho ~rho_id ~pks:[ pk ] ~ctx:ctx_obj
            ~m:m_fixed ~esk:esk_fixed);
      time "encap N=64" 5 (fun () ->
          Mkem.Internal.encap_derand ~rho ~rho_id ~pks:pks64 ~ctx:ctx_obj
            ~m:m_fixed ~esk:esk_fixed);
      time "decap N=1" 20 (fun () -> Mkem.decap ~sk ~header:hdr1);
      time "decap N=64 (one sk)" 20 (fun () -> Mkem.decap ~sk ~header:hdr64)

let () =
  let open Alcotest in
  run "mkem"
    [
      ( "keys",
        [
          test_case "derive_rho" `Quick test_derive_rho;
          test_case "kem_from_seed" `Quick test_kem_from_seed;
          test_case "kem_generate" `Quick test_kem_generate;
          test_case "wrap_key" `Quick test_wrap_key;
        ] );
      ( "roundtrip",
        [
          test_case "N = 1,2,3,5,64" `Quick test_roundtrips;
          test_case "group preconditions" `Quick test_group_preconditions;
          test_case "random path" `Quick test_random_path;
        ] );
      ( "negative",
        [
          test_case "tamper matrix" `Quick test_tamper;
          test_case "reorder and shadow" `Quick test_reorder_and_shadow;
        ] );
      ( "crosscheck",
        [
          test_case "N=1 K-PKE cross-check" `Quick test_kpke_crosscheck;
          test_case "header CBOR" `Quick test_header_cbor;
        ] );
      ( "kat",
        [
          test_case "frozen self-KAT" `Quick test_self_kat;
          test_case "timings" `Quick test_timings;
        ] );
    ]





