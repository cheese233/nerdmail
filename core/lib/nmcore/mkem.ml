(* mMLKEM768-X25519 — the multi-recipient KEM of NerdMail Crypto Core v3 §3.7.

   One shared ML-KEM-768 "ciphertext 1" and one shared X25519 ephemeral public
   key are combined with a per-recipient "ciphertext 2", so N recipients cost
   one lattice encryption pass (shared u, per-recipient v) plus one X25519
   scalar multiplication each.  The construction is KKPP20's generic mKEM with
   the Kyber-768 parameter row; the three deviations from FIPS 203 are exactly
   the ones §3.7 lists:

     1. every public key in a group shares the matrix A (one RHO);
     2. every recipient shares the encryption randomness r (hence c1);
     3. the FO coins are not bound to a single recipient public key — the
        per-recipient e2_i is keyed by H(pk_i) instead (KKPP20's r_i = G2(pk_i,M)).

   NerdMail adds a fourth, domain-separation-only change (§3.7 top): the caller
   context `ctx` is an input to the shared coins, so two groups of the same
   mail never reuse the same r even if m collided.

   **Byte-level instantiation** (frozen; nmkem.wasm must match byte for byte):

     G_m(l, x...) = SHA3-512(CBOR(["nm/v3/mkem/" ^ l, x...]))       (Domain.gm)
     J_m(l, x...) = SHAKE256(CBOR(["nm/v3/mkem/" ^ l, x...]), 32)   (Domain.jm)
     PRF(s, b)    = SHAKE256(s || b, 128)                           (Domain.prf)
     PRF_e2(s, h) = SHAKE256(s || 0xE2 || h, 128)                   (Domain.prf_e2)
     H(x)         = SHA3-256(x)
     KDF, Hs      = §3.2 HKDF-SHA256 / SHA-256 with CBOR info      (Domain.kdf/hs)

     public key   = 0xFF01 || ByteEncode12(t_hat) || pk_x          (1186 bytes)
     secret key   = the 32-byte seed (persistence form); the handle keeps the
                    expanded state (s_hat, t_hat, z, sk_x, pk, H(pk), kid, rho_id)
     rho          = KDF(RootSeed, "mkem/rho", gen), 32 bytes        (derive_rho)
     rho_id       = Hs("mkem-rho", rho)[0..8)                       (8 bytes)
     kid          = Hs("kid", [0xFF01, rho_id, pk])[0..16)          (16 bytes)
     c1           = Compress10(INTT(A^T o r_hat) + e1)              (960 bytes)
     c2_i         = Compress4(INTT(t_hat_i^T o r_hat) + e2_i + Decompress1(m))
                                                                    (128 bytes)
     K_pq         = J_m("K", m, H(c1), ctx)                         (32 bytes)
     ss_i         = Comb(K_pq, X25519(esk, pk_x_i), c1, c2_i, epk, pk_i, ctx)
     Comb         = KDF(K_pq || ss_x, "mkem/comb",
                        H(c1), c2, epk, H(pk), ctx; salt = Hs("mkem-rho", rho))
     grp_id       = Hs("mkem-grp", CBOR(header))[0..16)             (16 bytes)
     wrap_i(obj)  = KDF(ss_i, "mkem/wrap", grp_id, ctx_obj, obj_id) (32 bytes)

   **Why `~rho` is an explicit argument.**  §3.7.3 puts `salt = Hs("mkem-rho", RHO)`
   into every Comb call and `t_hat = A_hat o s_hat + e_hat` needs the matrix seed
   RHO, but the ABI only passes the 8-byte `rho_id`.  RHO is a public parameter
   indexed by rho_id in the §16.1 baseline, so the caller resolves it; every
   entry point below re-derives `rho_id` from the supplied RHO and rejects a
   mismatch instead of silently using a different matrix (`Rho_mismatch`).
   [secret_key] also stores RHO so [decap] needs no extra parameter.

   **Constant-time intent.**  Decapsulation computes both K_pq candidates (the
   accept and the reject one) unconditionally, compares c1'/c1 and c2'/c2 with
   a byte-wise XOR accumulator and selects with a byte mask.  There is no
   branch and no early exit on secret data; the only data-dependent control
   flow is the loop over header entries, which is public.

   **Randomness.**  `encap` draws m and esk from the ABI's `random(n)` callback.
   esk is drawn independently of m and of sigma_r; §3.7.2 [F4] explains why
   deriving it from m would break every non-corrupted recipient of the group.
   `Internal.encap_derand` injects both for KATs and is not part of the ABI. *)

let kem_id = 0xFF01
let pk_bytes = 1186
let sk_seed_bytes = 32
let rho_bytes = 32
let rho_id_bytes = 8
let kid_bytes = 16
let c1_bytes = 960
let c2_bytes = 128
let epk_bytes = 32
let ss_bytes = 32
let n_max = 64

let pk_prefix = "\xff\x01"

type header = {
  kem : int;
  rho_id : string;
  ctx : Nmcbor.t; (* the caller's CBOR context value *)
  c1 : string; (* 960 bytes *)
  epk : string; (* 32 bytes *)
  entries : (string * string) list; (* (kid, c2), in header order *)
}

type secret_key = {
  rho : string; (* 32, public; Comb's HKDF salt input *)
  rho_id : string; (* 8 *)
  s_hat : Mlkem.vec; (* 3 x 256 NTT coefficients *)
  t_hat : Mlkem.vec;
  z : string; (* 32, implicit-rejection seed *)
  sk_x : string; (* 32, clamped X25519 scalar *)
  pk : string; (* 1186 *)
  h_pk : string; (* SHA3-256(pk) *)
  kid : string; (* 16 *)
  seed : string; (* 32, the persistence form *)
}

type error =
  | No_recipients
  | Too_many_recipients
  | Duplicate_public_key
  | Public_key_length
  | Public_key_prefix
  | Public_key_coefficient
  | Low_order_public_key
  | Randomness_length
  | Seed_length
  | Rho_length
  | Rho_mismatch
  | Header_invalid
  | Header_kem
  | Header_rho_mismatch

let error_to_string = function
  | No_recipients -> "a group must have at least one recipient"
  | Too_many_recipients -> "a group must have at most 64 recipients"
  | Duplicate_public_key -> "the recipient public keys are not distinct"
  | Public_key_length -> "a recipient public key is not 1186 bytes"
  | Public_key_prefix -> "a recipient public key does not start with 0xFF01"
  | Public_key_coefficient -> "a recipient public key coefficient is not in [0, q)"
  | Low_order_public_key -> "an X25519 shared secret is all zero"
  | Randomness_length -> "the randomness callback returned the wrong length"
  | Seed_length -> "the seed is not 32 bytes"
  | Rho_length -> "rho is not 32 bytes"
  | Rho_mismatch -> "rho_id is not Hs(\"mkem-rho\", rho)[0..8)"
  | Header_invalid -> "the mKEM header is malformed"
  | Header_kem -> "the mKEM header has the wrong kem id"
  | Header_rho_mismatch -> "the mKEM header rho_id does not match the secret key"

(* ------------------------------------------------------------------ *)
(* Public parameters                                                   *)
(* ------------------------------------------------------------------ *)

let derive_rho_id (rho : string) : string =
  String.sub (Domain.hs "mkem-rho" (Nmcbor.Bytes rho)) 0 rho_id_bytes

(** [derive_rho ~root_seed ~gen] is §3.7.1's
    `RHO = KDF(RootSeed, "mkem/rho", gen)` and its 8-byte identifier. *)
let derive_rho ~(root_seed : string) ~(gen : int) : string * string =
  let rho = Domain.kdf ~label:"mkem/rho" [ Nmcbor.Int gen ] root_seed rho_bytes in
  (rho, derive_rho_id rho)

let derive_kid ~(rho_id : string) ~(pk : string) : string =
  String.sub
    (Domain.hs "kid"
       (Nmcbor.Array
          [ Nmcbor.Int kem_id; Nmcbor.Bytes rho_id; Nmcbor.Bytes pk ]))
    0 kid_bytes

(* ------------------------------------------------------------------ *)
(* Comb and the wrapping KDF (§3.7.3)                                  *)
(* ------------------------------------------------------------------ *)

(** [comb ~rho ~k_pq ~ss_x ~c1 ~c2 ~epk ~pk ~ctx] is §3.7.3's Comb: both
    secrets are HKDF input key material and every public value travels in the
    CBOR info array.  The raw concatenation K_pq || ss_x is the one the spec
    prescribes. *)
let comb ~(rho : string) ~(k_pq : string) ~(ss_x : string) ~(c1 : string)
    ~(c2 : string) ~(epk : string) ~(pk : string) ~(ctx : Nmcbor.t) : string =
  Domain.kdf
    ~salt:(Domain.hs "mkem-rho" (Nmcbor.Bytes rho))
    ~label:"mkem/comb"
    [ Nmcbor.Bytes (Domain.h_sha3 c1);
      Nmcbor.Bytes c2;
      Nmcbor.Bytes epk;
      Nmcbor.Bytes (Domain.h_sha3 pk);
      ctx ]
    (k_pq ^ ss_x) ss_bytes

(** [k_pq_of ~m ~c1 ~ctx] is J_m("K", m, H(c1), ctx): the group-wide
    pre-combiner secret. *)
let k_pq_of ~(m : string) ~(c1 : string) ~(ctx : Nmcbor.t) : string =
  Domain.jm "K" [ Nmcbor.Bytes m; Nmcbor.Bytes (Domain.h_sha3 c1); ctx ]

(** [wrap_key ~ss ~grp_id ~ctx_obj ~obj_id] is §3.7.3's wrapping key: the mKEM
    shared secret [ss] as IKM and (grp_id, ctx_obj, obj_id) in the CBOR info.
    One key per wrapped object, so the fixed 0^12 GCM nonce of NMC3 is safe. *)
let wrap_key ~(ss : string) ~(grp_id : string) ~(ctx_obj : Nmcbor.t)
    ~(obj_id : string) : string =
  Domain.kdf ~label:"mkem/wrap"
    [ Nmcbor.Bytes grp_id; ctx_obj; Nmcbor.Bytes obj_id ]
    ss ss_bytes

(* ------------------------------------------------------------------ *)
(* Header CBOR (frozen layout; grp_id is a hash of exactly these bytes)*)
(* ------------------------------------------------------------------ *)

(** The exact deterministic-CBOR map documented in [docs/MKEM.md]:

    {v
      { "kem":    0xFF01,
        "rho_id": bstr .size 8,
        "ctx":    <caller CBOR value>,
        "c1":     bstr .size 960,
        "epk":    bstr .size 32,
        "to":     [ { "kid": bstr .size 16, "c2": bstr .size 128 }, ... ] }
    v}

    Keys are text strings; RFC 8949 §4.2.1 canonical ordering is applied by
    [Nmcbor.encode], so the encoder's output is the one and only byte string
    [grp_id] hashes over.  Do not reorder, rename or re-type a field without
    bumping the kem id: grp_id is committed to these bytes. *)
let header_to_cbor (h : header) : Nmcbor.t =
  Nmcbor.Map
    [
      (Nmcbor.Text "kem", Nmcbor.Int h.kem);
      (Nmcbor.Text "rho_id", Nmcbor.Bytes h.rho_id);
      (Nmcbor.Text "ctx", h.ctx);
      (Nmcbor.Text "c1", Nmcbor.Bytes h.c1);
      (Nmcbor.Text "epk", Nmcbor.Bytes h.epk);
      ( Nmcbor.Text "to",
        Nmcbor.Array
          (List.map
             (fun (kid, c2) ->
               Nmcbor.Map
                 [ (Nmcbor.Text "kid", Nmcbor.Bytes kid);
                   (Nmcbor.Text "c2", Nmcbor.Bytes c2) ])
             h.entries) );
    ]

(** [grp_id h] = Hs("mkem-grp", CBOR(header))[0..16).  The header does not
    carry grp_id; it is a hash of the encoded header, so any header mutation
    changes it and breaks every wrapped object of the group. *)
let grp_id (h : header) : string =
  String.sub
    (Domain.hs "mkem-grp"
       (Nmcbor.Bytes (Nmcbor.encode (header_to_cbor h))))
    0 kid_bytes

(* Strict decoder.  The Nmcbor decoder already rejects duplicate keys,
   non-canonical order, indefinite lengths and trailing bytes; here we enforce
   the mKEM schema: exactly the six keys, the right types, the frozen lengths,
   and at most N_MAX entries. *)
let header_of_cbor (v : Nmcbor.t) : (header, error) result =
  let expected = [ "kem"; "rho_id"; "ctx"; "c1"; "epk"; "to" ] in
  match v with
  | Nmcbor.Map kvs ->
      let key_name = function Nmcbor.Text s -> Some s | _ -> None in
      let names = List.filter_map (fun (k, _) -> key_name k) kvs in
      if
        List.length kvs <> List.length expected
        || List.length names <> List.length expected
        || not (List.for_all (fun name -> List.mem name expected) names)
      then Error Header_invalid
      else begin
        let field name = List.assoc (Nmcbor.Text name) kvs in
        match
          ( field "kem",
            field "rho_id",
            field "ctx",
            field "c1",
            field "epk",
            field "to" )
        with
        | ( Nmcbor.Int kem,
            Nmcbor.Bytes rho_id,
            ctx,
            Nmcbor.Bytes c1,
            Nmcbor.Bytes epk,
            Nmcbor.Array entries ) ->
            if String.length rho_id <> rho_id_bytes then Error Header_invalid
            else if String.length c1 <> c1_bytes then Error Header_invalid
            else if String.length epk <> epk_bytes then Error Header_invalid
            else if List.length entries > n_max then Error Header_invalid
            else begin
              let entry (v : Nmcbor.t) =
                match v with
                | Nmcbor.Map ekvs
                  when List.length ekvs = 2
                       && List.mem_assoc (Nmcbor.Text "kid") ekvs
                       && List.mem_assoc (Nmcbor.Text "c2") ekvs -> (
                    match
                      ( List.assoc (Nmcbor.Text "kid") ekvs,
                        List.assoc (Nmcbor.Text "c2") ekvs )
                    with
                    | Nmcbor.Bytes kid, Nmcbor.Bytes c2
                      when String.length kid = kid_bytes
                           && String.length c2 = c2_bytes ->
                        Some (kid, c2)
                    | _ -> None)
                | _ -> None
              in
              let parsed = List.map entry entries in
              if List.exists (fun e -> e = None) parsed then Error Header_invalid
              else
                Ok
                  {
                    kem;
                    rho_id;
                    ctx;
                    c1;
                    epk;
                    entries = List.map Option.get parsed;
                  }
            end
        | _ -> Error Header_invalid
      end
  | _ -> Error Header_invalid

(* ------------------------------------------------------------------ *)
(* Encapsulation key checks                                            *)
(* ------------------------------------------------------------------ *)

let bytes_of_string (s : string) : int list =
  List.init (String.length s) (fun i -> Char.code (String.unsafe_get s i))

(* The §3.7.2 grouping precondition is the Coq-verified NmMkem.group_ok:
   1 <= N <= 64, pairwise distinct, 1186 bytes, 0xFF01 prefix, and every 12-bit
   t_hat coefficient below q.  A rejection is classified afterwards only so the
   caller gets a precise error code. *)
let check_group (pks : string list) : (unit, error) result =
  if not (NmMkem.group_ok (List.map bytes_of_string pks)) then begin
    let n = List.length pks in
    if n < 1 then Error No_recipients
    else if n > n_max then Error Too_many_recipients
    else if not (NmMkem.nodupb (List.map bytes_of_string pks)) then
      Error Duplicate_public_key
    else begin
      let bad =
        List.find_opt
          (fun p ->
            let b = bytes_of_string p in
            List.length b <> pk_bytes
            || not (NmMkem.prefix_okb b)
            || not (NmMkem.t_hat_coeffs_ok b))
          pks
      in
      match bad with
      | None -> Error Public_key_coefficient (* unreachable: group_ok failed *)
      | Some p ->
          let l = String.length p in
          if l <> pk_bytes then Error Public_key_length
          else if String.sub p 0 2 <> pk_prefix then Error Public_key_prefix
          else Error Public_key_coefficient
    end
  end
  else Ok ()

(* ------------------------------------------------------------------ *)
(* Key derivation                                                      *)
(* ------------------------------------------------------------------ *)

(** [kem_from_seed ~rho ~seed ~rho_id]: (sigma, z, x) = KDF(seed, "mkem/kg",
    L = 96), s_hat/e_hat from PRF(sigma, 0..2 / 3..5), t_hat = A o s_hat +
    e_hat, sk_x = clamp(x), pk_x = X25519(sk_x, 9), kid. *)
let kem_from_seed ~(rho : string) ~(seed : string) ~(rho_id : string)
    : (secret_key * string, error) result =
  if String.length seed <> sk_seed_bytes then Error Seed_length
  else if String.length rho <> rho_bytes then Error Rho_length
  else if derive_rho_id rho <> rho_id then Error Rho_mismatch
  else begin
    let okm = Domain.kdf ~label:"mkem/kg" [] seed 96 in
    let sigma = String.sub okm 0 32 in
    let z = String.sub okm 32 32 in
    let x = String.sub okm 64 32 in
    let a = Mlkem.Internal.matrix_from_rho rho in
    let s = Array.init 3 (fun i -> Mlkem.Internal.cbd 2 (Domain.prf sigma i)) in
    let e = Array.init 3 (fun i -> Mlkem.Internal.cbd 2 (Domain.prf sigma (3 + i))) in
    let s_hat = Array.map Mlkem.Internal.ntt s in
    let e_hat = Array.map Mlkem.Internal.ntt e in
    let prod = Mlkem.Internal.matrix_mul_vec a s_hat in
    let t_hat =
      Array.init 3 (fun i -> Mlkem.Internal.poly_add prod.(i) e_hat.(i))
    in
    let sk_x = X25519.clamp x in
    let pk_x = X25519.scalarmult ~scalar:sk_x ~u:X25519.base_u in
    let pk = pk_prefix ^ Mlkem.Internal.encode12_vec t_hat ^ pk_x in
    let h_pk = Domain.h_sha3 pk in
    let kid = derive_kid ~rho_id ~pk in
    Ok
      ( { rho; rho_id; s_hat; t_hat; z; sk_x; pk; h_pk; kid; seed },
        pk )
  end

(** [kem_generate ~rho ~rho_id ~random]: draw a fresh 32-byte seed. *)
let kem_generate ~(rho : string) ~(rho_id : string) ~(random : int -> string)
    : (secret_key * string, error) result =
  if String.length rho <> rho_bytes then Error Rho_length
  else if derive_rho_id rho <> rho_id then Error Rho_mismatch
  else begin
    let seed = random sk_seed_bytes in
    if String.length seed <> sk_seed_bytes then Error Randomness_length
    else kem_from_seed ~rho ~seed ~rho_id
  end

(* ------------------------------------------------------------------ *)
(* Shared lattice helpers                                              *)
(* ------------------------------------------------------------------ *)

(* c1 = ByteEncode10(Compress10(INTT(A^T o r_hat) + e1)).  [c1_of_a] takes an
   already-expanded A so decapsulation does not rebuild the matrix per entry. *)
let c1_of_a ~(a : Mlkem.matrix) ~(r_hat : Mlkem.vec) ~(e1 : Mlkem.vec) : string =
  let u_hat = Mlkem.Internal.matrix_transpose_mul_vec a r_hat in
  let out = Bytes.create c1_bytes in
  for i = 0 to 2 do
    let u = Mlkem.Internal.poly_add (Mlkem.Internal.intt u_hat.(i)) e1.(i) in
    let packed =
      Mlkem.Internal.byte_encode 10 (Array.map (Mlkem.Internal.compress 10) u)
    in
    Bytes.blit_string packed 0 out (320 * i) 320
  done;
  Bytes.unsafe_to_string out

let shared_c1 ~(rho : string) ~(r_hat : Mlkem.vec) ~(e1 : Mlkem.vec) : string =
  c1_of_a ~a:(Mlkem.Internal.matrix_from_rho rho) ~r_hat ~e1

(* c2 = ByteEncode4(Compress4(INTT(t_hat^T o r_hat) + e2 + Decompress1(m))). *)
let shared_c2 ~(t_hat : Mlkem.vec) ~(r_hat : Mlkem.vec) ~(e2 : Mlkem.poly)
    ~(m : string) : string =
  let mu =
    Array.map (Mlkem.Internal.decompress 1) (Mlkem.Internal.byte_decode 1 m)
  in
  let v =
    Mlkem.Internal.poly_add
      (Mlkem.Internal.poly_add
         (Mlkem.Internal.intt (Mlkem.Internal.dot t_hat r_hat))
         e2)
      mu
  in
  Mlkem.Internal.byte_encode 4 (Array.map (Mlkem.Internal.compress 4) v)

(* ------------------------------------------------------------------ *)
(* Encapsulation (§3.7.2)                                              *)
(* ------------------------------------------------------------------ *)

(* The shared part: m -> sigma_r -> (r_hat, e1) -> c1.  sigma_r is returned as
   a freshly allocated Bytes so the caller can zeroize it. *)
let encap_core ~(rho : string) ~(ctx : Nmcbor.t) ~(m : string)
    : Bytes.t * Mlkem.vec * Mlkem.vec * string =
  let sigma_b = Bytes.create 32 in
  Bytes.blit_string (Domain.gm "coins" [ Nmcbor.Bytes m; ctx ]) 0 sigma_b 0 32;
  let sigma_r = Bytes.unsafe_to_string sigma_b in
  let r = Array.init 3 (fun i -> Mlkem.Internal.cbd 2 (Domain.prf sigma_r i)) in
  let e1 =
    Array.init 3 (fun i -> Mlkem.Internal.cbd 2 (Domain.prf sigma_r (3 + i)))
  in
  let r_hat = Array.map Mlkem.Internal.ntt r in
  let c1 = shared_c1 ~rho ~r_hat ~e1 in
  (sigma_b, r_hat, e1, c1)

(* Shared body of [encap] and [Internal.encap_derand]: both randoms already in
   hand. *)
let encap_with ~(rho : string) ~(rho_id : string) ~(pks : string list)
    ~(ctx : Nmcbor.t) ~(m : string) ~(esk : string)
    : (header * (string * string) list, error) result =
  let m_b = Bytes.of_string m in
  let esk_b = Bytes.of_string esk in
  let sigma_b, r_hat, _e1, c1 = encap_core ~rho ~ctx ~m:(Bytes.unsafe_to_string m_b) in
  let sigma_r = Bytes.unsafe_to_string sigma_b in
  let kpq = k_pq_of ~m:(Bytes.unsafe_to_string m_b) ~c1 ~ctx in
  let sk_x = X25519.clamp (Bytes.unsafe_to_string esk_b) in
  let epk = X25519.scalarmult ~scalar:sk_x ~u:X25519.base_u in
  (* Per recipient: decode t_hat, derive e2_i, compute c2_i and the X25519
     share.  Any all-zero share aborts the whole group (§3.7.2). *)
  let rec loop acc = function
    | [] -> Ok (List.rev acc)
    | pk :: rest -> (
        let kid = derive_kid ~rho_id ~pk in
        let h_pk = Domain.h_sha3 pk in
        let t_hat = Mlkem.Internal.decode12_vec (String.sub pk 2 1152) in
        let e2 = Mlkem.Internal.cbd 2 (Domain.prf_e2 sigma_r h_pk) in
        let c2 =
          shared_c2 ~t_hat ~r_hat ~e2 ~m:(Bytes.unsafe_to_string m_b)
        in
        match X25519.shared ~scalar:sk_x ~peer:(String.sub pk 1154 32) with
        | Error `Low_order | Error `Bad_scalar | Error `Bad_peer ->
            Error Low_order_public_key
        | Ok ss_x ->
            let ss = comb ~rho ~k_pq:kpq ~ss_x ~c1 ~c2 ~epk ~pk ~ctx in
            loop ((kid, c2, ss) :: acc) rest)
  in
  match loop [] pks with
  | Error e -> Error e
  | Ok triples ->
      let entries = List.map (fun (kid, c2, _) -> (kid, c2)) triples in
      let hdr = { kem = kem_id; rho_id; ctx; c1; epk; entries } in
      (* Best-effort zeroisation of the transient secrets we own. *)
      Bytes_util.zeroize m_b;
      Bytes_util.zeroize esk_b;
      Bytes_util.zeroize sigma_b;
      Array.iter (fun p -> Array.fill p 0 256 0) r_hat;
      Ok (hdr, List.map (fun (kid, _, ss) -> (kid, ss)) triples)

(** [encap ~rho ~rho_id ~pks ~ctx ~random]: the §3.7.2 encapsulation.

    Requires 1 <= N <= 64 distinct 1186-byte 0xFF01 public keys whose
    coefficients are all below q (checked by the verified [NmMkem.group_ok]);
    m and esk come from [random].  Returns the header and the per-recipient
    [(kid, ss)] list in the same order as [pks]; the group id is
    [grp_id header].  Aborts the whole encapsulation if any X25519 shared
    secret is all zero. *)
let encap ~(rho : string) ~(rho_id : string) ~(pks : string list)
    ~(ctx : Nmcbor.t) ~(random : int -> string)
    : (header * (string * string) list, error) result =
  if String.length rho <> rho_bytes then Error Rho_length
  else if derive_rho_id rho <> rho_id then Error Rho_mismatch
  else
    match check_group pks with
    | Error e -> Error e
    | Ok () -> (
        let m = random 32 in
        let esk = random 32 in
        if String.length m <> 32 || String.length esk <> 32 then
          Error Randomness_length
        else match encap_with ~rho ~rho_id ~pks ~ctx ~m ~esk with
          | Ok (hdr, ss) -> Ok (hdr, ss)
          | Error e -> Error e)

(* ------------------------------------------------------------------ *)
(* Decapsulation (§3.7.2)                                              *)
(* ------------------------------------------------------------------ *)

(** [decap ~sk ~header]: for every header entry whose kid equals [sk.kid]
    (all of them are tried, so a forged duplicate cannot shadow the real one),
    recover m', recompute c1' and c2' and select the true K_pq or
    J_m("reject", z, c1, c2, ctx) with a constant-time mask.  Returns one
    32-byte shared secret per matching entry.  A ciphertext mismatch is an
    implicit rejection, never an error; only a wrong kem id or rho_id is an
    explicit error. *)
let decap ~(sk : secret_key) ~(header : header) : (string list, error) result =
  if header.kem <> kem_id then Error Header_kem
  else if header.rho_id <> sk.rho_id then Error Header_rho_mismatch
  else begin
    (* The s_hat^T o NTT(u) part depends only on the shared c1. *)
    let u =
      Array.init 3 (fun i ->
          Array.map (Mlkem.Internal.decompress 10)
            (Mlkem.Internal.byte_decode 10
               (String.sub header.c1 (320 * i) 320)))
    in
    let u_hat = Array.map Mlkem.Internal.ntt u in
    let su = Mlkem.Internal.intt (Mlkem.Internal.dot sk.s_hat u_hat) in
    let a = Mlkem.Internal.matrix_from_rho sk.rho in
    let rec loop acc = function
      | [] -> Ok (List.rev acc)
      | (kid, c2) :: rest ->
          if kid <> sk.kid then loop acc rest
          else begin
            let v =
              Array.map (Mlkem.Internal.decompress 4)
                (Mlkem.Internal.byte_decode 4 c2)
            in
            let w = Mlkem.Internal.poly_sub v su in
            let m' =
              Mlkem.Internal.byte_encode 1
                (Array.map (Mlkem.Internal.compress 1) w)
            in
            (* Recompute both c1' and c2' from m' and the header ctx. *)
            let sigma_b = Bytes.create 32 in
            Bytes.blit_string
              (Domain.gm "coins" [ Nmcbor.Bytes m'; header.ctx ])
              0 sigma_b 0 32;
            let sigma_r = Bytes.unsafe_to_string sigma_b in
            let r =
              Array.init 3 (fun i -> Mlkem.Internal.cbd 2 (Domain.prf sigma_r i))
            in
            let e1 =
              Array.init 3 (fun i ->
                  Mlkem.Internal.cbd 2 (Domain.prf sigma_r (3 + i)))
            in
            let r_hat = Array.map Mlkem.Internal.ntt r in
            let c1' = c1_of_a ~a ~r_hat ~e1 in
            let e2 = Mlkem.Internal.cbd 2 (Domain.prf_e2 sigma_r sk.h_pk) in
            let c2' = shared_c2 ~t_hat:sk.t_hat ~r_hat ~e2 ~m:m' in
            let acc_diff =
              Mlkem.Internal.diff header.c1 c1' lor Mlkem.Internal.diff c2 c2'
            in
            let mask = Mlkem.Internal.eq_mask acc_diff in
            let k_ok = k_pq_of ~m:m' ~c1:header.c1 ~ctx:header.ctx in
            let k_rej =
              Domain.jm "reject"
                [ Nmcbor.Bytes sk.z;
                  Nmcbor.Bytes header.c1;
                  Nmcbor.Bytes c2;
                  header.ctx ]
            in
            let kpq = Mlkem.Internal.select_bytes ~mask k_ok k_rej in
            let ss_x = X25519.scalarmult ~scalar:sk.sk_x ~u:header.epk in
            let ss =
              comb ~rho:sk.rho ~k_pq:kpq ~ss_x ~c1:header.c1 ~c2
                ~epk:header.epk ~pk:sk.pk ~ctx:header.ctx
            in
            Bytes_util.zeroize sigma_b;
            loop (ss :: acc) rest
          end
    in
    loop [] header.entries
  end

(* ------------------------------------------------------------------ *)
(* Internal hooks (tests only; never exported through the ABI)         *)
(* ------------------------------------------------------------------ *)

module Internal = struct
  (** [encap_derand ~rho ~rho_id ~pks ~ctx ~m ~esk] is [encap] with both
      randoms injected: the §3.7.6 KAT hook (the fixed vector must pin esk,
      otherwise the F4 class of bug is untestable). *)
  let encap_derand ~(rho : string) ~(rho_id : string) ~(pks : string list)
      ~(ctx : Nmcbor.t) ~(m : string) ~(esk : string)
      : (header * (string * string) list, error) result =
    if String.length rho <> rho_bytes then Error Rho_length
    else if derive_rho_id rho <> rho_id then Error Rho_mismatch
    else if String.length m <> 32 || String.length esk <> 32 then
      Error Randomness_length
    else
      match check_group pks with
      | Error e -> Error e
      | Ok () -> encap_with ~rho ~rho_id ~pks ~ctx ~m ~esk

  (** [sigma_r_of ~m ~ctx] is the shared-coins derivation, exposed so the
      cross-check with [Mlkem]'s K-PKE can recompute it independently. *)
  let sigma_r_of ~(m : string) ~(ctx : Nmcbor.t) : string =
    String.sub (Domain.gm "coins" [ Nmcbor.Bytes m; ctx ]) 0 32

  let k_pq = k_pq_of
  let comb = comb
  let derive_kid = derive_kid
  let derive_rho_id = derive_rho_id
  let header_to_cbor = header_to_cbor
  let header_of_cbor = header_of_cbor
  let grp_id = grp_id
  let bytes_of_string = bytes_of_string
  let diff = Mlkem.Internal.diff
  let eq_mask = Mlkem.Internal.eq_mask
  let select_bytes = Mlkem.Internal.select_bytes
end