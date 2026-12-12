(* Signed manifest baseline (docs/CRYPTO-CORE.md §16.1). *)

let ( let* ) = Wire.( let* )

type archive_ref = { kid : string; pk : string }
type rho_entry = { gen : int; rho_id : string; rho : string }
type mkem_config = { kem_id : int; current : string; rhos : rho_entry list }

type release_pin = {
  sigstore_identity : string;
  release_key_pub : string;
  min_version : string;
  nmcore_exports_hash : string;
}

type vault_entry = { e : int; vv : int; kid : string }
type dkim_state = Active | Nulled | Published

type dkim_entry = {
  cert_hash : string;
  sel_ed : string;
  sel_rsa : string;
  state : dkim_state;
}

type dns_trust = { root_ksk : string list }
type lc_trust = { epoch : int; root : string; slot : int }

type t = {
  v : int;
  gen : int;
  seq : int;
  not_after_slot : int;
  ik_pub : string;
  archive : archive_ref;
  mkem : mkem_config;
  release_pin : release_pin;
  suites : int list;
  certs : string list;
  grants : string list;
  vault : vault_entry list;
  dkim : dkim_entry list;
  dns_trust : dns_trust;
  lc_trust : lc_trust;
  log_head : string;
}

type signed = { base : t; signature : string }

type error =
  | Malformed of string
  | Bad_version
  | Bad_length of string
  | Bad_kem_id
  | Missing_current_rho
  | Bad_signature
  | Rollback

let error_to_string = function
  | Malformed f -> "manifest: malformed field " ^ f
  | Bad_version -> "manifest: unsupported version (expected 3)"
  | Bad_length f -> "manifest: wrong byte length for " ^ f
  | Bad_kem_id -> "manifest: unsupported kem_id (expected 0xFF01)"
  | Missing_current_rho -> "manifest: current rho_id not found in rhos list"
  | Bad_signature -> "manifest: IK signature verification failed"
  | Rollback -> "manifest: (gen, seq) regressed relative to previous baseline"

let err f = Malformed f

let dkim_state_to_text = function
  | Active -> "active"
  | Nulled -> "nulled"
  | Published -> "published"

let dkim_state_of_text = function
  | "active" -> Some Active
  | "nulled" -> Some Nulled
  | "published" -> Some Published
  | _ -> None

let validate (m : t) : (unit, error) result =
  if m.v <> 3 then Error Bad_version
  else if m.gen < 0 || m.seq < 0 || m.not_after_slot < 0 then Error (Malformed "counters")
  else if String.length m.ik_pub <> 32 then Error (Bad_length "ik_pub")
  else if String.length m.archive.kid <> 16 then Error (Bad_length "archive.kid")
  else if String.length m.archive.pk <> 1186 then Error (Bad_length "archive.pk")
  else if m.mkem.kem_id <> 0xFF01 then Error Bad_kem_id
  else if String.length m.mkem.current <> 8 then Error (Bad_length "mkem.current")
  else if
    not
      (List.for_all
         (fun (r : rho_entry) ->
           r.gen >= 0 && String.length r.rho_id = 8 && String.length r.rho = 32)
         m.mkem.rhos)
  then Error (Bad_length "mkem.rhos")
  else if not (List.exists (fun r -> r.rho_id = m.mkem.current) m.mkem.rhos) then
    Error Missing_current_rho
  else if String.length m.release_pin.release_key_pub <> 32 then
    Error (Bad_length "release_pin.release_key_pub")
  else if String.length m.release_pin.nmcore_exports_hash <> 32 then
    Error (Bad_length "release_pin.nmcore_exports_hash")
  else if
    not (List.for_all (fun v -> v.e >= 0 && v.vv >= 0 && String.length v.kid = 16) m.vault)
  then Error (Bad_length "vault")
  else if not (List.for_all (fun d -> String.length d.cert_hash = 32) m.dkim) then
    Error (Bad_length "dkim.cert_hash")
  else if m.lc_trust.epoch < 0 || m.lc_trust.slot < 0 then Error (Malformed "lc_trust")
  else if String.length m.lc_trust.root <> 32 then Error (Bad_length "lc_trust.root")
  else if String.length m.log_head <> 32 then Error (Bad_length "log_head")
  else Ok ()

let to_cbor (m : t) : Nmcbor.t =
  let open Nmcbor in
  let rho_cbor (r : rho_entry) =
    Map [ (Text "gen", Int r.gen); (Text "rho_id", Bytes r.rho_id); (Text "rho", Bytes r.rho) ]
  in
  let vault_cbor v =
    Map [ (Text "e", Int v.e); (Text "vv", Int v.vv); (Text "kid", Bytes v.kid) ]
  in
  let dkim_cbor d =
    Map
      [
        (Text "cert_hash", Bytes d.cert_hash);
        (Text "sel_ed", Text d.sel_ed);
        (Text "sel_rsa", Text d.sel_rsa);
        (Text "state", Text (dkim_state_to_text d.state));
      ]
  in
  Map
    [
      (Text "v", Int m.v);
      (Text "gen", Int m.gen);
      (Text "seq", Int m.seq);
      (Text "not_after_slot", Int m.not_after_slot);
      (Text "ik_pub", Bytes m.ik_pub);
      ( Text "archive",
        Map [ (Text "kid", Bytes m.archive.kid); (Text "pk", Bytes m.archive.pk) ] );
      ( Text "mkem",
        Map
          [
            (Text "kem_id", Int m.mkem.kem_id);
            (Text "current", Bytes m.mkem.current);
            (Text "rhos", Array (List.map rho_cbor m.mkem.rhos));
          ] );
      ( Text "release_pin",
        Map
          [
            (Text "sigstore_identity", Text m.release_pin.sigstore_identity);
            (Text "release_key_pub", Bytes m.release_pin.release_key_pub);
            (Text "min_version", Text m.release_pin.min_version);
            (Text "nmcore_exports_hash", Bytes m.release_pin.nmcore_exports_hash);
          ] );
      (Text "suites", Array (List.map (fun s -> Int s) m.suites));
      (Text "certs", Array (List.map (fun b -> Bytes b) m.certs));
      (Text "grants", Array (List.map (fun b -> Bytes b) m.grants));
      (Text "vault", Array (List.map vault_cbor m.vault));
      (Text "dkim", Array (List.map dkim_cbor m.dkim));
      ( Text "dns_trust",
        Map [ (Text "root_ksk", Array (List.map (fun b -> Bytes b) m.dns_trust.root_ksk)) ] );
      ( Text "lc_trust",
        Map
          [
            (Text "epoch", Int m.lc_trust.epoch);
            (Text "root", Bytes m.lc_trust.root);
            (Text "slot", Int m.lc_trust.slot);
          ] );
      (Text "log_head", Bytes m.log_head);
    ]

let map_list f xs =
  let rec go acc = function
    | [] -> Ok (List.rev acc)
    | x :: tl ->
        let* y = f x in
        go (y :: acc) tl
  in
  go [] xs

let get_array ~err kvs k =
  match Wire.find k kvs with Some (Nmcbor.Array l) -> Ok l | _ -> Error (err k)

let of_cbor (c : Nmcbor.t) : (t, error) result =
  match c with
  | Nmcbor.Map kvs ->
      let* () =
        Wire.check_keys ~err
          ~required:
            [
              "v";
              "gen";
              "seq";
              "not_after_slot";
              "ik_pub";
              "archive";
              "mkem";
              "release_pin";
              "suites";
              "certs";
              "grants";
              "vault";
              "dkim";
              "dns_trust";
              "lc_trust";
              "log_head";
            ]
          ~optional:[] kvs
      in
      let* v = Wire.get_int ~err kvs "v" in
      let* gen = Wire.get_int ~err kvs "gen" in
      let* seq = Wire.get_int ~err kvs "seq" in
      let* not_after_slot = Wire.get_int ~err kvs "not_after_slot" in
      let* ik_pub = Wire.get_bytes ~err kvs "ik_pub" in
      let* arch_kvs = Wire.get_map ~err kvs "archive" in
      let* () = Wire.check_keys ~err ~required:[ "kid"; "pk" ] ~optional:[] arch_kvs in
      let* arch_kid = Wire.get_bytes ~err arch_kvs "kid" in
      let* arch_pk = Wire.get_bytes ~err arch_kvs "pk" in
      let* mkem_kvs = Wire.get_map ~err kvs "mkem" in
      let* () =
        Wire.check_keys ~err ~required:[ "kem_id"; "current"; "rhos" ] ~optional:[] mkem_kvs
      in
      let* kem_id = Wire.get_int ~err mkem_kvs "kem_id" in
      let* current = Wire.get_bytes ~err mkem_kvs "current" in
      let* rhos_raw = get_array ~err mkem_kvs "rhos" in
      let* rhos =
        map_list
          (function
            | Nmcbor.Map r ->
                let* () =
                  Wire.check_keys ~err ~required:[ "gen"; "rho_id"; "rho" ] ~optional:[] r
                in
                let* rg = Wire.get_int ~err r "gen" in
                let* rid = Wire.get_bytes ~err r "rho_id" in
                let* rv = Wire.get_bytes ~err r "rho" in
                Ok { gen = rg; rho_id = rid; rho = rv }
            | _ -> Error (Malformed "mkem.rhos"))
          rhos_raw
      in
      let* rp_kvs = Wire.get_map ~err kvs "release_pin" in
      let* () =
        Wire.check_keys ~err
          ~required:
            [ "sigstore_identity"; "release_key_pub"; "min_version"; "nmcore_exports_hash" ]
          ~optional:[] rp_kvs
      in
      let* sigstore_identity = Wire.get_text ~err rp_kvs "sigstore_identity" in
      let* release_key_pub = Wire.get_bytes ~err rp_kvs "release_key_pub" in
      let* min_version = Wire.get_text ~err rp_kvs "min_version" in
      let* nmcore_exports_hash = Wire.get_bytes ~err rp_kvs "nmcore_exports_hash" in
      let* suites_raw = get_array ~err kvs "suites" in
      let* suites =
        map_list
          (function Nmcbor.Int i -> Ok i | _ -> Error (Malformed "suites"))
          suites_raw
      in
      let* certs = Wire.get_bytes_list ~err kvs "certs" in
      let* grants = Wire.get_bytes_list ~err kvs "grants" in
      let* vault_raw = get_array ~err kvs "vault" in
      let* vault =
        map_list
          (function
            | Nmcbor.Map vm ->
                let* () = Wire.check_keys ~err ~required:[ "e"; "vv"; "kid" ] ~optional:[] vm in
                let* e = Wire.get_int ~err vm "e" in
                let* vv = Wire.get_int ~err vm "vv" in
                let* kid = Wire.get_bytes ~err vm "kid" in
                Ok { e; vv; kid }
            | _ -> Error (Malformed "vault"))
          vault_raw
      in
      let* dkim_raw = get_array ~err kvs "dkim" in
      let* dkim =
        map_list
          (function
            | Nmcbor.Map dm ->
                let* () =
                  Wire.check_keys ~err
                    ~required:[ "cert_hash"; "sel_ed"; "sel_rsa"; "state" ]
                    ~optional:[] dm
                in
                let* cert_hash = Wire.get_bytes ~err dm "cert_hash" in
                let* sel_ed = Wire.get_text ~err dm "sel_ed" in
                let* sel_rsa = Wire.get_text ~err dm "sel_rsa" in
                let* st_s = Wire.get_text ~err dm "state" in
                let* state =
                  match dkim_state_of_text st_s with
                  | Some s -> Ok s
                  | None -> Error (Malformed "dkim.state")
                in
                Ok { cert_hash; sel_ed; sel_rsa; state }
            | _ -> Error (Malformed "dkim"))
          dkim_raw
      in
      let* dns_kvs = Wire.get_map ~err kvs "dns_trust" in
      let* () = Wire.check_keys ~err ~required:[ "root_ksk" ] ~optional:[] dns_kvs in
      let* root_ksk = Wire.get_bytes_list ~err dns_kvs "root_ksk" in
      let* lc_kvs = Wire.get_map ~err kvs "lc_trust" in
      let* () =
        Wire.check_keys ~err ~required:[ "epoch"; "root"; "slot" ] ~optional:[] lc_kvs
      in
      let* lc_epoch = Wire.get_int ~err lc_kvs "epoch" in
      let* lc_root = Wire.get_bytes ~err lc_kvs "root" in
      let* lc_slot = Wire.get_int ~err lc_kvs "slot" in
      let* log_head = Wire.get_bytes ~err kvs "log_head" in
      let m =
        {
          v;
          gen;
          seq;
          not_after_slot;
          ik_pub;
          archive = { kid = arch_kid; pk = arch_pk };
          mkem = { kem_id; current; rhos };
          release_pin =
            { sigstore_identity; release_key_pub; min_version; nmcore_exports_hash };
          suites;
          certs;
          grants;
          vault;
          dkim;
          dns_trust = { root_ksk };
          lc_trust = { epoch = lc_epoch; root = lc_root; slot = lc_slot };
          log_head;
        }
      in
      let* () = validate m in
      Ok m
  | _ -> Error (Malformed "root")

let encode m = Nmcbor.encode (to_cbor m)

let decode raw =
  match Nmcbor.decode raw with
  | Error _ -> Error (Malformed "cbor")
  | Ok c -> of_cbor c

let signed_to_cbor s =
  Nmcbor.Map
    [ (Nmcbor.Text "base", to_cbor s.base); (Nmcbor.Text "sig", Nmcbor.Bytes s.signature) ]

let signed_of_cbor = function
  | Nmcbor.Map kvs ->
      let* () = Wire.check_keys ~err ~required:[ "base"; "sig" ] ~optional:[] kvs in
      let* base_cbor =
        match Wire.find "base" kvs with Some b -> Ok b | None -> Error (Malformed "base")
      in
      let* base = of_cbor base_cbor in
      let* signature = Wire.get_bytes ~err kvs "sig" in
      if String.length signature <> 64 then Error (Bad_length "sig")
      else Ok { base; signature }
  | _ -> Error (Malformed "signed")

let encode_signed s = Nmcbor.encode (signed_to_cbor s)

let decode_signed raw =
  match Nmcbor.decode raw with
  | Error _ -> Error (Malformed "cbor")
  | Ok c -> signed_of_cbor c

let sign ~ik_seed (base : t) : (signed, error) result =
  if String.length ik_seed <> 32 then Error (Bad_length "ik_seed")
  else
    let* () = validate base in
    let pub = Nmcore.Ed25519.public_of_seed ik_seed in
    if not (Nmcore.Bytes_util.equal_ct pub base.ik_pub) then Error Bad_signature
    else
      let msg = Nmcore.Domain.sig_input "manifest" (Nmcbor.Bytes (encode base)) in
      let signature = Nmcore.Ed25519.sign ~seed:ik_seed ~msg in
      Ok { base; signature }

let verify ~expected_ik_pub (s : signed) : (unit, error) result =
  if String.length expected_ik_pub <> 32 then Error (Bad_length "expected_ik_pub")
  else if String.length s.signature <> 64 then Error (Bad_length "sig")
  else
    let* () = validate s.base in
    if not (Nmcore.Bytes_util.equal_ct expected_ik_pub s.base.ik_pub) then
      Error Bad_signature
    else
      let msg = Nmcore.Domain.sig_input "manifest" (Nmcbor.Bytes (encode s.base)) in
      if Nmcore.Ed25519.verify_bool ~pub:expected_ik_pub ~msg ~signature:s.signature then
        Ok ()
      else Error Bad_signature

let check_monotonic ~prev ~next =
  if next.gen > prev.gen then Ok ()
  else if next.gen = prev.gen && next.seq >= prev.seq then Ok ()
  else Error Rollback

let find_rho m ~rho_id =
  match List.find_opt (fun r -> r.rho_id = rho_id) m.mkem.rhos with
  | Some r -> Some r.rho
  | None -> None
