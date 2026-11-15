(* Window derivation for sub-certificates (spec §6.2).

   The formulas, byte for byte (labels are §3.2 CBOR arrays; no ad-hoc string
   concatenation):

     seed     = KDF(secret(p), "cert/seed",
                     [H("cert-sans-root", c \ {pk_root}); holder.sig_pub;
                      k; w_first; w_last], salt = anchor.root)
     s_wlast  = KDF(seed, "cert/tip")
     s_{w-1}  = KDF(s_w, "cert/step", [w])          (the source window index)
     kem_seed = KDF(s_w, "cert/kem", [w])
     (sk_w,pk_w) = kem_from_seed(kem_seed, RHO)
     deleg_w  = KDF(s_w, "cert/deleg", [w])
     leaf_w   = SHA-256(0x00 || u64be(w) || pk_w)   (RFC 6962, Merkle)
     pk_root  = MTH(leaf_{w_first..w_last})

   The same function derives every role: a device chain (k = 11), an agent
   chain (k = 6) and an ingest chain (k = 11) differ only in their inputs.  The
   Root is *not* derived here: its secret is K_cert, supplied by the caller
   (§6.1/§6.2), and [deleg_for_child] with `parent_k = 32` documents that the
   Root delegation is K_cert itself.

   The tip route exists for a holder that received only `s_wlast` (§6.2's
   `NMC(ctx="cert/seed", ...)`): [from_tip] regenerates the identical windows
   backwards.  A test compares both routes byte for byte. *)

type window = {
  w : int;
  s : string;  (** chain secret s_w *)
  deleg : string;  (** deleg_w, the parent secret a child of window w uses *)
  sk : string;  (** the 32-byte mKEM seed: the persistence form of sk_w *)
  pk : string;  (** pk_w, 1186 bytes *)
}

type t = {
  seed : string;  (** empty on the {!from_tip} route, which cannot know it *)
  s_wlast : string;
  windows : window list;  (** ascending window order *)
  pk_root : string;  (** RFC 6962 MTH over the windows *)
}

type error =
  | Seed_material
  | Secret_length
  | Rho_length
  | Salt_length
  | Window_order
  | Too_many_windows
  | Count
  | Window_out_of_range
  | Bad_not_after
  | Kem of Nmcore.Mkem.error

let error_to_string = function
  | Seed_material -> "cert_chain: seed material is not (32-byte hash, 32-byte key)"
  | Secret_length -> "cert_chain: parent secret is not 32 bytes"
  | Rho_length -> "cert_chain: rho is not 32 bytes"
  | Salt_length -> "cert_chain: relaunch salt is not 32 bytes"
  | Window_order -> "cert_chain: w_first > w_last"
  | Too_many_windows -> "cert_chain: too many windows requested"
  | Count -> "cert_chain: count must be at least 1"
  | Window_out_of_range -> "cert_chain: child deadline falls outside the parent windows"
  | Bad_not_after -> "cert_chain: child not_after must be positive"
  | Kem e -> "cert_chain: mKEM key derivation failed: " ^ Nmcore.Mkem.error_to_string e

let secret_len = 32
let rho_len = 32
let salt_len = 32
let pk_len = 1186
let max_windows = 4096

(* Fixed 32-byte outputs; a wrong length is a programmer error in
   Nmcore.Domain.kdf and cannot be reached with these constants. *)
let kdf ?salt ~label fields ikm = Nmcore.Domain.kdf ?salt ~label fields ikm 32

let to_domain ~k ~w_first ~w_last (sans_root, holder_sig) =
  [
    Nmcbor.Bytes sans_root;
    Nmcbor.Bytes holder_sig;
    Nmcbor.Int k;
    Nmcbor.Int w_first;
    Nmcbor.Int w_last;
  ]

let seed_of ~relaunch_salt ~k ~w_first ~w_last ~seed_material secret_parent =
  kdf ~salt:relaunch_salt ~label:"cert/seed"
    (to_domain ~k ~w_first ~w_last seed_material)
    secret_parent

let tip_of seed = kdf ~label:"cert/tip" [] seed
let step ~w s = kdf ~label:"cert/step" [ Nmcbor.Int w ] s
let kem_seed ~w s = kdf ~label:"cert/kem" [ Nmcbor.Int w ] s
let deleg ~w s = kdf ~label:"cert/deleg" [ Nmcbor.Int w ] s

(** Derive the ascending window list from `s_wlast`, using the same downward
    recurrence both routes share. *)
let windows_backwards ~(rho : string) ~(w_last : int) ~(count : int)
    ~(s_wlast : string) : (window list, error) result =
  let w_first = w_last - count + 1 in
  if w_first < 0 then Error Window_out_of_range
  else
    let rho_id = Nmcore.Mkem.derive_rho_id rho in
    let rec go w s acc =
      let kem_seed = kem_seed ~w s in
      match Nmcore.Mkem.kem_from_seed ~rho ~seed:kem_seed ~rho_id with
      | Error e -> Error (Kem e)
      | Ok (_, pk) ->
          let deleg = deleg ~w s in
          let win = { w; s; deleg; sk = kem_seed; pk } in
          if w = w_first then Ok (win :: acc)
          else go (w - 1) (step ~w s) (win :: acc)
    in
    go w_last s_wlast []

let pk_root_of windows = Merkle.pk_root_of_pks ~w_first:(List.hd windows).w
                           (List.map (fun w -> w.pk) windows)

(** §6.2 from the parent secret.  [seed_material] is
    [(H("cert-sans-root", c), c.holder.sig_pub)] and [relaunch_salt] is
    [c.anchor.root]. *)
let derive_chain ~(rho : string) ~(k : int) ~(w_first : int) ~(w_last : int)
    ~(relaunch_salt : string) ~(seed_material : string * string)
    (secret_parent : string) : (t, error) result =
  let sans_root, holder_sig = seed_material in
  if String.length sans_root <> 32 || String.length holder_sig <> 32 then
    Error Seed_material
  else if String.length secret_parent <> secret_len then Error Secret_length
  else if String.length rho <> rho_len then Error Rho_length
  else if String.length relaunch_salt <> salt_len then Error Salt_length
  else if k < 0 || k > 32 then Error Window_order
  else if w_first > w_last then Error Window_order
  else if w_last - w_first + 1 > max_windows then Error Too_many_windows
  else
    let seed =
      seed_of ~relaunch_salt ~k ~w_first ~w_last ~seed_material secret_parent
    in
    let s_wlast = tip_of seed in
    match windows_backwards ~rho ~w_last ~count:(w_last - w_first + 1) ~s_wlast with
    | Error e -> Error e
    | Ok windows ->
        let pk_root = pk_root_of windows in
        Ok { seed; s_wlast; windows; pk_root }

(** The tip route: the same windows, regenerated from `s_wlast` alone.  [seed]
    is empty because this route never sees it. *)
let from_tip ~(rho : string) ~(k : int) ~(w_last : int) ~(count : int)
    ~(s_wlast : string) : (t, error) result =
  if k < 0 || k > 32 then Error Window_order
  else if count < 1 then Error Count
  else if count > max_windows then Error Too_many_windows
  else if String.length rho <> rho_len then Error Rho_length
  else if String.length s_wlast <> secret_len then Error Secret_length
  else
    match windows_backwards ~rho ~w_last ~count ~s_wlast with
    | Error e -> Error e
    | Ok windows ->
        Ok { seed = ""; s_wlast; windows; pk_root = pk_root_of windows }

(** [deleg_for_child ~parent_k ~parent_windows ~child_not_after] is the §6.2
    rule `pw = (c.not_after - 1) >> p.k`.  For the Root, `parent_k = 32` and no
    window list exists: the Root's secret is K_cert, which the caller supplies
    directly (the Coq model represents Root as k = 32). *)
let deleg_for_child ~(parent_k : int) ~(parent_windows : window list)
    ~(child_not_after : int) : (string, error) result =
  if parent_k < 0 || parent_k > 32 then Error Window_order
  else if child_not_after <= 0 then Error Bad_not_after
  else
    let pw = NmTime.win (child_not_after - 1) parent_k in
    match List.find_opt (fun w -> w.w = pw) parent_windows with
    | Some w -> Ok w.deleg
    | None -> Error Window_out_of_range

(** Convenience: derive the chain named by an already-built certificate.  The
    certificate must not carry `pk_root` yet (the chain computes it); role is
    deliberately not inspected ([k], [w_first], [w_last] and [anchor.root] are
    all the derivation sees). *)
let derive_for_cert ~(rho : string) ~(cert : Cert.t) ~(secret_parent : string) :
    (t, error) result =
  derive_chain ~rho ~k:cert.k ~w_first:cert.w_first ~w_last:cert.w_last
    ~relaunch_salt:cert.anchor.root
    ~seed_material:(Cert.hash_sans_root cert, cert.holder.sig_pub)
    secret_parent
