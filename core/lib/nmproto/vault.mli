(** Root key hierarchy, vault key wrapping, and DKIM selector derivation
    (docs/CRYPTO-CORE.md §5.1, §7.2–§7.3, §8.1, §12.1). *)

type root_keys = {
  ik_seed : string;
  ik_pub : string;
  arch_seed : string;
  arch_pk : string;
  arch_kid : string;
  k_cert : string;
  rho : string;
  rho_id : string;
}

val derive_ik_seed : rs:string -> string
(** [KDF(RS, "ik")] — 32-byte Ed25519 seed for IK (§5.1). *)

val derive_arch_seed : rs:string -> string
(** [KDF(RS, "archive")] — 32-byte mKEM seed for ARCH (§5.1). *)

val derive_k_cert : rs:string -> string
(** [KDF(RS, "cert")] — 32-byte window-chain derivation root (§5.1, §6.2). *)

val derive_rho : rs:string -> gen:int -> string * string
(** Returns [(rho, rho_id)] where [rho = KDF(RS, "mkem/rho", gen)] and
    [rho_id = H("mkem-rho", rho)[0..8]] (§3.7.1, §5.1). *)

val derive_root_keys : rs:string -> gen:int -> root_keys
(** Derives the full §5.1 Root hierarchy from a 32-byte Root Seed and [gen]. *)

val vault_id : vault_key:string -> string
(** [H("vault-id", V)] — 32-byte identifier (§5.1). *)

val vault_kid : epoch:int -> vv:int -> vault_key:string -> string
(** [H("kid", ["vault", e, vv, H("vault-id", V)])[0..16]] (§5.1). *)

val wrap_key : vault_key:string -> obj_id:string -> string
(** [K_vw = KDF(V_{e,vv}, "vault/wrap", obj_id)] (§8.1). *)

val wrap_dek :
  vault_key:string -> obj_id:string -> nonce:string -> aad:string -> dek:string -> string
(** Wraps a 32-byte DEK under [V_{e,vv}] with AES-256-GCM (§8.1 [sym] entry, 48 B). *)

val unwrap_dek :
  vault_key:string ->
  obj_id:string ->
  nonce:string ->
  aad:string ->
  ct:string ->
  (string, [> `Auth ]) result
(** Unwraps a 48-byte [sym] recipient ciphertext to recover the 32-byte DEK. *)

val selector_ed : gen:int -> cert_hash:string -> ed_pub:string -> string
(** ["nm" ^ base32(H("sel", [gen, cert_hash, "ed", ed_pub])[0..5]) ^ "e"] (§12.1). *)

val selector_rsa : gen:int -> cert_hash:string -> rsa_spki:string -> string
(** ["nm" ^ base32(H("sel", [gen, cert_hash, "rsa", rsa_spki])[0..5]) ^ "r"] (§12.1). *)
