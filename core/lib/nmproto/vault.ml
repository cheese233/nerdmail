(* Root key hierarchy, vault key wrapping, and DKIM selector derivation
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

let check_len name expected s =
  if String.length s <> expected then
    invalid_arg (Printf.sprintf "Vault.%s: expected %d bytes" name expected)

let derive_ik_seed ~rs =
  check_len "rs" 32 rs;
  Nmcore.Domain.kdf ~label:"ik" [] rs 32

let derive_arch_seed ~rs =
  check_len "rs" 32 rs;
  Nmcore.Domain.kdf ~label:"archive" [] rs 32

let derive_k_cert ~rs =
  check_len "rs" 32 rs;
  Nmcore.Domain.kdf ~label:"cert" [] rs 32

let derive_rho ~rs ~gen =
  check_len "rs" 32 rs;
  if gen < 0 then invalid_arg "Vault.derive_rho: negative gen";
  let rho = Nmcore.Domain.kdf ~label:"mkem/rho" [ Nmcbor.Int gen ] rs 32 in
  let rho_id = Nmcore.Mkem.derive_rho_id rho in
  (rho, rho_id)

let derive_root_keys ~rs ~gen =
  let rho, rho_id = derive_rho ~rs ~gen in
  let ik_seed = derive_ik_seed ~rs in
  let ik_pub = Nmcore.Ed25519.public_of_seed ik_seed in
  let arch_seed = derive_arch_seed ~rs in
  let arch_sk, arch_pk =
    match Nmcore.Mkem.kem_from_seed ~rho ~seed:arch_seed ~rho_id with
    | Ok pair -> pair
    | Error e -> failwith ("Vault.derive_root_keys: " ^ Nmcore.Mkem.error_to_string e)
  in
  let arch_kid = arch_sk.Nmcore.Mkem.kid in
  let k_cert = derive_k_cert ~rs in
  { ik_seed; ik_pub; arch_seed; arch_pk; arch_kid; k_cert; rho; rho_id }

let vault_id ~vault_key =
  check_len "vault_key" 32 vault_key;
  Nmcore.Domain.h "vault-id" (Nmcbor.Bytes vault_key)

let vault_kid ~epoch ~vv ~vault_key =
  if epoch < 0 || vv < 0 then invalid_arg "Vault.vault_kid: negative epoch/vv";
  let vid = vault_id ~vault_key in
  let h =
    Nmcore.Domain.h "kid"
      (Nmcbor.Array
         [ Nmcbor.Text "vault"; Nmcbor.Int epoch; Nmcbor.Int vv; Nmcbor.Bytes vid ])
  in
  String.sub h 0 16

let wrap_key ~vault_key ~obj_id =
  check_len "vault_key" 32 vault_key;
  check_len "obj_id" 16 obj_id;
  Nmcore.Domain.kdf ~label:"vault/wrap" [ Nmcbor.Bytes obj_id ] vault_key 32

let wrap_dek ~vault_key ~obj_id ~nonce ~aad ~dek =
  check_len "nonce" 12 nonce;
  check_len "dek" 32 dek;
  let k_vw = wrap_key ~vault_key ~obj_id in
  Nmcore.Aes_gcm.seal ~key:k_vw ~nonce ~aad dek

let unwrap_dek ~vault_key ~obj_id ~nonce ~aad ~ct =
  check_len "nonce" 12 nonce;
  if String.length ct <> 48 then Error `Auth
  else
    let k_vw = wrap_key ~vault_key ~obj_id in
    Nmcore.Aes_gcm.open_ ~key:k_vw ~nonce ~aad ct

(* RFC 4648 lowercase base32 of 5 bytes (40 bits = 8 characters, no padding). *)
let base32_alphabet = "abcdefghijklmnopqrstuvwxyz234567"

let base32_5bytes (s : string) : string =
  let b0 = Char.code s.[0] in
  let b1 = Char.code s.[1] in
  let b2 = Char.code s.[2] in
  let b3 = Char.code s.[3] in
  let b4 = Char.code s.[4] in
  let out = Bytes.create 8 in
  let set i v = Bytes.unsafe_set out i base32_alphabet.[v land 31] in
  set 0 (b0 lsr 3);
  set 1 (((b0 land 7) lsl 2) lor (b1 lsr 6));
  set 2 ((b1 lsr 1) land 31);
  set 3 (((b1 land 1) lsl 4) lor (b2 lsr 4));
  set 4 (((b2 land 15) lsl 1) lor (b3 lsr 7));
  set 5 ((b3 lsr 2) land 31);
  set 6 (((b3 land 3) lsl 3) lor (b4 lsr 5));
  set 7 (b4 land 31);
  Bytes.unsafe_to_string out

let derive_selector ~gen ~cert_hash ~kind ~pub ~suffix =
  if gen < 0 then invalid_arg "Vault.selector: negative gen";
  check_len "cert_hash" 32 cert_hash;
  let h =
    Nmcore.Domain.h "sel"
      (Nmcbor.Array
         [ Nmcbor.Int gen; Nmcbor.Bytes cert_hash; Nmcbor.Text kind; Nmcbor.Bytes pub ])
  in
  "nm" ^ base32_5bytes (String.sub h 0 5) ^ suffix

let selector_ed ~gen ~cert_hash ~ed_pub =
  check_len "ed_pub" 32 ed_pub;
  derive_selector ~gen ~cert_hash ~kind:"ed" ~pub:ed_pub ~suffix:"e"

let selector_rsa ~gen ~cert_hash ~rsa_spki =
  if String.length rsa_spki = 0 then invalid_arg "Vault.selector_rsa: empty spki";
  derive_selector ~gen ~cert_hash ~kind:"rsa" ~pub:rsa_spki ~suffix:"r"
