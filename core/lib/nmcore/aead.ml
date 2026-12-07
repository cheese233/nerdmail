(* AEAD suite registry and dispatcher (docs/CRYPTO-CORE.md §3.1 and §3.3).

   §3.1 registers three NMC payload AEAD suites:

     0x0001  AES-256-GCM          REQUIRED, default        (this module)
     0x0002  ChaCha20-Poly1305     OPTIONAL                 (deferred)
     0x0003  AES-256-GCM-SIV       reserved

   `to_int` / `of_int` are the registry: 0x0001 and 0x0002 map to the two
   constructors, and everything else -- including the reserved 0x0003 and any
   unknown value -- is `Error `Unsupported` (ERR_UNSUPPORTED at the ABI).
   0x0002 is *known* to the registry but not compiled in this phase, so the
   dispatcher answers `Error `Unsupported` for it rather than mis-encrypting.
   See docs/AEAD.md for the deferral and PROGRESS.md P6.

   `seal` returns a result so that a caller can handle an unavailable suite
   without an exception; `open_` returns `Error `Auth` for every
   authentication failure and `Error `Unsupported` for an unavailable suite.
   A nonce that is not 12 bytes or a key that is not 32 bytes raises
   [Invalid_argument] (documented in `Aes_gcm`); NMC3 §8.2 fixes both. *)

type suite = Aes256_gcm | Chacha20_poly1305

let to_int = function Aes256_gcm -> 0x0001 | Chacha20_poly1305 -> 0x0002

let of_int = function
  | 0x0001 -> Ok Aes256_gcm
  | 0x0002 -> Ok Chacha20_poly1305
  | _ -> Error `Unsupported

(** Human-readable suite name for logs and the suite-vector test; never
    secret-dependent. *)
let name = function Aes256_gcm -> "aes-256-gcm" | Chacha20_poly1305 -> "chacha20-poly1305"

let key_size = 32
let nonce_size = 12
let tag_size = 16

(* [?ghash] selects the GHASH implementation; it defaults to the module's
   constant-time one.  Only a caller that owns the trust decision -- the
   seal-only Worker profile, where spec §L3 already concedes platform
   visibility of Worker memory -- may ask for [Aes_gcm.Table]. *)
let seal ?(ghash = Aes_gcm.default_ghash) ~suite ~key ~nonce ~aad pt =
  match suite with
  | Aes256_gcm -> Ok (Aes_gcm.seal ~ghash ~key ~nonce ~aad pt)
  | Chacha20_poly1305 -> Ok (Chacha20_poly1305.seal ~key ~nonce ~aad pt)

let open_ ?(ghash = Aes_gcm.default_ghash) ~suite ~key ~nonce ~aad ct =
  match suite with
  | Aes256_gcm -> (
      match Aes_gcm.open_ ~ghash ~key ~nonce ~aad ct with
      | Ok pt -> Ok pt
      | Error `Auth -> Error `Auth)
  | Chacha20_poly1305 -> (
      match Chacha20_poly1305.open_ ~key ~nonce ~aad ct with
      | Ok pt -> Ok pt
      | Error `Auth -> Error `Auth)