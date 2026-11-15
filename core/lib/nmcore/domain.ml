(* Domain separation for NerdMail Crypto Core v3, spec §3.2 and §3.7.

   Every label travels inside a CBOR array; no operation in this module builds
   an info string by concatenating a variable-length field, which is exactly
   what §3.2 forbids ("info 一律用 CBOR 数组编码，消除变长字段拼接的歧义").

   The label convention (the CBOR array always starts with the literal text
   `"nm/v3/" ^ kind ^ "/" ^ label`):

   | Function | Spec | Encoding / hash |
   |---|---|---|
   | `kdf`    | §3.2 | `HKDF-SHA256(ikm, salt, info = CBOR(["nm/v3/" ^ label, f1, f2, ...]), L)` |
   | `h`      | §3.2 | `SHA-256(CBOR(["nm/v3/h/" ^ type, obj]))` |
   | `hs`     | §3.7 | `Hs` is §3.2's `H`, i.e. the same `nm/v3/h/` encoding |
   | `sig_input` | §3.2 | `CBOR(["nm/v3/sig/" ^ type, obj])`, the Ed25519 signing input |
   | `gm`     | §3.7 | `SHA3-512(CBOR(["nm/v3/mkem/" ^ l, x...]))` |
   | `jm`     | §3.7 | `SHAKE256(CBOR(["nm/v3/mkem/" ^ l, x...]), 32)` |
   | `prf`    | §3.7 | `SHAKE256(s ‖ b, 64*eta)` with one-byte counter `b`, eta = 2 (128 B) |
   | `prf_e2` | §3.7 | `SHAKE256(s ‖ 0xE2 ‖ h, 64*eta2)`, eta2 = 2 (128 B) |
   | `h_sha3` | §3.7 | `H(x) = SHA3-256(x)` (FIPS 203's H, *not* the §3.2 H) |

   `PRF` / `PRF_e2` are the two §3.7 functions that concatenate raw bytes
   instead of using a CBOR array; that is the spec's own definition (it mirrors
   FIPS 203 Algorithms 5 and 6, where the counter and the `0xE2` tag are single
   bytes after the secret seed) and the seed is a fixed-size secret, so there
   is no variable-length ambiguity to remove.  Everywhere else the label is a
   CBOR text string inside a CBOR array.

   §3.2's signature type labels are listed in `sig_types`; `sig_input` does not
   reject an unknown label (the protocol layer chooses it), but P8/P9 should
   use only these strings. *)

let label_prefix = "nm/v3/"
let kdf_default_len = 32

(* §3.7 instantiates Kyber-768 with eta1 = eta2 = 2, hence 64 * 2 = 128 bytes. *)
let eta = 2
let eta2 = 2
let prf_len = 64 * eta
let prf_e2_len = 64 * eta2
let gm_len = 64
let jm_len = 32
let h_sha3_len = 32

(* §3.2 signature type labels. *)
let sig_types =
  [ "manifest"; "log"; "cert"; "grant"; "nmc"; "release"; "ingest"; "req"; "relay" ]

(** The raw deterministic-CBOR info byte string for a label and its fields.
    This is the value that goes into HKDF's `info`; it is exposed so tests (and
    later cross-implementation checks) can pin the byte layout. *)
let info label fields : string =
  Nmcbor.encode (Nmcbor.Array (Nmcbor.Text (label_prefix ^ label) :: fields))

(** §3.2 KDF: HKDF-SHA256 over `CBOR(["nm/v3/" ^ label, f1, f2, ...])`.
    `salt` defaults to RFC 5869's HashLen-zeros salt; `len` defaults to the
    spec's L = 32.  An out-of-range length is a programming error here (the
    protocol fixes L per call site), so it raises `Invalid_argument`; callers
    that accept an attacker-controlled length use `Hkdf.expand` and its
    `Length` error instead. *)
let kdf ?(salt = "") ~label fields ikm len =
  match Hkdf.derive ~salt ~ikm ~info:(info label fields) len with
  | Ok s -> s
  | Error `Length -> invalid_arg "Nmcore.Domain.kdf: L must be in 1 .. 255*32"

(** §3.2 KDF-Expand, the second half of `KDF` on an already extracted PRK.
    NMC3 §8.2 spells its derivations as `KDF-Expand(PRK, label, f1, ...)`, so
    the info array is built exactly as {!kdf} builds it and only the extract
    step is skipped.  The length error is returned rather than raised because
    the caller may be parsing an attacker-supplied object; every NMC3 call
    site uses a fixed length. *)
let expand ~(prk : string) ~label fields len : (string, [> `Length ]) result =
  Hkdf.expand ~prk ~info:(info label fields) len

(** §3.2 H: SHA-256(CBOR(["nm/v3/h/" ^ type, obj])). *)
let h ty obj = Sha256.digest (info ("h/" ^ ty) [ obj ])

(** §3.2 H under its §3.7 spelling `Hs`.  Identical to `h`, including the
    `nm/v3/h/` prefix. *)
let hs = h

(** The bytes that Ed25519 signs: CBOR(["nm/v3/sig/" ^ type, obj]).  Returns the
    message, not a digest, because the signature covers the CBOR encoding. *)
let sig_input ty obj = info ("sig/" ^ ty) [ obj ]

(** §3.7 G_m: SHA3-512(CBOR(["nm/v3/mkem/" ^ label, x...])), 64 bytes. *)
let gm l xs = Sha3.sha3_512 (info ("mkem/" ^ l) xs)

(** §3.7 J_m: SHAKE256(CBOR(["nm/v3/mkem/" ^ label, x...]), 32). *)
let jm l xs = Sha3.shake256 ~out_len:jm_len (info ("mkem/" ^ l) xs)

(** §3.7 PRF(s, b) = SHAKE256(s ‖ b, 64*eta); `b` is a one-byte counter. *)
let prf s b =
  if b < 0 || b > 255 then invalid_arg "Nmcore.Domain.prf: counter must be one byte";
  Sha3.shake256 ~out_len:prf_len
    (s ^ String.make 1 (Char.chr b))

(** §3.7 PRF_e2(s, h) = SHAKE256(s ‖ 0xE2 ‖ h, 64*eta2). *)
let prf_e2 s h = Sha3.shake256 ~out_len:prf_e2_len (s ^ "\xe2" ^ h)

(** §3.7 H: SHA3-256 of the raw bytes (FIPS 203), used on public keys and c1. *)
let h_sha3 = Sha3.sha3_256