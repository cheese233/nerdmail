# NMCA v3 ABI (`nmabi`)

This document is the implemented surface of [docs/CRYPTO-CORE.md](../../docs/CRYPTO-CORE.md)
§3.3, with the seal-only Worker profile of §3.4 and the full-profile client
module of §3.5.  It records exactly what the code does, including the
deviations, so the TypeScript `nmproto` side can be written against it without
re-reading the sources.

Sources: [`lib/nmabi/types.ml`](../lib/nmabi/types.ml),
[`runtime.ml`](../lib/nmabi/runtime.ml),
[`handles.ml`](../lib/nmabi/handles.ml),
[`seal.ml`](../lib/nmabi/seal.ml), [`full.ml`](../lib/nmabi/full.ml).
Tests: `test/unit/test_nmabi.ml`, `test/integration/test_flow.ml`,
`scripts/check-seal-only.sh`, `scripts/wasi-smoke.sh`.

---

## 1. Values

### 1.1 Handle kinds

| `kind` | value | used for |
|---|---|---|
| `"aead"` | 0 | AES-256-GCM key imported by `aead_import` |
| `"hmac"` | 1 | HMAC-SHA256 key imported by `hmac_import` |
| `"kem_sk"` | 2 | an mMLKEM768-X25519 secret key held by `kem_from_seed`/`kem_generate` |
| `"ed_sk"` | 3 | an Ed25519 signing seed held by `ed_generate`/`ed_from_seed` |
| `"rsa_sk"` | 4 | reserved for the deferred legacy group; never created |

`kind_to_int`/`kind_of_int` and `kind_to_string`/`kind_of_string` are the stable
encodings; the string form is the §3.3 wire name.

### 1.2 Usages

| `usage` | value |
|---|---|
| `"nmc"` | 0 |
| `"wrap"` | 1 |
| `"vault"` | 2 |
| `"cert"` | 3 |
| `"log"` | 4 |
| `"ingest"` | 5 |
| `"req"` | 6 |
| `"dkim"` | 7 |

### 1.3 Errors

| constructor | `to_string` | `to_int` | meaning |
|---|---|---|---|
| `Ok` | `OK` | 0 | success (the ABI's value, not OCaml's `Stdlib.Ok`) |
| `Err_auth` | `ERR_AUTH` | 1 | AEAD tag mismatch; no plaintext |
| `Err_input` | `ERR_INPUT` | 2 | malformed argument, key length, RHO missing, CBOR error |
| `Err_usage` | `ERR_USAGE` | 3 | kind or usage mismatch, unknown/dropped handle |
| `Err_unsupported` | `ERR_UNSUPPORTED` | 4 | suite/operation not compiled (ChaCha, RSA, ECDSA) |
| `Err_internal` | `ERR_INTERNAL` | 5 | no entropy source, wrong entropy length, internal invariant |

Every `error_to_string` is a fixed literal.  No error value, exception message,
or log line ever contains input bytes (§3.3, §17).  The tests assert that the
reprinter has no path that echoes a secret; the primitive layers (nmcore,
nmproto) follow the same rule.

### 1.4 Handles

`handle = int` (`handle_to_int`).  The Worker implementation is a **monotone
u32 index** into a per-instance table (`handles.ml`): ids only increase, a
dropped id is never reissued, and a stale handle is `Err_usage` rather than a
reference to a different key.

---

## 2. Profiles

### 2.1 `Profile_seal` (`seal.ml`)

```
impl  nmcore-wasm
abi   3
profile seal
ops   aead_import aead_seal ed_generate ed_sign ed_verify
      hkdf_expand hkdf_extract hmac hmac_import mkem_encap random sha256
```

That is §3.4's list exactly: `random`, `sha256`, `hmac`, `hkdf_*`,
`aead_import/seal`, `mkem_encap`, `ed_generate/sign/verify`.  There is no
`aead_open`, `mkem_decap`, `kem_generate`, `kem_from_seed`, `ed_from_seed`,
RSA or ECDSA in the module, and `seal.ml` never references `full.ml`.  The
Worker artifact's module graph therefore cannot contain decryption code; the
artifact audit proves it byte for byte (`scripts/check-seal-only.sh`, see
[WASI.md](WASI.md) §4).

### 2.2 `Profile_full` (`full.ml`)

```
impl  nmcore-wasm
abi   3
profile full
ops   <the 12 seal ops> aead_open ecdsa_verify ed_from_seed kem_from_seed
      kem_generate mkem_decap rsa_generate rsa_sign_pkcs1_sha256
      rsa_verify_pkcs1_sha256
```

21 operations.  `full.ml` shares the seal handle table
(`Seal.Internal.table`), so a handle imported through the seal surface is
accepted by `aead_open`/`mkem_decap`; the aliases are the same functions, not a
second implementation.  The decryption entry points carry the audit canaries
`NMSEAL_CANARY_AEAD_OPEN`, `_MKEM_DECAP`, `_KEM_FROM_SEED`, `_KEM_GENERATE`,
`_ED_FROM_SEED`, `_FULL_PROFILE`; `canaries` lists them for the audit and for
documentation.

### 2.3 No `legacy` profile

§3.3 has a `[full, legacy]` group.  This monorepo has no RSA/ECDSA
implementation and deliberately does not grow one: §3.1 assigns RSA/ECDSA to
client-side WebCrypto only, and the Worker has none.  The four methods exist
with the §3.3 shapes but answer `Err_unsupported`, with the deferral recorded in
[SPEC-MAP.md](SPEC-MAP.md) §21.

---

## 3. Method map

| §3.3 method | module / function | return | tests |
|---|---|---|---|
| `info()` | `Seal.info`, `Full.info` | `Types.info` | `test_nmabi` "profiles and op sets"; `wasi-smoke` `version` |
| `random(n)` | `Seal.random` → `Runtime.random_bytes` | `(bytes, error) result` | `test_nmabi` "entropy seam"; `nmcore.wasm random`; cloudflare `random` |
| `sha256(data)` | `Seal.sha256` | `(bytes32, error) result` | RFC 6234 KAT in `test_nmabi`; `invoke sha256(abc)` |
| `hmac_import(key, usage)` | `Seal.hmac_import` | `(handle, error) result` | `test_nmabi` handles |
| `hmac(h \| bytes, data)` | `Seal.hmac` / `Seal.hmac_bytes` | `(bytes32, error) result` | RFC 4231 case 2 |
| `hkdf_extract(salt, ikm)` | `Seal.hkdf_extract` | `(bytes32, error) result` | RFC 5869 case 1 |
| `hkdf_expand(prk, info, L)` | `Seal.hkdf_expand` | `(bytes, error) result` | RFC 5869 case 1; `L = 0` rejected |
| `aead_import(suite, key32, usage)` | `Seal.aead_import` | `(handle, error) result` | suite registry + key length in `test_nmabi` |
| `aead_seal(h, nonce12, aad, pt)` | `Seal.aead_seal` | `(ct‖tag, error) result` | GCM spec case 14; `wasi-smoke` `selftest` |
| `aead_open(h, nonce12, aad, ct)` `[full]` | `Full.aead_open` | `(pt, error) result` | `test_nmabi` AEAD round trip, tamper → `ERR_AUTH` |
| `kem_generate(rho_id)` `[full]` | `Full.kem_generate` | `(handle * pk1186, error) result` | `test_nmabi` KEM |
| `kem_from_seed(seed32, rho_id)` `[full]` | `Full.kem_from_seed` (+ `_with_rho`) | `(handle * pk1186, error) result` | `test_nmabi`, `nmkem` `selftest`/`kat` |
| `mkem_encap(pks, ctx, rho_id)` | `Seal.mkem_encap` | `mkem_result` (header CBOR, grp_id, `(kid,ss) list`) | N = 1/2 round trips; cross-process smoke |
| `mkem_decap(sk, header)` `[full]` | `Full.mkem_decap` | `(ss list, error) result` | `test_nmabi` seal→full; `nmkem selftest`; cross-process smoke |
| `ed_generate(usage)` | `Seal.ed_generate` | `(handle * pub32, error) result` | `test_nmabi` Ed |
| `ed_from_seed(seed32, usage)` `[full]` | `Full.ed_from_seed` | `(handle * pub32, error) result` | RFC 8032 TEST 1 in `test_nmabi` and `nmkem` |
| `ed_sign(sk, msg)` | `Seal.ed_sign` | `(sig64, error) result` | RFC 8032 TEST 1 |
| `ed_verify(pub, msg, sig)` | `Seal.ed_verify` | `bool` | TEST 1 accept, wrong message/length reject |
| `ecdsa_verify(...)` `[full]` | `Full.ecdsa_verify` | `(bool, error) result` → `ERR_UNSUPPORTED` | `test_nmabi` legacy |
| `rsa_*` `[full, legacy]` | `Full.rsa_*` | `ERR_UNSUPPORTED` | `test_nmabi` legacy |
| `drop(h)` | `Seal.drop` / `Full.drop` | `unit` | `test_nmabi` drop invalidation |
| — | `Seal.check_usage` / `Full.check_usage` | `(unit, error) result` | exact-usage pin |

`info` is a value, not a set in the OCaml API; `ops` is a sorted `string list`.
The `version` command renders it as one line per item.

---

## 4. Handle binding and the usage matrix

Every handle binds `(kind, usage)` at creation.  Operations admit only the
purposes that key class serves, and an optional exact pin is available through
`check_usage`:

| operation | kind | admitted usages |
|---|---|---|
| `hmac` | `hmac` | `nmc`, `wrap`, `vault` |
| `aead_seal`, `aead_open` | `aead` | `nmc`, `wrap`, `vault` |
| `ed_sign` | `ed_sk` | `cert`, `log`, `ingest`, `req`, `dkim` |
| `mkem_decap` | `kem_sk` | `cert`, `wrap`, `vault` |

A kind mismatch, a purpose outside the row, an unknown id, or a dropped id is
`ERR_USAGE`.  The KEM import functions create `kem_sk` handles with `cert`
because that is where window/holder KEM keys are spent; a caller that needs a
different purpose calls `check_usage` to pin it.  `ed_generate`/`ed_from_seed`
and the imports record the caller's usage verbatim.

---

## 5. RHO resolution (the P7 deviation)

§3.3 passes only the 8-byte `rho_id` to `mkem_encap`; the baseline resolves the
public matrix seed `RHO` by id (§3.7.1).  This library has no global baseline
store, so:

* `register_rho ~rho_id ~rho` installs `RHO` per instance (length-checked);
* `mkem_encap` and `mkem_decap` keep exactly the §3.3 shape and resolve `RHO`
  from that table; an unknown id is `ERR_INPUT` (never a silently different
  matrix);
* `kem_from_seed`/`kem_generate` have both a registry form (`~rho_id`) and an
  explicit form (`kem_from_seed_with_rho ~rho ~seed ~rho_id`,
  `kem_generate_with_rho ~rho ~rho_id`).  This is the P7 deviation: the
  primitive needs `RHO` for its own Comb salt and matrix expansion, re-derives
  `rho_id` from it, and fails on a mismatch.

The WASI command protocol passes `RHO` in the request (`invoke`), because each
process is a fresh instance with an empty table; see [WASI.md](WASI.md) §2.

---

## 6. CBOR in the wasm ABI (wasm32 31-bit `int`)

`mkem_encap` takes `ctx` as a **CBOR value** and the Worker adapter passes its
canonical bytes.  On wasm32, OCaml's `int` is 31-bit, so `nmcbor` can only
decode integers `< 2^30` there; `Nmcbor.decode` now assembles 4-byte heads in
`Int64` and returns `Int_out_of_range` instead of a wrapped value.  §7.1's
`ctx` uses the beacon **slot** (`s ≈ 1.56·10^7`), which is in range; Unix
seconds (`s_created ≈ 1.7·10^9`) are **not**, and are never decoded by the wasm
ABI (NMC3 headers are handled by the native protocol layer).  A caller that
passes Unix seconds inside `ctx` gets `ERR_INPUT` from the artifact.  This
ceiling is a property of the prototype backend, not of the CBOR codec on
64-bit OCaml; it is listed in [WASI.md](WASI.md) §6.

---

## 7. Zeroization discipline (§17)

`nmabi` cannot rewrite OCaml strings: they are immutable and may be copied by
the runtime.  The discipline is therefore explicit and best-effort:

* every imported key is copied into a mutable `Bytes.t` owned by the handle
  table; `drop` zeroizes that copy (`Bytes_util.zeroize`);
* `kem_from_seed`/`kem_generate` keep the expanded `Nmcore.Mkem.secret_key`
  (as the primitive returned it) and a wipeable copy of its 32-byte seed;
  `drop` does not destroy the expanded strings — it drops the reference and
  wipes the seed.  Anything that read those strings already had them;
* `ed_generate`/`ed_from_seed` keep only the 32-byte seed as `Bytes.t`; `drop`
  wipes it;
* mKEM encapsulation/decapsulation and AEAD operations wipe the transient
  buffers they own inside `nmcore` (m, esk, σ, r̂, the seed copy);
* the WASI process model supplies the rest: one instance per request, the
  linear memory and the handle table are discarded afterwards (§3.4).

The integration test and `test_nmabi` pin that a dropped handle is unusable;
the zeroization itself is byte-level and deliberately not asserted through the
GC.

---

## 8. What is not in this ABI

* `nmproto` protocol rules (NMC3, certificates, grants, evidence, log) are
  **above** the ABI, as §3.0 requires; the injected `Nmproto.Crypto.S` is the
  seam, and a future `nmabi`-backed implementation of it is glue, not new
  crypto.
* RSA/ECDSA (`legacy`), ChaCha20-Poly1305 (`0x0002`), AES-256-GCM-SIV
  (`0x0003`), DNSSEC, DKIM, and the lightweight-client BLS/SSZ proof are out of
  scope; see [SPEC-MAP.md](SPEC-MAP.md) §21.
* The WebCrypto `nmweb` implementation of the same ABI (§3.5) is not in this
  monorepo.  Both profiles here report `impl = "nmcore-wasm"`.
* dudect/constant-time measurement (§3.6, §19) is not yet run.