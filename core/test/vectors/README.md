# Test vector provenance

Every known-answer value used by the `core` test suites is listed here with its
source URL and license. Vectors are **inlined in the test sources**
(`test/unit/*.ml`) rather than vendored as data files, so this file is the
provenance record for them; `test/unit/dune` maps each group to its suite.

The rule from `PLAN.md` §5 applies: no test shells out to another language's
crypto. The oracles are the published vectors below. The development-time
cross-check described at the end was a one-off verification step, not a test
oracle.

## 1. Deterministic CBOR — RFC 8949 Appendix A

| Vector | Used in | Source | License |
|---|---|---|---|
| `0, 1, 10, 23, 24, 25, 100, 1000, 1000000, -1, -10, -100, -1000` | `test_cbor.ml` (`appendix_a`) | <https://www.rfc-editor.org/rfc/rfc8949.html#appendix-A> | IETF Trust Legal Provisions; code components under the Simplified BSD License (RFC 8949 §Copyright Notice) |
| `"hello"`, `h'01020304'`, `[]`, `[1,2,3]`, `{}`, `{"a":1,"b":2}`, `[1,[2,3],[4,5]]` | same | same table | same |
| canonical map ordering `{"b":1,"a":2} -> a2 6161 02 6162 01` | `test_cbor.ml` (`canonical_map_order`) | RFC 8949 §4.2.1 | same |

## 2. SHA-256 and SHA-512 — FIPS 180-4 / RFC 6234

| Vector | Used in | Source | License |
|---|---|---|---|
| SHA-256 `""`, `"abc"`, the 56-byte `abcdbcde…nopq` message | `test_hash.ml` (`sha256_kats`) | FIPS 180-4 Appendix C and RFC 6234 §8.5 — <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf>, <https://www.rfc-editor.org/rfc/rfc6234> | FIPS: US Government work, public domain. RFC 6234: IETF Trust Legal Provisions |
| SHA-256 of 1 000 000 × `'a'` | same | FIPS 180-4 Appendix C.2 | public domain |
| SHA-512 `""`, `"abc"`, the 112-byte two-line message, 1 000 000 × `'a'` | `test_hash.ml` (`sha512_kats`) | FIPS 180-4 Appendix C.1–C.3 | public domain |

## 3. SHA-3 and SHAKE — FIPS 202

| Vector | Used in | Source | License |
|---|---|---|---|
| SHA3-256 `""`, `"abc"` | `test_hash.ml` (`sha3_kats`) | FIPS 202 — <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf> (FIPS 202 SHA-3 examples / KAT) | US Government work, public domain |
| SHA3-512 `""`, `"abc"` | same | same | public domain |
| SHAKE128(`""`, 32), SHAKE256(`""`, 32) | same | same (FIPS 202 SHAKE examples) | public domain |

The SHAKE prefix-stability and 200-byte-squeeze checks in the same case are
self-consistency properties, not KATs.

## 4. HMAC — RFC 4231

| Vector | Used in | Source | License |
|---|---|---|---|
| HMAC-SHA-256 cases 1, 2, 3, 4, 6, 7 | `test_hash.ml` (`hmac_kats`) | RFC 4231 §4 — <https://www.rfc-editor.org/rfc/rfc4231> | IETF Trust Legal Provisions |
| HMAC-SHA-512 cases 1, 2, 3, 4, 6, 7 | same | same | same |

RFC 4231 case 5 is a truncated-output variant of case 3 and is not pinned
separately; the generic construction, the 64/65-byte key boundary and the
empty-key-equals-64-zero-byte-key property are checked next to the KATs.

## 5. HKDF — RFC 5869 Appendix A

| Vector | Used in | Source | License |
|---|---|---|---|
| Case 1 (`PRK`, `OKM(42)`) | `test_hash.ml` (`hkdf_kats`) | RFC 5869 A.1 — <https://www.rfc-editor.org/rfc/rfc5869> | IETF Trust Legal Provisions |
| Case 2 (`PRK`, `OKM(82)`; 80-byte salt and 80-byte info) | same | RFC 5869 A.2 | same |
| Case 3 (`PRK`, `OKM(42)`; empty salt and info) | same | RFC 5869 A.3 | same |
| `L = 0`, `L < 0`, `L = 255*32`, `L = 255*32 + 1` | same | RFC 5869 §2.3 (`L <= 255*HashLen`) | same |

## 6. §3.2 / §3.7 domain separation

`test_domain.ml` pins **one** hand-derived CBOR info byte string (the golden
hex in `golden_info`); its byte layout is explained in the comment above it.
That value is derived from RFC 8949 §4.2.1 and spec §3.2, not copied from any
implementation. The remaining domain cases check separations, output sizes and
the fixed §3.7 `0xE2` / counter byte layout against the spec text.

## 7. C2SP CCTV — not available on `main`

The phase brief suggested pulling extra vectors from
`https://raw.githubusercontent.com/C2SP/CCTV/main/...`. On 2026-11-15 that
repository's `main` tree no longer contains `SHA2/`, `SHA3/`, `SHAKE/`, `HKDF/`
or `HMAC/` directories (its trees are `ML-DSA`, `ML-KEM`, `RFC6979`, `age`,
`cocktail-dkg`, `ed25519`, `jq255`, `keygen`, `kopis`, `sequencehash`), and

```text
GET https://raw.githubusercontent.com/C2SP/CCTV/main/SHA3/SHA3-256.txt
-> HTTP 404
```

so **no CCTV file is vendored or transcribed here**. The extra SHA-3/SHAKE
values above therefore come from FIPS 202 itself, and the anchors were
cross-checked as described next. (CCTV itself is CC0-1.0 for its tooling; the
individual vector files historically carried the licenses of their generators.)

## 8. Development-time cross-check of the anchors

Before pinning anything, the anchors were recomputed in the dev container with
an implementation independent of this tree — Python 3.12's `hashlib` /
`hmac` (OpenSSL 3.0.13 backed) — and compared with the values written into
`test_hash.ml`:

```bash
wslc run --rm nerdmail/core-dev:latest bash -c 'python3 - <<"EOF"
import hashlib, hmac
print(hashlib.sha256(b"").hexdigest())          # … e3b0c442…b855
print(hashlib.sha512(b"abc").hexdigest())       # … ddaf35a1…ca49f
print(hashlib.sha3_256(b"").hexdigest())        # … a7ffc6f8…434a
print(hashlib.shake_256(b"").hexdigest(32))     # … 46b9dd2b…762f
print(hmac.new(b"Jefe", b"what do ya want for nothing?", hashlib.sha256).hexdigest())
# … 5bdcc146…3843
EOF'
```

Result: **every anchor matched**, with one exception found and fixed in the
test input rather than in the implementation:

* RFC 5869 test case 2 first failed against the pinned `OKM(82)`. The cause was
  an error in the *test input*: the `info` field had been taken as 16 bytes
  (`0xb0..0xbf`), while RFC 5869 A.2 specifies **80 octets**
  (`0xb0b1…feff`, five rows of 16 bytes). With the RFC's 80-byte info, Python
  and the pinned vector agree:

  ```text
  PRK = 06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244
  OKM = b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c
        59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71
        cc30c58179ec3e87c14c01d5c1f3434f1d87
  ```

  `test_hash.ml` now uses the 80-byte info; the implementation was unchanged.
* No other mismatch was found, so no vector was bent to fit the code.