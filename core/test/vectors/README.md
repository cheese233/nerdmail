# Test vector provenance

Every known-answer value used by the `core` test suites is listed here with its
source URL and license. Vectors are **inlined in the test sources**
(`test/unit/*.ml`) rather than vendored as data files, so this file is the
provenance record for them; `test/unit/dune` maps each group to its suite. The
one deliberate exception is the Wycheproof Ed25519 negative subset in §9,
which is vendored under `test/vectors/wycheproof/` because it is large, is
data rather than a few anchors, and has an explicit upstream licence header.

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
## 9. Ed25519 — RFC 8032 and Wycheproof

| Vector | Used in | Source | License |
|---|---|---|---|
| §7.1 TEST 1 (empty), TEST 2 (1 byte), TEST 3 (2 bytes), TEST 1024 (1023 bytes), SHA(abc) | `test/unit/ed25519_vectors.ml`, consumed by `test_ed25519.ml` | <https://www.rfc-editor.org/rfc/rfc8032.txt>, fetched 2026-11-15 | IETF Trust Legal Provisions; code components under the Simplified BSD License (RFC 8032 §Copyright Notice) |
| 64 cases with `"result": "invalid"` from `ed25519_test.json` | `test/vectors/wycheproof/ed25519_invalid.txt`, consumed by `test_ed25519.ml` | <https://raw.githubusercontent.com/C2SP/wycheproof/main/testvectors_v1/ed25519_test.json> (C2SP mirror of google/wycheproof; schema `eddsa_verify_schema_v1`, upstream version `0.9rc5`, 210 tests), fetched 2026-11-15 | Apache License 2.0 (wycheproof repository `LICENSE`) |
| eight small-order point encodings | inlined in `test_ed25519.ml` (`small_order_encodings`) | same Wycheproof file, `SmallOrderPublicKey` group tcId 152–159; cross-checked against RFC 8032 §5.1.3 | Apache License 2.0 |

The vendored subset is exactly the `invalid` half of the file: every case whose
`result` is `invalid` (64 of 210) is invalid under **every** verification
policy Wycheproof knows about, so a strict verifier must reject all of them
regardless of cofactor or `S < L` choices. Tests with `result: "valid"` or
`"acceptable"` are **not** vendored: several of them are valid only under the
cofactored equation or with mixed-order public keys, while spec §3.3's strict
rules (no cofactor, reject small-order A/R) legitimately differ — for example
Wycheproof marks the eight small-order public keys "acceptable" because lax
verifiers accept universal forgeries for them, and our list expects rejection.
The vendored file's own header records the rule and the format
(`tcId<TAB>flags<TAB>pk<TAB>msg<TAB>sig<TAB>comment`).

Deviations, documented deliberately:

- **Ed25519ctx / Ed25519ph** cases (RFC 8032 §7.2/§7.3) are not used at all;
  §3.1/§3.2 define only plain Ed25519 with the empty `dom2` and no context.
- **Mixed-order public keys** (Wycheproof `MixedOrderPublicKey`, 21
  "acceptable" cases plus one invalid regression case) are not required to be
  rejected by §3.3, which names
  small-order and non-canonical encodings only. Plain no-cofactor verification
  may accept or reject them depending on the signature; this implementation
  does not add a prime-subgroup check, matching the spec text.
- **Non-strict `S` malleability** (`SignatureMalleability`, `s + kL`) is
  rejected by construction because §3.3 requires `S < L`; those are among the
  64 `invalid` cases and all pass.
- Cases whose `sig` is truncated, padded or carries garbage
  (`TruncatedSignature`, `SignatureWithGarbage`, `CompressedSignature`) are
  rejected by the 64-byte length check or by point decoding, as required.

The RFC §7.1 vectors themselves are inlined rather than vendored: the long
TEST 1024 message is reproduced byte for byte (the generator concatenated the
hex-only lines across the RFC's page breaks and asserted 1023 bytes).

## 10. AES-256 and AES-256-GCM — FIPS 197, SP 800-38A, GCM spec, Wycheproof

| Vector | Used in | Source | License |
|---|---|---|---|
| S-box (Figure 7) and inverse S-box (Figure 14), all 256 entries | `test/unit/aead_vectors.ml`, checked by `test_aead.ml` (`aes_sbox`) | FIPS 197 (2001), <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197.pdf>, fetched 2026-11-15 and parsed mechanically out of the PDF text | US Government work, public domain |
| Appendix C.3 AES-256 example: key `00..1f`, plaintext `001122..ff`, ciphertext `8ea2b7ca..6089` | `test/unit/aead_vectors.ml`, `test_aead.ml` (`aes_fips197`) | same FIPS 197 fetch | public domain |
| Appendix F.1.5 `ECB-AES256.Encrypt`, four blocks (key `603deb..dff4`) | `test/unit/aead_vectors.ml`, `test_aead.ml` (`aes_sp800_38a`) | NIST SP 800-38A (2001), <https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf>, fetched 2026-11-15 and parsed mechanically | public domain |
| Appendix B AES test cases 13–16 (the AES-256 cases with a 96-bit IV) | `test/unit/aead_vectors.ml`, `test_aead.ml` (`gcm_spec`) | McGrew & Viega, "The Galois/Counter Mode of Operation (GCM)", fetched 2026-11-15. The `csrc.nist.gov/CSRC/media/.../gcm/gcm-spec.pdf` path is gone after the 2025 CSRC restructuring, so the fetched copy is the NIST-mirror host <https://csrc.nist.rip/groups/ST/toolkit/BCM/documents/proposedmodes/gcm/gcm-spec.pdf>; every key, IV, AAD, plaintext, ciphertext and tag was matched against the extracted text | the fetched document carries no explicit licence line; it is a public NIST submission reproduced here as a test anchor |
| Wycheproof AES-256/96-bit-IV/128-bit-tag subset: 39 valid + 27 invalid | `test/vectors/wycheproof/aes_gcm_aes256.txt`, consumed by `test_aead.ml` (`wycheproof`) | <https://raw.githubusercontent.com/C2SP/wycheproof/main/testvectors_v1/aes_gcm_test.json> (C2SP mirror of google/wycheproof; schema `aead_test_schema_v1.json`, `numberOfTests` 316 in the full file), fetched 2026-11-15 | Apache License 2.0 (wycheproof repository `LICENSE`) |

Notes, matching the header of the vendored file:

- The subset rule is exactly `(keySize, ivSize, tagSize) = (256, 96, 128)`; it
  contains 39 valid and **all 27 invalid** cases of those groups (tcId 130–156,
  every one flagged `ModifiedTag`). Wycheproof puts "modified ciphertext",
  "wrong key/IV" and "truncated tag" cases in groups with other IV or tag
  sizes, which §3.1/§8.2 do not use; `test_aead.ml` therefore derives those
  tamper cases itself from the valid vectors (see below). The two AES-256
  invalid cases with `ivSize = 0` are excluded because a non-12-byte nonce is
  rejected by a documented `Invalid_argument` before any tag check.
- Non-96-bit-IV groups are not vendored at all: §8.2 fixes the nonce at 12
  bytes, and long-IV GCM (`J0 = GHASH(IV)`) is a different code path.
- The derived tamper matrix in `test_aead.ml` (tag bit flips, ciphertext flip,
  wrong key, wrong nonce, AAD flip, truncated tag, empty tag, truncated and
  extended ciphertext) is **not** an external vector set; it is a structural
  test generated in-process, and the test only asserts that each case fails
  closed with `Error `Auth`.

Deviations from the phase brief's vector wish-list:

- NIST SP 800-38D itself contains **no** test vectors (its Appendix B is
  "Authentication Assurance"), which was verified against the fetched text.
  The AES-256 GCM known answers therefore come from the GCM specification
  (cases 13–16) and Wycheproof, not from SP 800-38D.
- There is no second *published* AES-256 block-cipher vector besides FIPS 197
  C.3 in FIPS 197; SP 800-38A F.1.5 supplies four more, and the GCM-spec
  `E(K, Y0)` value of test case 13 supplies a third independent anchor. All
  are used.

## 11. ML-KEM-768 and mMLKEM768-X25519 — CCTV, pq-cryptography, FIPS 203

| Vector | Used in | Source | License |
|---|---|---|---|
| ML-KEM-768 complete intermediate trace: `d`, `z`, `rho`, `sigma`, `A[0,0]`, `A`, `s`, `NTT(s)`, `ek`, `dk`, `H(ek)`, `m`, `K`, `r`, `u`, `v`, `c1`, `c2`, `c` | `test/vectors/mlkem/cctv-ML-KEM-768-intermediate.txt`, consumed by `test_mlkem.ml` (`intermediate trace`) | <https://raw.githubusercontent.com/C2SP/CCTV/main/ML-KEM/intermediate/ML-KEM-768.txt>, fetched 2026-11-15 (upstream SHA-256 `4cdeed48a917ec2825a49a03815c31692d51b4be0b6850a0abc56cb39bab1f84`) | CC0 1.0 (C2SP CCTV) |
| ML-KEM-768 unlucky SampleNTT vector (more than 575 bytes of SHAKE128 in one expansion) | `test/vectors/mlkem/cctv-ML-KEM-768-unlucky.txt`, `test_mlkem.ml` (`CCTV unlucky SampleNTT`) | <https://raw.githubusercontent.com/C2SP/CCTV/main/ML-KEM/unluckysample/ML-KEM-768.txt>, upstream SHA-256 `fede6f787581dc708e5c3337d7e49de33333d23023470668cd0588b65ad0ba90` | CC0 1.0 |
| ML-KEM-768 strcmp ciphertext (fails if `c = c'` is a prefix comparison) | `test/vectors/mlkem/cctv-ML-KEM-768-strcmp.txt`, `test_mlkem.ml` (`CCTV strcmp ciphertext`) | <https://raw.githubusercontent.com/C2SP/CCTV/main/ML-KEM/strcmp/ML-KEM-768.txt>, upstream SHA-256 `2b09aa46d8b1c7b9a549a25f009cbd3937b98df177e868d3eb6395930079e4fa` | CC0 1.0 |
| ML-KEM-768 invalid encapsulation keys (15 of 780) | `test/vectors/mlkem/cctv-ML-KEM-768-modulus-subset.txt`, `test_mlkem.ml` (`modulus check`) | <https://raw.githubusercontent.com/C2SP/CCTV/main/ML-KEM/modulus/ML-KEM-768.txt.gz> (uncompressed SHA-256 `1070efdae5c268a57935a33097316990831e7d4bb45d59abf0bfe4812535839a` recorded in the file header), fetched 2026-11-15 | CC0 1.0 |
| ML-KEM-768 KeyGen/Encaps/Decaps vectors, count 0-4 of 100 | `test/vectors/mlkem/pqc-kat_MLKEM_768-count0-4.rsp`, `test_mlkem.ml` (`pq-cryptography vectors`) | <https://raw.githubusercontent.com/post-quantum-cryptography/KAT/main/MLKEM/kat_MLKEM_768.rsp>, upstream SHA-256 `6ecab47c229a80b85afd8e9b1b76e604317b2505ac35382b0e288116e1ba860a`, fetched 2026-11-15 | CC0 1.0 / public domain (`post-quantum-cryptography/KAT` README) |
| 10 000-test accumulated digest `f7db260e…548d3` | `test_mlkem.ml` (`pq-crystals accumulated hash`, opt-in via `MLKEM_ACCUM_N=10000`) | procedure and digest published in <https://github.com/C2SP/CCTV/blob/main/ML-KEM/README.md> | CC0 1.0 |
| Self-generated mKEM KAT | `test/vectors/mkem_self_kat.txt`, `test_mkem.ml` (`frozen self-KAT`) | generated by this implementation (no official mKEM vectors exist; §3.7.6) | MIT, same as this repository |

Notes, matching the headers of the vendored files:

- The subset rules are in each file header: the modulus subset takes lines
  0, 1, 127, 128, 255, 256, 383, 384, 511, 512, 639, 640, 767, 768 and 779 of
  the 780 upstream keys, and the test additionally derives the full
  768-position × {q, q+1, 4095} matrix from a valid key; the pq-cryptography
  subset is the first five `count` blocks of the 100-block file.
- **The CCTV intermediate/lucky/strcmp material is FIPS 203 initial-public-draft
  material.** Its K-PKE.KeyGen expands `G(d)`, while the final standard
  (Appendix C.2) added the module-rank byte `G(d ‖ k)`. The trace therefore
  pins `rho`/`sigma`, SampleNTT/`A[i,j] = SampleNTT(rho‖j‖i)`, CBD, NTT,
  K-PKE given explicit seeds, `u`, `v`, `c1`, `c2` and the supplied-key
  Encaps/Decaps path, while the **final** key generation is pinned by the
  pq-cryptography vectors. The same gap explains the pq-crystals accumulated
  digest: with `MLKEM_ACCUM_IPD=1` this implementation reproduces the published
  10 000-test digest exactly, and in final-standard mode it produces a different
  (self-generated) digest; the only difference is that one byte.
- No official mKEM vectors exist. `test/vectors/mkem_self_kat.txt` is the
  frozen, self-generated vector described in `docs/MKEM.md` §7; it must never be
  "updated" without a specification change.


## 12. NMC3 — self-generated golden object

There are no official NMC3 vectors.  `test/vectors/nmc3/nmc3_aes_gcm.hex` is
the frozen wire encoding of one object produced by this implementation and
re-rendered by `test_nmc3.ml` (`frozen golden object`), which parses it,
re-opens it and re-serialises it byte for byte.  It must never be "updated"
without an intentional format change and a matching update to
`docs/NMC3.md`.

| vector | consumed by | provenance | licence |
|---|---|---|---|
| One AES-256-GCM NMC3 object: 161-byte header CBOR, two recipient entries (one mKEM group with two kids, one vault entry), a 44-byte Padmé frame, 103-byte trailer | `test/vectors/nmc3/nmc3_aes_gcm.hex`, `test_nmc3.ml` (`frozen golden object`) | generated by this implementation (fixed DEK/salt/obj_id/ss/vault key and a test-only deterministic `random`; the signature is the test stub `SHA-256(m) || SHA-256(m || 0x01)`) | MIT, same as this repository |

The file header records the fixed inputs and the stub signer.  The vector is a
*wire-format* freeze, not a cryptographic KAT: the suite, chunk schedule,
header/recipient/trailer encodings and derivations are what a second
implementation must reproduce; the signature bytes are deliberately a stub so
the test does not depend on an Ed25519 implementation in `nmproto`.
