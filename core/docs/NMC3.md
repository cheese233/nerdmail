# NMC3 — the object container of §8

`lib/nmproto/nmc3.ml` implements the NMC3 object container of
`docs/CRYPTO-CORE.md` §8 on top of `nmcbor`, `nmcore` and the extracted Coq
rules (`NmPad`, `NmNonce`).  This document freezes the byte-level format, the
derivation ladder, the exact order of checks, the error taxonomy and the
limits.  It is the reference `nmproto` P9/P10 and any second implementation
must match.

The protocol layer never calls a primitive directly: `Nmc3` is a functor over
`Nmproto.Crypto.S` (`lib/nmproto/crypto.mli`), and `Nmc3.Default` instantiates
it with the `Nmcore`-backed implementation.  §3.0's rule ("nmproto talks to
NmCrypto") is therefore structural, not a convention.

---

## 1. Wire layout

```
"NMC3"                      4 bytes, magic
u16be hdr_len               2 bytes
header                      hdr_len bytes, deterministic CBOR map, keys 1..10
u32be rcp_len               4 bytes
recipients                  rcp_len bytes, deterministic CBOR array
payload                     concatenated chunk ciphertexts, each = pt_chunk || tag16
u16be trl_len               2 bytes
trailer                     trl_len bytes, deterministic CBOR map, keys 1..2
```

The payload length is implicit: it is everything between the recipients and
the trailer length field.  The parser derives the trailer position from the
end (the trailer is fixed-size, §6) and requires `u16be trl_len` to equal the
schema size before decoding; this rejects appended bytes and length tampering
without a heuristic scan.

All CBOR is RFC 8949 §4.2.1 deterministic encoding, produced and checked by
`Nmcbor`: shortest-form heads, definite lengths only, canonical map-key order,
no duplicate keys, no trailing bytes, depth and size limits.  A violation is
`Error Malformed`.

## 2. Header (CBOR map, integer keys 1..10)

The canonical order of the encoded keys is 1, 2, …, 10.  The stored header
always contains all ten fields.

| # | field | CBOR type | size / value | meaning |
|---|---|---|---|---|
| 1 | `v` | uint | 3 | container version; anything else is `Version` |
| 2 | `suite` | uint | 0x0001, 0x0002 | §3.1 payload AEAD; 0x0002 is registered but deferred, see §5 |
| 3 | `ctx` | text | e.g. `"mail/body"` | object class of §8's table |
| 4 | `chunk` | uint | 1 … 2²⁴ (default 65536) | plaintext bytes per chunk |
| 5 | `obj_id` | bstr | 16 | object id; compared with the caller's expectation |
| 6 | `salt` | bstr | 32 | HKDF-Extract salt for this object (fresh per object) |
| 7 | `commit` | bstr | 32 | `HMAC-SHA256(K_commit, CBOR(header \ {7}))` |
| 8 | `origin` | map | see §3 | who signed the object |
| 9 | `pad` | text | `"padme"` | padding scheme; only this value is accepted |
| 10 | `s_created` | uint | 0 … 2⁶²−1 | claimed creation time (seconds) |

`s_created` is a u64 on the wire in §8.1; `Nmcbor` represents integers as
OCaml `int` with `|v| < 2^62`, so the accepted range is `0 … 2^62−1`.  Every
real timestamp is far below that; a value outside the range cannot be decoded
and a negative value is `Malformed`.

The **AAD** of every AEAD operation on the object is
`SHA-256(CBOR(header))`, i.e. the full canonical header including `commit`.
The **commit input** is `CBOR(header)` with field 7 omitted.

## 3. Origin map

```cbor
{ "kind":   "ingest" | "cert",
  "signer": h'...'            ; 16 bytes
}
```

`signer` is the signing certificate hash prefix `cert_hash[0..16)`; when Root
signs during a ceremony it is `H("kid", ik_pub)[0..16)` (§8.1).  The canonical
key order is `kind`, `signer`.  A map with any other key set, an unknown
`kind`, or a signer that is not 16 bytes is `Malformed`.

The container does not validate the certificate chain: §8.3 step 6 makes that
the verifier's job (`origin = cert` → chain valid at `s_created`; `origin =
ingest` → ingest certificate valid).  The `verify` callback receives the whole
`origin` value plus the §3.2 signing input, so the caller can make that
decision.

## 4. Recipients (CBOR array, outside AAD and commit)

Each element is a map with a text key `t`:

```cbor
; mKEM recipient group (§3.7.4)
{ "t": 2, "grp": h'...'16, "w": [ { "kid": h'...'16, "ct": h'...'48 }, ... ] }

; vault (symmetric) recipient (§7.2)
{ "t": 1, "kid": h'...'16, "nonce": h'...'12, "ct": h'...'48 }
```

* `w[].ct` is `AES-256-GCM` over the 32-byte DEK with the wrap key of §7
  (mKEM) or §8.1 (vault): ciphertext 32 + tag 16 = 48.
* `grp` references the stored mKEM group header (`mkem/{grp_id}`); the group
  header itself is not part of the object (§3.7.4).
* The array is **not** authenticated by the header, so entries may be
  appended, reordered or duplicated without invalidating the object.  Opening
  tries **every** entry whose `kid` the caller can resolve; a forged entry
  with a colliding `kid` cannot shadow the real one because a failed
  `aead_open` just moves on.  An entry with an unknown group/kid is ignored
  (`ss_for`/`vault_key` return `None`).
* Recipients are not signed directly; the DEK availability is what changes
  when they are edited.  The commit (and the trailer signature) cover the
  header, not this array.

## 5. AEAD suites

| suite | state | container behaviour |
|---|---|---|
| `0x0001` AES-256-GCM | compiled | used |
| `0x0002` ChaCha20-Poly1305 | registered, **deferred** (no implementation yet) | `Error Suite_unsupported` |
| `0x0003` AES-256-GCM-SIV | reserved | header decode → `Error Suite_unsupported` |
| anything else | unregistered | header decode → `Error Suite_unsupported` |

The suite whitelist is checked through `Crypto.aead_available`, which probes
the dispatcher, so it follows the actual build capability rather than a
hard-coded constant.  `0x0002` remains deferred as recorded in
`docs/AEAD.md` §7 and `PROGRESS.md` P6/P8.

## 6. Trailer (CBOR map, integer keys 1..2)

| # | field | type | size |
|---|---|---|---|
| 1 | `digest` | bstr | 32 |
| 2 | `sig` | bstr | 64 (Ed25519) |

Both fields are fixed-size, so the canonical encoding is **always exactly 103
bytes**:

```
a2 01 58 20 <32-byte digest> 02 58 40 <64-byte signature>     (103 B)
```

The parser requires `trl_len = 103`, positions the trailer at
`len(wire) - 103`, and checks that the u16 field immediately before it equals
103.  Consequently a trailer with extra fields, a wrong truncation or appended
bytes is `Malformed`/`Truncated` without any search.  Adding a trailer field
requires a new container version (`v = 4`); the `u16` field remains so that a
future parser can tell the layouts apart.

(The OCaml record field is named `signature`, not `sig`, because `sig` is a
reserved keyword; the CBOR key and the wire name are still `2 = sig`.)

## 7. Derivations (§8.2)

`KDF`/`KDF-Expand`/`H` are §3.2's HKDF-SHA256 and SHA-256 with an info array
that always starts with `"nm/v3/" ^ label`.  There is no variable-length
string concatenation in any info value.

```
PRK      = HKDF-Extract(salt, DEK)                    ; salt = header field 6
K_enc    = HKDF-Expand(PRK, info["nmc/enc",    suite, ctx, obj_id], 32)
K_commit = HKDF-Expand(PRK, info["nmc/commit", suite, ctx, obj_id], 32)
NP       = HKDF-Expand(PRK, info["nmc/nonce",  suite, ctx, obj_id], 7)
commit   = HMAC-SHA256(K_commit, CBOR(header \ {7}))
AAD      = SHA-256(CBOR(header))
nonce_i  = NP || u32be(i) || (i == nchunks-1 ? 0x01 : 0x00)
```

with the CBOR info array being `["nm/v3/nmc/enc", suite, ctx, obj_id]` (suite
is the integer, ctx text, obj_id bstr) and likewise for `nmc/commit` /
`nmc/nonce`.

Wrapping keys:

```
mkem:  K_w = KDF(ss_i, "mkem/wrap", grp, ctx, obj_id)     ; §3.7.3, see below
       ct  = AES-256-GCM(K_w, nonce = 0^12, aad = AAD, DEK)
vault: K_vw = KDF(V_e_vv, "vault/wrap", obj_id)            ; §8.1/§7.2
       ct  = AES-256-GCM(K_vw, nonce = random(12), aad = AAD, DEK)
```

`ss_i` is the 32-byte mKEM shared secret from §3.7.2; `grp` is the 16-byte
group id; `ctx` in the mKEM info is the NMC3 header's ctx text.  The fixed
zero nonce is safe because the wrap key is derived for exactly one object
(the object id is in the info), as §3.7.3 requires.  The vault nonce is
random and carried in the entry.

Payload digest:

```
digest = H("payload", [ SHA-256(CBOR(header)), tag_0, …, tag_last ])
       = SHA-256(CBOR(["nm/v3/h/payload",
                       [ SHA-256(CBOR(header)), tag_0, …, tag_last ]]))
sig    = Ed25519.Sign(signer_sk, CBOR(["nm/v3/sig/nmc", digest]))
```

The container hands `CBOR(["nm/v3/sig/nmc", digest])` to the injected
`sign`/`verify` callbacks, so §3.2's wrapping happens once, in the protocol
layer, and the callbacks stay raw Ed25519.

### The `grp_id` question (§8.2 vs §3.7.3)

§8.2 writes the mKEM wrapping derivation as

```
wrap = AES-256-GCM(KDF(ss_i, "mkem/wrap", ctx, obj_id), 0^12, AAD, DEK)
```

while §3.7.3 — the section that defines the wrapper — writes

```
wrap_i(obj) = AES-256-GCM(KDF(ss_i, "mkem/wrap", grp_id, ctx_obj, obj_id), …)
```

The two differ by `grp_id`.  **This implementation follows §3.7.3**: the info
array is `["nm/v3/mkem/wrap", grp, ctx, obj_id]` (all CBOR, `grp` and
`obj_id` bstr16, `ctx` text).  §3.7.3 is the authoritative definition of the
wrapping key and the one whose security argument ("`grp_id` binds the wrap to
a concrete group header") is stated in §3.7.3 [F12]; §8.2's line is a summary
that omits the group id.  A test freezes the wire bytes of an object with
this derivation; a second implementation must match it or the objects are not
interchangeable.

## 8. Padmé frame and chunking

The plaintext is framed before encryption:

```
frame = u32be(true_length) || plaintext || 0x00 padding
len(frame) = NmPad.padded_frame_len(true_length)
```

All class arithmetic is the extracted Coq module `NmPad`
(`padded_frame_len = padme_len (4 + n)`, `frame_ok`, `unpadded_len`).  The
hand-written byte layer (`lib/nmproto/padme.ml`) writes/reads the four-byte
big-endian length, zero-fills, checks the embedded length with `frame_ok`, and
checks that the tail is all zero — that is the documented trusted gap (no
length is computed in hand-written OCaml).

Consequences:

* Every object in the same Padmé length class has the same ciphertext length;
  the true plaintext length is inside the AEAD, not visible on the wire.
* A frame whose embedded length is inconsistent with its total length, whose
  padding unit is too large, or whose tail is not zero is `Error Padding`.
* The empty plaintext is legal: its frame is exactly four zero bytes.

The frame is split into `chunk`-byte chunks (`chunk` from header field 4;
`NmNonce.nchunks`, `chunk_off`, `chunk_len`, `chunk_is_last` from the
extracted model).  For chunk `i` the nonce is the §8.2 schedule above, and
`is_last` is exactly `NmNonce.chunk_is_last frame_len chunk i`.  Each chunk is
`AEAD(plaintext_chunk)`, i.e. ciphertext plus the 16-byte tag.

## 9. Seal

Given `dek` (32 B), `suite`, `ctx`, `obj_id`, `chunk`, `s_created`, `origin`,
`salt` (32 B, caller-supplied), recipient targets, `plaintext` and a `sign`
callback:

1. Validate lengths and the suite (`Length`, `Suite_unsupported`).
2. `frame = Padme.pad plaintext`; `nchunks = NmNonce.nchunks (len frame) chunk`.
3. `PRK = HKDF-Extract(salt, DEK)`; derive `K_enc`, `K_commit`, `NP`.
4. Build the header without field 7, compute
   `commit = HMAC-SHA256(K_commit, CBOR(header \ 7))`, insert it.
5. `AAD = SHA-256(CBOR(header))`.
6. Wrap the DEK for every recipient target (mKEM group entries with the
   caller's already-computed `ss_i`; vault entries with the caller's vault key
   and a fresh 12-byte nonce from `Crypto.random`).
7. Encrypt every chunk with its nonce and `aad = AAD`.
8. `digest` from `SHA-256(CBOR(header))` and the chunk tags; `sig = sign(§3.2
   sig input)`; require 64 bytes.
9. Serialise.

`salt` is an argument, not generated by the container: a retry after a failed
attempt must not silently reuse a salt, and the deterministic test vector needs
to fix it.  `chunk` is also an explicit labelled argument (pass
`Nmc3.default_chunk` for §8.1's default) so that the header field and the
chunking can never disagree; an optional argument would have to be re-supplied
at every call site because the function is entirely labelled.

## 10. Open — exact §8.3 order

1. `ctx` and `obj_id` must equal the caller's expected values (`Ctx`,
   `Obj_id`).  This is the anti-relocation check against the storage path.
2. The suite must be compiled (`Suite_unsupported`).
3. For **every** recipient entry whose group/kid the caller can resolve:
   derive the wrapping key, `aead_open` the 48-byte ciphertext with `aad =
   AAD`, and keep the 32-byte DEK candidate.  Try all of them.
4. For each DEK candidate, derive `K_commit` and recompute
   `HMAC-SHA256(K_commit, CBOR(header \ {7}))`; accept the first candidate
   whose value equals field 7 under a constant-time comparison.  No candidate
   → `No_dek`; candidates but none matches → `Commit`.  This check happens
   **before** any payload decryption.
5. Derive `K_enc` and `NP` from the accepted DEK; recover the chunk count and
   framed length from the payload length; for each chunk check its nonce slot
   and `is_last` against `NmNonce`, `aead_open` with `aad = AAD`, and verify
   the plaintext length and continuity (`Chunk`, `Auth`).
6. Recompute the digest from `SHA-256(CBOR(header))` and the decrypted chunk
   tags and compare (`Digest`), then verify the trailer signature
   (`Sig`) — the signature is the **last** cryptographic check.
7. Only then `Padme.unpad` (`Padding`).

Any failure returns before the plaintext is returned; no path yields partial
plaintext (the accumulator is discarded when the guard raises).  The open path
also re-validates a caller-constructed `t` (version, chunk range, field
lengths), so bypassing `parse` is not a way around the schema checks.

### Why a third-party header edit reports `No_dek`, not `Commit`

The recipient wrapping AEADs use `AAD = SHA-256(CBOR(header))`, exactly as
§8.1 requires.  Therefore an attacker who flips a header byte without
re-wrapping a recipient ciphertext destroys the AAD binding first: step 3
cannot open any entry, and the result is `No_dek`.  The `Commit` error is
reached when somebody who *can* re-wrap (a DEK holder, or a malicious sender)
supplies a recipient ciphertext that opens under the modified header but does
not match the stored commit.  The distinction is real and tested: the
commit-binding test re-wraps a vault entry under a modified header and keeps
the stale commit.  This ordering is §8.3's, not an optimisation: the commit
needs `K_commit`, which needs the DEK, which needs step 3.

The commit still carries its §8.4 purpose: it binds the header to *one* DEK, so
a sender who wraps different DEKs for different recipients under the same
header is caught, even though each wrap individually verifies under the AAD.
The trailer signature additionally binds the header (through the digest), and
a DEK holder who recomputes the commit still cannot re-sign without the
signer's key.

## 11. Error taxonomy

| variant | cause |
|---|---|
| `Magic` | the first four bytes are not `"NMC3"` |
| `Version` | header field 1 is not 3 |
| `Truncated` | a length field overruns the buffer, or the object is cut |
| `Trailing` | unconsumed bytes (reserved; the fixed trailer position rejects most cases as `Malformed`) |
| `Malformed` | strict-CBOR violation, wrong field type/size, unknown key, `chunk` outside 1…2²⁴, `pad` ≠ `"padme"`, negative `s_created`, bad trailer length |
| `Length` | a caller-supplied value has the wrong size (seal inputs, crypto randomness) |
| `Ctx` | header field 3 ≠ expected |
| `Obj_id` | header field 5 ≠ expected |
| `Suite_unsupported` | field 2 is not a compiled §3.1 suite |
| `No_dek` | no recipient entry opened to a DEK candidate (unknown group/kid, wrong key, failed unwrap) |
| `Commit` | a DEK candidate exists but does not reproduce field 7 |
| `Auth` | a payload chunk failed AEAD authentication (ciphertext/tag/AAD/key tamper) |
| `Chunk` | chunk framing/continuity inconsistent (payload length, nonce slot, plaintext length) |
| `Digest` | recomputed payload digest ≠ trailer field 1 |
| `Sig` | trailer signature did not verify |
| `Padding` | decrypted Padmé frame invalid |
| `Too_large` | a serialised length does not fit its u16/u32 field |

`error_to_string` is stable and never contains input bytes.  The error type is
closed, so a test can assert the exact variant for each tamper axis.

## 12. Limits

| quantity | limit | reason |
|---|---|---|
| `chunk` | 1 … 2²⁴ | §8.1 default 65536; 2²⁴ is far below the GCM/inc32 bound |
| `hdr_len`, `trl_len` | u16 | wire format; the trailer is fixed at 103 |
| `rcp_len` | u32 | wire format |
| payload per chunk | `chunk` | exactly one AEAD message per chunk |
| chunk count | ≤ 2³²−1 | nonce index is `u32be(i)` |
| plaintext | OCaml string length | the container currently holds the whole object in memory |
| `s_created` | 0 … 2⁶²−1 | `Nmcbor` integer range (u64 on the wire) |
| recipients | unbounded by the container | bounded in practice by `rcp_len`/decode limits |

The GCM/`inc32` bound of `Aes_gcm.max_plaintext_len` is never approached:
each chunk is at most 16 MiB, and the 2²⁴ chunk cap is checked before any
crypto work.

## 13. Tests, vector and measurements

`test/unit/test_padme.ml` (3 cases): pad/unpad round trips for 0…300 and
65535/65536/65537/1 MiB; rejects a wrong class length, a non-zero tail, a
truncated frame and an embedded length that overruns the payload.

`test/unit/test_nmc3.ml` (18 cases):

* round trips for 0, 1, 65535, 65536, 65537 and 200 000 bytes; chunk sizes 1,
  16 and 65536; sym-only, mKEM-only, mixed and empty recipient arrays;
  re-serialise/parse/re-open;
* suite 0x0001 works; 0x0002 fails closed at seal and at open; 0x0003 and
  unknown suites are rejected by the header decoder;
* tamper matrix: magic, header byte, commit, AAD-covered field, recipient
  grp/kid/ct, sym nonce/ct, payload ciphertext, tag, trailer digest, trailer
  signature, trailer length, appended bytes, truncation at every region
  boundary — each asserts its exact error and never returns plaintext;
* reordering the recipient array or the mKEM entries leaves the plaintext
  recoverable; a forged same-kid entry does not shadow the real one; duplicate
  kids are all tried; an unknown group/kid is ignored;
* commit binding: a modified `ctx` or `s_created` with a stale commit is
  `Commit`; adding or removing recipients leaves the commit bytes unchanged
  and only changes DEK availability;
* header/trailer helper round trips, canonical-key and duplicate-key
  rejection, unknown trailer key rejection;
* the §8.2 nonce schedule: for 200 000 bytes with 65536-byte chunks, each
  chunk's nonce equals `NmNonce.nonce NP i is_last`, resealing reproduces the
  ciphertext, and exactly one chunk carries the last flag;
* one self-generated, frozen wire vector under
  `test/vectors/nmc3/nmc3_aes_gcm.hex`, re-parsed, re-opened and
  re-serialised byte for byte.

### Timing (native x86-64, `nerdmail/core-dev:latest`, `Sys.time`, `NMC3_TIMINGS=1`)

| payload | seal | open | throughput |
|---|---|---|---|
| 1 MiB | 1.502 s | 1.503 s | 0.666 / 0.665 MiB/s |
| 25 MiB | 37.092 s | 36.926 s | 0.674 / 0.677 MiB/s |

This is the table-free AES-256-GCM cost measured in `docs/AEAD.md` §6
(0.68 MiB/s); NMC3 adds only the per-chunk HKDF-derived nonces and the
`SHA-256(CBOR(header))` AAD, which are negligible at 64 KiB chunks.  The
25 MiB figure is 38 389 chunks; §19's Worker CPU budget remains open, as
recorded for P6.

## 14. Deferred / not in P8

* **ChaCha20-Poly1305** (0x0002): still unimplemented; NMC3 fails closed.
* **Real `NmCrypto`**: `Crypto.Default` is the in-process `Nmcore`
  implementation.  Its `random` raises (no CSPRNG in pure OCaml, no Unix, no
  FFI); P10's ABI injects the entropy source and the real `NmCrypto`.  Tests
  use a deterministic wrapper (`test_nmc3.ml`'s `Det`), which is also what
  makes the golden vector reproducible.
* **mKEM group resolution**: `ss_for grp kid` is supplied by the caller.  The
  §8.3 step-3 requirement that the fetched group header's `ctx` refer to the
  object's mail id belongs to that resolver (P9/P10's group store), not to the
  container, which never sees the group header.
* **Signature/chain checks**: the container calls the injected `verify`
  callback last, but the §6.3 chain validation, `s_created` freshness and
  agent ctx restrictions of §8.3 step 6 are P9/P10 policy, lived by the
  caller.  The signer callback is likewise supplied by the caller (P10's
  `ed_sign`).
* **Streaming**: seal/open hold the whole object in memory.  The 64 KiB chunk
  schedule is streaming-friendly, but the current API returns a single
  `string`; a streaming sink/source can be added without a wire change.
* **Constant-time claims** (commit compare, tag compare) rest on
  `Bytes_util.equal_ct`/`Aes_gcm`; dudect measurement remains P10 work.