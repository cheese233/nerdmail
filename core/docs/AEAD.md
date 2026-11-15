# AEAD — AES-256-GCM and the §3.1 suite dispatcher

This note records how `lib/nmcore/aes.ml`, `aes_gcm.ml` and `aead.ml` implement
the NMC payload AEAD, what has to be trusted when they run as
`nmcore.wasm`, and what is deliberately *not* done yet.

Specification links (see [`../../docs/CRYPTO-CORE.md`](../../docs/CRYPTO-CORE.md)):

- §3.1 — the NMC payload AEAD registry: `0x0001` AES-256-GCM is **required and
  default**, `0x0002` ChaCha20-Poly1305 is optional, `0x0003` AES-256-GCM-SIV
  is reserved and not enabled. The nonce is 12 bytes in all three.
- §3.3 — `aead_import(suite, key32, usage)`, `aead_seal(h, nonce12, aad, pt)`
  and `aead_open(h, nonce12, aad, ct)`; a failed open is `ERR_AUTH` only, never
  a differentiated error and never partial plaintext.
- §3.4 — "AES 使用无查表的常量时间软件实现": the Worker build must use a
  table-free constant-time software AES. This is a hard requirement on the
  implementation, not a performance preference.
- §3.6 — consistency: known-answer tests per suite and Wycheproof edge cases;
  WASM and JIT engines give no constant-time guarantee and dudect is the
  planned measurement.
- §8.1/§8.2 — NMC3 wire layout: 7-byte nonce prefix `NP`, `u32be` chunk
  counter, `last` flag; 16-byte tag after each chunk; `AAD =
  SHA-256(CBOR(header))`; `sym` recipients wrap the DEK with AES-256-GCM and a
  12-byte nonce; `mkem` wraps with AES-256-GCM and the all-zero 12-byte nonce.
- §19 — the Workers CPU budget is still an open item; §6 of this file reports
  the measured cost so the budget discussion has a real number.

## 1. Suite registry

`Nmcore.Aead` is the registry and dispatcher:

| suite | algorithm | nonce | tag | status in this tree |
|---|---|---|---|---|
| `0x0001` | AES-256-GCM | 12 B | 16 B | **compiled, required, default** |
| `0x0002` | ChaCha20-Poly1305 (RFC 8439) | 12 B | 16 B | registered, **not compiled** (deferred; see §7) |
| `0x0003` | AES-256-GCM-SIV | 12 B | 16 B | reserved — rejected |
| anything else | — | — | — | rejected |

- `Aead.to_int` / `Aead.of_int` are the only conversion between the wire
  `suite` integer and the variant. `of_int` maps `0x0001` and `0x0002` and
  returns `Error `Unsupported` for everything else, including the reserved
  `0x0003` and unknown values. `0x0002` is *recognised* (it is a registered
  suite) but not implemented, so `seal`/`open_` answer `Error `Unsupported`
  rather than silently using AES-256-GCM.
- `Aead.seal` returns `(string, [> `Unsupported ]) result`; `Aead.open_`
  returns `(string, [> `Auth | `Unsupported ]) result`. A missing suite is an
  error value, never an exception. The NMCA ABI layer (P10) maps these to
  `ERR_UNSUPPORTED` / `ERR_AUTH`; this layer has no error codes of its own.
- `Aead.key_size = 32`, `nonce_size = 12`, `tag_size = 16` for both registered
  suites.

The seal function deliberately returns a result even though §3.3's
`aead_seal` returns bytes: by the time the ABI is called the suite has been
imported through `aead_import`, and this primitive layer has no handle table
yet (that is P10). Returning `Unsupported` keeps the §3.3 error taxonomy and
avoids an exception channel.

## 2. Wire layout and the AEAD interface (§8.2)

NMC3 derives every payload nonce as

```
nonce_i = NP (7 bytes) || u32be(i) (4 bytes) || last (1 byte)
```

so `aead_seal`/`aead_open` always receive exactly 12 bytes. The AEAD itself
never interprets the nonce: any 12-byte value is accepted, including the
all-zero nonce that §3.7.3 deliberately uses for one-time mKEM wrap keys.

`sym` recipient entries (§8.1) wrap the DEK as
`AES-256-GCM(K_vw, nonce12, aad = SHA-256(CBOR(header)), DEK)`; `mkem`
entries wrap with `AES-256-GCM(KDF(ss_i, "mkem/wrap", ctx, obj_id), 0^12, AAD,
DEK)`. Both are exactly this primitive: `seal` returns `ct || tag16`, so a
48-byte `ct` field is a 32-byte DEK plus its 16-byte tag. The AAD is computed
by `nmproto` (P8) from the canonical header CBOR; `Aes_gcm` treats it as an
opaque byte string, pads it to a 16-byte boundary for GHASH, and folds its
*bit* length into the final GHASH block.

Ciphertext length is always `plaintext length + 16`. An input shorter than
the tag is `Error `Auth` (a truncated record fails closed), and every failure
mode of `open_` — modified tag, modified ciphertext, modified AAD, wrong key,
wrong nonce — is the same `Error `Auth`. Plaintext is decrypted **only after**
the tag comparison succeeds, so a failure cannot leave partial plaintext in
the caller.

## 3. Table-free AES-256 (`aes.ml`)

### 3.1 GF(2^8)

The field is GF(2)[x]/(x^8 + x^4 + x^3 + x + 1) (`0x11b`, FIPS 197 §4.2).

- `xtime(a) = (a << 1) ^ (0x1b & mask(a >> 7))`, where
  `mask(b) = 0` if `b = 0` and `-1` if `b = 1`. One shift, one mask, one XOR.
- `gf_mul` is the 8-step Russian-peasant product with a fixed trip count:
  `p ^= a & mask(bit of b)`, then `a = xtime a`, `b >>= 1`. There is no branch
  and no table; even the bit extraction is a mask.
- `square` is not a multiplication. Squaring is linear over GF(2), so
  `(sum a_i x^i)^2 = sum a_i x^(2i)` reduced modulo `0x11b`. The eight reduced
  constants `01 04 10 40 1b 6c ab 9a` are selected by masks on the input bits:
  one AND, one XOR per bit, no memory access at all.
- `gf_inv x = x^254` via a fixed addition chain:
  `x^2 → x^3 → x^6 → x^7 → x^14 → x^15 → x^30 → x^31 → x^62 → x^63 →
  x^126 → x^127 → x^254` (7 squarings, 6 multiplications). `0^254 = 0`, which
  is what the S-box needs because `S(0x00) = 0x63`.

### 3.2 S-box and inverse S-box

Both are computed, never stored:

```
sbox(x)     = affine(inv(x))
inv_sbox(y) = inv(inv_affine(y))

affine(a)     = a ^ rotl1(a) ^ rotl2(a) ^ rotl3(a) ^ rotl4(a) ^ 0x63
inv_affine(a) = rotl1(a) ^ rotl3(a) ^ rotl6(a) ^ 0x05
```

These are the FIPS 197 §5.1.1 and §5.3.2 transforms written in the byte-rotate
form (FIPS bit 0 is the most significant bit, so `rotl` of the integer is the
matrix action). The test suite checks **all 256 entries of both tables**
against Figure 7 and Figure 14 of the fetched FIPS 197 text, plus
`inv_sbox(sbox(x)) = x` for all `x`; the tables exist only in
`test/unit/aead_vectors.ml` as the oracle.

### 3.3 Batch inversion

SubBytes applies the S-box to sixteen bytes per round. Sixteen independent
`x^254` exponentiations cost `16 x 13 = 208` multiplications; the
prefix-product batch inversion costs 59:

```
pre_0 = 1;  pre_{i+1} = pre_i * x_i        (15 multiplications)
acc = inv(pre_16)                          (13: one exponentiation)
out_i = acc * pre_i;  acc = acc * x_i      (16 + 15 = 31 multiplications)
```

Zero bytes would make the product non-invertible, so each `x_i` is replaced by
`x_i | (1 - nz_i)` with `nz_i = (x_i + 0xff) lsr 8` (`1` exactly when the byte
is non-zero), and the result for a zero input is masked back to zero with
`land (- nz_i)`. Two 3-instruction expressions, no branch.

Why it is still constant-time:

- the sixteen loop iterations are fixed (`for i = 0 to 15`, and `15 downto 0`
  for the back-substitution); no loop bound depends on data;
- all selections are masks, not branches: `x lor (1 - nz)` and
  `res land (- nz)`;
- the only array indices used are the public round-byte positions 0..15;
  no table is indexed by a secret. `pre`, `out` and the squaring constants are
  small private arrays whose indices are loop counters;
- a zero byte and a non-zero byte execute the same instructions.

The cost is 59 GF multiplications per round S-box instead of 208. Each
multiplication is 8 fixed iterations, and the seven squarings inside
`x^254` are mask expressions, not multiplications, so the batch is much
cheaper than the count suggests.

### 3.4 Rounds, MixColumns and the key schedule

The state is column-major (`index = 4*col + row`), matching the input-byte
order of FIPS 197 §3.4. `ShiftRows`/`InvShiftRows` are index permutations;
`MixColumns` uses the standard `t = a0^a1^a2^a3`, `b0 = a0 ^ t ^ xtime(a0^a1)`
form; `InvMixColumns` builds its `0e/0b/0d/09` coefficients from `xtime` only
(`0e = 8^4^2`, `0b = 8^2^1`, `0d = 8^4^1`, `09 = 8^1`). No AES constant enters
the code as a lookup table.

AES-256 is `Nk = 8`, `Nr = 14`; the expanded key is 60 words (240 bytes),
words `4r..4r+3` being round key `r`. Word `i` of the schedule is
`w[i-Nk] ^ SubWord(RotWord(w[i-1])) ^ Rcon` for `i mod 8 = 0`,
`w[i-Nk] ^ SubWord(w[i-1])` for `i mod 8 = 4`, and `w[i-Nk] ^ w[i-1]`
otherwise; Rcon is generated by repeated `xtime`. The schedule's SubWord calls
use the same computed S-box, so the key schedule contains no table either.
`decrypt_scheduled` is the straight InvCipher (round keys in reverse order, no
equivalent-inverse key transformation); that keeps the decrypt path easy to
audit against FIPS 197 §5.3.

### 3.5 Length policy

`key_size = 32`, `block_size = 16`. A wrong key or block length is a
*programmer* error — the wire layer validates lengths first — so
`Invalid_argument` is raised; valid-length calls never raise. This is stated
in `aes.mli`. `schedule_of_key` lets AES-GCM expand the key once per message;
the convenience `encrypt_block`/`decrypt_block` expand per call, which is fine
for KAT tests but not for bulk work.

## 4. GHASH and GCM (`aes_gcm.ml`)

### 4.1 The construction

Only 96-bit nonces are accepted, so J0 is simply `nonce || 0x00000001`:

```
H  = AES_K(0^16)
J0 = nonce || 0x00000001
C  = GCTR_K(inc32(J0), P)
S  = GHASH_H(A || pad || C || pad || [len(A)]64 || [len(C)]64)
T  = AES_K(J0) ^ S
seal(P) = C || T
```

`GCTR` starts at counter 2 (`inc32(J0)`) and re-encrypts the incremented
counter for each 16-byte keystream block; a final partial block is handled by
truncating the keystream. The length block uses 64-bit big-endian *bit*
lengths, and both AAD and ciphertext are zero-padded to a 16-byte boundary —
so empty AAD and empty plaintext are fully supported (the empty/empty case is
GCM specification test case 13).

### 4.2 Table-free multiplication in GF(2^128)

A block is held as two `Int64` limbs in big-endian byte order (wasm32's 31-bit
`int` cannot hold 64-bit words, and `Int64` is the wasm-safe type). The
multiplication is the textbook bit-serial SP 800-38D §6.3 algorithm:

```
Z = 0; V = Y
for i = 0 .. 127:
  Z ^= V & mask(bit_i(X))
  V = (V >> 1) ^ (R & mask(lsb(V)))
```

with `R = 0xE1 || 0^120` (the reduction polynomial is
`x^128 + x^7 + x^2 + x + 1`) and `mask(b) = -(b)`. The 128 iterations are
fixed; both conditional steps are masks. The two secret-dependent values (the
hash key `H` through `V`, and the GHASH accumulator through `X`) never reach a
memory index or a branch. There is no table at all — not even a table of H
powers — which is why GHASH is the slower half of the measurement in §6.

### 4.3 Limits

- **Nonce length.** Only 12 bytes. §3.1/§8.2 fix the NMC3 nonce at 12 bytes;
  the other GCM IV sizes change J0 to `GHASH_H(IV || ...)` and are a
  different, much easier-to-get-wrong code path. A non-12-byte nonce is a
  framing error, so `seal`/`open_` raise `Invalid_argument` (documented in
  `aes_gcm.mli`). This is the reason the Wycheproof subset excludes the
  AES-256 cases whose `ivSize` is not 96 (§8).
- **Counter.** `inc32` increments the low 32 bits of the counter block and
  raises if that field is already `0xFFFFFFFF`, so a message can use at most
  `2^32 - 2` counter blocks. `max_plaintext_len = (2^32 - 2) * 16 =
  68 719 476 704` bytes (64 GiB minus 32 bytes) is enforced with `Int64`
  arithmetic before any work. SP 800-38D §8.3 states the same bound.
- In practice the OCaml `string` length is a tighter limit (2^31 - 1 natively,
  less under wasm32), so real messages are far below the GCM bound. AAD
  length is bounded only by the string representation; its 64-bit bit length
  fits for any representable AAD.
- Keys are exactly 32 bytes; a wrong length is a programmer error
  (`Invalid_argument`).

## 5. Constant-time argument and its gaps

What the implementation guarantees structurally:

1. **No secret-indexed memory.** No S-box table, no GHASH table, no precomputed
   powers of H, no cube-root table: every secret-dependent selection is a mask
   over a value already in a register. The only arrays are the AES state, the
   batch-inversion scratch (indices are fixed round-byte positions) and the
   expanded key (indexed by public round number).
2. **Fixed control flow.** All loops have bounds independent of data: 8 GF
   multiplication steps, the fixed `x^254` addition chain, 16-byte batch
   loops, 14 AES rounds, 128 GHASH bits, `ceil(n/16)` counter blocks (message
   *length* is public; NMC3 chunk sizes are public metadata).
3. **Masked conditionals.** `xtime`, `gf_mul`, `square`, the batch-inversion
   zero handling, both GHASH selections and `Rcon` selection use `0 / -1`
   masks. There is no `if` on a secret in the primitive.
4. **Tag comparison.** `open_` compares the recomputed tag with
   `Bytes_util.equal_ct`, the repository's accumulating-XOR comparison with no
   early exit. Tag length is fixed at 16 bytes, so the length check cannot
   leak a prefix.
5. **Decrypt after verify.** GCTR is not called until the tag comparison has
   succeeded, so no plaintext is produced for an invalid record, and there is
   no error message that distinguishes the failure reason.
6. **No exception channel.** Valid-length seal is total; `open_` returns
   `Ok`/`Error `Auth`. Exceptions are reserved for programmer errors
   (wrong key/nonce/block length).

What is *not* guaranteed yet:

- **No dudect measurement.** Spec §3.6 asks for a statistical constant-time
  test of the Worker and `nmkem.wasm`; that is a P10 activity. The argument
  above is structural, not measured. OCaml's compiler is free to transform
  masks into branches (`if` in place of `land (- x)`), and GC/allocation
  timing could add noise; a dudect harness has to run against the actual
  `nmcore.wasm` build to say anything.
- **WASM/JIT gives no constant-time guarantee** (§3.6, L7). In particular the
  `Int64` operations used by GHASH become multi-instruction sequences on
  wasm32, and their timing is up to the engine.
- **Allocation pattern.** The byte-array allocations per round are bounded and
  data-independent in *count*, but the allocator's timing is not audited.
  This is the same caveat as the rest of the pure-OCaml primitives.

## 6. Measured throughput

Measured by `test/unit/test_aead.ml` (`bench/throughput`), native x86-64 in
`nerdmail/core-dev:latest`, `Sys.time` (CPU time), 1 MiB message, 13-byte AAD,
after one 64 KiB warm-up seal:

| operation | time | rate |
|---|---|---|
| AES-256-GCM `seal` | 1.473 s | **0.68 MiB/s** |
| AES-256-GCM `open_` | 1.481 s | **0.68 MiB/s** |

This is honestly slow, and the reason is structural: table-free AES costs 59
GF multiplications per 16-byte block plus a bit-serial 128-iteration GHASH per
block. For context, one NMC3 chunk (§8.1 default 64 KiB) is about 0.09 s of
AEAD work, and a 1 MiB mail body is about 1.5 s, per direction. §19's Workers
CPU budget is an open item; this number is an input to that discussion, not a
verdict. Plausible constant-time optimizations (a composite-field
`GF((2^4)^2)` S-box, still table-free, and a two-limb GHASH using
carry-less multiplication patterns) are deliberately deferred: correctness
and the auditability of the bit-serial form come first. The number is not
tuned into a range, and the wasm32 build was not measured in this phase.

## 7. Deferred: ChaCha20-Poly1305 (`0x0002`)

`0x0002` is registered and `of_int 0x0002` succeeds, but `aes_gcm` is the only
compiled AEAD: `Aead.seal`/`Aead.open_` return `Error `Unsupported` for the
ChaCha20-Poly1305 constructor. No RFC 8439 §2.8.2 vector, ChaCha block vector
or Wycheproof `chacha20_poly1305_test.json` subset is vendored yet, and no
`chacha20_poly1305.ml` exists. NMC3 defaults to `0x0001`, so this does not
block P7/P8; the client's §3.5 `SubtleCrypto.supports` probe must treat
`0x0002` as unavailable from the Worker until it is implemented.

If it is added later (suggested: a later round of P6, not P7): ChaCha20 block
function + 20 rounds, Poly1305 in 26-bit limbs over `Int64` (RFC 8439 §2.5),
32-bit little-endian counter with the 12-byte nonce layout of §2.8, constant-
time tag comparison, RFC 8439 §2.8.2 AEAD vector and the Wycheproof subset
(valid + invalid) in the same test group. The dispatcher already has the
shape.

## 8. Test map, vectors and trusted base

`test/unit/test_aead.ml` (registered in `test/unit/dune`, 11 alcotest cases):

| case | vectors / checks |
|---|---|
| `aes/FIPS 197 S-box tables` | all 256 entries of Figure 7 and Figure 14, plus `inv_sbox ∘ sbox = id` and `sbox ∘ inv_sbox = id` |
| `aes/FIPS 197 C.3 AES-256` | key `00..1f`, plaintext `001122..ff`, ciphertext `8ea2b7ca..6089`; decrypt back; plus `E(K, 0^15‖01) = 530f8afb..738b` from GCM spec case 13 |
| `aes/SP 800-38A F.1.5 ECB-AES256` | four published blocks, encrypt and decrypt |
| `aes/32 random block round trips` | fixed-seed round trips, ciphertext ≠ plaintext, length policy exceptions |
| `aes-gcm/GCM spec cases 13-16` | the four AES-256 GCM cases with a 96-bit IV, `seal` and `open_`, plus a tag flip |
| `aes-gcm/Wycheproof AES-256 subset` | 39 valid (seal and open) + all 27 invalid (must be `Error `Auth`); asserts the counts |
| `aes-gcm/derived tamper matrix` | ≥ 85 derived negatives (tag bit flips, ciphertext flip, wrong key, wrong nonce, AAD flip, truncated tag, empty tag, truncated and extended ciphertext) over the 4 GCM-spec cases plus 6 fixed-seed random cases |
| `aes-gcm/round trips and sizes` | 0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255, 256, 257 bytes, 1 MiB and 1 MiB + 1; empty/AAD cases; bit flips on every axis |
| `aes-gcm/length policy` | 11/13-byte nonce and 31/33-byte key raise; ciphertext shorter than 16 bytes is `Error `Auth`; the zero-key/zero-nonce/empty tag is checked |
| `aead/suite dispatcher` | `to_int`/`of_int` for 0x0001/0x0002 and rejection of 0x0000/0x0003/0x0004/0x1234/0xFF01; names; dispatcher seal/open; ChaCha returns `Unsupported` |
| `bench/throughput` | the numbers in §6 |

Totals: **43 valid AES-256-GCM vectors** (39 Wycheproof + 4 GCM spec) and
**at least 112 invalid cases** (27 vendored Wycheproof + ≥ 85 derived). The
objective's "at least 40 valid and 40 invalid" is met with room on the invalid
side; the Wycheproof file itself only contains 39 valid and 27 invalid
AES-256/96-bit-IV cases, which is why the GCM-spec KATs and the derived matrix
are needed for the count.

Provenance (fetch dates and URLs are also in `test/vectors/README.md` §10):

- **FIPS 197** (AES, 2001): `https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197.pdf`,
  fetched 2026-11-15. The S-box and inverse S-box tables, and the Appendix C.3
  key/plaintext/ciphertext, were parsed mechanically out of the extracted PDF
  text (no hand transcription) into `test/unit/aead_vectors.ml`.
- **NIST SP 800-38A** (block cipher modes, 2001):
  `https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf`,
  fetched 2026-11-15. Appendix F.1.5 gives four ECB-AES256 blocks, all used.
- **McGrew & Viega, "The Galois/Counter Mode of Operation (GCM)"**, Appendix B
  AES test vectors, test cases 13-16 (the only AES-256 cases with a 96-bit
  IV). The document was fetched 2026-11-15; the current `csrc.nist.gov` URL of
  the older CSRC "proposed modes" tree is dead, so the copy came from the
  NIST-mirror host `https://csrc.nist.rip/groups/ST/toolkit/BCM/documents/proposedmodes/gcm/gcm-spec.pdf`.
  Values were checked against the extracted text (the fetched text contains
  each key, IV, AAD, plaintext, ciphertext and tag).
- **NIST SP 800-38D** is the *specification* for GCM, but it has **no test
  vectors**: its Appendix B is "Authentication Assurance", not a KAT table.
  The fetched text confirms this, which is why the GCM known answers come from
  the GCM specification above and from Wycheproof, not from SP 800-38D.
- **Wycheproof AES-GCM** (C2SP mirror, Apache-2.0, schema
  `aead_test_schema_v1.json`, 316 tests in the full file):
  `https://raw.githubusercontent.com/C2SP/wycheproof/main/testvectors_v1/aes_gcm_test.json`,
  fetched 2026-11-15. The subset with `keySize = 256`, `ivSize = 96`,
  `tagSize = 128` is vendored verbatim at
  `test/vectors/wycheproof/aes_gcm_aes256.txt` (39 valid + 27 invalid, header
  documents the rule and the tab format). All 27 invalid cases are
  `ModifiedTag`; the "modified ct / wrong key / wrong IV / truncated tag"
  categories come from the derived matrix in `test_aead.ml`, because Wycheproof
  puts those in other groups/IV sizes.

Deviations, documented deliberately:

- **Non-96-bit IVs are not supported.** The 19 valid AES-256 cases with
  `ivSize = 128` and the remaining non-96-bit-IV groups are not applicable;
  the two AES-256 invalid cases with `ivSize = 0` are excluded because the
  nonce-length check fires before the tag check (a documented
  `Invalid_argument`, not `Auth`). §8.2 never produces any other length.
- **No SP 800-38D vector table exists** (see above), so the GCM-spec cases are
  the NIST-lineage anchors.
- **Constrained lengths.** Wycheproof tests with tags shorter than 128 bits
  live in groups with `tagSize != 128` and are out of the subset; §3.1 fixes
  the tag at 16 bytes. Truncated-tag behaviour is covered by the derived
  matrix instead (a shorter input is `Auth`).

The trusted base is therefore: the AES/GCM standards and their published test
vectors, the Wycheproof vector file, and the algebraic definitions in FIPS 197
(no implementation was used as an oracle; the AES round keys in the FIPS C.3
example were also inspected by eye against the parsed vector file during
development). There is no cross-check against another AES implementation, and
these modules are **not** part of the Coq-verified core: AES and GHASH are
data-plane primitives with published standards but no machine-checked proof,
exactly like the other `nmcore` primitives.

## 9. Regeneration of the vendored vectors

The Wycheproof subset is a pure data reduction; to reproduce it, fetch the JSON
above and keep every test from every group with
`(keySize, ivSize, tagSize) = (256, 96, 128)`, preserving field order
`result, tcId, key, iv, aad, msg, ct, tag, flags, comment` as tab-separated
hex. `aead_vectors.ml` was produced by extracting the FIPS 197 PDF text, taking
the 16 rows of each S-box table, the Appendix C.3 `PLAINTEXT`/`KEY`/
`round[14].output` lines, and by extracting the SP 800-38A F.1.5 block table
and the GCM-spec case values. The generated file states the provenance in its
header; the fetch dates are in `test/vectors/README.md` §10.

## 10. Open items

1. **dudect** for table-free AES and GHASH on `nmcore.wasm` (spec §3.6, P10),
   including the two GHASH mask selections and the batch-inversion zero
   handling.
2. **ChaCha20-Poly1305** (`0x0002`) as described in §7; until then the
   dispatcher returns `Unsupported`.
3. **§19 CPU budget** with the measured 0.68 MiB/s, and a decision whether to
   spend review effort on a constant-time-optimized (still table-free) S-box
   and GHASH.
4. **Key-handle integration** in P10: the ABI should keep an expanded key
   schedule in its handle table so `encrypt_block`'s per-call expansion (and
   its small timing signal) is not on the request path; AES-GCM already reuses
   one schedule per message.
5. AES-256-GCM-SIV (`0x0003`) remains reserved and is intentionally rejected,
   not silently mapped to AES-256-GCM.