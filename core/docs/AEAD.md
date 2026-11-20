# AEAD — AES-256-GCM and the §3.1 suite dispatcher

This note records how `lib/nmcore/aes.ml`, `aes_bs.ml`, `aes_gcm.ml` and
`aead.ml` implement the NMC payload AEAD, what has to be trusted when they run
as `nmcore.wasm`, what changed in P12 to fit the Workers CPU budget, and what
is deliberately *not* done yet.

Specification links (see [`../../docs/CRYPTO-CORE.md`](../../docs/CRYPTO-CORE.md)):

- §3.1 — the NMC payload AEAD registry: `0x0001` AES-256-GCM is **required and
  default**, `0x0002` ChaCha20-Poly1305 is optional, `0x0003` AES-256-GCM-SIV
  is reserved and not enabled. The nonce is 12 bytes in all three.
- §3.3 — `aead_import(suite, key32, usage)`, `aead_seal(h, nonce12, aad, pt)`
  and `aead_open(h, nonce12, aad, ct)`; a failed open is `ERR_AUTH` only, never
  a differentiated error and never partial plaintext.
- §3.4 — "AES 使用无查表的常量时间软件实现": the Worker build must use a
  table-free constant-time software AES. This is a hard requirement on the
  implementation, not a performance preference. P12 keeps it: the AES is
  **bitsliced**, not table-driven (§5).
- §3.6 — consistency: known-answer tests per suite and Wycheproof edge cases;
  WASM and JIT engines give no constant-time guarantee and dudect is the
  planned measurement (still not run).
- §8.1/§8.2 — NMC3 wire layout: 7-byte nonce prefix `NP`, `u32be` chunk
  counter, `last` flag; 16-byte tag after each chunk; `AAD =
  SHA-256(CBOR(header))`; `sym` recipients wrap the DEK with AES-256-GCM and a
  12-byte nonce; `mkem` wraps with AES-256-GCM and the all-zero 12-byte nonce.
- §19 — the Workers CPU budget was an open item; [`BUDGET.md`](BUDGET.md) now
  closes it on the measured numbers in §6 here.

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
  `0x0003`.
- `Aead.seal` returns `(string, [> `Unsupported ]) result`; `Aead.open_`
  returns `(string, [> `Auth | `Unsupported ]) result`. A missing suite is an
  error value, never an exception. The NMCA ABI layer maps these to
  `ERR_UNSUPPORTED` / `ERR_AUTH`; this layer has no error codes of its own.
- `Aead.key_size = 32`, `nonce_size = 12`, `tag_size = 16` for both registered
  suites. Everything above `Aead` is unchanged by P12: the dispatcher, the
  ABI and the wire format are byte-for-byte the same.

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
48-byte `ct` field is a 32-byte DEK plus its 16-byte tag.

Ciphertext length is always `plaintext length + 16`. An input shorter than
the tag is `Error `Auth`, and every failure mode of `open_` — modified tag,
modified ciphertext, modified AAD, wrong key, wrong nonce — is the same
`Error `Auth`. Plaintext is decrypted **only after** the tag comparison
succeeds, so a failure cannot leave partial plaintext in the caller.

## 3. AES-256: two implementations, one cipher

`aes.ml` is the original audited, table-free, **byte-at-a-time** AES-256. It
remains in the tree and remains the reference implementation:

- it is the oracle the bitsliced path is tested against (block KATs, random
  batches, SP 800-38A, the S-box tables), and
- it owns the **key schedule** (`schedule_of_key`, `round_key`) and the
  **decryption** path (`decrypt_scheduled`/`decrypt_block`, straight
  InvCipher), which AES-GCM does not need and which P12 did not touch.
- its S-box is still computed algebraically (GF(2^8) inversion by a fixed
  `x^254` addition chain plus the affine map), so the key schedule stays both
  table-free and unchanged.

`aes_bs.ml` (new in P12) is the **bitsliced** AES-256 used for the block path.
It is the same cipher, evaluated 16 blocks at a time:

- the state of one 16-block batch is 4 rows x 8 bit-planes of 64-bit words
  (32 `Int64` words). Bit `16*c + b` of word `r*8 + p` is bit `p` of the state
  byte at row `r`, column `c` of block `b`;
- `SubBytes` is the Boyar–Peralta 115-gate boolean network (32 ANDs, 83 XORs;
  the published circuit, with the four complemented outputs that encode the
  affine `0x63` constant). It is applied once per row through eight local
  working refs — the network is written **inline** at all four row sites
  because a helper function taking the eight plane refs is not inlined by the
  wasm JIT there and boxes every gate's `Int64` result; inlining it raised the
  wasm AES block rate from 9.1 to 14.5 MiB/s and the native rate from 20 to
  44 MiB/s (`scripts/probes/05`/`06` compare the two call shapes);
- `ShiftRows` is a rotation of the plane words: row `r` is `ror (16*r)`
  (row 0 identity, row 1 `ror 16`, row 2 `ror 32`, row 3 `rol 16`);
- `MixColumns` is the standard XOR/`xtime` network on the bit-planes:
  `t = a0^a1^a2^a3` is shared by the four outputs and `xtime` is the
  bit-plane map `v0 = u7; v1 = u0^u7; v2 = u1; v3 = u2^u7; v4 = u3^u7;
  v5 = u4; v6 = u5; v7 = u6` (three XORs, no per-byte carry);
- `AddRoundKey` XORs fifteen precomputed bitsliced round keys, built once per
  `ctx` from `Aes.round_key` (which exposes one 16-byte round key of the
  audited schedule for exactly this purpose);
- load/store is a 16x8 bit transpose per (row, column): two applications of
  the classic 8x8 `transpose8` (an involution, exposed for the test that
  checks it against a bit-by-bit definition) plus 16-bit lane assembly.

The layout is not the textbook "one 128-bit slice per bit, two `Int64`, eight
blocks" grouping: it is one 64-bit word per (plane, row) — four columns x
sixteen blocks — which has the same 64-way parallelism but makes `ShiftRows`
one rotate, `MixColumns` a few XORs on the four row words, and halves the
number of S-box applications per byte (four row applications for 256 bytes
instead of eight). The API (`init`, `encrypt_blocks`, `encrypt_block`) is the
one the phase plan asked for, and the 115-gate circuit is the published one.

The byte-at-a-time implementation remains for decryption and as the oracle;
`test_aead.ml` checks every published AES-256 block **through both**.

## 4. GHASH and GCM (`aes_gcm.ml`)

### 4.1 The construction (unchanged)

Only 96-bit nonces are accepted, so J0 is simply `nonce || 0x00000001`:

```
H  = AES_K(0^16)
J0 = nonce || 0x00000001
C  = GCTR_K(inc32(J0), P)
S  = GHASH_H(A || pad || C || pad || [len(A)]64 || [len(C)]64)
T  = AES_K(J0) xor S
seal(P) = C || T
```

`H` and `AES_K(J0)` come from **one** bitsliced batch (block 0 = `0^16`,
block 1 = `J0`, the other 14 slots are zero and discarded), so a seal pays one
setup batch, not two.

`GCTR` starts at counter 2; the 16 counter blocks of a batch are built in a
256-byte buffer whose 12-byte nonce prefix is written once per call and whose
four counter bytes are rewritten per batch (the `u32be` counter, with the same
overflow rule as before: `inc32` raises if a block would reuse
`0xFFFFFFFF`). A trailing partial batch is computed and truncated.

### 4.2 GHASH: strict, table-free (the default)

`Ghash.Strict` is bit-serial multiplication in the SP 800-38D §6.3 style: 128
fixed mask iterations over two 64-bit words (one mask selection, one AND pair,
one XOR pair and one shift/merge pair per bit), with **four-block
aggregation**: `H^2..H^4` are precomputed once and a group of four blocks is
`Z' = (Z^X1)*H^4 ^ X2*H^3 ^ X3*H^2 ^ X4*H`, evaluated as four independent
bit-serial multiplies in one interleaved 128-step loop, so the serial
dependency chain is amortised over four blocks. No array is ever indexed by a
value derived from `H`, so this is the only path that satisfies the
constant-time discipline end to end — hence the default.

Measured in the artifact: 6.0–6.5 MiB/s of GHASH, i.e. 4.1–4.6 MiB/s for a
whole GCM seal/open (§6).

### 4.3 GHASH: table (opt-in reference, **not** constant time, slower)

`Ghash.Table` multiplies in GF(2^128) with 4-bit tables, one **per nibble
position**: for each coefficient group `q` (0..31) and each 4-bit value `n`,
`tab[q*16+n] = n * H * x^(4q)`. The per-block work is then a pure XOR
accumulation of 32 table entries (or 16, with a 256-entry byte-position table
folded from two nibble positions).

**It is neither constant time nor, since P14, faster.** GHASH chains as
`Y_i = (Y_{i-1} ^ C_i) * H`, so the operand whose nibbles select a table entry
is `Y_{i-1} ^ C_i`; `C_i` is public but `Y_{i-1}` is the *secret* GHASH state,
so a cache observer can learn secret-derived nibbles and attack `H`. The
positional trick removes only the second secret index that the textbook form
adds (the per-nibble `x^4` reduction). And the v128 `Strict` kernel now beats
it outright in the artifact: at 1 MiB the table path measures 13.4–17.0 MiB/s
of GHASH and 13.9–20.1 of seal, against 32–33 and 22.0–22.4 for `Strict`.

Consequently **no profile selects it**: `lib/nmabi/seal.ml` seals with
`Strict`, exactly like `Full.aead_seal`. `Table` remains in the library only as
an explicit `?ghash:Table` opt-in for measurement and as the subject of the
equivalence tests (both paths produce byte-identical ciphertexts and tags, so
an object sealed either way opens anywhere). Removing it from the tree would
delete a fixture the tests use, not a shipped feature.

AES itself is table-free in every profile, as §3.4 requires.

Both paths are selected per call with `?ghash:[`Table|`Strict]`, produce
byte-identical output, and are covered by the tests (including all four
published GCM cases through `Strict`). The default is `Strict`; §4.3 says who
may ask for `Table` and why.

### 4.4 Limits

- **Nonce length.** Only 12 bytes; a non-12-byte nonce is a framing error and
  raises `Invalid_argument` (documented in `aes_gcm.mli`).
- **Counter.** `inc32` increments the low 32 bits and raises if that field is
  already `0xFFFFFFFF`, so a message can use at most `2^32 - 2` counter
  blocks; `max_plaintext_len = (2^32 - 2) * 16 = 68 719 476 704` bytes is
  enforced with `Int64` arithmetic before any work (SP 800-38D §8.3).
- In practice the OCaml `string` length is the tighter limit (2^31 - 1 bytes
  natively, less under wasm32).
- Keys are exactly 32 bytes; a wrong length raises `Invalid_argument`.

## 5. Constant time and bitslicing

### 5.1 What changed and why bitslicing

P12 replaced the byte-at-a-time AES with a **bitsliced** kernel. Bitslicing is
the portable SIMD substitute: WebAssembly SIMD (`v128`) is supported by the
Workers runtime, but `wasm_of_ocaml 6.5.0` cannot emit it and its `wasm-merge`
invocation does not even pass `--enable-simd`, and the artifact's
`string`/`bytes` are WasmGC arrays rather than linear memory (see
[`SIMD.md`](SIMD.md) for the reproductions and the estimate of what a real
`v128` kernel would gain). One 64-bit `Int64` word carries one state bit of 16
independent blocks, so every one of the 115 S-box gates operates on 64 state
bits at once — the same "do many blocks per instruction" effect, inside the
portable subset of the language. Measured `Int64` cost is the same as `int`
(0.8 ns/op natively and under wasmtime; `scripts/probes/03-op-costs.sh`), so
the parallelism is real on this toolchain.

Why it is still constant time, structurally:

1. **No table indexed by a secret.** The AES path has no table at all (the
   S-box is a boolean circuit). The GHASH table indices are nibbles/bytes of
   the ciphertext and AAD (§4.2); the secret H is only the table content.
2. **Fixed control flow.** 16-block batches, 14 rounds, four row
   applications, 115 gates, 16/32 fixed nibble lookups; the only loop bounds
   that depend on anything are message lengths (public metadata) and the
   `blocks` argument.
3. **No branch on key/plaintext.** Round keys are bitsliced with arithmetic
   masking (`0xffff * ((b >> p) & 1)`), the `Strict` GHASH selections are
   `-(bit)` masks, and the byte-order transposition indexes only public
   positions.
4. **Tag comparison** is `Bytes_util.equal_ct` (accumulating XOR, no early
   exit); **decrypt-after-verify** is unchanged: GCTR is not called until the
   tag comparison has succeeded, so no plaintext is produced for an invalid
   record.
5. **No exception channel**: valid-length seal is total; `open_` returns
   `Ok`/`Error `Auth`; exceptions are reserved for programmer errors (wrong
   key/nonce/block length).

### 5.2 The GHASH table decision

Nettle, OpenSSL's `gcm128.c` and BoringSSL do table-driven GHASH with
multiplies of the secret H and indices from ciphertext; the alternative
(`Strict`) is several times slower because it needs 128 serial steps per
block. P12 keeps the table path as the default **and** removes the one place
where the textbook form would have introduced a secret-derived index (the
per-nibble `x^4` reduction): the per-position tables make the reduction
disappear from the per-block loop entirely. The security claim is therefore
narrower and cleaner than "the tables are public-indexed": *no* index in the
GHASH path is derived from secret data.

The `Strict` path exists so the property can be withdrawn without changing the
AEAD API or the wire format, and so the tests can cross-check the two
implementations.

### 5.3 Remaining gaps

- **No dudect measurement.** §3.6 asks for a statistical constant-time test of
  the Worker and `nmkem.wasm`; that is still not run. The argument above is
  structural. OCaml and the wasm JIT are free to turn masks into branches, and
  the wasm32 `i64` sequences are up to the engine.
- **No `v128` in the OCaml kernels.** The direct OCaml kernel is 64-way, not
  128-way; the 128-way code runs in the linked wasm module (§5.4).
- **Allocation pattern.** Per-call allocations are data-independent in count
  but not audited; the wasm GC's timing is not.
- **`Strict` path closure.** The OCaml `ghash_strict` uses a small flush
  closure; it is the fallback now, not the shipped path (§5.4).

### 5.4 P14/P15: the shipped path is the v128 module

P14 fixed the one thing P12/P13 could not: the wasm runtime module now links
(`(ref eq)` export typing, [`SIMD.md`](SIMD.md) §1.3). P15 made the module
hand-written in the canonical 8-slice layout and moved the AES-256 key
schedule back to OCaml ([`NMSIMD.md`](NMSIMD.md) §4). The two hot loops live in
it:

* **CTR**: `Aes_gcm.gctr` calls `Nmsimd.ctr_xor` when `Nmsimd.bulk_available`,
  **one call per message** including the tail block. OCaml owns the AES-256
  key schedule and bitslices its 15 round keys into the 1920-byte blob the
  module reads; inside wasm the counter blocks are transposed into 8 slice
  registers, the 8-block AES-256 runs (SubBytes = one 115-gate network,
  ShiftRows = one shuffle per slice, MixColumns = the xor/xtime network,
  AddRoundKey = 8 xors, 14 rounds = a loop), and the ciphertext slices are
  transposed back, xored with `src` and written in place.
* **GHASH**: `Aes_gcm.ghash_strict` calls `Nmsimd.ghash`, the **strict,
  table-free** multiply (128 fixed iterations, `i64x2.splat` masks). The
  `Table` GHASH is untouched and stays on the direct OCaml code, so the opt-in
  path does not gain a table in wasm either.

The choice is made once per call from `Nmsimd.bulk_available`, which is `true`
only in the artifacts (`scripts/build-wasi.sh` builds with
`NMSIMD_BACKEND=v128`); a native build keeps the direct kernels and its numbers
are unchanged. The two paths are byte-identical and both are exercised: the
native test suite runs the direct code, the artifacts run the bulk code in
`selftest`/`kat` (`scripts/wasi-smoke.sh` asserts `nmcore`'s table-GHASH
`aead-gcm-14` and `nmkem`'s strict-GHASH `aead-ct` are the same 32-byte value),
and since P15 `scripts/check-nmsimd-v128.sh` runs the *whole* AEAD vector set
(FIPS 197 C.3, SP 800-38A F.5.5, GCM spec 13-16, all 66 Wycheproof AES-256
cases, 155 derived tamper cases, payload sizes 0..1 MiB+1) plus an NMC3 seal →
group/wrap → open round trip inside a wasm artifact.

Constant time does not regress: the wasm module has no array indexed by a
secret (the S-box is the same boolean circuit, the counter lanes are built with
`i8x16.bitmask`, the GHASH reduction is `-(bit)` masks), its control flow is
fixed by the message length alone, and the `Table` path it never uses remains
opt-in. The P14 follow-up moved the Worker's seal-only profile from `Table` to
`Strict` too, so no shipped profile indexes a table with the secret GHASH
state any more (the rate effect is in §6.4/§6.5).

### 5.5 P16: the arena path, and one payload copy each way

P16 makes the message buffer's representation selectable. `lib/nmbuf` is a
bigstringaf-style handle whose bytes live either in a `Bytes.t` (native) or in
the shared linear memory (the `NMBUF_BACKEND=v128` artifact); the arena
variants of the two kernels take `off/len` and read/write with
`v128.load`/`v128.store` ([`NMBUF.md`](NMBUF.md), [`NMSIMD.md`](NMSIMD.md)
§4.5). `Aes_gcm` uses them when `arena_available` **and**
`len >= arena_threshold` (4096 bytes, measured — [`NMBUF.md`](NMBUF.md) §7);
`?arena:` selects `Auto` (default), `Force` (measurement/testing) or `Never`.

The seal path is deliberately arranged so the **message** crosses the boundary
once in each direction, never per chunk:

```
seal_arena:  allocate  rk(1920) | J0(16) | H(16) | aad | msg(n+16)
             blit_in   rk, J0, H, aad   (small, constant-size staging)
             blit_in   pt  -> msg
             ctr_xor_buf   msg -> msg   (one call, tail included)
             ghash_buf     aad, msg[0..n) -> msg[n..n+16]
             blit_out  msg -> ct || tag (one call)
```

`open_arena` is the mirror image and verifies the arena tag before it decrypts
anything; on `Error `Auth` the plaintext buffer is never written. The arena
buffers are released by `Nmbuf.with_buffers` in a `Fun.protect`, and both
paths are byte-identical (the wasm harness runs every vector through both).
The `Table` GHASH has no arena variant and always takes the direct path, so the
opt-in path is unchanged; `default_ghash` stays `Strict`.

Why a threshold rather than "always": the arena pays a message-sized
`blit_in`+`blit_out` at ~460 MiB/s, which is only worth it when the kernel
saving (a few percent of a GHASH-bound seal) grows with the message. At 1 KiB
the arena is at parity (0.98-1.02x); at 4 KiB it wins (~1.04x) and from 16 KiB
to 8 MiB it wins 1.04-1.10x. 4 KiB is the first measured winning size, so that
is where the default switches.

## 6. Measured throughput

Harness: `lib/nmcore/bench_aead.ml`, used by
`dune exec test/bench/bench_aead.exe` **and** by the `bench` command of both
WASI artifacts, so the Worker number is produced by the artifact itself:

```sh
wasmtime -W=all-proposals=y dist/nmcore.wasm bench
wasmtime -W=all-proposals=y dist/nmcore.wasm bench 10240 102400 5242880 26214400
dune exec test/bench/bench_aead.exe        # native, same table
```

`Sys.time` (CPU time); one warm-up call; the iteration count is chosen for a
~50 ms run; 3 runs, best reported. Sizes 9 B, 16 B, 1 KiB, 64 KiB, 1 MiB,
8 MiB. Columns: bitsliced AES-256 blocks, raw CTR stream, GHASH only, GCM
seal, GCM open — MiB/s. A final line measures both GHASH modes on the same
1 MiB input (see below). In the wasm artifact the harness then prints the
**arena** block (P16): the 1 MiB staging cost, CTR/GHASH/seal through the
`$bytes` and arena kernels, the 8 MiB bytes-vs-arena seal, the 1 KiB-256 KiB
crossover table, and the allocator's stats — so the threshold in §5.5 is a
measured number produced by the shipped binary.

**Native x86-64** (`nerdmail/core-dev:latest`, OCaml 5.4, default = `Strict`):

| size | AES blocks | CTR | GHASH | seal | open |
|---|---|---|---|---|---|
| 9 B | 3.1 | 0.25 | 4.5 | 0.21 | 0.21 |
| 16 B | 3.1 | 0.43 | 8.0 | 0.37 | 0.36 |
| 1 KiB | 48.3 | 18.9 | 38.0 | 11.8 | 11.6 |
| 64 KiB | 46.7 | 42.9 | 40.3 | 20.8 | 20.8 |
| 1 MiB | 46.0 | 44.5 | 40.8 | **21.3** | **21.3** |
| 8 MiB | 46.2 | 44.6 | 40.7 | **21.1** | **21.0** |

**`dist/nmcore.wasm` under wasmtime** (default = `Strict`):

| size | AES blocks | CTR | GHASH | seal | open |
|---|---|---|---|---|---|
| 9 B | 0.28 | 0.03 | 0.11 | 0.02 | 0.02 |
| 16 B | 0.28 | 0.06 | 0.19 | 0.04 | 0.03 |
| 1 KiB | 4.3 | 1.9 | 1.0 | 0.61 | 0.48 |
| 64 KiB | 9.0 | 9.1 | 3.2 | 1.88 | 2.00 |
| 1 MiB | 15.1 | 15.9 | 6.0 | **3.67** | **4.11** |
| 8 MiB | 16.0 | 16.4 | 6.1 | **3.78** | **4.26** |
| 25 MiB | 16.9 | 16.9 | 6.5 | **4.08** | **4.56** |

**The same artifact on the seal-only profile's own entry point**
(`Seal.aead_seal`, i.e. the path the Worker actually calls, which selects
`Table`): **11.4–11.6 MiB/s** at 1 MiB, printed as the `profile seal` line of
`bench`. `nmkem.wasm`'s full profile stays at **5.4 MiB/s** on the same line
because it must use `Strict`. §4.3 explains the split.

Before P12 (native, 1 MiB, `test_aead.ml`'s old `throughput` case):
`seal 1.473 s = 0.68 MiB/s`, `open 1.481 s = 0.68 MiB/s`.

So, at a fixed 1 MiB input:

| path | before | after | factor |
|---|---|---|---|
| native, default (`Strict`) | 0.68 | 21.3 | **31x** |
| native, `Table` | 0.68 | 36.2 | **53x** |
| wasm artifact, default (`Strict`) | 0.68 | 3.7–4.1 | **5.4–6x** |
| wasm artifact, Worker seal profile | 0.68 | 11.4–11.6 | **17x** |

The originally chosen acceptance target (>= 8 MiB/s in the artifact) is met by
the Worker's seal path (11.4) but **not** by the client's constant-time path
(4.1), which is a deliberate trade recorded in §4.3 rather than a miss: making
the client path fast would mean leaking the GHASH state through a table index.
Small sizes are setup-bound (~0.43 ms per seal in the artifact: key schedule,
one batch, GHASH constant precomputation), which is why the 9 B/16 B rows are
reported as rates but are not meaningful beyond that per-call cost;
[`BUDGET.md`](BUDGET.md) uses the millisecond figures.

Where the artifact time goes at 1 MiB on the `Strict` path: CTR 15.9 MiB/s,
GHASH 6.0 MiB/s, seal 3.67 MiB/s (`1/3.67 ≈ 1/15.9 + 1/6.0`), so GHASH is the
binding constraint; on the Worker seal path the table GHASH is 30 MiB/s and the
bitsliced CTR is the binding constraint.

Both GHASH paths are measured on the same 1 MiB input (the harness prints one
extra line after the table): in `nmcore.wasm`, GHASH **table 30.3 vs strict
7.8 MiB/s** and seal **table 11.5 vs strict 5.4** (best of 3); natively, GHASH
**164.6 vs 41.0** and seal **36.2 vs 21.4**. `Table` is therefore ~3x on GHASH
and ~2x on a whole seal — it is the default *nowhere*, only on the seal-only
profile (§4.3).

### 6.4 P14: the v128 artifact, same host, before/after

The tables above are the P12/P13 host and toolchain. P14 rebuilt both artifacts
with `NMSIMD_BACKEND=v128` (the module linked, [`NMSIMD.md`](NMSIMD.md) §4) and
re-measured on one host, with the P13 artifact (`185,899 B`, `aa4a663a…`) kept
for a same-host A/B. `bench` inside `dist/nmcore.wasm` (208,657 B,
`6aefb19e…`), 1 MiB and full-size rows:

| size | AES blocks | CTR | GHASH | seal | open |
|---|---|---|---|---|---|
| 9 B | 0.26 | 0.04 | 1.61 | 0.03 | 0.03 |
| 16 B | 0.26 | 0.08 | 2.89 | 0.05 | 0.05 |
| 1 KiB | 4.12 | 4.64 | 26.9 | 3.01 | 2.98 |
| 64 KiB | 8.65 | 61.6 | 32.6 | 20.3 | 20.5 |
| 1 MiB | 11.2 | **70.6** | **32.9** | **22.0** | **21.7** |
| 8 MiB | 12.7 | **70.2** | **32.7** | **22.2** | **21.9** |

and the two-mode line: GHASH **table 26.0 vs strict 33.0**, seal **table 18.8 vs
strict 22.3**. Natively nothing moved (the scalar backend is unchanged): 1 MiB
AES 44.3 / CTR 44.8 / GHASH 39.4 / seal 20.3 / open 19.9.

Same-host A/B of the `profile seal (1 MiB, ABI path)` line, ten interleaved
pairs: P13 median **6.79**, P14 median **12.98**; across three interleaved
series (16 pairs, the last on the final artifact) the medians are 6.78 -> 12.78
→ **1.89x** (range 1.86–1.91x). Single P14 runs range 9.6–18.3 MiB/s with
host load, so the median of an interleaved series is the number to quote. The
constant-time `seal`/`open` columns are ~9–13x the P13 values (1.5–1.7 →
21.9–22.5).

Why the Worker profile lands at 1.9x and not 2x: that path is `aead_seal` with
the **table** GHASH (§4.3), which P14 does not touch, so
`seal = 1/(1/CTR + 1/GHASH_table)` is bounded by 18–26 MiB/s. With the v128
strict GHASH the same formula gives `1/(1/70.6 + 1/32.9) = 22.4`, which is what
the `strict` columns show. Moving the seal-only profile from `Table` to
`Strict` would take the Worker to ~22 MiB/s *and* remove the last
secret-indexed table from the Worker; it is one line in `lib/nmabi/seal.ml` and
is deliberately left for a round that is allowed to change that policy
([`BUDGET.md`](BUDGET.md) §4, [`NMSIMD.md`](NMSIMD.md) §7).

### 6.5 P15: hand-written module, canonical layout, same host

P15 rewrote the wasm module by hand in the canonical 8-slice layout and moved
the key schedule into OCaml ([`NMSIMD.md`](NMSIMD.md) §4). The comparison below
is two artifacts built on the **same host**: the P14 artifact from the P14
commit (`208,657 B`, `6aefb19e…`) and the P15 artifact (`188,650 B`,
`9ca893ab…`), best of three `bench` runs each:

| size | AES blocks | CTR | GHASH | seal | open |
|---|---|---|---|---|---|
| 1 MiB | 8.3–9.1 → 8.6–9.0 | 69.2–69.4 → **87–91** | 31.2–32.8 → 32.0–32.6 | 21.4–21.8 → **22.3–23.0** | 21.5–22.2 → **22.4–23.5** |
| 8 MiB | 11.7–11.9 → 11.5–11.6 | 69.0–69.2 → **89–93** | 31.6–32.0 → 31.9–32.1 | 21.3–21.4 → **23.0–23.3** | 21.3–21.5 → **23.1–23.4** |

and `profile seal (1 MiB, ABI path)`: **21.14–21.17 → 22.7–23.6 MiB/s**
(+10 %). The AES-blocks column is flat by construction: `bench_aead` measures
`Aes_bs.encrypt_blocks`, the direct OCaml bitslice, on every artifact (P14's
table already labels it "direct path"), so the new layout cannot show there.
The kernel improvement is CTR +29 %/+33 %, seal +5.6 %/+8 %, open +5 %/+8 %,
with GHASH flat and no column down more than 5 %. Natively nothing changes
(scalar backend, direct kernels).

The `1/(1/CTR + 1/GHASH)` arithmetic now gives `1/(1/89 + 1/32.3) = 23.8` at
1 MiB, which matches the measured 22.3–23.0 seal: GHASH is again the binding
constraint, as it has been since P14. A four-block GHASH aggregation inside the
wasm module remains the obvious next step (it would need `H^2..H^4` in wasm).

### 6.6 P16: the arena buffer, same host

P16 added `lib/nmbuf` and the arena variants of both kernels, and `Aes_gcm`
now uses them for messages ≥ 4 KiB ([`NMBUF.md`](NMBUF.md) §7). The comparison
below is two artifacts built on the **same host**: the P15 artifact from its
commit (`188,650 B`, `9ca893ab…`) and the P16 artifact (`226,065 B`,
`411fe949…`), four **interleaved** 1 MiB `bench` runs:

| metric (1 MiB) | P15 | P16 | change |
|---|---|---|---|
| CTR | 85.4–90.7 (median 89.0) | 87.4–88.1 (87.7) | flat |
| GHASH | 32.2–33.1 (32.7) | 29.5–32.6 (31.9) | flat (noise) |
| seal | 22.9–23.2 (23.05) | 23.7–24.7 (24.19) | **+5.0 %** |
| open | 22.0–23.1 (22.48) | 23.2–24.3 (23.49) | **+4.5 %** |
| `profile seal` | 22.1–22.8 (22.55) | 24.0–25.0 (24.62) | **+9.2 %** |

At 8 MiB, seal moves **23.00–23.35 → 24.45–24.69 MiB/s** (+6.0 %) and
`profile seal` **22.7–22.8 → 24.3** (+6.8 %). The CTR/GHASH columns are
expected to be flat: their kernels did not change (the arena variants are used
only through the seal/open orchestration; `Aes_gcm.ctr_xor`/`ghash_bytes`
default to the `$bytes` kernels so the raw numbers stay comparable).

Inside the P16 artifact the two representations can be compared directly
(`bench` prints both): at 1 MiB `seal` is **23.40 (`$bytes`) vs 25.35 (arena)**
MiB/s, and the arena pays a message-sized `blit_in`+`blit_out` of
**4.30–4.35 ms (458–465 MiB/s for in+out)**. The arena GHASH block read is
~7 % faster (34.9 vs 32.2 MiB/s standalone, staging included) because it is one
`v128.load`+shuffle per block instead of 16 `array.get_u`s. The standalone
arena CTR is *slower* (79–83 vs 91–94) because it pays the staging around a
kernel that is not the bottleneck — which is exactly why the threshold exists
and why seal (where the staging is amortised over CTR + GHASH) is the only
default arena client.

The honest verdict: +5 % on the seal column and +9 % on the Worker's ABI entry
point, at 1 and 8 MiB, with the same GHASH and the same constant-time path.
That is the same order as the P16-prep estimate ("~10 % on seal") once the
staging is included, and it is not a step change: GHASH is still ~73 % of a
seal, and nothing here touches it.

### 6.7 P18: the C SIMD kernel, same host

P18 moved the AES-CTR and GHASH kernels from hand-written WAT to
`wasi/nmsimd/kernel.c` ([`KERNEL.md`](KERNEL.md)).  The arithmetic is identical
and the layout is identical; what changed is who schedules the `v128`
instructions.  The tables below are from the P18 artifact
(`228,852 B`, `nmcore.wasm`) on the same host, `wasmtime -W=all-proposals=y
dist/nmcore.wasm bench`, one run — the numbers in §6.6 are four interleaved
runs, so read the deltas as "same order, not a paired A/B".  The P16 figures are
the medians from §6.6.

| metric | P16 (WAT kernels) | P18 (C kernel) | change |
|---|---|---|---|
| CTR, 1 MiB | 87.7 MiB/s | **125.2** | **+43 %** |
| GHASH strict, 1 MiB | 31.9 | **37.9** | **+19 %** |
| GHASH strict, 8 MiB | ~32 | 37.5 | +17 % |
| GHASH agg4, 1 MiB | — (not implemented) | **58.6** | 1.48x the strict chain |
| GHASH agg4, 8 MiB | — | **58.6** | 1.50x |
| seal, 1 MiB | 23.7–24.7 (24.19) | **30.3** | +25 % |
| seal, 8 MiB | 24.5–24.7 | **30.8** | +25 % |
| open, 1 MiB | 23.2–24.3 (23.49) | **30.7** | +31 % |
| `profile seal` (Worker ABI path, 1 MiB) | 24.0–25.0 (24.62) | **30.3** (32.99 ms/call) | +23 % |

Three things to read out of this honestly:

* **LLVM beat the hand-tuned loop.**  That was not guaranteed — LLVM's
  scheduling is not obviously better than a loop written by hand with the
  dependency chains in mind — but for CTR it is +43 %, because the C compiler
  unrolled the round loop and kept the eight slice registers in `v128` locals
  without the WAT's array traffic.  The GHASH multiply, whose chain is serial by
  construction, moves much less (+19 %).
* **The aggregation is worth more than the compiler.**  `nm_ghash_agg4`
  (four independent chains, opt-in, still table-free) is **1.48–1.50x** the
  strict chain, and it is the single biggest remaining GHASH win.  It is *not*
  the default: `Aes_gcm.default_ghash` stays `Strict`, so the shipped columns
  above do not depend on it.  Wiring it in would take the seal column to
  ~1/(1/125 + 1/58.6) ≈ 40 MiB/s, which is the next phase's decision, not this
  one's.
* **The staging is now unavoidable** and `arena_threshold` is 0
  ([`KERNEL.md`](KERNEL.md) §7): the C kernel cannot read a GC array, so the
  `$bytes` kernels are gone.  Inside the artifact the message-sized
  `blit_in`+`blit_out` costs **4.19 ms/MiB (478 MiB/s)**, and the arena beats
  the legacy per-kernel staging at every size `bench` prints (1.03x at 1 KiB to
  1.08x at 256 KiB, then 1.07x at 1 MiB / 1.08x at 8 MiB on seal).

`bench`'s own "arena crossover" block now measures `Force` against the legacy
path and reports 1.03–1.08x at every size from 1 KiB to 256 KiB — which is why
the threshold that P16 set at 4 KiB became 0.

## 7. Deferred: ChaCha20-Poly1305 (`0x0002`)

`0x0002` is registered and `of_int 0x0002` succeeds, but `aes_gcm` is the only
compiled AEAD: `Aead.seal`/`Aead.open_` return `Error `Unsupported` for the
ChaCha20-Poly1305 constructor. No RFC 8439 §2.8.2 vector, ChaCha block vector
or Wycheproof `chacha20_poly1305_test.json` subset is vendored yet, and no
`chacha20_poly1305.ml` exists. NMC3 defaults to `0x0001`, so this does not
block anything; the client's §3.5 `SubtleCrypto.supports` probe must treat
`0x0002` as unavailable from the Worker until it is implemented.

If it is added later: ChaCha20 block function + 20 rounds, Poly1305 in 26-bit
limbs over `Int64` (RFC 8439 §2.5), 32-bit little-endian counter with the
12-byte nonce layout of §2.8, constant-time tag comparison, RFC 8439 §2.8.2
AEAD vector and the Wycheproof subset (valid + invalid) in the same test
group. The dispatcher already has the shape.

## 8. Test map, vectors and trusted base

`test/unit/test_aead.ml` (registered in `test/unit/dune`, **15 alcotest
cases**; P12 added four AES-bitslice cases and one GHASH-mode case):

| case | vectors / checks |
|---|---|
| `aes/FIPS 197 S-box tables` | all 256 entries of Figure 7 and Figure 14, plus `inv_sbox ∘ sbox = id` and `sbox ∘ inv_sbox = id` (the algebraic oracle) |
| `aes/FIPS 197 C.3 AES-256` | key `00..1f`, plaintext `001122..ff`, ciphertext `8ea2b7ca..6089`; decrypt back; plus `E(K, 0^15‖01) = 530f8afb..738b` from GCM spec case 13 |
| `aes/SP 800-38A F.1.5 ECB-AES256` | four published blocks, encrypt and decrypt |
| `aes/32 random block round trips` | fixed-seed round trips, ciphertext ≠ plaintext, length policy exceptions |
| `aes/bitsliced transpose8` | the 8x8 bit-matrix transpose against a bit-by-bit definition, and its involution property |
| `aes/bitsliced FIPS/SP 800-38A blocks` | the published FIPS 197 C.3 / SP 800-38A F.1.5 blocks and GCM-spec case 13's block **through `Aes_bs`** |
| `aes/bitsliced batches 1..40 blocks` | 8 random keys x 40 lengths: every block of `Aes_bs.encrypt_blocks` equals `Aes.encrypt_scheduled`; tail padding; length policy |
| `aes-gcm/GCM spec cases 13-16` | the four AES-256 GCM cases with a 96-bit IV, `seal` and `open_`, plus a tag flip |
| `aes-gcm/Wycheproof AES-256 subset` | 39 valid (seal and open) + all 27 invalid (must be `Error `Auth`); asserts the counts |
| `aes-gcm/derived tamper matrix` | ≥ 85 derived negatives (tag bit flips, ciphertext flip, wrong key, wrong nonce, AAD flip, truncated tag, empty tag, truncated and extended ciphertext) |
| `aes-gcm/round trips and sizes` | 0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255, 256, 257 bytes, 1 MiB and 1 MiB + 1; empty/AAD cases; bit flips on every axis |
| `aes-gcm/length policy` | 11/13-byte nonce and 31/33-byte key raise; ciphertext shorter than 16 bytes is `Error `Auth`; the zero-key/zero-nonce/empty tag is checked |
| `aes-gcm/GHASH Table vs Strict` | 15 sizes x 4 AAD lengths: both GHASH modes produce the same `ct‖tag`; `Strict` opens and fails closed on a flipped tag; the four published GCM cases through `Strict` |
| `aead/suite dispatcher` | `to_int`/`of_int`, rejection of `0x0000/0x0003/…`, names, dispatcher seal/open, ChaCha `Unsupported` |
| `bench/throughput` | re-measures 1 MiB seal/open natively (P12: ~34 MiB/s; the P6 baseline was 0.68, and the full tables are §6 / `test/bench`) |

Totals: **43 valid AES-256-GCM vectors** (39 Wycheproof + 4 GCM spec) and
**at least 112 invalid cases** (27 vendored Wycheproof + ≥ 85 derived), all
unchanged from P6 — P12 did not add or relax a single vector.

Provenance (fetch dates and URLs are also in `test/vectors/README.md` §10):

- **FIPS 197** (AES, 2001): `https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197.pdf`,
  fetched 2026-11-15.
- **NIST SP 800-38A** (block cipher modes, 2001):
  `https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf`,
  fetched 2026-11-15. Appendix F.1.5 gives four ECB-AES256 blocks.
- **McGrew & Viega, "The Galois/Counter Mode of Operation (GCM)"**, Appendix B
  AES test vectors, cases 13-16 (the only AES-256 cases with a 96-bit IV),
  fetched 2026-11-15 via the NIST mirror
  `https://csrc.nist.rip/groups/ST/toolkit/BCM/documents/proposedmodes/gcm/gcm-spec.pdf`.
- **NIST SP 800-38D** is the *specification* for GCM and has **no test
  vectors**; the known answers come from the GCM specification above and from
  Wycheproof.
- **Wycheproof AES-GCM** (C2SP mirror, Apache-2.0):
  `https://raw.githubusercontent.com/C2SP/wycheproof/main/testvectors_v1/aes_gcm_test.json`,
  fetched 2026-11-15; the `(keySize, ivSize, tagSize) = (256, 96, 128)` subset
  is vendored verbatim at `test/vectors/wycheproof/aes_gcm_aes256.txt`.
- **The S-box circuit** is the Boyar–Peralta circuit (eprint 2009/191) as
  transcribed by BearSSL's `br_aes_ct_bitslice_Sbox`; the transcription is
  checked gate-by-gate against the algebraic FIPS 197 S-box for all 256
  inputs by `scripts/probes/07-sbox-bit-order.sh`, and through the block path
  by the `aes_bs` cases above. The circuit is a published design; the test
  oracle is the FIPS 197 definition, not another implementation.

Deviations, documented deliberately:

- **Non-96-bit IVs are not supported.** The AES-256 Wycheproof cases with
  other `ivSize` are not applicable; §8.2 never produces any other length.
- **No SP 800-38D vector table exists**, so the GCM-spec cases are the
  NIST-lineage anchors.
- **Constrained lengths**: Wycheproof tags shorter than 128 bits live in other
  groups and are out of the subset; truncated-tag behaviour is covered by the
  derived matrix instead.

The trusted base is the AES/GCM standards and their published test vectors,
the Wycheproof file, the published Boyar–Peralta circuit, and the algebraic
definitions in FIPS 197. These modules are **not** part of the Coq-verified
core.

## 9. Regeneration of the vendored vectors

The Wycheproof subset is a pure data reduction: fetch the JSON above and keep
every test with `(keySize, ivSize, tagSize) = (256, 96, 128)`, preserving field
order `result, tcId, key, iv, aad, msg, ct, tag, flags, comment` as
tab-separated hex. `aead_vectors.ml` was produced by extracting the FIPS 197
PDF text (16 rows of each S-box table, the Appendix C.3 lines), the SP 800-38A
F.1.5 block table and the GCM-spec case values; the generated file states the
provenance in its header.

## 10. Open items

1. **dudect** for the bitsliced AES and both GHASH paths on `nmcore.wasm`
   (§3.6). The structural argument in §5 is not a measurement.
2. **ChaCha20-Poly1305** (`0x0002`) as described in §7; until then the
   dispatcher returns `Unsupported`.
3. **v128** — see [`SIMD.md`](SIMD.md); a separate project, estimated 2–4x on
   the AES, not required by the budget.
4. **wasm mKEM timing** (`nmkem.wasm bench` covers AEAD only); the budget's
   pessimistic column is an extrapolation, not a measurement
   ([`BUDGET.md`](BUDGET.md) §6).
5. **Key-handle integration in the ABI:** the ABI still rebuilds the key
   context per `aead_seal` call. `Aes_bs.init` is now a measurable part of the
   ~0.43 ms per-call setup, so caching the bitsliced context in the handle
   table (like the P6 note suggested for the schedule) is the next cheap win.
6. AES-256-GCM-SIV (`0x0003`) remains reserved and is intentionally rejected,
   not silently mapped to AES-256-GCM.
