# Progress

Durable memory across Ralph rounds. One line per phase, updated by the round that
finishes it. `done` requires the phase's gate green **and** a committed change whose
subject starts with `core: P<N> —` (find it with `git log --oneline --grep="core: P<N>"`).

| Phase | Status | Notes |
|-------|--------|-------|
| P0 — bootstrap | done | dev image, build driver, plan |
| P1 — verified core I (time, perms, cert) | done | Coq model + extraction + 94 tests; gate `check-coq.sh` wired into `in-container.sh check` |
| P2 — verified core II (pad, nonce, mKEM groups, log) | done | Coq `NmPad`/`NmNonce`/`NmMkem`/`NmLog` + extraction + 18 new tests; `nmverified` is now 7 modules |
| P3 — CBOR, hash & KDF | done | `nmcbor` (RFC 8949 §4.2.1 encoder + strict decoder) and `nmcore` (SHA-2/SHA-3/SHAKE, HMAC, HKDF, §3.2/§3.7 domain separation); 24 new tests, vectors documented |
| P4 — X25519 | done | `field25519` + `x25519`; RFC 7748 §5.2/§6.1 KATs; 5.709 ms/scalarmult |
| P5 — Ed25519 | pending | |
| P6 — AEAD | pending | |
| P7 — ML-KEM-768 + mKEM | pending | |
| P8 — NMC3 | pending | |
| P9 — certificates & log | pending | |
| P10 — ABI + WASI | pending | |

## Round log

Append a short paragraph per round: what was attempted, what landed, what was
deferred to a later phase. Newest first.

### P4 (X25519 over GF(2^255-19))
- `lib/nmcore/field25519.ml` — GF(2^255-19) in **route (b)**: 16 limbs of
  16 bits in `Int64` (no 63-bit `int` assumptions, so the same code is valid
  under wasm_of_ocaml's 31-bit `int`), lazy invariant `limb < 2^16` and
  `value < 2^256`. Reduction folds the carry above bit 256 with **38**
  (`2^256 = 38 mod p`), two fold rounds per operation; schoolbook multiply
  accumulates 16 products per column, digitises the 512-bit product, then
  forms `low + 38*high`; squaring doubles the 120 cross terms. `to_bytes` is
  canonical and total (two branch-free conditional subtractions of p).
  `sub` is `a + (p - b mod p)` with a borrow-masked selection, `invert` uses
  the 255-bit addition chain for `x^(p-2)`, `pow` takes a documented-public
  little-endian exponent for reuse by Ed25519, `cswap` swaps with a
  `0 - bool` mask. Exposes exactly the API requested by the brief.
- `lib/nmcore/x25519.ml` — RFC 7748 §5 ladder (fixed 255 iterations, final
  conditional swap after the loop), clamping, top-bit masking and
  non-canonical-u acceptance, all-zero rejection in `shared` with
  `Error \`Low_order`; wrong scalar/peer lengths are `Error \`Bad_scalar` /
  `Error \`Bad_peer` in `shared`, while `scalarmult`/`public` are total and
  right-pad a short scalar or u-coordinate (documented policy) so they never
  raise. `base_u` is `09 00 …`.
- `test/unit/test_x25519.ml` (8 alcotest cases, registered in
  `test/unit/dune`) — RFC 7748 §5.2 vectors 1 and 2; the iterated ladder at
  1 and 1,000 iterations (the 1,000,000 value
  `7c3911e0…4f665424` is recorded in the comment but disabled as too slow);
  §6.1 Alice/Bob public keys and shared secret; clamp rules and idempotence;
  field arithmetic (`p = 0`, `-1`, `sq = mul`, inversion, `mul_small`,
  `pow`, `cswap`); 64 fixed-seed DH commutativity pairs with length and
  `shared = scalarmult` checks; and negatives (all-zero peer, `u = 1`, top
  bit masking, wrong scalar/peer lengths, non-canonical `p+2` = `u = 2`).
  Every RFC byte string was fetched from rfc-editor.org, not recalled; all
  of them matched the values quoted in the brief.
- `docs/CURVES.md` — representation and wasm32 rationale, the constant-time
  argument (fixed trip count, masked cswap, no secret tables/branches,
  fixed inversion chain), the trusted arithmetic base, the known gap (no
  dudect yet; WASM/JIT give no CT guarantee, spec §3.6) and the measured
  cost.
- Timing: 5.709 ms per scalarmult in `nerdmail/core-dev:latest` on this
  machine (1000 iterations after a 100-iteration warm-up, 5709 ms total);
  a 64-recipient mKEM group is therefore about 0.37 s. Well below the 25 ms
  threshold, so no inner-loop optimisation was needed beyond the optimised
  squaring already in the module.
- Phase numbering: the §6 table now lists X25519 as P4, Ed25519 as P5 and
  AEAD as P6 (AEAD was previously P4); P7–P10 are unchanged. This matches
  the round objective ("P4 = X25519, do not start P5 = Ed25519").
- Deferred: Ed25519 (P5), AEAD (P6), ML-KEM/mKEM (P7). `Field25519.pow` is
  in place for Ed25519's fixed exponentiation; no dudect harness yet.

### P3 (CBOR, hash & KDF)
- `lib/nmcbor/` — RFC 8949 §4.2.1 deterministic CBOR in one wrapped module
  (`Nmcbor.t`): the seven-value model (integers restricted to `|v| < 2^62`, with
  the bound kept in `Int64` because `2^62` is not representable in a 63-bit
  OCaml `int`), shortest-form heads, definite lengths only, map keys sorted by
  the bytewise order of their *encoded* bytes. The encoder refuses duplicate
  map keys and invalid UTF-8; the decoder rejects indefinite lengths,
  non-minimal heads, duplicate keys, non-canonical key order, tags, floats,
  extended simple values, invalid UTF-8 (own validator, no overlong/surrogate/
  >U+10FFFF forms), trailing bytes, nesting deeper than 16 and inputs over
  16 MiB — the last two configurable. `error` is a small variant with fixed
  messages that never echo input bytes. Helpers: `equal`, `map_find`,
  `map_mem`, `map_bindings`, `map_get`, `map_iter`.
- `lib/nmcore/` — `bytes_util` (hex encode/decode, big-endian u32/u64,
  branch-free constant-time comparison, xor, zeroize, bounds-checked
  substrings, all documented); `sha256` (Int32) and `sha512` (Int64) with
  incremental contexts and `ctx_len`; `sha3` with Keccak-f[1600] (24 rounds,
  FIPS 202 rho offsets and round constants), SHA3-224/256/384/512 and
  SHAKE128/256 whose contexts can be updated and then squeezed repeatedly;
  `hmac` (generic ipad/opad construction plus SHA-256/512); `hkdf` (RFC 5869
  extract with the HashLen-zeros salt rule, expand with 1 ≤ L ≤ 255*32, a
  `derive` wrapper); `domain` (§3.2 `kdf` / `h` / `hs` / `sig_input`, §3.7
  `gm` / `jm` / `prf` / `prf_e2` / `h_sha3`). Every label is an element of a
  CBOR array; the only raw concatenations are the spec's own `PRF(s ‖ b)` and
  `PRF_e2(s ‖ 0xE2 ‖ h)` (documented in the module comment with the full
  function/label table).
- `dune-project` — `nmcore` and `nmcbor` are no longer `allow_empty`; the
  nmcore package declares its `nmcbor` dependency.
- Tests (24 new alcotest cases) — `test_cbor.ml`: RFC 8949 Appendix A
  examples (incl. `2^32`, `min_int + 1`), canonical map ordering and prefix
  rule, duplicate/unsorted key rejection (decode *and* encode), non-minimal
  `0x1800`/`0x190018`, indefinite lengths, trailing bytes, tags/floats/
  undefined, `±2^62` range errors, seven UTF-8 rejection forms, depth 16/17,
  the 16 MiB limit and its configurability, map helpers, and a 2 000-value
  random round-trip corpus (encode → decode → `equal` → identical re-encoding).
  `test_hash.ml`: FIPS 180-4/RFC 6234 SHA-256 and SHA-512 KATs including the
  10^6 × `'a'` messages, FIPS 202 SHA3-256/512 and SHAKE128/256 KATs, SHAKE
  prefix stability and multi-squeeze streaming, incremental-vs-one-shot
  equality at **every** split point (SHA-256, SHA-512, SHA3-256, SHA3-512),
  RFC 4231 HMAC cases 1–4/6/7 for both hashes (plus key-boundary and generic-
  construction checks), RFC 5869 HKDF cases 1–3 and the `L = 0 / 255*32 /
  255*32+1` bounds, and the `bytes_util` helpers. `test_domain.ml`: a
  hand-derived golden hex of the `kdf` info bytes (array of
  `"nm/v3/nmc/enc", 1, "mail/body", h'01020304'`) with the byte layout
  explained, a label × field-list matrix with no info collisions (and the
  `"a"/["b"]` vs `"a/b"/[]` anti-concatenation case), `h === hs`,
  `sig_input` ≠ digest, G_m/J_m label separation, `prf`/`prf_e2` byte layout,
  and the exact §3.7 sizes (prf/prf_e2 128 B, jm 32 B, h_sha3/gm as specified).
- `test/vectors/README.md` — source URL and licence for every vector group,
  and the C2SP CCTV note: `main` no longer contains SHA2/SHA3/SHAKE/HKDF/HMAC
  directories (`…/SHA3/SHA3-256.txt` is 404 as of 2026-11-15), so the extra
  vectors come from FIPS 202/RFC 6234 and every anchor was cross-checked
  against Python's OpenSSL-backed `hashlib`/`hmac`. All anchors matched; the
  single mismatch found was an error in *test input* (RFC 5869 A.2's `info` is
  80 octets, not 16), corrected from the RFC text with the implementation
  untouched.
- Gate: `in-container.sh check` green from the reused `nerdmail-work` volume
  and again from a pristine `nerdmail-work-p3` volume (Coq 8.18 + extraction
  freshness + 136 alcotest cases: 24 new, 94 P1, 18 P2). `docs/VERIFICATION.md`
  is unchanged because the trusted base did not move (no Coq work this phase).
- Deferred: AEAD (P4), X25519 (P5), Ed25519 (P6), ML-KEM/mKEM (P7); the CBOR
  encoder always builds a fresh buffer, so a streaming encoder can be added
  with `nmproto` if a call site needs it; the concrete certificate/NMC3/request
  labels remain P8/P9 work.

### P2 (verified core II)
- Added four Coq modules (Coq 8.18 stdlib only), extracted to
  `lib/nmverified_ocaml/` and wired into the same gate:
  - `NmPad.v` — §8.1 Padmé classes: a fuel `nlog2` (extracts cleanly, proved
    equal to `Nat.log2`), `padme_len`/`padme_size`, the NMC3
    `u32be(len) ‖ payload` frame (`frame_ok`, `unpadded_len`,
    `padded_frame_len`), with `padme_len_ge`, `padme_len_overhead`,
    `padme_len_low_bits_zero`, `padme_len_mono`, `padme_len_idem`, the frame
    validation/round-trip/class theorems and 14 `vm_compute` examples.
  - `NmNonce.v` — §8.2: `nchunks` (ceil), block lengths/offsets, the
    `u32be` index encoding with reconstruction and injectivity, `nonce_len`,
    `nonce_i_inj`, the unique last flag and `nonce_distinct` for one message.
  - `NmMkem.v` — §3.7.1–3.7.3/§7.1: 1186-byte public keys with the `0xFF01`
    prefix and FIPS 203 12-bit coefficient unpacking (`coeff_at_bound`),
    `group_ok_spec` (1 ≤ N ≤ 64, distinct, well formed), the access masks,
    grouping by class and the `N_MAX` split, and the composite `grouping_spec`.
  - `NmLog.v` — §16.2: entry record, `wf`, `linkable`/`append`, `wf_sorted`,
    `wf_prev_chain`, `wf_head_max`, `no_rollback` and
    `log_append_preserves_max`.
- `theories/NmExtract.v` now maps `Nat.min`/`Nat.max`/`Nat.modulo` and the
  list functions (`app`, `length`, `fst`, `snd`, `map`, `forallb`, `existsb`,
  `seq`) to the OCaml standard library, so the extracted code still compiles in
  an empty directory; `scripts/check-coq.sh` and the Makefile know the seven
  modules (`NmTime NmPerms NmCert NmPad NmNonce NmMkem NmLog`).
- `test/unit/test_verified_p2.ml` — 18 alcotest cases: the Padmé table and
  0..2000 properties against an independent transcription, the frame round
  trip, the nonce chunk partition/layout/distinctness, 12-bit coefficient
  decoding against an independent encoder, `group_ok` for N = 1..64 and its
  negative matrix, access masks, grouping/splitting up to 200 recipients, and
  the log chain/append/rebuild/rollback cases.
- `docs/VERIFICATION.md` — P2 statement inventory (§9), trusted-base additions
  (list/min/max/modulo mappings, the `nlog2` choice, the corrected
  `Nat.modulo 0` note), P2 deviations (§7b: the frame round trip is a class
  representative, `bytes_ok`, class-consistency hypotheses, opaque log hashes)
  and the P2 test map (§10).
- `NmTime.v` gained four generic `pow2` laws (`pow2_add`, `pow2_mono`,
  `pow2_gt`, `pow2_gt_succ`) used by the padding/nonce proofs; they are
  `Prop`-valued, so the extracted `NmTime.ml(i)` did not change.
- Deferred: byte-level pad/unpad and `u32be` frame reading live in `nmproto`
  (P8); the RFC 6962 log head/Merkle binding and cross-log fork detection are
  P9; converting OCaml strings to the `int list` key type is ABI glue (P10).

### P1 (verified core I)
- Coq model in `lib/nmverified/theories/` (Coq 8.18 stdlib only, built with
  `coq_makefile`):
  - `NmTime.v` — §2 constants and time algebra (`slot_at`, `win`, `expired`,
    `align_down`, `window_count`, `start_of`, `not_after_of`, `lifetime_ok`)
    with the alignment laws, `expired_iff`, the window-count formula and the
    three worked examples of §2 (proved by `vm_compute` on a reflected
    `Nat.eqb` identity).
  - `NmPerms.v` — the `Perms` record, the R6 subset order with its partial-order
    laws and per-field elimination lemmas, the R10 agent permission predicate
    (with its iff) and the R11 ingest-only predicate, plus the §5.2 presets.
  - `NmCert.v` — the `Cert` record, Root, validity, the declarative `spec_ok`
    (R1–R7, R9–R11) and the executable `check`, whose reflection is proved
    (`check_spec`, `check_sound`, `check_complete`); inheritance and grant
    containment theorems.
- Extraction (`theories/NmExtract.v`) maps `nat` to OCaml `int`, `string` to
  `string`, booleans/options/lists natively, and inlines the few `Nat`
  arithmetic constants; `make -C lib/nmverified` regenerates
  `lib/nmverified_ocaml/{NmTime,NmPerms,NmCert}.ml{,i}`, which are checked in
  and compiled by dune (the `nmverified` package is no longer `allow_empty`).
- `scripts/check-coq.sh` (wired into `in-container.sh check`): rejects
  `Admitted`/`admit`/`Axiom`/`Parameter`/`Conjecture`, builds the theories,
  checks extraction determinism (two fresh runs) and freshness of the committed
  OCaml, and compiles the three modules with `ocamlc -c` in an empty directory
  to prove they need only the OCaml standard library.
- `test/unit/test_verified.ml` — 94 alcotest cases: §2 examples and constants,
  property tests against independent transcriptions (2 000 random samples for
  the time algebra, subset and `agent_perms_ok`; 1 000 for `valid_at`), the
  R1–R11 rule matrix (positive + negative), the Root → device → agent
  inheritance chain, and grant-deadline containment.
- `docs/VERIFICATION.md` — statement inventory, trusted base (kernel, extraction
  mappings, R1/R2/grant inputs, numeral convention), regeneration steps, and the
  deviations/deferred list.
- Deferred: R8 (LC anchor freshness) needs the light-client/log layer (P2/P9);
  revocation closure and grant validity are inputs/flags here, as documented.
  R3 follows spec §6.3 exactly (parent `delegate >= 1`, child `< parent`);
  requiring `child.delegate >= 1` would contradict R10's `delegate = 0`.

### P0 (bootstrap)
- Added the derived dev image (`docker/Dockerfile`) on top of the Tarides
  `cuihtlauac/ocaml-devcontainer` image, with Coq 8.18, wabt, wasmtime v50,
  binaryen v133 and `wasm_of_ocaml-compiler` 6.5.0.
- Verified that `wasm_of_ocaml --enable wasi` in this image emits
  `foo.assets/code.wasm` that runs under wasmtime and imports only
  `fd_write`, `random_get`, `proc_exit`, `fd_seek` from `wasi_snapshot_preview1`
  (see `scripts/wasi-probe.sh`).
- Added `scripts/in-container.sh`, which mirrors `core/` into a container-local
  volume and runs the build gate from there.
- Wrote `PLAN.md` (constraints, layout, module contracts, phases, commit protocol).
- dune skeleton: `dune-project` with the five public packages`allow_empty` until the
  libraries land.
