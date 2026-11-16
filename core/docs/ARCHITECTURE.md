# Architecture

Module map, dataflow and trust boundaries of the NerdMail Crypto Core v3
implementation.  The specification is
[docs/CRYPTO-CORE.md](../../docs/CRYPTO-CORE.md); the section-to-code map is
[SPEC-MAP.md](SPEC-MAP.md).

```
                    ┌─────────────────────────────────────────────┐
                    │ application / tests / WASI commands         │
                    └───────────────┬─────────────────────────────┘
                                    │
      ┌─────────────────────────────▼──────────────────────────┐
      │ nmproto   NMC3 · certificates · grants · Merkle ·      │
      │           evidence · checkpoints · request auth · log  │
      │           (protocol logic, written once)               │
      └───────┬───────────────────────────────┬────────────────┘
              │ injected Crypto.S             │ extracted rules
      ┌───────▼────────┐              ┌───────▼────────────────┐
      │ nmabi          │              │ nmverified              │
      │ seal / full    │              │ Coq → OCaml: NmTime,    │
      │ handle table   │              │ NmPerms, NmCert, NmPad, │
      └───────┬────────┘              │ NmNonce, NmMkem, NmLog  │
              │                        └────────────────────────┘
      ┌───────▼────────────────────────────────────────────────┐
      │ nmcore   SHA-2/3, HMAC, HKDF, AES-256-GCM, X25519,     │
      │          Ed25519, ML-KEM-768, mMLKEM768-X25519         │
      │ nmcbor   deterministic CBOR (the only encoder)          │
      └─────────────────────────────────────────────────────────┘
```

## Libraries

| library | contents | depends on |
|---|---|---|
| `nmverified_ocaml` | extracted Coq rules (checked in, generated) | — |
| `nmcbor` | RFC 8949 §4.2.1 encoder + strict decoder | — |
| `nmcore` | pure-OCaml primitives; no C stubs, no FFI, no `Unix` | nmcbor, nmverified |
| `nmproto` | wire formats and protocol rules; primitives only through `Crypto.S` | nmcore, nmcbor, nmverified |
| `nmabi` | NMCA v3 surface, `Profile_seal` / `Profile_full`, handle table, entropy seam | nmcore, nmcbor |

Tests are private: `test/unit` (alcotest), `test/integration` (the end-to-end
flow), `test/vectors` (vendored public KATs with provenance).
`wasi/` contains the two WASI commands and the Cloudflare shim.
`scripts/` contains the build driver and the three gates (Coq, seal-only,
wasmtime smoke).

## Dataflow of one inbound object (§7.1 → §8.3)

```
Worker (seal profile)                         Device (full profile)
─────────────────────                         ─────────────────────
pks(D, A) ──► mkem_encap ─► header, ss_i
DEK (random 32)
  └─► NMC3 seal: commit/AAD, AES-GCM chunks,
      mKEM wrap per recipient, vault wrap,
      ingest signature
                                   ── wire ──►  mkem_decap(sk_w, header)
                                                └─► ss_i ─► wrap key
                                                    └─► DEK
                                                        └─► commit
                                                            └─► chunks
                                                                └─► digest
                                                                    └─► signature
```

The Worker never holds a decryption key: `mkem_encap` produces ciphertexts and
the shared secrets are only used to derive wrapping keys.  The client's
`nmkem`/full profile performs the only decapsulation.

## Trust boundaries

* **Verified rules.**  Time algebra, permission and certificate rules, Padmé,
  the nonce schedule, mKEM grouping and the log invariants come from Coq
  (`lib/nmverified`), not from hand-written OCaml.  The OCaml wrappers supply
  only what the model does not state (hashes, signatures, the LC predicate,
  opaque permission fields); see [VERIFICATION.md](VERIFICATION.md).
* **Injected crypto.**  `nmproto` cannot call a primitive directly; every
  operation goes through `Crypto.S`, matching §3.0's "protocol logic written
  once".
* **Seal-only artifact.**  The Worker build is a module as well as a build
  configuration: `wasi/nmcore_worker` links only `Nmabi.Profile_seal`, and
  [WASI.md](WASI.md) §4 describes the canary audit that proves the artifact.
* **Platform claims.**  Plaintext and metadata are visible to the platform by
  design (L1); the cryptographic boundary is what the device can verify
  (signatures, digests, anchors), not what the platform says.
* **Out of scope.**  HTTP/Worker handlers, browser WebCrypto, DNSSEC, DKIM,
  the BLS/SSZ light client, RSA/ECDSA, ChaCha20-Poly1305, and dudect.  See
  [SPEC-MAP.md](SPEC-MAP.md) §21.