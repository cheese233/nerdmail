# Sub-certificates, grants and the window Merkle tree

`lib/nmproto/{perm,merkle,grant,cert,cert_chain}.ml` implement
[CRYPTO-CORE.md](../docs/CRYPTO-CORE.md) §6 (unified sub-certificates, window
derivation, rules R1–R11, uses, revocation) and §13.1 (agent grants). This file
is the **frozen byte-level contract**: every CBOR layout, hash/signing input,
derivation formula and golden vector is stated here, together with the exact
Coq/OCaml boundary.

Nothing in this document is aspirational: the encoders are strict (unknown
keys, wrong types, duplicate keys and non-canonical CBOR are rejected), the
layouts are pinned by the golden vectors listed in §8, and the rule layer calls
the extracted Coq model rather than a second OCaml transcription.

---

## 1. Certificate (`Cert.t`, §6.1)

A certificate is the canonical CBOR encoding of one map. Every key is a text
string; the deterministic encoder sorts the keys by their encoded bytes
(so the physical order differs from the list below — that list is the schema).

| key | CBOR type | presence | meaning |
|---|---|---|---|
| `v` | unsigned int | required | always `3` |
| `role` | text | required | `"device"`, `"agent"` or `"ingest"` |
| `parent` | bstr | required | 32-byte `ik_pub` for a device; 16-byte parent cert id otherwise |
| `grant` | bstr(32) | agent only | grant hash from §3 |
| `holder` | map | required | `{"sig_pub": bstr(32), "kem_pub": bstr(1186)}` |
| `k` | unsigned int | required | 11 device/ingest, 6 agent |
| `w_first`, `w_last` | unsigned int | required | window range, inclusive |
| `anchor` | map | required | `{"slot": uint, "root": bstr(32)}` |
| `perms` | map | required | §2 |
| `pk_root` | bstr(32) | device/agent | RFC 6962 root of §5; absent for ingest |

The decoder additionally enforces the §6.1 role rules at the schema level:
agent ⇒ `grant` present, device/ingest ⇒ no `grant`, ingest ⇒ no `pk_root`.
`k`, the window order, the lifetime and the parent-key length are checked by
`Cert.check` (the rule layer), not by the decoder, so a structurally parseable
but semantically invalid certificate produces a precise rule error.

**Identifier decision.** §6.1 writes `parent = H("cert", parent_cert)` with
§3.2's H (32 bytes), but the rest of the protocol identifies certificates by a
16-byte prefix (§8.1 `origin.signer`, mKEM `kid` style ids). This
implementation stores the **16-byte prefix** of `H("cert", cert_cbor)` in
`parent` (and in `Grant.issuer`), and keeps the full 32-byte grant hash in
`grant`. `Cert.hash` exposes the full certificate hash; `Cert.cert_id` exposes
the 16-byte identifier. The truncation is part of the frozen layout, not an
implicit convention.

### Hash and signature inputs (§3.2)

```
cert_cbor      = CBOR(cert map)
cert_hash      = H("cert", cert_cbor)
               = SHA-256(CBOR(["nm/v3/h/cert",       Bytes cert_cbor]))
cert_id        = cert_hash[0..16)
sans_root_cbor = CBOR(cert map without the pk_root key; no null placeholder)
sans_root_hash = H("cert-sans-root", sans_root_cbor)
               = SHA-256(CBOR(["nm/v3/h/cert-sans-root", Bytes sans_root_cbor]))
sig_input      = SIG input for type "cert"
               = CBOR(["nm/v3/sig/cert", Bytes cert_cbor])
```

`Cert.encode_sans_root` is exactly the map minus the `pk_root` entry. Because
the encoder is deterministic, removing the field is a well-defined byte string:
the §6.2 seed calls `H("cert-sans-root", …)` over it.

The §6.1 signature is `sig = SIG(signer(parent), "cert", cert)`, i.e. Ed25519
over `sig_input` with the parent holder's `sig_pub` (IK at the Root).

---

## 2. Permissions (`Perm.t`, §6.1 `Perms`)

```
Perms = {
  read: { inbound: bool, body: bool,
          mailboxes?: [text], from_filter?: [text], since_s?: uint,
          max_msgs?: uint, hist_from_e?: uint },
  vault, search, send, state_write, draft, ingest, dns, admin: bool,
  delegate: uint (0..255)
}
```

The three optional `read` fields are omitted when `None`; an **explicit empty
array** is a real empty allow-list / empty AND and differs from absence. The
decoder rejects unknown keys, missing required keys, `delegate` outside 0..255
and negative bounds.

### R6 subset order (`Perm.subset child parent`)

The Coq model owns the ten booleans, `delegate`, `hist_from_e` and `since_s`
(`NmPerms.subset`); this module adds the three §6.1 fields that Coq does not
model, with exactly these rules:

| field | rule |
|---|---|
| booleans | `child = true ⇒ parent = true` (Coq) |
| `delegate` | `child.delegate ≤ parent.delegate` (Coq) |
| `hist_from_e` | may only **grow** toward the present: `None` (all history) is the widest; `Some c` is allowed only when `parent = None` or `parent = Some p` and `p ≤ c` (Coq `lower_bound_sub`) |
| `since_s` | same direction as `hist_from_e`: the child may only lower-bound later in time |
| `from_filter` | parent clauses are an **AND**, child = parent ∧ extra: every parent clause must occur in the child list; `None` parent accepts anything; `None` child under a `Some` parent is a widening and is rejected |
| `mailboxes` | the child allow-list must be a **subset** of the parent's; `None` = every mailbox; a `None` child under a `Some` parent is rejected |
| `max_msgs` | may only **shrink**; `None` (unbounded) is allowed only when the parent is also unbounded |

`Perm.opaque_subset` is the opaque-only half of that order. `Cert.check` calls
it separately from the extracted R6 predicate so that a modelled-field failure
keeps Coq's precise diagnosis (R3 vs R6, parent role, lifetime, …), while a
`from_filter`/`mailboxes`/`max_msgs` widening is still rejected.

`Perm.agent_ok` is exactly the extracted `NmPerms.agent_perms_ok`; the opaque
read fields are narrowing and are constrained against the grant by
`Perm.subset`, not by a separate agent rule. The §5.2 presets are `complete`,
`readonly`, `readonly_recent ~vault_epoch` (`hist_from_e = e − 1`, clamped at
0) and `metadata_only`.

Golden (full preset, 93 bytes): see §8.

---

## 3. Grant (`Grant.t`, §13.1)

```
grant = {
  v: 3,
  issuer: bstr(16 | 32),               # device cert id, or ik_pub (Root)
  agent:  { sig_pub: bstr(32), kem_pub: bstr(1186) },
  not_after: uint,                     # aligned down to 2^6
  perms: {
    read: { meta: bool, body: bool, mailboxes?: [text], from_filter?: [text],
            since_s?: uint, max_msgs?: uint, history: bool },
    search: bool, draft: bool,
    send: "none" | "approve" | "auto",
    rate: { refresh_per_hour: uint, objects_per_hour: uint }
  },
  delivery: "pull" | "push",
  refresh: { approve: "auto" | "each", max_idle: uint }
}
```

```
grant_hash = H("grant", grant_cbor)
           = SHA-256(CBOR(["nm/v3/h/grant", Bytes grant_cbor]))     # 32 B
sig_input  = CBOR(["nm/v3/sig/grant", Bytes grant_cbor])
```

### Rules (`Grant.validate ~issuer ~now_s`)

1. `v = 3`;
2. `issuer` is 16 or 32 bytes and **equal** to the supplied issuer hash
   (device cert id, or `ik_pub` for Root);
3. `not_after > 0` and `not_after land 63 = 0` (`alignDown(target, 6)`);
4. `not_after ≤ issuer.not_after` unless the issuer is Root (Root grants are
   deliberately allowed to outlive devices);
5. agent keys are 32 and 1186 bytes;
6. both rate fields are non-zero;
7. `delivery = "push"` requires `read.meta` **and** `read.body` (the Worker
   encapsulates the object for a push agent, so it must be allowed to deliver
   both the metadata and the body);
8. `send = "auto"` requires the caller's documented policy hook
   (`Grant.policy.auto_send_permitted`): the device gates auto-send on its
   rate limit and recipient whitelist. The default rejects every auto grant;
9. `perms ⊆ issuer perms` (`Grant.perms_subset_of_cert`).

`Grant.valid g s = s < g.not_after` — §2's single expiry comparison. Grant
revocation (§13.1) is the caller's log state, like certificate revocation.

### The `send` enum and the certificate boolean

`Grant.to_perm` maps `send` to the certificate's `send` boolean exactly as
§13.1 requires: `none → false`, `approve → true`, `auto → true`. A grant may
only be issued by a device that itself holds `send`. The enum's `approve`
semantics (the device signs with its own DKIM key after user confirmation) are
enforced at send time by the device, not by this wire check.

`read.history` is a **material-distribution switch** (§13.3): a device that
distributes objects obeys it. It is not a certificate permission and does not
enter the R10 certificate-vs-grant comparison; `Grant.to_perm` therefore maps
it to `hist_from_e = None` (no certificate-level restriction). This is a
documented interpretation of an under-specified corner, not a hidden widening:
the device that signs the short certificate is the party that enforces
`history`.

---

## 4. Certificate rules and the Coq boundary

`Cert.check ~now_s ~parent ~parent_is_root ~root_pub ~signature ~verify ~grant
~anchor_fresh ~grant_policy c`

The OCaml layer builds a `Nmverified.NmCert.coq_Cert` for the parent (or
`NmCert.root` when `parent_is_root`) and for `c`, then calls the extracted
**`NmCert.check`**. The verdict is Coq's. On failure the module asks the
extracted per-rule predicates (`delegate_rule_b`, `window_rules_b`,
`containment_rules_b`, `subset_rule_b`, `anchor_rules_b`, `role_rule_b`) which
rule failed, and returns that precise error.

| rule | decided by | note |
|---|---|---|
| R1 parent hash equality | OCaml | string equality with `Cert.cert_id parent` (16 B) or `ik_pub` (32 B); Coq receives the resulting `parent_ok` |
| R2 signature | OCaml | caller's strict Ed25519 over `sig_input`, parent holder or IK |
| R3 delegation | Coq | `p.delegate ≥ 1 ∧ c.delegate < p.delegate`; ingest children require `p.ingest` |
| R4 window order and `k` | Coq | `c.k ≤ p.k ∧ w_first ≤ w_last` |
| R5 containment | Coq | `start(c) ≥ start(p) ∧ not_after(c) ≤ not_after(p)` |
| R6 permission subset | Coq + OCaml | modelled fields via `NmPerms.subset`; opaque fields per §2 |
| R7 anchor lower bound | Coq | `c.anchor.slot ≥ p.anchor.slot ∧ start(c) ≥ align_down(c.anchor.slot, c.k)` |
| R8 anchor freshness | OCaml input | caller's `anchor_fresh slot root`; the LC proof and the first-seen bound `F(k) = clamp(2^(k+2), 2^8, 2^15)` belong to §15.2 |
| R9 device | Coq | parent is Root, `k = 11`, `lifetime ≤ MAX_DEV` |
| R10 agent | Coq + OCaml | Coq: `k = 6`, span ≤ 2, `grant_ok`, deadline, `agent_perms_ok`, device parent. OCaml supplies `grant_ok`, `grant_not_after`, the grant hash/issuer/holder/permission/deadline checks |
| R11 ingest | Coq | `k = 11`, lifetime ≤ `MAX_INGEST`, `perms = {ingest}`, `pk_root = null`, `delegate = 0` |

Additional OCaml-only structural facts (not modelled by Coq): `v = 3`, the
holder key lengths, the anchor root length, a `delegate` in 0..255, `pk_root`
present for device/agent certificates, and "only a device certificate may be
anchored at Root" (§6.1's table; the Coq model would only reject the child
through R9/R10).

`is_root` is `k = 32`, the extracted model's placeholder for §6.1's infinity.
`Cert.root_cert ~ik_pub` is the virtual Root: role device, parent `ik_pub`,
`k = 32`, `start = 0`, `not_after = 2^32`, full permissions, `delegate = 255`,
no KEM holder, no `pk_root`. It is never encoded, hashed or signed. The Root's
*secret* is `K_cert`, supplied to `Cert_chain` by the caller; it is never
derived.

`Cert.valid_at ?grant c s revoked` = extracted `NmCert.valid_at` (`start ≤ s <
not_after ∧ ¬revoked`) plus `s < grant.not_after` when the grant object is
supplied.

### §6.4 uses

| purpose | function | condition |
|---|---|---|
| encapsulated on inbound | `can_receive_inbound` | device `read.inbound`; agent: push grant, `read.meta ∧ read.body`, caller's `filter_matches` (default false) |
| vault keys | `can_vault` | device ∧ `vault` (epoch range is the caller's) |
| write the log | `can_write_log` | true for a validated certificate; §16.2 entry-type rules are P10 |
| NMC origin | `can_sign_nmc ~ctx` | device any ctx; agent only `draft/*` / `relay/*`; ingest false (evidence is §9) |
| DKIM | `can_dkim_send` | device ∧ `send` |
| sign ingest cert | `can_sign_ingest_cert` | `perms.ingest` |
| sign grant / agent cert | `can_sign_grant`, `can_sign_agent_cert` | `delegate ≥ 1`; agent certs additionally require a non-Root device parent |

---

## 5. Window Merkle tree (RFC 6962)

`Merkle` is the RFC 6962 §2.1 history tree, unmodified:

```
leaf_w = SHA-256(0x00 || u64be(w) || pk_w)        pk_w is 1186 bytes
node   = SHA-256(0x01 || left || right)
MTH([]) = SHA-256("")
MTH(D[0:n]) = node(MTH(D[0:k]), MTH(D[k:n]))      k = largest power of two < n
audit_path(index, D) = PATH(index, D)             bottom-up: leaf sibling first
```

`pk_root_of_pks ~w_first pks` hashes consecutive windows starting at `w_first`.
`verify_inclusion` is the §2.1.1 algorithm; a path that is too short or too long
is rejected, and the `(root, size)` pair is the caller's checkpoint binding
(proofs are relative to a size, as RFC 9162 notes).

Frozen 5-leaf vector (windows 100..104, `pk_w[i] = (31·w + 7·i) mod 256` for
`i = 0..1185`), computed independently from RFC 6962 and re-derived by the
implementation:

```
root(100..104) = 33b6523abbdad3920ed7059ba58f95c08556f966e1f8e9a0e5f16dbf8ad5abee
leaf(100)      = 343131e502ad40403cbae6ac5ad4f850488b3ba61319df4ac1b0708facb0440b
leaf(104)      = c17ec2b828c59c903991e36b8980ac8801a865418eacdca7ed48ebcd4edecab8
empty root     = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

---

## 6. Window derivation (§6.2), exactly as implemented

`Cert_chain.derive_chain ~rho ~k ~w_first ~w_last ~relaunch_salt
~seed_material secret_parent`, with

```
seed_material = (H("cert-sans-root", c \ {pk_root}), c.holder.sig_pub)
relaunch_salt = c.anchor.root
secret_parent = K_cert for the Root, deleg for any other parent
```

and the §3.2 KDF (`HKDF-SHA256`, info = `CBOR(["nm/v3/<label>", fields...])`):

```
seed    = KDF(secret_parent, "cert/seed",
              [sans_root_hash, holder.sig_pub, k, w_first, w_last],
              salt = relaunch_salt)
s_wlast = KDF(seed, "cert/tip")
s_{w-1} = KDF(s_w, "cert/step", [w])          # w is the SOURCE window index
kem_seed_w = KDF(s_w, "cert/kem", [w])
(deleg_w, pk_w) = kem_from_seed(kem_seed_w, RHO)
deleg_w = KDF(s_w, "cert/deleg", [w])
leaf_w  = SHA-256(0x00 || u64be(w) || pk_w)
pk_root = MTH(leaf_{w_first..w_last})
```

Every secret is 32 bytes. `s_wlast` is the tip a device receives as
`NMC(ctx="cert/seed", origin=cert, [holder.kem_pub]){ s_wlast }` (§6.2); the
`from_tip` route regenerates the same windows backwards from it, and a test
asserts byte-for-byte equality with the full route.

`Cert_chain.window.sk` is the 32-byte **mKEM seed** `kem_seed_w` (the
persistence form; `Mkem.kem_from_seed` expands it). The full expanded secret
key is not stored.

`deleg_for_child ~parent_k ~parent_windows ~child_not_after` returns the
parent's `deleg` at

```
pw = (child_not_after - 1) >> parent_k
```

or `Window_out_of_range` if that window is not in the parent's chain. The Root
has no derived chain: its secret is `K_cert` and is passed straight to
`derive_chain`; the Coq Root model represents its `k = ∞` as `k = 32`, and a
caller that wants the same code path may pass a synthetic singleton window
`{w = 0; deleg = K_cert}` (a real `not_after >> 32` is 0 for the protocol's
lifetime).

The same function derives device (k = 11), agent (k = 6) and ingest (k = 11)
chains; there is no role special case. A *valid* ingest certificate under an
agent is impossible by R3/R5/R11 (the agent has no `ingest` permission and its
two windows are too short for an ingest lifetime inside them); the derivation
function itself is role-blind and is tested structurally.

---

## 7. What is proved, what is assumed

**Proved and extracted (Coq, `lib/nmverified/theories`).** The slot/window
algebra (`NmTime`), the permission lattice and agent/ingest permission
predicates (`NmPerms`), the certificate rule predicate `NmCert.check` with its
reflection theorem `check_spec`, and the R10 lifetime/span/grant-deadline
predicates. `Cert.check` uses these functions; there is no second
implementation of a modelled predicate in OCaml.

**Supplied by the OCaml/protocol layer (assumptions recorded here).**

- **R1 parent identity.** The parent field is compared to the 16-byte
  certificate id derived from the canonical CBOR. Coq only consumes
  `parent_ok`.
- **R2 signatures.** Ed25519 strict verification is assumed to be the
  implementation of §3.3 (`Nmcore.Ed25519.verify_bool` in tests; the P11 ABI
  supplies the same semantics). Coq consumes `sig_ok`.
- **R8 anchor freshness (ICP/LC).** `anchor_fresh slot root` is the caller's
  light-client predicate: it must prove that `root` is the canonical beacon
  block root at `slot` and that the first-seen bound `F(k)` holds. P10 supplies
  the *arithmetic* half as `Nmproto.Lc_fresh` — `F(k)`, `anchor_fresh` (stale)
  and `anchor_not_future` on the extracted `NmTime` functions, plus
  `Lc_fresh.cert_predicate` which adds the caller's canonicity proof — while the
  ICP proof and the first-seen observation stay the documented trusted gap
  (§6.3 R8, §9.3, §15.2; docs/INGEST.md §6/§7).
- **Grant validity (§13.1).** The grant CBOR/hash/signature format is frozen
  here, but `Cert.check` consumes the *validated* grant object supplied by the
  caller (`Grant.validate` + the R10 identity checks). Revocation is caller
  state.
- **`from_filter` clauses.** Clauses are opaque text; their evaluation against
  a message's sender metadata is the device's job (§13.1/§13.3). This module
  only freezes the AND-monotonicity rule, and `can_receive_inbound` defaults
  `filter_matches` to `false` so an unevaluated filter never authorises
  delivery.
- **`read.history` and rates** are material-distribution policy (§13.3),
  enforced by the device, not certificate permissions.

**Deferred.** P10 landed the ingest evidence records §9, the checkpoint chain
§9.3, request authentication §14.2, the signed log §16.2 and the R8 arithmetic
(`Lc_fresh`); docs/INGEST.md is their layout document. The ICP/BLS light-client
proof itself, DoH collection and DNSSEC/DKIM verification remain client/Worker
work (docs/INGEST.md §7). P11: the NMCA v3 ABI, `nmcore.wasm` / `nmkem.wasm`,
the WASI build and the remaining docs.

---

## 8. Golden vectors

Deterministic inputs are the fixed seed/KEM patterns in
`test/unit/{test_cert,test_grant,test_merkle,test_cert_chain}.ml`; the tests
recompute them. Frozen values:

| object | value |
|---|---|
| `Perm.complete` CBOR | 93 bytes, hex `aa63646e73f56472656164a264626f6479f567696e626f756e64f56473656e64f56561646d696ef5656472616674f5657661756c74f566696e67657374f566736561726368f56864656c6567617465016b73746174655f7772697465f5` |
| certificate (§1, device with the test holder) | CBOR 1526 B, SHA-256 `0897b12dceb95ffdecbcd69ace2ae12a7a78a6dec9fff64f8923d146b0c73add` |
| `cert_hash` | `3a37e04ad7aec3af8370fcb52b32b49806b7e36e2720d6b451bd48209bef0f03` |
| `cert_id` | `3a37e04ad7aec3af8370fcb52b32b498` |
| `H("cert-sans-root", ·)` | `bfcd507c943e5188f68d69dd029bc836263fe393229dbafb89ad09925b66a501` |
| sans-root CBOR SHA-256 | `0191590efec66310102ca48f148e4e11299f25d7a7ac73c95bf5f13749053107` |
| `sig_input` SHA-256 | `ba01773b83790a33a808b2276cb6cea3bbbe5db9de58271370530fd2a70885ac` |
| grant (§3, every optional field set) | CBOR 1552 B, SHA-256 `f32f8281f027f28bf7e91de547dc4d5420619c29c55baecd69d632f07fd57797` |
| `grant_hash` | `1251a6e62e2dc21503ce6661eb11be5dd29045c5e405fbd909b4342fe89c0262` |
| grant `sig_input` SHA-256 | `cd1ea2138cfbddc81869d208fce4601dc5c8129d7b7a7976fb45a414996e0a64` |
| Merkle 5-leaf root | `33b6523abbdad3920ed7059ba58f95c08556f966e1f8e9a0e5f16dbf8ad5abee` |

A changed value means an encoding moved: the schema in §1–§5 and the tests are
the authority.

---

## 9. Tests and gate

`test/unit/test_cert.ml` (17 cases): §5.2 presets; every R6 boolean escalation;
`hist_from_e`/`since_s` direction; `from_filter`/`mailboxes`/`max_msgs`; agent
permissions; frozen perms CBOR; certificate round trip and decoder rejections;
device positive + wrong parent hash, bad signature, missing parent, root key
length, version, `k`, window order, holder lengths, missing `pk_root`, anchor
root length, delegate range, device parent structural rejection, device
lifetime, R7 start-before-anchor-window, R8, agent-at-Root; agent positive and
`k ≠ 6`, span > 2, missing grant, bad holder/parent/signature, grant hash
mismatch, expired grant, holder mismatch, permission escalation, foreign
issuer, certificate outliving the grant, child outliving the parent, anchor
regression, `k` above the parent, R6 escalation under a Root grant; ingest
positive and extra permissions/`pk_root`/`delegate`/grant, `k`, parent lacking
`ingest`, lifetime, anchor; `valid_at` and revocation; every §6.4 purpose; and
the full Root → device → {agent, ingest} material chain (siblings; a valid agent → ingest certificate is impossible by R3/R5/R11) with real Ed25519 keys.

`test_merkle.ml` (6): golden 5-leaf root plus independent recomputation;
golden audit-path order; empty tree; sizes 1..33 with every index and
wrong-leaf/index/root/short/long-path rejects; duplicate public keys; guards.

`test_grant.ml` (7): full round trip, golden CBOR digest/length and hash;
validity boundary; Root long grant; device deadline; alignment; issuer;
lengths; push meta/body; auto policy; zero rates; the full permission matrix
(each boolean, opaque field and `send` mapping); strict decoder rejections.

`test_cert_chain.ml` (6): §2 worked example (49 windows, start 15,607,808,
not_after 15,708,160), `pk_root` = MTH over the derived keys, `sk → pk`
recomputation, tip route equality, rho/salt/seed-material/K_cert sensitivity,
clean failures, delegation (`pw = (not_after − 1) >> k`, Root `K_cert`), agent
chain and ingest chain.

Gate: `scripts/in-container.sh check` green from the reused `nerdmail-work`
volume and from a pristine `nerdmail-work-p9` volume (Coq 8.18, extraction
determinism/freshness, every earlier suite, the 36 new cases and the seal-only
audit).
