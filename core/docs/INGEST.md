# Ingest evidence, request authentication and the signed log (P10)

This document freezes the wire layouts and the rules that phase P10 adds to
`lib/nmproto`:

| Module | Spec | Content |
|---|---|---|
| `evidence.ml(i)` | §9.2 | the ingest evidence record, its DNS entries, the 64 KiB cap and the §9.3 leaf |
| `checkpoint.ml(i)` | §9.3 | ingest checkpoints, the checkpoint chain and inclusion proofs for a device's own objects |
| `request.ml(i)` | §14.2 | request authentication (`auth` + `hdr`), replay/skew checks |
| `log.ml(i)` | §16.2 | append-only signed log entries, the signer table and anti-rollback |
| `lc_fresh.ml(i)` | §2, §6.3 R8 | `F(k)` and the anchor-freshness arithmetic |
| `wire.ml(i)` | — | the shared strict-CBOR accessors of the four records |

Every canonical CBOR map below uses **text keys**, is encoded with the
deterministic encoder of `nmcbor` (RFC 8949 §4.2.1: shortest-form integers,
definite lengths only, keys sorted by their encoded bytes), and is decoded
strictly: unknown keys, missing keys, duplicate keys, wrong value types,
non-minimal encodings and trailing bytes are rejected.

All hashes go through §3.2's domain separation, so a digest is

```
H(type, obj)     = SHA-256(CBOR(["nm/v3/h/" ^ type, obj]))
sig_input(type)  = CBOR(["nm/v3/sig/" ^ type, obj])
```

and in each frozen layout below `obj` is `Bytes <canonical CBOR of the record>`,
exactly as the certificate (§6.1) and grant (§13.1) layers already do. The one
exception is §9.3's leaf, whose object is the CBOR **array** the spec spells out.
No signature is made over a raw concatenation of fields anywhere.

## 1. Coq / OCaml boundary

`nmverified` has no statement about §9.2/§9.3/§14.2/§16.2 record *shapes*; the
rules that are modelled are called, not re-implemented:

| Rule | Decided by |
|---|---|
| §16.2 chain (`prev`/hash linkage, non-increasing `s`) | extracted `NmLog.wf`, `NmLog.linkable` (see §5.7) |
| §2 `F(k)` clamp, R8 bound and the not-in-the-future rule | extracted `NmTime.anchor_fresh_bound`, `anchor_fresh_b`, `anchor_not_future_b` (see §6) |
| §9.3 checkpoint interval `2^6` | extracted `NmTime.pow2 6` |
| §14.2 skew bound δ = 32 | extracted `NmTime.coq_DELTA` |

The OCaml side supplies everything that is signature, hash or light-client
evidence: SHA-256 of the raw message (`Evidence`), the `H("ingest-cp"`/`"log"`
hashes and the `sig_input` encodings, the RFC 6962 tree (`Merkle`, shared with
§6.2), the Ed25519 verifier (the caller's, never a re-implementation), the
signer-kind resolution of §16.2 (needs the certificate chain) and the
light-client proof behind R8 (§15.2). Those boundaries are restated in each
module header.

## 2. Evidence record — §9.2

An evidence record is the plaintext of a `mail/{id}/ev` NMC3 object. The
container's trailer signature is made by the ingest certificate, so the anchor
and every DNS answer are covered by the digest chain
`trailer signature → digest → evidence CBOR → DNS/SPF/ARC/anchor`.

```
ev = {
  v:        3,
  obj_id:   Bytes(16),
  raw_hash: Bytes(32),                  # SHA-256(raw message)
  env:      { mail_from: Text, rcpt_to: [Text], client_ip: Text, helo: Text },
  s_recv:   Int,
  anchor:   { slot: Int, root: Bytes(32) } | null,
  dns:      [ dns_entry ],              # at most 8
  spf:      { result: Text, asserted: Bool },
  arc:      [Text],                     # raw ARC-* header values
}
```

| Field | CBOR | Bound / rule |
|---|---|---|
| `v` | int | exactly 3 (`Version`) |
| `obj_id` | bytes | 16 bytes |
| `raw_hash` | bytes | 32 bytes; `SHA-256(raw)` |
| `env.mail_from` | text | 0..1024 bytes (`<>` bounces are allowed) |
| `env.rcpt_to` | array of text | 1..256 entries, each 1..1024 bytes |
| `env.client_ip` | text | 1..1024 bytes |
| `env.helo` | text | 0..1024 bytes |
| `s_recv` | int | ≥ 0 |
| `anchor` | map or `null` | `slot ≥ 0`, `root` 32 bytes |
| `dns` | array | ≤ 8 entries (§9.2); order is the `s_created` order of the object |
| `spf.result` | text | 1..64 bytes, free form (the Worker's verdict) |
| `spf.asserted` | bool | §9.2 writes `true`; the boolean is carried as-is |
| `arc` | array of text | ≤ 64 entries, each ≤ 8192 bytes |

A DNS entry is

```
dns_entry = {
  qname:     Text,                      # e.g. sel._domainkey.example.com
  rrtype:    Text,                      # frozen to "TXT"
  rrset:     [Text],                    # <= 32 rdata strings, each <= 4096 B
  ttl:       Int,                       # 0 .. 2^31-1
  resolvers: [Text],                    # distinct; >= 2 unless status = Fail
  dnssec:    Bytes | null,              # opaque CBOR (RFC 9102 chain / NSEC)
  status:    Text,                      # "collected" | "insecure" | "split" | "fail"
}
```

* `status` is a closed enum: any other string is a decoder error.
* `resolvers` must be **distinct**, because §9.2 asks for at least two
  *independent* DoH resolvers. A record whose resolvers disagree must carry
  `status = "split"`; the Worker's consistency check itself is collection code,
  not this library.
* `status = "fail"` is the only status allowed to have fewer than two
  resolvers.
* `dnssec` is carried as opaque CBOR; it must at least *be* CBOR (a non-CBOR
  blob is rejected), but no chain validation happens here (§7).

**Size cap.** The canonical encoding of an evidence record is limited to
**65536 bytes** (§9.2's 64 KB). The builder rejects an oversized record with
`Too_large`, and the decoder rejects an oversized *input* before parsing. The
cap applies to the evidence plaintext; the NMC3 container, its padding and the
recipients are not counted.

**Building.** `Evidence.create ~obj_id ~raw …` computes
`raw_hash = SHA-256(raw)` and applies `Evidence.validate`; a record built
locally is held to exactly the bounds a decoded one is. `Evidence.raw_matches`
is the constant-time comparison `SHA-256(raw) == raw_hash`.

**The §9.3 leaf.** The checkpoint tree is not over the evidence bytes but over

```
leaf = H("ingest-leaf", [obj_id, ctx, digest, s_created])
     = SHA-256(CBOR(["nm/v3/h/ingest-leaf", [Bytes(16), Text, Bytes(32), Int]]))
```

where `digest` and `s_created` are the sealed object's NMC3 **trailer** values
(§8.1) and `ctx` is its header context (`mail/ev`). The evidence record is bound
transitively: the trailer digest covers the (encrypted, padded) object, and the
object is opened with the evidence plaintext. `Evidence.leaf` is the only place
the leaf is built.

## 3. Checkpoints — §9.3

```
cp = {
  ingest_cert: Bytes(16),               # the ingest certificate id
  n:           Int,                     # >= 0, contiguous
  prev:        Bytes(32),               # H("ingest-cp", cp_{n-1}); 32 zero bytes for n = 0
  s_from:      Int, s_to: Int,          # half-open interval [s_from, s_to)
  root:        Bytes(32),               # MTH over the interval's leaves
  anchor:      { slot: Int, root: Bytes(32) } | null,
}
```

The record has no version field: §9.3 defines exactly these seven fields, and
adding one is a new object, not a new version of this one.

```
cp_hash   = H("ingest-cp", cp_cbor)
          = SHA-256(CBOR(["nm/v3/h/ingest-cp", Bytes cp_cbor]))
sig_input = CBOR(["nm/v3/sig/ingest-cp", Bytes cp_cbor])
```

**Signature type label — recorded deviation.** §9.3 spells the checkpoint
signature as `SIG(ingest_sk, "ingest", cp_n)`. This implementation freezes the
§3.2 type label to **`ingest-cp`** (hyphen), so that a checkpoint signature can
never be replayed as any other `ingest`-labelled signature and so that the hash
domain and the signature domain name the same object. The *log entry type*
keeps the spec's spelling `ingest_cp` (underscore). `Checkpoint.sig_input` is
the only producer of the signing input; `verify_chain`'s `check_sig` callback
receives it.

**Interval rules.**

* `s_from` and `s_to` are non-negative, `s_from < s_to` (an empty interval has
  no reason to exist: its root is the empty-tree hash and no device can prove
  anything in it), so `Range_empty` / `Range_order` / `Range_negative`.
* `s_to - s_from <= 2^6 = 64` slots (`NmTime.pow2 6`); a longer interval is
  `Range_too_long`. The spec's cadence is "one checkpoint per 2^6 slots"; a
  partial interval (the Worker checkpointing early) is accepted as long as it is
  not longer than 64 slots.
* consecutive checkpoints may leave a **gap** (`s_to(i-1) < s_from(i)`), but may
  not overlap or run backwards (`s_to(i-1) <= s_from(i)`, else `Range_gap`): an
  interval that is already closed must never accept a new object.

**Chain verification.** `Checkpoint.verify_chain ~check_sig ~leaves_of_range cps`
takes `(checkpoint, signature)` pairs and checks, per record:

1. `validate` (sizes, `n ≥ 0`, interval rules, anchor);
2. `n` contiguous (`n(i) = n(0) + i`, else `Chain_gap`);
3. `prev = cp_hash` of the previous record (`Prev_mismatch`);
4. the interval ordering above (`Range_gap`);
5. `root = MTH(leaves_of_range s_from s_to)` over 32-byte leaves
   (`Root_mismatch`, `Leaf_length`);
6. `check_sig cp signature` (`Signature`).

A chain whose first record has `n = 0` must carry 32 zero bytes in `prev`
(`Prev_mismatch`). A chain that starts at `n > 0` is a **prefix**: its first
`prev` is the caller's already-trusted head commitment, and the library accepts
it as such (the device that synced from genesis already checked the link that
produced it).

**Inclusion.** One leaf can be proven inside one checkpoint:

```
proof = { index: Int, size: Int, path: [Bytes(32)] }   # RFC 6962 §2.1.1
```

`Checkpoint.contains ~leaf ~proof cp` verifies the audit path against
`cp.root`. `size` is the number of leaves in the interval; the checkpoint record
does not carry it, and RFC 6962's audit walk is **not size-binding** (for some
indices a path built for one size also verifies under a different claimed size),
so `contains` alone must never be used to conclude the interval's leaf count. A
caller that has the interval's leaf list uses
`Checkpoint.contains_with_leaves`, which additionally pins
`size = List.length leaves` and recomputes `MTH leaves = cp.root`.
`Checkpoint.proof_of_leaves` builds the proof (first occurrence, 0-based index).

## 4. Request authentication — §14.2

```
auth = {
  cert:      Bytes(16 | 32),
  method:    Text,
  path:      Text,
  body_hash: Bytes(32),
  s:         Int,
  nonce:     Bytes(16..64),
}
sig_input = CBOR(["nm/v3/sig/req", Bytes auth_cbor])
```

| Field | Rule |
|---|---|
| `cert` | 16 bytes (certificate id, §6.1/§8.1) or 32 bytes (the Root `ik_pub` of a ceremony) |
| `method` | 1..16 bytes |
| `path` | absolute (`/…`), 1..1024 bytes |
| `body_hash` | exactly 32 bytes (`Body_hash_length`) |
| `s` | ≥ 0 |
| `nonce` | 16..64 bytes |

`Request.check ?delta ~worker_slot ~verify ~seen_nonce auth ~signature` applies,
in this order:

1. the bounds above (`validate`);
2. `|s - worker_slot| <= delta` with `delta = NmTime.coq_DELTA` (32) by default
   (`Skew`);
3. `not (seen_nonce nonce)` (`Replayed`);
4. the 64-byte signature over `sig_input` (`Signature`).

`check_sig` is `verify ~cert_id ~msg ~signature`: the caller resolves the
certificate id to the holder's Ed25519 public key. `Certificate` validity, revo-
cation and permission matching stay with the caller (they need the chain and the
§6.4 purpose table); §14.2 is explicit that this layer is not a security
boundary against the platform.

`Request.check_with_body ~body` additionally requires
`body_hash = SHA-256(body)` (`Body_hash_mismatch`); a body-less method uses
`body_hash_of ""`.

**Replay model — caller-owned state.** The library is stateless:

* `seen_nonce` is the caller's durable set of accepted nonces;
* the nonce must be inserted only after the whole request has been accepted,
  atomically with respect to concurrent requests. Two concurrent replays must
  not both observe "unused"; a Worker implements this with a single-writer
  durable object or a conditional insert.
* scoping is the caller's choice: `seen_nonce` receives only the nonce string,
  so per-certificate scoping means closing over the certificate and keying the
  store by `(cert, nonce)`.
* the set may be pruned after `2 × delta` slots: a nonce older than the skew
  window can never be accepted again.

## 5. The append-only signed log — §16.2

```
entry = {
  prev: Bytes(32),        # H("log", previous entry); 32 zero bytes for the first
  s:    Int,              # >= 0
  type: Text,             # the nine §16.2 types
  body: Bytes,            # opaque CBOR, <= 1 MiB, interpreted per type
}
entry_hash = H("log", entry_cbor)
           = SHA-256(CBOR(["nm/v3/h/log", Bytes entry_cbor]))
sig_input  = CBOR(["nm/v3/sig/log", Bytes entry_cbor])
```

`body` is opaque to this module but must *be* CBOR (a non-CBOR body is
rejected), so every consumer of a type sees a parsable object. The wire log is a
list of `{ entry; signature }` records ordered **oldest first** (the physical
append order); `Log.log = Log.signed list`.

### 5.1 The type / signer table

| `type` | wire string | signer kinds allowed by `Log.allowed_signers` |
|---|---|---|
| cert add | `cert_add` | `Signer_parent`, `Signer_ceremony` |
| cert revoke | `cert_revoke` | `Signer_ancestor` |
| cert retire | `cert_retire` | `Signer_self` |
| grant add | `grant_add` | `Signer_grant_issuer` |
| grant revoke | `grant_revoke` | `Signer_grant_issuer`, `Signer_ancestor` |
| vault add | `vault_add` | `Signer_vault_admin` |
| ingest checkpoint | `ingest_cp` | `Signer_ingest` |
| countersign | `countersign` | `Signer_device` |
| DKIM state | `dkim_state` | `Signer_dns_device`, `Signer_ceremony` |

This is §16.2's table. `Signer_parent` means "the parent certificate's holder";
for a device certificate the parent is the Root, so the writer is IK during a
ceremony, which is why `cert_add` also lists `Signer_ceremony`. The library
cannot derive the signer from the entry alone; the caller resolves it from the
signature-validating certificate chain and passes it to `verify_chain`. A caller
that lies about the kind weakens only its own audit trail.

### 5.2 Time

`entry.s >= prev.s` is checked by `Log.verify_chain` (and by the extracted
`NmLog.wf`/`link_ok`). §16.2's second time rule — `|entry.s - writer LC slot| <=
δ` — needs the writer's light client and is applied by the writer before
signing; a verifier cannot see it in the entry.

### 5.3 Chain verification

`Log.verify_chain ~check_sig ~signer_kind log`:

1. every entry is well formed (`validate`);
2. the first entry's `prev` is 32 zero bytes (`Prev_first`) — this checks a
   complete history from genesis; an incrementally synced client verifies each
   `append` instead;
3. `entry_i.prev = entry_hash (entry_{i-1})` (`Prev_mismatch`) and
   `entry_{i-1}.s <= entry_i.s` (`Order`);
4. the extracted `NmLog.wf` verdict over `Log.to_nmlog log` is binding (`Chain`);
5. `signer_kind entry` is in `allowed_signers entry.type` (`Signer_denied`);
6. the 64-byte signature over `sig_input` verifies (`Signature_length`,
   `Signature`).

`append ~sign entry log` appends one entry, returning (new log, entry,
signature). The link is decided by the extracted **`NmLog.linkable`**, and the
first-entry rule by `zero_hash`; a wrong `prev` is `Prev_mismatch`, an earlier
`s` is `Order`.

### 5.4 Adaptation to `NmLog`

`NmLog` models a history **newest first** (a cons list whose head is the latest
entry; `wf [e1; e2; …]` checks `prev e1 = h e2` and `s e2 <= s e1`). The wire
log is oldest first. `Log.to_nmlog` is the single adaptation: it reverses the
list and maps each entry to

```
NmLog.entry = { prev; s; etype = etype_index type (0..8); h = entry_hash }
```

`etype_index` only has to be stable (the extracted model compares it with
nothing); it is enumerated in `Log.etype_index` in wire-table order. Every other
field is the wire value. `Log.nmlog_entry`/`to_nmlog` are exposed precisely so a
test can assert that the Coq predicate and the OCaml checks agree.

### 5.5 Anti-rollback (§16.2 "防回滚")

The client persists the maximum it has seen:

```
max_seen = { gen; seq; length; head }
```

`gen`/`seq` are the manifest's (§16.1), `length`/`head` are the log's length and
head hash (`Log.max_seen_of`). `Log.check_not_rollback ~seen ~observed`:

| Observation | Verdict |
|---|---|
| `observed.gen < seen.gen` | `Rollback_gen` |
| `observed.gen = seen.gen`, `observed.seq < seen.seq` | `Rollback_seq` |
| `observed.length < seen.length` | `Rollback_length` |
| same length, different head | `Forked_head` (equivocation) |
| longer, same head | `Inconsistent_head` (impossible through the hash chain) |
| longer, different head | forward — accepted |

The persisted maximum and the warning UI belong to the client; cross-device
fork detection is §9.3's countersign exchange (each countersign carries a
`cp_hash`), which is a later integration point.

## 6. `F(k)` and R8 — `lc_fresh`

`F(k) = clamp(2^(k+2), 2^8, 2^15)`, the §2 freshness window:

| k | `F(k)` | slots × 12 s |
|---|---|---|
| 0 | 256 | 51.2 min |
| 6 (agent) | 256 | 51.2 min |
| 11 (device / ingest) | 8192 | 27.3 h |
| 13 | 32768 | 109.2 h |
| 16 (vault) | 32768 | 109.2 h |
| 32 (Root model) | 32768 | 109.2 h |

R8's arithmetic half is, for the first registration of a certificate with
`anchor = {slot = h; root}`:

```
anchor_not_future h first_seen   =  h <= first_seen
anchor_fresh k first_seen h      =  first_seen - h <= F(k)  &&  h <= first_seen
```

Both are the extracted `NmTime.anchor_fresh_b` and
`NmTime.anchor_not_future_b`. The not-in-the-future half is a separate predicate
because natural-number subtraction truncates at 0: without it, every future
anchor would look "fresh".

`Lc_fresh.f` raises `Invalid_argument` outside `0..32` (the extraction maps
`nat` to `int`, and `NmTime.pow2` does not terminate on a negative argument).
`Lc_fresh.anchor_fresh` returns `false` instead of raising for an impossible
`k` or a negative slot. `Lc_fresh.check` distinguishes `Bad_k`,
`Anchor_length`, `Bad_slot`, `Anchor_future` and `Anchor_stale`.

The light-client half — "`anchor.root` is the canonical block root at slot
`h`" — is **out of scope** (§7). `Lc_fresh.cert_predicate` wires the arithmetic
into `Cert.check`'s `anchor_fresh:(slot:int -> root:string -> bool)` argument:

```
cert_predicate ~k ~first_seen_slot ~canonical ~slot ~root
  = canonical ~slot ~root && anchor_fresh ~k ~first_seen_slot ~anchor_slot:slot
```

`first_seen_slot` is the client's own observation (the LC slot at which it first
saw the certificate's `cert_add` entry, §6.3), never the signer's claim.

## 7. Out of scope

The following are **client / Worker integration work, not this library**:

1. **DNSSEC chain validation.** `Evidence.dns_entry.dnssec` carries the RFC 9102
   chain (or the NSEC/NSEC3 denial) as opaque CBOR. Validating root DNSKEY →
   DS → DNSKEY → RRSIG → RRset is a client concern; this library only checks the
   bytes are CBOR.
2. **DKIM / DMARC evaluation.** The Worker records DNS state; the client decides
   whether a signature is good, using the evidence as the key source. No DKIM
   implementation exists in `core/`.
3. **Light-client BLS / SSZ proofs.** `anchor.slot`/`anchor.root` (evidence and
   checkpoint) and R8's canonicity premise need the beacon REST + sync-committee
   verification of §15.2. `Lc_fresh.cert_predicate`'s `canonical` argument is
   that proof's interface.
4. **DoH collection.** Querying two independent DoH resolvers with `DO=1`/`CD=1`,
   assembling the DNS chain, deciding `collected|insecure|split|fail`, and the
   2 s timeout are Worker code.
5. **SPF and ARC.** `spf.result` is the Worker's verdict (it depends on the
   receiving IP and cannot be recomputed by the client); `arc` is the raw
   header list for the client's optional verification. Neither is verified here.
6. **Replay persistence.** §14.2's nonce store is caller state (§4).
7. **Signer resolution for §16.2.** `verify_chain` takes the caller's
   `signer_kind`; deriving it from the signature-validating certificate chain is
   the log consumer's job.
8. **The writer's LC-slot check** of §16.2 (`|entry.s - LC slot| <= δ`) — the
   writer applies it before signing.
9. **Manifest `gen`/`seq`.** `max_seen` carries them but this phase does not
   parse §16.1 manifests.
10. **Countersign bodies and cross-device fork detection.** `countersign` is one
    of the nine types; its body (`{cp_hash, s_dev, root_dev}`) is opaque here.

## 8. Golden vectors

Frozen from one run (`P10_PRINT=1 dune runtest`); the four wire suites pin the
same values. Inputs are the deterministic records defined in
`test/unit/test_evidence.ml`, `test_checkpoint.ml`, `test_request.ml` and
`test_log.ml`.

| Record | Size | SHA-256 of the canonical CBOR | domain digest / signing input |
|---|---|---|---|
| evidence (`test_evidence.ml`) | 462 B | `c307131fb12038f373f2e1d38d5b0380b35cd793155ae323844a950664e362ab` | `raw_hash` `49ccf1cff08fab376ae95bd83f5314aca6c4aded01defd83e4d3424a4db50e25` |
| evidence leaf (`ctx = mail/ev`, trailer digest `h32 9`, `s_created = 15608100`) | 32 B | — | `47513d9e2d84c25bfc237adcd2981f5ecca693916c012492d014ab34f5a0fbd3` |
| checkpoint `cp1` | 135 B | `d966e5d6cb13bbf9725d789415e7d4e80465a825bdbe3e8a568189b46b4d3ba6` | `cp_hash` `2accb74a205c4113fabf00ad12198260152d89b6880c64154f5bcb14ea6b36fc`; `sig_input` `0af876e18f3cd70fcf187bf0dd2c1e247789287bbe0381f9ba7f7c003128c844` |
| request `auth` | 135 B | `c9561e423c69ae9edfc3c1f1fdae4c51d3b46cd6b056b677a473def2e9d88c9d` | `sig_input` `c5b1981e2de7ca5b1f4f9c8cb01c8ed2f549e534829afe5e12b30bb02750be5a` |
| log entry (first of the 6-entry chain) | 74 B | `5f4d2bb0d6cc40da3dbcbc77a1af143a0207be763ccbad5417b5c19c87f824ed` | `entry_hash` `670872d6e082e5b846256b54a4e3175eb6f9fc788e208df3de6ddd1f7fb42d7e`; `sig_input` `3267dd83ebd79f05f0bcb5f8f311ac397dec60006d5113cd0ac783e5bc91e11a` |
| head of the 6-entry log | 32 B | — | `f0082ed708ff75b122bf35a4a72232f7891b2e4c9d36575abbc20bc87f707901` |

The table is a *layout* pin, not a signature vector: signatures are randomised
(Ed25519) and are checked for verification, not for equality.

## 9. Test map

| Suite | Cases | Covers |
|---|---|---|
| `test_evidence.ml` | 8 | round trip, golden CBOR/leaf, the four statuses and an unknown one, the 64 KiB cap (builder + decoder), ≤ 8 DNS entries, every DNS bound, anchors, the strict decoder, leaf sensitivity |
| `test_checkpoint.ml` | 7 | round trip, golden hash/sig-input, a 3-checkpoint real-signature chain, tampered root/prev/n/signature/leaves, gaps/overlaps/interval bounds, prefix chains, inclusion at all 5 positions plus tampered paths |
| `test_request.ml` | 7 | round trip, golden sig-input, valid auth, `delta` and `delta+1` in both directions, replayed nonce, body mismatch, 15/65-byte and non-bytes nonces, wrong-key/short/stale signatures, every length bound |
| `test_log.ml` | 6 | round trip, goldens, the 6-entry type chain with real signatures, `NmLog.wf` wiring, broken prev / out-of-order `s` / tampered body, append, views, the signer table, rollback detection |
| `test_lc_fresh.ml` | 5 | `F(k)` at k = 0..32 and the clamp boundaries, monotonicity, R8 boundaries for k = 6/11/16, the not-in-the-future rule, `check` errors, the `Cert.check` adapter |