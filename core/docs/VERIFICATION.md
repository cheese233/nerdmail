# Verification — the Coq-verified rule layer (phase P1)

This document is the audit trail for `lib/nmverified/` (Coq) and
`lib/nmverified_ocaml/` (extracted OCaml): what is proved, how it maps to
[CRYPTO-CORE.md](../../docs/CRYPTO-CORE.md), what has to be trusted, how to
regenerate, and which stronger statements were deliberately deferred.

The layer covers the rules that can be stated mathematically:

| Spec | Coq module | Extracted module | Content |
|---|---|---|---|
| §2 | `theories/NmTime.v` | `NmTime.ml(i)` | slot / window / expiry algebra, lifetime bounds, the worked examples |
| §5.2, §6.3 R6/R10/R11 | `theories/NmPerms.v` | `NmPerms.ml(i)` | `Perms` record, permission subset order, agent / ingest permission predicates, §5.2 presets |
| §6.1, §6.3 R1–R7, R9–R11 | `theories/NmCert.v` | `NmCert.ml(i)` | `Cert` record, declarative `spec_ok`, executable `check`, validity, inheritance, grant containment |
| — | `theories/NmExtract.v` | (driver) | extraction mappings and `Separate Extraction` |

Every theorem is proved with the Coq 8.18 standard library only (no MathComp,
no `ZArith`), and every module is built by `coq_makefile`. `scripts/check-coq.sh`
rejects `Admitted`, `admit`, `Axiom`, `Parameter` and `Conjecture` in the
theories, so "proved" below means "closed by the kernel".

`test/unit/test_verified.ml` (94 alcotest cases) additionally checks the
extracted code against independent OCaml transcriptions on pseudo-random inputs
(fixed seeds) and exercises the R1–R11 rule matrix with positive and negative
certificates.

## 1. Statement inventory — `NmTime`

| Statement | Plain meaning | Proof technique |
|---|---|---|
| `pow2_eq` | `pow2 k = 2^k`; bridges the recursion to the spec's notation | induction, `Nat.pow_succ_r` |
| `pow2_pos`, `pow2_neq_0` | powers of two are positive / non-zero | induction + `lia` |
| `align_down_le` | rounding a slot down never increases it | `Nat.mul_div_le` |
| `align_down_multiple` | the aligned slot is a multiple of `2^k` | witness `t / 2^k` |
| `align_down_next` | `t < align_down t k + 2^k`, i.e. rounding down lands in the half-open window containing `t` | `Nat.mod_eq` + `Nat.mod_upper_bound` + `Nat.lt_sub_lt_add_l` |
| `align_down_mono` | rounding down is monotone in the slot | `Nat.div_le_mono`, `Nat.mul_le_mono_r` |
| `align_down_idem` | rounding down twice is rounding down once | `Nat.div_mul` |
| `expired_iff` | `expired s n = true ⇔ n <= s` — the single expiry comparison of §2 | `Nat.leb_le` |
| `win_mono` | `win` is monotone in the slot | `Nat.div_le_mono` |
| `win_not_after` | the last slot of window `w` falls in window `w` (`win ((w+1)*2^k - 1) k = w`) | `Nat.div_unique` |
| `win_of_start` | a slot in `[start_of k w, start_of k (w+1))` has `win s k = w` | `Nat.div_unique` |
| `window_count_formula` | a certificate covering windows `w_first..w_last` of size `2^k` spans `w_last - w_first + 1` windows (given `win s k = w_first`) | `win_not_after` + arithmetic |
| `window_count_formula_bounded` | the same with the slot-interval hypotheses `start_of k w_first <= s < start_of k (w_first+1)` | `win_of_start` |
| `start_le_not_after` | a window starts before it ends | `Nat.mul_le_mono_r` |
| `lifetime_ok_iff` | `lifetime_ok max k w_first w_last ⇔ (w_last - w_first + 1) * 2^k <= max` | `Nat.mul_sub_distr_r` + `lia` |
| `example_*` (10 examples) | the concrete numbers of spec §2: `align_down 15 709 291 11 = 15 708 160`, `win 15 608 491 11 = 7 621`, `win 15 708 160 11 = 7 670`, 49 windows, `align_down 15 615 691 6 = 15 615 680`, `win 15 608 491 6 = 243 882`, `not_after_of 6 243 883 = 15 608 576`, the two `expired` cases, `lifetime_ok MAX_DEV 11 7621 7669` | `vm_compute` on a reflected `Nat.eqb` identity (see §4) |

## 2. Statement inventory — `NmPerms`

| Statement | Plain meaning | Proof technique |
|---|---|---|
| `lower_bound_sub_spec` | executable vs declarative form of the `hist_from_e` / `since_s` lower bound (`None` = no bound) | case analysis on the two options |
| `lower_bound_sub_trans`, `lower_bound_sub_antisym` | that order is transitive and antisymmetric | case analysis + `Nat.le_trans` / `Nat.le_antisymm` |
| `subset_spec` | `subset p q` decomposes into the 13 field conditions of spec §6.3 R6 | `Bool.andb_true_iff` rewriting + `tauto` |
| `subset_refl`, `subset_trans`, `subset_antisym` | R6 is a partial order on permissions | reflection lemmas + `Nat.le_antisymm`, record extensionality |
| `subset_read_inbound` … `subset_admin` (10 lemmas) | a boolean right of the child implies the same right of the parent | `subset_spec` + `implb_true_iff` |
| `subset_delegate` | the child's delegation budget never exceeds the parent's | `Nat.leb_le` |
| `subset_hist_from_e`, `subset_since_s` | the child's history bound is no earlier than the parent's (and may only become `None` if the parent is `None`) | `lower_bound_sub_spec` |
| `agent_perms_ok_iff` | R10's negative clause: no vault / search / send / ingest / dns / admin / state_write, delegate = 0 | `negb_true_iff`, `Nat.eqb_eq`, `tauto` |
| `is_none_true` | executable `is_none` ⇔ `= None` | case analysis |
| `ingest_only_iff` | R11's "perms == {ingest}" ⇔ `perms = ingest_perms` | `andb` decomposition + record equality |
| `example_*` (6 examples) | §5.2 preset sanity: read-only / metadata / agent-read are agent-safe (or not), read-only ⊆ full, ingest-only holds for `ingest_perms` | `vm_compute` |

## 3. Statement inventory — `NmCert`

| Statement | Plain meaning | Proof technique |
|---|---|---|
| `valid_at_iff` | `valid_at c s revoked ⇔ start c <= s < not_after c ∧ ¬revoked` | `Nat.leb_le`, `Nat.ltb_lt`, `negb_true_iff` |
| `role_eqb_spec` | role equality test is sound and complete | case analysis |
| `delegate_rule_iff` … `role_rule_iff` (11 lemmas) | the executable test of each rule R3–R7, R9–R11 decides the declarative rule | component-wise rewriting (`Nat.leb_le`, `Nat.eqb_eq`, `negb_true_iff`, `Bool.andb_true_iff`) |
| `check_spec` | `check p c = true ⇔ spec_ok p c` — the executable checker implements the declarative spec | conjunction decomposition + component lemmas |
| `check_sound` | `check` accepts only admissible certificates | `check_spec` |
| `check_complete` | every admissible certificate is accepted | `check_spec` |
| `valid_child_implies_parent_window` | a valid child forces the parent's own window to contain `s` | R5 containment + `lia` |
| `inherit_valid_at` | a valid child implies a valid parent, provided the parent is not revoked | R5 + `valid_at_iff` |
| `parent_expiry_expires_child` | once the parent expires, every child is expired | R5 (`not_after child <= not_after parent`) + `lia` |
| `agent_never_outlives_grant` | an Agent certificate never outlives its grant deadline | R10 `not_after c <= grant.not_after` + `Nat.lt_le_trans` |
| `device_lifetime_bound` | `role = Device` implies `lifetime <= MAX_DEV` | R9 |
| `ingest_lifetime_bound` | `role = Ingest` implies `lifetime <= MAX_INGEST` | R11 |

## 4. Trusted base

The following is *not* proved and must be reviewed separately.

1. **The Coq kernel** (8.18) and its standard library (`Nat`, `Bool`, `String`,
   `lia` from `Coq.micromega.Lia`).
2. **Extraction mappings** (`theories/NmExtract.v`, `lib/nmverified_ocaml/`):

   | Coq | OCaml | Note |
   |---|---|---|
   | `nat` | `int` | via `ExtrOcamlNatInt`; 63-bit OCaml integers must not overflow. All spec §2 values are `< 2^31` (`s ≈ 1.56e7`), and `ROOT_K = 32` gives a Root deadline of `2^32`. |
   | `bool` | `bool` | `ExtrOcamlBasic` |
   | `option`, `list` | `option`, `list` | `ExtrOcamlBasic` |
   | `string` | `string` | via `ExtrOcamlNativeString`; strings here are opaque hash/key placeholders, never constructed in the extracted code |
   | `Nat.add` | `( + )` | inlined |
   | `Nat.mul` | `( * )` | inlined |
   | `Nat.sub` | `fun a b -> if b <= a then a - b else 0` | inlined; matches Coq's truncated `Nat.sub` |
   | `PeanoNat.Nat.div` | `fun a b -> if b = 0 then 0 else a / b` | inlined; matches Coq's `Nat.div x 0 = 0` |
   | `PeanoNat.Nat.leb` / `PeanoNat.Nat.ltb` | `(<=)` / `(<)` | inlined |
   | `implb`, `negb` | `fun b1 b2 -> if b1 then b2 else true`, `not` | inlined |

   `Nat.eqb` is mapped to `( = )` by `ExtrOcamlNatInt`.  `Nat.modulo` is not
   used by the extracted model; if a later phase starts using it, it must be
   mapped the same way as `Nat.div` (`fun a b -> if b = 0 then 0 else a mod b`)
   to preserve Coq's `x mod 0 = 0`.  These mappings are the only
   "certified-by-inspection" bridge between the model and the running code;
   `make -C lib/nmverified` compiles the three generated modules with
   `ocamlc -c` in an empty directory to prove they need nothing else.

3. **R1 and R2 are inputs.** Certificate hashing and signature verification are
   cryptographic primitives, not arithmetic rules. The model therefore carries
   the decision bits `parent_ok` (R1: `parent_hash = H("cert", parent)`, or
   `ik_pub` for Root) and `sig_ok` (R2: `VerifyStrict(signer(parent), c)`), and
   the rules compose them. A caller that sets them incorrectly breaks the
   system; `nmproto` (phase P9) is responsible for computing them from
   `nmcore` primitives.
4. **Grant metadata is an input.** `grant_ok` and `grant_not_after` are the
   already-validated grant facts (§13.1); the model enforces what the
   certificate can enforce: the Agent's `not_after` may not exceed the grant
   deadline (`agent_never_outlives_grant`), and the grant's validity is part of
   R10 via `grant_ok`.
5. **Numeral notation.** Coq stores numerals above 5000 as
   `Nat.of_num_uint (UIntDecimal …)` (see `Init/Prelude.v`). To keep the
   extraction free of Coq's decimal/hexadecimal modules, the large constants of
   spec §2 are written as small arithmetic expressions (`pow2 18` for
   `MAX_DEV`, a base-10 Horner form for `GENESIS_TIME`). `test/unit` asserts the
   resulting integer values (`262144`, `1606824023`, …).
6. **Revocation closure is not modelled.** `cert_revoke` / `cert_retire` and
   subtree cascade (§6.5) are properties of the append-only log, not of a
   single certificate, so `valid_at` takes a `revoked` flag. Log invariants
   belong to phase P2 (§16.2); the cascade rule will be added with the log
   model.
7. **No hash function is modelled.** `parent_hash`, `grant_hash`, `holder_*`
   and `pk_root` are opaque strings; nothing in the rules compares them
   structurally.

## 5. Extraction: files, determinism, standard-library-only

`make -C lib/nmverified` produces, in `lib/nmverified_ocaml/`:

* `NmTime.ml`, `NmTime.mli`
* `NmPerms.ml`, `NmPerms.mli`
* `NmCert.ml`, `NmCert.mli`

The generated modules only depend on each other and on the OCaml standard
library. Coq's extraction also emits a handful of (empty or unreferenced)
standard-library modules into the scratch directory; they are not copied.

Note on names: extraction prefixes Coq type names that start with a capital
letter (`Role`, `Perms`, `Cert` — the names used in spec §6.1) with `coq_`, so
the OCaml types are `coq_Role`, `coq_Perms`, `coq_Cert`. Record fields and
functions keep their names (`subset`, `agent_perms_ok`, `check`, `valid_at`,
`start`, `not_after`, …). The `coq_` prefix is cosmetic and stable across runs.

`scripts/check-coq.sh` enforces, on every gate run:

1. no `Admitted` / `admit` / `Axiom` / `Parameter` / `Conjecture` in the
   theories (word-boundary `grep` over all `.v` files);
2. every theory type-checks and the extraction regenerates;
3. two independent fresh extractions are byte-identical (determinism);
4. the checked-in `lib/nmverified_ocaml/*` equals a fresh extraction (so a
   Coq change without re-extracting fails the gate);
5. the extracted modules compile with `ocamlc -c` in an empty directory
   (standard library only).

## 6. Regenerating

From the repository root, on the Windows host:

```powershell
# proofs only
wslc run --rm -v C:\path\to\nerdmail\core:/src -v nerdmail-work:/work `
  nerdmail/core-dev:latest bash /src/scripts/in-container.sh coq

# proofs + extraction + freshness + stdlib-only (part of every gate)
wslc run --rm -v C:\path\to\nerdmail\core:/src -v nerdmail-work:/work `
  nerdmail/core-dev:latest bash /src/scripts/check-coq.sh
```

Inside the container, `make -C /work/lib/nmverified` is the entry point:
`make` type-checks the theories through `coq_makefile` and then runs the
extraction into a scratch directory, copies the three modules to
`../nmverified_ocaml/`, and compiles them. The generated files are checked in,
so `dune build` never needs Coq.

## 7. Deviations, weakened statements, deferred items

These are places where the deliverable or the spec asked for something that is
either false as stated, not expressible at this layer, or intentionally left
for a later phase. Each keeps a complete proof of the true statement.

1. **`window_count_formula` needs `win s k = w_first`.** The deliverable stated
   the formula under the hypotheses "`not_after = (w_last+1)*2^k`,
   `w_first <= w_last`, `start <= s`, `s < not_after`". With only
   `start_of k w_first <= s` the formula is false (e.g. `k=1, w_first=0,
   w_last=2, s=4` gives one window, not three). The proved statement uses
   `win s k = w_first`, and `window_count_formula_bounded` gives the slot
   interval form; `s < not_after` then follows from these hypotheses.
2. **R3 is stated per spec §6.3, not per the stricter paraphrase.** Spec §6.3
   reads `p.perms.delegate ≥ 1 ∧ c.perms.delegate < p.perms.delegate`: the
   *parent* must be allowed to delegate and the child's budget must be strictly
   smaller. Requiring `c.perms.delegate ≥ 1` would make Agent certificates
   unsatisfiable, because R10 (as required here) forces `delegate = 0` for
   agents. For Ingest certificates R3 is replaced by `p.perms.ingest` as the
   spec says.
3. **Inheritance direction.** R5 gives
   `start parent <= start child` and `not_after child <= not_after parent`, so
   the child's validity interval is contained in the parent's. The true
   inheritance theorem is therefore *child valid ⇒ parent's window contains
   `s`* (`valid_child_implies_parent_window`) and, with the parent not revoked,
   *child valid ⇒ parent valid* (`inherit_valid_at`). The opposite direction
   (`valid parent ⇒ valid child`) is false without the child's own
   `start child <= s` and `s < not_after child`; it is not useful enough to
   state, and `parent_expiry_expires_child` covers the meaningful half
   (parent expired ⇒ child expired).
4. **R8 is deferred.** The first-registration freshness bound
   (`首见(c) - anchor.slot <= F(k)`, spec §6.3 R8) is a light-client and log
   property, not a property of a certificate pair: it needs the LC-verified
   anchor and the client's first-seen slot. It will be modelled with the log
   layer (phase P2 / P9). The other anchor conditions (R7: anchor ordering and
   `start >= align_down anchor k`) are proved here.
5. **Root is modelled with `k = 32`.** The spec's virtual Root has `k = ∞`.
   The model uses a concrete `root : Cert` with `is_root = true`, `k = 32`
   (`2^32` slots ≈ 1600 years), all permissions and `delegate = 255`, so every
   concrete child satisfies R4/R5 without infinite arithmetic and the value
   stays inside OCaml's `int`.
6. **Agent parent is a device.** R10 in the model also requires
   `role parent = Device ∧ is_root parent = false` (spec §6.1: Agent
   certificates are signed by a device), which the deliverable's R10 summary
   omitted.
7. **`check` is local, R1/R2 are supplied.** `check` decides `spec_ok` from the
   decision bits; it does not hash or verify signatures (those are in
   `nmproto`). See trusted base items 3–4.
8. **Plan §4.1's `check_device_lifetime`** is provided as
   `lifetime_ok max_lifetime k w_first w_last` plus `lifetime c` on
   certificates, so the device/ingest lifetime bounds are proved on the same
   function; a separate 3-argument wrapper is not needed and was left out.
9. **No `sumbool`/decidable-equality API.** The extracted surface is deliberately
   boolean (`bool` results), matching the module contract; `bool` never escapes
   into the models unproved because each executable test has a reflection
   theorem (`*_iff`, `check_spec`, `ingest_only_iff`, …).

## 8. Test coverage map

`test/unit/test_verified.ml`, 94 cases:

| Group | Covers |
|---|---|
| spec §2 examples | the ten concrete computations above, `start_of`/`not_after_of`, `lifetime_ok` |
| constants | the whole §2 constant table, `slot_at`, and the Root value |
| time algebra (property) | 2 000 random comparisons of `align_down`, `win`, `window_count`, `slot_at`, `start_of`, `not_after_of`, `lifetime_ok`, `expired`, plus the alignment laws |
| valid_at (property) | 1 000 random certificates/slots against the validity predicate |
| permission lattice (property) | 2 000 random pairs/triples against a transcription of R6, reflexivity/transitivity/antisymmetry, `agent_perms_ok` |
| permission lattice | concrete §5.2 presets, delegate and history-bound directions, ingest-only |
| certificate rules (positive) | Root → device (full and read-only), device → agent, device → ingest, device → metadata-write agent |
| certificate rules (negative) | R1, R2, R3 (delegate 255, ingest parent without `ingest`), R4 (inverted window), R5 (child outlives parent), R6 (over-broad body right), R7 (anchor alignment / ordering), R9 (k = 10/12, over-long lifetime, device under device), R10 (agent under Root, k = 7, span 3, missing grant, past grant deadline, vault right), R11 (k = 6, over-long lifetime, extra rights, non-null `pk_root`), swapped parent/child |
| inheritance | Root → device → agent: chain links, window containment, validity at `s`, child expiring first, child starting later, expiry boundary, revocation |
| grant deadline | grant metadata present, `not_after certificate <= grant`, every valid slot is before the grant, no slot after the grant, `check` rejects a deadline before `not_after` |
