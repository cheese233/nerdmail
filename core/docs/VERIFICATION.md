# Verification — the Coq-verified rule layer (phases P1 and P2)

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
| §8.1 | `theories/NmPad.v` | `NmPad.ml(i)` | Padmé length classes, the NMC3 `u32be(len) | payload` frame, padded-frame validation |
| §8.2 | `theories/NmNonce.v` | `NmNonce.ml(i)` | payload chunking, block lengths/offsets, `u32be` index encoding, the 12-byte nonce schedule |
| §3.7.1–3.7.3, §7.1 | `theories/NmMkem.v` | `NmMkem.ml(i)` | public-key checks (prefix, length, 12-bit coefficients), group precondition, access classes, grouping and splitting |
| §16.2 | `theories/NmLog.v` | `NmLog.ml(i)` | entry record, chain well-formedness, append, no rollback, monotone log maximum |

Every theorem is proved with the Coq 8.18 standard library only (no MathComp,
no `ZArith`), and every module is built by `coq_makefile`. `scripts/check-coq.sh`
rejects `Admitted`, `admit`, `Axiom`, `Parameter` and `Conjecture` in the
theories, so "proved" below means "closed by the kernel".

`test/unit/test_verified.ml` (94 alcotest cases, P1) additionally checks the
extracted code against independent OCaml transcriptions on pseudo-random inputs
(fixed seeds) and exercises the R1–R11 rule matrix with positive and negative
certificates. `test/unit/test_verified_p2.ml` (18 alcotest cases, P2) does the
same for the padding, nonce, mKEM and log modules; its inventory is in §9.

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
   | `PeanoNat.Nat.modulo` | `fun a b -> if b = 0 then a else a mod b` | inlined (P2); matches Coq's `Nat.modulo x 0 = x` |
   | `PeanoNat.Nat.leb` / `PeanoNat.Nat.ltb` | `(<=)` / `(<)` | inlined |
   | `PeanoNat.Nat.min` / `PeanoNat.Nat.max` | `Stdlib.min` / `Stdlib.max` | inlined (P2); chunk lengths and the log maximum |
   | `implb`, `negb` | `fun b1 b2 -> if b1 then b2 else true`, `not` | inlined |

   P2 also uses list functions, mapped to the OCaml standard library so that no
   generated `List` module is needed (a generated one would not compile alone):

   | Coq | OCaml | Note |
   |---|---|---|
   | `Coq.Init.Datatypes.app` | `( @ )` | nonce and recipient-list concatenation |
   | `Coq.Init.Datatypes.length` | `List.length` | key/length checks |
   | `Coq.Init.Datatypes.fst` / `snd` | `fst` / `snd` | group keys and recipient lists |
   | `Coq.Lists.List.map` | `List.map` | access-class keys |
   | `Coq.Lists.List.forallb` | `fun f l -> List.for_all f l` | byte/coefficient/all-recipients checks |
   | `Coq.Lists.List.existsb` | `fun f l -> List.exists f l` | duplicate-key scan |
   | `Coq.Lists.List.seq` | `fun start len -> List.init len (fun i -> start + i)` | coefficient indices `0..767` |

   `Nat.eqb` is mapped to `( = )` by `ExtrOcamlNatInt`, and
   `ExtrOcamlNativeString` maps `String.eqb` to `( = )` inline (P2 compares
   hash fields).  These mappings are the only "certified-by-inspection" bridge
   between the model and the running code; `make -C lib/nmverified` compiles the
   seven generated modules with `ocamlc -c` in an empty directory to prove they
   need nothing else.

   **The logarithm.** P2 needs `floor(log2 n)` for the Padmé class
   (`NmPad.v`). Coq's `Nat.log2` is a `fix` whose extraction references a
   generated `PeanoNat` module, so the model instead *defines its own*
   `nlog2` (a fuel recursion that stops after `log2 n` steps and extracts to
   plain OCaml). `nlog2_eq_log2` proves `nlog2 n = Nat.log2 n` with the
   standard library's uniqueness lemma, so the model is the textbook function
   while the extracted code needs nothing outside the standard library.
   This is the "define a small recursive log2" option; no `Extract Constant`
   for `Nat.log2` is needed.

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
* `NmPad.ml`, `NmPad.mli` (P2)
* `NmNonce.ml`, `NmNonce.mli` (P2)
* `NmMkem.ml`, `NmMkem.mli` (P2)
* `NmLog.ml`, `NmLog.mli` (P2)

The generated modules only depend on each other and on the OCaml standard
library. Coq's extraction also emits a handful of (empty or unreferenced)
standard-library modules into the scratch directory; they are not copied.

Note on names: extraction prefixes Coq type names that start with a capital
letter (`Role`, `Perms`, `Cert` — the names used in spec §6.1) with `coq_`, so
the OCaml types are `coq_Role`, `coq_Perms`, `coq_Cert`. Record fields and
functions keep their names (`subset`, `agent_perms_ok`, `check`, `valid_at`,
`start`, `not_after`, …). The `coq_` prefix is cosmetic and stable across runs.
The P2 modules follow the same convention: the constants `PK_LEN`, `N_MAX`,
`ACC_META`, … appear as `coq_PK_LEN`, `coq_N_MAX`, `coq_ACC_META`, while
functions (`padme_len`, `nonce`, `group_ok`, `wf`, …) and record fields keep
their names. `NmMkem` exports the type `bytes = int list` (a public key is a
byte list; converting an OCaml `string` to it is byte-level glue at the ABI
boundary, phase P10).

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
extraction into a scratch directory, copies the seven modules to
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

## 7b. P2 deviations, weakened statements, deferred items

These extend the P1 list above with the choices forced by the §8/§7.1/§16.2
models. Each is a complete proof of the true statement, not a gap.

1. **The frame "round trip" recovers the class maximum, not the exact length.**
   The map `n ↦ padded_frame_len n = padme_len (4 + n)` is *not injective*:
   `padded_frame_len 1000 = padded_frame_len 1020 = 1024`
   (`example_frame_class_not_injective`). So "for every `n`,
   `unpadded_len (padded_frame_len n) = Some n`" is false and is not claimed.
   What is proved instead: `frame_ok n (padded_frame_len n)` (a declared length
   validates against its own padded frame, `frame_ok_spec`), `unpadded_len_frame`
   (the recovered value is `pf - 4`, the largest admissible length),
   `unpadded_len_maximal` (every admissible `n` is at most the recovered one),
   `unpadded_len_unique` (the function is single-valued) and `frame_ok_class`
   (all admissible lengths share one Padmé class). The exact true length
   travels in the `u32be` field inside the AEAD; reading and zero-checking the
   actual bytes is `nmproto`'s unpadding (phase P8).
2. **`group_ok_spec` is slightly stronger than the requested conjunction.** It
   also requires every byte of a public key to be `< 256` (`bytes_ok`), which
   is exactly what makes `coeff_at_bound` (and hence the `coeff < q` test)
   meaningful: without it a "coefficient" could exceed 4095.
3. **`partition_same_class` assumes class consistency.** The statement carries
   the hypothesis `forall c c' r, In (c,r) l -> In (c',r) l -> c = c'`; a
   recipient listed twice with two different access classes would make "the
   class of that recipient" ambiguous. `grouping_spec` carries the same
   hypothesis, and the §7.1 caller computes one class per recipient.
4. **`split_groups_same_class` includes the membership witness.** Class equality
   alone is not enough to connect a split chunk's recipients to the input
   group, so the theorem states
   `exists g0, In g0 gs /\ fst g = fst g0 /\ (forall r, In r (snd g) -> In r (snd g0))`.
5. **The log hash and signature are opaque.** `prev`/`h` are strings; collision
   resistance and `SIG(signer, "log", entry)` are cryptographic, not arithmetic.
   `append` therefore *checks* the link (`linkable`) and the invariant carries
   it; it cannot prove that a caller's `prev` is the real hash. Fork detection
   across devices (countersigned log heads, §16.2 last bullet) is a property of
   two logs, not of one list, and is not modelled here.
6. **`access_of` is the 4-bit mask of §7.1.** `access(x) = {meta, ev} ∪ body? ∪
   idx?` is modelled as `1 + 2 + (body ? 4 : 0) + (search ? 8 : 0)`, whose
   canonical values are `{3, 7, 11, 15}`; ARCH is `15`. Whether a recipient can
   read the body or search is decided by the permission/certificate layer (P1),
   not recomputed here.

## 9. Statement inventory — P2 modules

The P2 proofs extend the P1 module `NmTime` additively with four generic laws of
`pow2` (`pow2_add`, `pow2_mono`, `pow2_gt`, `pow2_gt_succ`); they are
`Prop`-valued, so the extracted `NmTime.ml(i)` is unchanged. Everything else
below is in the four new theories.

### 9.1 `NmPad` (spec §8.1)

| Statement | Plain meaning | Proof technique |
|---|---|---|
| `nlog2_iter_spec`, `nlog2_spec` | the fuel logarithm returns `E` with `2^E <= n < 2^(E+1)` | generalised induction on the fuel with the invariant `2^k <= n < 2^(k+fuel+1)` |
| `nlog2_mono`, `nlog2_unique`, `nlog2_lt_lin`, `nlog2_ge_1`, `nlog2_lt_class`, `nlog2_lower`, `nlog2_upper`, `nlog2_le_of_pow2_le`, `nlog2_lt_of_lt_pow2` | monotonicity, uniqueness, the linear bound, the class bound and the two reflection helpers | `nlog2_spec` + `pow2_mono` + `lia` |
| `nlog2_eq_log2` | `nlog2` is Coq's `Nat.log2` | `Nat.log2_unique` |
| `padme_len_eq_padded` | the `0`/`1` special cases coincide with the general formula | reflexivity |
| `padme_padded_ge`, `padme_len_ge` | padding never shortens | `Nat.div_mod` + `lia` |
| `padme_padded_lt`, `padme_len_overhead` | the rounding adds less than one class size | `Nat.div_mod` + `Nat.mod_upper_bound` |
| `padme_padded_low_bits`, `padme_len_low_bits_zero` | the padded length is a multiple of the class size | `Nat.div_mul` |
| `padme_padded_le_class`, `padme_len_le_class` | rounded `n` never exceeds `2^(E+1)` | "next multiple" argument (`div_of_add_mul`, `next_multiple_le`, `pow2_div_mul`) |
| `padme_len_mono`, `padded_frame_len_mono` | larger payload never yields a smaller padded size | class split: same class → same modulus; larger class → bounded by the next power of two |
| `padme_padded_fixed`, `padme_padded_idem`, `padme_len_idem` | padding is idempotent | the class of `padded` is `E` or `E+1`; in both cases the class modulus divides `padded` |
| `frame_ok_spec` | `frame_ok n pf` ⇔ `pf = padme_len (4+n)`; the other two conjuncts follow | `Nat.leb_le`, `Nat.eqb_eq`, `padme_len_ge`, `padme_len_overhead` |
| `frame_ok_frame` | every length validates against its padded frame | `frame_ok_spec` |
| `unpadded_len_frame` | `unpadded_len` of a padded frame is its class maximum `pf - 4` | idempotence + `frame_ok_spec` |
| `unpadded_len_sound`, `unpadded_len_unique`, `unpadded_len_maximal` | extracted function is sound, single-valued, maximal | case analysis on the `pf < 4` test; `unpadded_len_frame` |
| `frame_ok_class`, `frame_ok_range` | admissible lengths share a class and are at most `pf - 4` | `frame_ok_spec` |
| `example_*` (14 examples) | `padme_len 0/1/2/100/1000/65536/1000000`, `padme_size 1000/1000000`, four padded frame lengths, and the 1000 ≡ 1020 class collision | `vm_compute` on the reflected `Nat.eqb` identity |

### 9.2 `NmNonce` (spec §8.2)

| Statement | Plain meaning | Proof technique |
|---|---|---|
| `sum_range_succ`, `sum_range_ext`, `sum_range_const` | initial-segment sums | induction |
| `nchunks_zero`, `nchunks_pos`, `nchunks_ceil` | `nchunks` is ceil division, or 0 when a side is 0 | case analysis |
| `nchunks_mul_ge`, `nchunks_pred_mul_lt`, `nchunks_le_len`, `nchunks_bound` | `len <= nchunks*chunk`, `(nchunks-1)*chunk < len`, `nchunks <= len`, `nchunks <= 2^32` for `len < 2^32` | `Nat.div_mod` + `Nat.mod_upper_bound` |
| `chunk_off_strict` | block offsets increase strictly | `Nat.mul_lt_mono_pos_r` |
| `chunk_len_le`, `chunk_len_pos`, `chunk_len_full`, `chunk_len_last` | every block is `1..chunk`, all but the last are full, the last is `len - (k-1)*chunk` | `Nat.min` case analysis + the `nchunks` bounds |
| `chunk_partition_sum`, `chunk_partition` | the blocks cover `[0, len)`: `Σ chunk_len = len`, non-empty, `<= chunk`, offsets increasing | the last block plus `nchunks-1` full blocks |
| `u32be_len`, `div256_lt` | index encoding is four bytes; `i/256^3 < 256` under `2^32` | `Nat.div_lt_upper_bound` |
| `u32be_value` | the four big-endian bytes reconstruct `i` (`i < 2^32`) | base-256 digit decomposition (`Nat.div_mod`, `Nat.div_div`, `Nat.mod_small`) |
| `u32be_inj` | the encoding is injective | `u32be_value` |
| `nonce_len` | a 7-byte prefix gives a 12-byte nonce | list length arithmetic |
| `nonce_i_inj` | same prefix, different index ⇒ different nonce | `app_inv_head` + `app_inj_tail` + `u32be_inj` |
| `nonce_flag_diff` | the flag byte separates last from non-last | `app_inj_tail` + `discriminate` |
| `chunk_is_last_spec`, `chunk_is_last_iff` | the flag predicate means "index = nchunks-1" | `Nat.eqb_eq` |
| `last_flag_unique`, `last_flag_exists` | exactly one block has the last flag | the two preceding lemmas |
| `nodup_map`, `nonce_distinct` | all nonces of one message are pairwise distinct | `seq_NoDup` + injectivity on the index range |

### 9.3 `NmMkem` (spec §3.7.1–3.7.3, §7.1)

| Statement | Plain meaning | Proof technique |
|---|---|---|
| `bytes_okb_spec`, `prefix_ok_spec`, `t_hat_coeffs_ok_spec` | the executable byte/prefix/coefficient tests decide their declarative forms | `forallb_forall`, `in_seq`, case analysis on the list |
| `byte_at_ok` | `byte_at` on a byte list is a byte | induction |
| `coeff_at_bound` | a decoded 12-bit coefficient is `< 4096` | the two bit offsets `r = 0/4` and `Nat.div_lt_upper_bound` |
| `pk_ok_spec` | `pk_ok p` ⇔ length 1186, `0xFF01` prefix, byte list, coefficients `< 3329` | conjunction reflection |
| `bytes_eqb_eq` | byte-list equality test is sound and complete | induction + `Nat.eqb_eq` |
| `existsb_bytes_eqb` | the duplicate scan finds membership | `existsb_exists` |
| `nodupb_NoDup` | `nodupb` ⇔ `NoDup` | induction; the `existsb` result decides the branch |
| `group_ok_spec` | `group_ok` ⇔ `1 <= N <= 64`, pairwise distinct, every key well formed | `andb` decomposition + the reflection lemmas |
| `arch_access_full`, `metadata_access_meta_ev`, `access_of_range` | ARCH = 15, metadata-only = 3, masks are `{3,7,11,15}` | computation |
| `add_to_group_sound`, `part_acc_sound` | every collected recipient came from the input with its group's class | induction, invariant over the accumulator |
| `add_to_group_count`, `part_acc_count`, `partition_flatten` | the groups contain exactly the input recipients (count equality) | counting lemmas + the accumulator invariant |
| `partition_same_class` | a recipient never changes class inside a group | the soundness invariant |
| `add_to_group_keys_in`, `add_to_group_keys_notin`, `nodup_app`, `add_to_group_keys_nodup`, `part_acc_keys_nodup`, `partition_keys_nodup` | group keys are pairwise distinct | decidability of key membership + a hand-rolled `NoDup_app` |
| `add_to_group_nonempty`, `part_acc_nonempty`, `partition_groups_nonempty` | every group has at least one recipient | induction on the accumulator |
| `take_drop`, `take_length`, `take_pos`, `drop_length` | chunking helpers | induction |
| `split_list_fuel_flatten`, `split_list_flatten`, `split_list_fuel_sizes`, `split_list_chunks_size` | chunking is a partition into `1..N_MAX`-sized chunks | induction on the fuel with `length l <= fuel` |
| `flatten_groups_app`, `flatten_add_class_chunks`, `flatten_groups_cons` | flattening respects concatenation and chunking | induction |
| `split_groups_flatten` | splitting preserves the recipient multiset | count equalities |
| `split_groups_size` | every output group is `1..64` | the chunk-size theorem |
| `split_groups_same_class` | output groups keep the class and the recipients of their input group | membership witness through the chunk |
| `grouping_spec` | composite: union, size bounds and class preservation for `split_groups (partition_by_access l)` | the three theorems above |

### 9.4 `NmLog` (spec §16.2)

| Statement | Plain meaning | Proof technique |
|---|---|---|
| `wf_nil`, `wf_single`, `wf_two` | empty/single/two-entry histories | computation + `andb` reflection |
| `wf_step` | one unfolding of `wf` | reflexivity |
| `wf_append` | a correctly linked new head preserves well-formedness | `linkable` + `wf` of the tail |
| `wf_linkable` | a well-formed history with a new head yields the link | `andb` decomposition |
| `wf_sorted` | slots are non-increasing from head to tail | induction + `Nat.leb_le` |
| `wf_head_max` | the head's slot is a maximum of the history | induction generalised over the head |
| `wf_prev_chain` | every entry stores the previous entry's hash | `String.eqb_eq` |
| `append_length`, `head_after_append`, `head_hash_after_append`, `max_slot_append` | the append is the new head | computation |
| `suffix_length_le`, `no_rollback`, `strict_suffix_shorter` | a suffix is never longer; an appended history is not a suffix of the older one; a strict suffix is shorter | list length arithmetic |
| `log_append_preserves_max` | max slot, length, head and head hash can only grow/advance | the preceding lemmas |

## 10. P2 test coverage map

`test/unit/test_verified_p2.ml`, 18 alcotest cases:

| Group | Covers |
|---|---|
| §8.1 Padmé | the length table (0, 1, 2, 100, 1000, 65536, 1 000 000, 16 MB), 0..2000 against an independent transcription, idempotence 0..2000, class laws (`n <= padded`, overhead `< class`, multiple of the class, monotone), the frame round trip 0..2000 (`frame_ok`, `unpadded_len`, re-padding), the 1000/1020 class collision |
| §8.2 nonce schedule | chunk partition for lengths 0, 1, 65535, 65536, 65537, 200000 (sum, sizes, full blocks, increasing offsets, one last flag); `u32be` big-endian for 0, 1, 255, 256, `0x01020304`, `0xFFFFFFFF`; 12-byte nonces with the index and flag bytes in place; all nonces distinct; injectivity over 0..300 |
| §3.7.2/§7.1 mKEM | 12-bit coefficient decoding against an independent encoder (768 coefficients), `group_ok` for N = 1..64, reject N = 0/65/duplicates/wrong prefix/wrong length/truncated/coefficient 3329, access masks (3/7/11/15), grouping with 1–3 classes at sizes 1..200 (union, `1..64` sizes, same class, distinct partition keys, contiguous class runs, first-seen order) |
| §16.2 log | a five-entry chain, append keeps `wf`, head/length/max after append, wrong `prev` and a decreasing slot rejected, equal slots allowed, the two-entry form, no-rollback suffix checks |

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

## 11. P10 additions — `NmTime` anchor freshness (spec §2 `F(k)`, §6.3 R8)

Phase P10 moved the R8 arithmetic into the verified layer, because §2's
`F(k) = clamp(2^(k+2), 2^8, 2^15)` is exactly the kind of rule the plan requires
to be Coq-defined and extracted rather than re-implemented in OCaml.

| Statement | Plain meaning | Proof technique |
|---|---|---|
| `clamp_eq_mid` | in the interior the clamp is the identity | `Nat.leb_le` / `Nat.leb_gt` + `lia` |
| `anchor_fresh_bound_open` | `F(k) = 2^(k+2)` for `6 <= k <= 13` (the clamp is inactive) | `clamp_eq_mid` + `pow2_mono` |
| `anchor_fresh_b_iff` | `anchor_fresh_b k fs h = true ⇔ fs - h <= F(k) ∧ h <= fs` | `Bool.andb_true_iff`, `Nat.leb_le`, `tauto` |
| `anchor_not_future_b_iff` | `anchor_not_future_b fs h = true ⇔ h <= fs` | `Nat.leb_le` |
| `anchor_fresh_b_future` | an anchor later than the observation is never fresh | `anchor_fresh_b_iff` + `lia` |
| `clamp_mono` | the clamp is monotone in its argument | 16-case `Nat.leb` analysis + `lia` |
| `anchor_fresh_bound_mono` | `F` is non-decreasing in `k` | `clamp_mono` + `pow2_mono` |
| `example_F_k0/k6/k11/k13/k14/k16` | `F(0) = F(6) = 256`, `F(11) = 8192`, `F(13) = F(14) = F(16) = 32768` (both clamp boundaries) | `vm_compute` on a reflected `Nat.eqb` identity |
| `example_R8_k6_fresh/stale/future` | R8 at `k = 6`: 256 slots fresh, 257 stale, a future anchor rejected | `vm_compute` |

`Lc_fresh` (`lib/nmproto/lc_fresh.ml`) is the only consumer. It wraps
`NmTime.anchor_fresh_bound` / `anchor_fresh_b` / `anchor_not_future_b`, and adds
only what the extracted functions cannot: the `0..32` range guard (the
extraction maps `nat` to `int` and `pow2` does not terminate on a negative
argument), the precise errors, and the `Cert.check` adapter that also requires
the caller's light-client canonicity proof. That premise — "`anchor.root` is the
canonical block root at `anchor.slot`" — is §15.2 client work and is listed as
out of scope in docs/INGEST.md §7.

The gate regenerates `lib/nmverified_ocaml/NmTime.{ml,mli}`, which gained
`clamp`, `anchor_fresh_bound`, `anchor_delta`, `anchor_fresh_b` and
`anchor_not_future_b`; the extraction determinism and stdlib-only checks cover
them like every other extracted function.

## P19 — one C kernel component is generated from Coq

`lib/nmverified/theories/NmGen.v` adds a `v128` bit model, a shallow register
IR with `Repeat`, and a generic `trace_sound`; it proves
`ghash_prog_correct` against an independent polynomial `ghash_spec`
(`Print Assumptions` is *Closed under the global context*). `check-coq.sh`
covers the new theory and its extracted `NmGen.ml` with the same deterministic,
stdlib-only checks as the rest of `lib/nmverified_ocaml`. The generated C
(`wasi/nmsimd/kernel_gen.h`) is committed and the build regenerates and diffs
it; the full GHASH vector set is run through the generated multiply (P20 round 3
deleted both the hand-written multiply and the `-DNM_GEN_GHASH` switch, so the
generated multiply is now the *only* build). What stays trusted is clang's
lowering of the intrinsics
(and the fixed lowering of a few composite ops), not a VST-style proof of C.
See `docs/KERNELGEN.md`.

## P20 — the AES S-box generated from Coq (whole-kernel generation in progress)

`lib/nmverified/theories/NmSbox.v` (new) proves

```
sbox_prog_correct : forall x, x < 256 ->
  run_out8 sbox_prog (sbox_init x) = sbox_expected x
```

where `NmGen.sbox_prog` is the 115-gate Boyar–Peralta network (a compact gate
table in `NmGen.v`) and `sbox_expected` comes from an *independent algebraic*
AES S-box — GF(2^8) inverse (`a^254`) modulo `x^8+x^4+x^3+x+1` followed by the
affine map `b ↦ b ⊕ rotl(b,1..4) ⊕ 0x63`. The proof is a `vm_compute` over the
256 bytes; `Print Assumptions` is *Closed under the global context*. `NmSbox.v`
is proof-only and **not** extracted, so the algebraic spec's `Nat.lxor`/PeanoNat
dependency never enters the stdlib-only extracted modules; `check-coq.sh`
still covers `NmGen.ml` with the same deterministic, freshness and stdlib-only
checks. `tools/gen_kernel` emits `nm_gen_sbox()` into the committed
`kernel_gen.h`, `kernel.c` calls it, and the hand-written gate network is
deleted. The full vector set (S-box sweep + AEAD/Wycheproof/tamper/payload/NMC3)
passes on the generated-only S-box.

**P20 round 2 — the v128 byte reversal, also generated and proved.**
`lib/nmverified/theories/NmRev.v` (new, proof-only) proves

```
reverse16_prog_correct : forall v, wf128 v ->
  run_prog reverse16_prog (init1 v) = v_byte_reverse v
```

where `NmGen.reverse16_prog` is one `i8x16.shuffle` (permutation `[15;…;0]`) and
`v_byte_reverse` is the independent index-arithmetic spec "byte `i` of the result
is byte `15-i` of the input". `Print Assumptions` is *Closed under the global
context*; no axiom, no admitted goal. `tools/gen_kernel` emits
`nm_gen_reverse16()` into the committed `kernel_gen.h`, the hand-written shuffle
is deleted, and `load_block`/`store_block` call it. Throughput is unchanged (one
instruction). The rest of the kernel is still hand-written (`docs/KERNELGEN.md`
§9).

**P20 round 3 — the generated GHASH multiply is the only build.**
`NmGen.ghash_prog` (proved by `ghash_prog_correct` against the independent
polynomial `ghash_spec`) was P19-opt-in; this round deleted the
`#ifdef NM_GEN_GHASH`, the hand-written 128-iteration loop in `gmul`, and the
switch from `build-nmsimd-kernel.sh`/`check-nmsimd-v128.sh`. `gmul` is now a
one-line `nm_ghash_mul_gen()` call. So three components — the AES S-box, the
`reverse16` byte reversal, and the GHASH field multiply — are generated and
proved with no hand-written body and no compile-time switch. The full v128
vector set (S-box sweep, FIPS 197 C.3, SP 800-38A F.5.5, GCM 13–16, Wycheproof,
tamper matrix, 0..1 MiB+1, NMC3) passes on the single generated-only build; the
seal-only audit and wasi-smoke pass; `in-container.sh check` is green. The
generated multiply is slower (≈21% on the isolated multiply, ≈12% on seal) —
stated honestly in `docs/KERNELGEN.md` §8, with no hand-written fast path kept
to hide it. Residual hand-written bodies: the transposes, `aes_batch`, the
counter/CTR loop, and the GHASH `gmul4`/aggregation state machine
(`docs/KERNELGEN.md` §9).

**P20 round 4 — the 8x8 bit transpose SWAR identity is proved.**
`lib/nmverified/theories/NmTp8.v` (proof-only, built not extracted) proves
`Theorem swar64_eq : forall x, length x = 64 -> swar64 x = v_transpose8 x`:
the kernel's three-stage SWAR `transpose8` equals the permutation `NmSimd.v`
§13 specifies but explicitly left unproved. Each stage is proved a
bit-permutation with a computable `sperm k M`; per output bit the stage reduces
to a small boolean formula closed by `btauto`, and the composed permutation is
checked equal to `tp8` by `vm_compute`. `Print Assumptions` reports *Closed
under the global context* (no axioms, no unfinished goals). `check-coq.sh` is
green (NmTp8 builds; extraction unchanged and deterministic). `kernel.c` is
unchanged this round, so the vector set result is the same as round 3; the
residual for `transpose8` is now only the v128 program-level bridge and the
emitted C (`docs/KERNELGEN.md` §9).

**P20 round 5 — the 8x8 bit transpose is generated and the hand-written body is
deleted.** `NmGen.v` gained per-lane 64-bit shift ops (`Oshl64 k`/`Oshr64 k`,
semantics `v_shl64`/`v_shr64`) and the straight-line program `transpose8_prog`
(three `tp8_stage`s with the three `Oimm` masks). `NmTp8.v` now also proves the
program-level bridge: `zip_bb_app`/`v_xor_app`/`v_and_app`/`v_shl64_app`/
`v_shr64_app` distribute each primitive over `++`, `stage_run` executes one
stage on the register file, and `run_transpose8_split` +
`transpose8_prog_correct` give

```
Theorem transpose8_prog_correct : forall v, length v = 128 ->
  run_prog transpose8_prog (init1 v) = v_tp8x2 v.
```

`Print Assumptions transpose8_prog_correct / run_transpose8_split /
stage128_split / stage_run / swar64_eq` all report *Closed under the global
context*. `tools/gen_kernel` emits `nm_gen_transpose8()`; `kernel.c`'s
hand-written SWAR body is replaced by a one-line call, and `counter_group` /
`slices_to_blocks` use it. `lib/nmverified_ocaml/NmGen.ml` was regenerated (new
constructors and `transpose8_prog`), so `check-coq.sh` still passes its
determinism/freshness/stdlib-only checks. The full vector set (S-box sweep,
FIPS 197 C.3, SP 800-38A F.5.5, GCM 13–16, Wycheproof, tamper matrix,
0..1 MiB+1, NMC3) passes on the generated-only build, and `in-container.sh
check` is green; throughput is unchanged (`docs/KERNELGEN.md` §8).

