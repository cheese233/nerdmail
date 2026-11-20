# WASI artifacts (`nmcore.wasm`, `nmkem.wasm`)

The Worker/client WebAssembly path of [docs/CRYPTO-CORE.md](../../docs/CRYPTO-CORE.md)
§3.4, §3.5 and §4: how the artifacts are built, what they import and export,
how the seal-only property is audited, how the Cloudflare Worker consumes them,
and what the prototype backend does not give us.

Sources: [`scripts/build-wasi.sh`](../scripts/build-wasi.sh),
[`scripts/check-seal-only.sh`](../scripts/check-seal-only.sh),
[`scripts/wasi-smoke.sh`](../scripts/wasi-smoke.sh),
[`wasi/nmcore_worker`](../wasi/nmcore_worker), [`wasi/nmkem`](../wasi/nmkem),
[`wasi/cloudflare`](../wasi/cloudflare), [`docs/ABI.md`](ABI.md).

Tools (the dev image): OCaml 5.4.0, dune 3.22, **wasm_of_ocaml 6.5.0** with the
`--enable wasi` prototype backend, wasmtime v50.0.1, wabt (`wasm-objdump`),
Node 22 (for the Worker-shim check).

---

## 1. Build

```bash
# host (PowerShell), from the repository:
wslc run --rm -v C:\Users\meow\Desktop\nerdmail\core:/src -v nerdmail-work:/work \
  nerdmail/core-dev:latest bash /src/scripts/in-container.sh wasi

# inside the container / the work volume:
scripts/build-wasi.sh            # build both artifacts
scripts/check-seal-only.sh       # static audit (also called by `check`)
scripts/wasi-smoke.sh            # wasmtime behaviour + cross-process mKEM
```

`build-wasi.sh` runs `dune build --profile release` for the two bytecode
executables with `NMSIMD_BACKEND=v128`, then
`wasm_of_ocaml --enable wasi wasi/nmsimd/nmsimd.wat <exe>.bc -o <stem>.js` (the
v128 module is a `RUNTIME_FILE`; see §3.1).  The compiler writes `<stem>.js`
plus `<stem>.assets/code.wasm`; the script copies the latter to
`dist/nmcore.wasm` / `dist/nmkem.wasm`, keeps the JS wrapper and its assets
directory next to it, and records the flags and the backend in
`dist/BUILD-INFO.txt`.

**Flag choice.** wasm_of_ocaml has no `--profile` flag: the "release profile"
in the brief maps to dune's `--profile release`, which is what controls the
bytecode linking (the module selection that drops `Nmabi.Full` from the Worker
binary).  The WASI backend is the `--enable wasi` prototype; `--effects`
defaults to `jspi` there, and the script retries with `--effects=cps` if the
first compile fails.  `--enable wasi` worked for both artifacts here, so the
fallback was not exercised; `dist/*.flags` records the actual choice.

**Determinism.** Two consecutive builds from the same source tree produce
byte-identical wasm (verified in P11 and on the final gate: same SHA-256 for
`nmcore.wasm` and `nmkem.wasm`).  The script is idempotent.

**Measured artifacts** (P16, this machine):

| artifact | size | SHA-256 |
|---|---|---|
| `dist/nmcore.wasm` | 226,065 B (~221 KiB) | `411fe949b0b8ceabc8243fae17e0d48f6e606073007f89e8c8f7cd8da50e057e` |
| `dist/nmkem.wasm` | 239,166 B (~234 KiB) | `ee51c7027f3e43fcff533e060816918a0889248a8692bfaaced357c90838e8cd` |

Two consecutive builds give both values again (the gate builds twice and
compares). The growth over P15 (188,650 / 201,729 B) is the arena glue and the
two arena kernels in the linked `nmsimd` module.

The exact values are written to `dist/nmcore.wasm.sha256`,
`dist/nmkem.wasm.sha256`, `dist/nmcore.exports.txt` and
`dist/nmcore.exports.sha256` by the audit; §4's `release.json` should carry the
last of those (the export-table hash), as the specification asks.

The compiler prints a few `integer-overflow` warnings from the runtime's
32-bit bound constants during compilation.  They are not errors, and the
selftest/KAT/smoke paths exercise the affected arithmetic; they are recorded
here rather than silenced.

---

## 2. Command protocol

Each module is a **WASI preview1 command**: `_start` is the only function
export, `argv[0]` is the artifact, and the command is `argv[1]`.

```
version            print the ABI info (impl, abi, profile, ops, one per line)
selftest           fast internal check; "selftest ok", exit 0/1
kat                deterministic known-answer report
bench [size...]    AEAD throughput: one line per size, MiB/s (P12; the table in
                   docs/AEAD.md §6 / docs/BUDGET.md is this command's output)
invoke <hex>       CBOR request on the command line; CBOR response on stdout
invoke -           the same, reading the hex from stdin
```

`invoke` expects a strict deterministic-CBOR map
`{"op": text, "args": [bstr, ...]}`.  Integer parameters are decimal ASCII
inside a bstr (e.g. `b"32"`, `b"65536"`), because §3.3's argument array is byte
strings.  The response is `{"ok": true, "out": bstr}` or
`{"ok": false, "err": text}`, hex-encoded on stdout.  An ABI error is a valid
response (exit 0); a malformed request is a response **plus exit 1**.

The seal command dispatches `random, sha256, hmac, hkdf_extract,
hkdf_expand, aead_seal, mkem_encap, ed_verify`.  The full command dispatches
those plus `aead_open, ed_from_seed, ed_sign, kem_from_seed, mkem_encap,
mkem_decap`.  `mkem_encap`/`mkem_decap` take `RHO` and `rho_id` explicitly
because a fresh process has an empty §3.7.1 table (ABI.md §5).

**What the backend supports (probed, not assumed).**  A two-line program was
compiled with the same flags and executed under wasmtime:

| input | result |
|---|---|
| `argv` | works: `argc`/`argv[i]` are delivered (`args_get`, `args_sizes_get`) |
| stdin | works: `In_channel.input_all stdin` reads the piped bytes (`fd_read`) |
| environment | **not inherited by default**; wasmtime only passes `--env`/`-S inherit-env`.  The module imports `environ_get`/`environ_sizes_get` but a plain run sees none.  The command interface therefore uses `argv`, with stdin for large payloads, and never depends on env |
| stdout/stderr | `print_endline`/`Printf` go through `fd_write`; `exit` through `proc_exit` |
| clock | `clock_time_get` is imported only for the P12 `bench` command (`Sys.time`); the crypto paths never read a clock |

`version` output is stable and is what the smoke test asserts; `kat` sets a
deterministic entropy source so its report is reproducible; `selftest` uses the
host entropy source and fixed published vectors.  `bench` prints the AEAD
throughput table (`lib/nmcore/bench_aead.ml`); it is the same code path the
native `test/bench/bench_aead.exe` runs, so the Worker number is measured
inside the artifact.  With no arguments it uses 9 B / 16 B / 1 KiB / 64 KiB /
1 MiB / 8 MiB; extra decimal sizes may follow: wasmtime ... bench 10240 102400.

---

## 3. Measured import and export surface

`wasm-objdump -x` on both artifacts (the audit re-measures this on every run):

**imports** — identical for `nmcore.wasm` and `nmkem.wasm`, and all in
`wasi_snapshot_preview1` (P14/P16/P18 add **no** import: the runtime module
imports only `env` conversions that the runtime already provides, and the
`env.memory` it shares with the kernel, see §3.1/§3.2):

| import | why it is needed |
|---|---|
| `fd_write` | stdout/stderr (`Printf`, `print_endline`, `prerr_endline`) |
| `fd_read` | stdin for `invoke -` |
| `fd_seek` | the OCaml runtime's channel implementation probes it |
| `random_get` | host entropy behind `use_host_entropy` (wasmtime getrandom; Workers `crypto.getRandomValues`) |
| `proc_exit` | `exit` |
| `args_get`, `args_sizes_get` | `Sys.argv` (the command interface) |
| `environ_get`, `environ_sizes_get` | the runtime's environment path (empty here) |
| `clock_time_get` | `Sys.time` in the P12 `bench` throughput command (a monotonic clock read; no wall-clock date is used) |

There is no filesystem, socket, or non-WASI import.  The allow-list in
`check-seal-only.sh` is exactly these ten names; any new import fails the gate
until it is reviewed and added with a justification.  `clock_time_get` was
added by P12 for `bench` and is not a decryption capability; the canary leg
below is what proves the seal/full split.

**exports** — exactly `_start` and `memory`, for both artifacts.  There is no
custom entry point, no name containing `open`, `decap`, `kem_from`, `ed_from`,
`rsa`, `ecdsa` or `full`.  The normalized export section is written to
`dist/nmcore.exports.txt` and its SHA-256 is printed and stored.  P18's gate
measures it at `ceb98ca498c8746a6ae8ee958b50bb19adcb41f89844274a811389d21b8cc74b` (P16:
`af05460dc545f7af64b3cb0c1ea5473e5ff773d3b6012ef370cd9db7f85ebd7d`; the table
is the same two names, the hash covers the module's export *section* and moves
with the module).

### 3.1 The `nmsimd` runtime module (P14 WAT; **P18: C kernel + ABI shim**)

`scripts/build-wasi.sh` builds the OCaml side with `NMSIMD_BACKEND=v128`
(and, since P16, `NMBUF_BACKEND=v128` for the matching arena store) and passes
`wasi/nmsimd/_build/nmsimd.wasm` to `wasm_of_ocaml` as a **runtime file**, so its
exports become internal functions of the artifact (they are not exported from
it: the table above is unchanged).  Since P18 that file is *merged* from the C
kernel and the WAT shim by `scripts/build-nmsimd-kernel.sh`
([`KERNEL.md`](KERNEL.md)).  Four things are needed for that merge:

1. **The wrappers.** `wasm_of_ocaml` does not pass the proposal flags to the
   binaryen tools, so the script puts `wasm-merge`/`wasm-opt`/`wasm-as` wrappers
   that append the full set (`--enable-simd`, `--enable-gc`, …) on `PATH` for
   that one invocation. Without them binaryen reports `unrecognized
   instruction` ([`SIMD.md`](SIMD.md) §1.3).
2. **`(ref eq)` exports.** Every export in the shim is typed
   `(param (ref eq)) (result (ref eq))`; that is the documented
   wasm_of_ocaml primitive ABI, and raw `i32`/`i64` exports are what failed to
   link before P14 ([`NMSIMD.md`](NMSIMD.md) §4.1). The C kernel's exports are
   plain `i32` — they are *internal* to the merged module, not runtime-module
   exports, so the contract does not apply to them.
3. **One memory, no new WASI import.** The kernel imports `env.memory`
   (`--import-memory`) and *owns* it: `nm_arena_init` grows it. The shim imports
   the same `env.memory` and declares none, because its `caml_nmbuf_blit_*`
   loops must read a GC `(array i8)` and write the arena. `wasm-merge` resolves
   both imports against the runtime's single memory, so the artifact keeps its
   one `memory` export and gains no import — the audit's allow-list is
   untouched. [`KERNEL.md`](KERNEL.md) §4 has the rule (a `(memory ...)` in the
   shim would give the merged module a second memory and break the build) and
   probe 17 proves the aliasing at run time.
4. **The `env` conversion imports.** `Int32_val`, `Int64_val`, `caml_copy_int32`,
   `caml_copy_int64` are provided by the wasm_of_ocaml runtime; they are the
   same four P14 had.

The build asserts the result on every run: the kernel module has ≥100 `v128`
instructions and exactly one `env.memory` import with no memory definition and
no GC types; the merged module has no memory declaration and exactly 42
exports; `wasm-dis dist/*.wasm` must find ≥200 SIMD opcodes in the artifact
(P13's had 0; the shipped P18 artifacts have 782), and `scripts/wasi-smoke.sh`
additionally checks the seal/full behaviour of both commands.

**Measured artifacts (P18)**: `nmcore.wasm` **228,852 B**, SHA-256
`684174ec5c22cf9255f01b187bdb9bc68e2780ae3f251aca857d3d510d244b95`; `nmkem.wasm` **241,954 B**, SHA-256
`66ebb9a0f15315a987f744006fb120dcc4ab0f908415ea81c3c48dd57a5caf8b`. Two consecutive builds give both values again
(`CHECK_NMSIMD_DETERMINISM=1`, and `build-nmsimd-kernel.sh` rebuilds the module
twice on every run).

---

### 3.2 The arena, its memory, and its exports (P16; extended in P18)

`lib/nmbuf` needs pages in the shared linear memory. The **kernel** owns it —
`wasi/nmsimd/kernel.c` imports `env.memory` (`-Wl,--import-memory`) and grows it
in `nm_arena_init(pages)`. The shim imports the same memory and declares none:

```wat
(import "env" "memory" (memory $mem 1))    ;; imported, NOT declared
```

`wasm-merge` resolves both against the runtime's own memory, so the artifact
still has **one** memory and the audit's export table is unchanged (`_start`,
`memory`) — no new WASI import and no multi-memory (Workers support for the
multi-memory proposal is unverified, so it is deliberately not used). The merged
runtime module shows two memory *import entries* that alias that one instance;
probe 17 (`scripts/probes/17-c-kernel-shared-memory.sh`) proves it by growing
in C and observing the new size in WAT, and by writing bytes through each side
and reading them through the other. `lib/nmbuf`'s allocator tracks every grown
segment; the shim exposes seven `caml_nmbuf_*` glue functions and the two
kernel call-throughs (`caml_nmsimd_ctr_xor_buf`, `caml_nmsimd_ghash_buf`) as
internal functions of the artifact, exactly like the other nmsimd exports.
`scripts/build-nmsimd-kernel.sh` asserts all of them are present and that the
WAT contains no algorithm; [`NMBUF.md`](NMBUF.md) documents the arena,
[`KERNEL.md`](KERNEL.md) the kernel and the ownership rule, and
[`NMSIMD.md`](NMSIMD.md) §4.5 the kernels' signatures.

**P18 removed the `$bytes` kernels**: the kernels are C, C cannot read a GC
array, so every bulk call stages through the arena and `Aes_gcm`'s threshold is
0 (it was 4 KiB; [`KERNEL.md`](KERNEL.md) §7 measures why the whole-message
path wins at every size). The `$bytes` *fine-grained* primitives stay — they
read nothing.

## 4. The seal-only audit and why the export table alone is not enough

§3.4 turns "the Worker cannot decrypt" into a property of the build artifact.
The audit has three independent legs:

1. **Module-graph split.**  `lib/nmabi/seal.ml` never references `full.ml`;
   the Worker executable links only `Nmabi.Profile_seal`.  The bytecode linker
   keeps a library module only when something reaches it, so the full profile
   is not part of `nmcore_worker.bc` in the first place.
2. **Byte-level decryption canaries.**  The full profile's decryption entry
   points (`aead_open`, `mkem_decap`, `kem_from_seed`, `kem_generate`,
   `ed_from_seed`) and the profile marker each touch a unique string literal
   `NMSEAL_CANARY_*`.  The Worker artifact must contain **none** of them; the
   client KEM artifact must contain **all** of them.  This is the positive and
   negative control: if the detector misses the literals in `nmkem.wasm`, the
   audit fails rather than claiming success.
3. **Import/export allow-lists** from §3, as described above.

**Why (2) exists even though (3) passes.**  An OCaml-to-wasm module exports
only `_start` and `memory` no matter how much code it contains: every OCaml
function is an internal wasm function, not an export.  An export-table audit
therefore sees an identical table whether or not decryption code was linked
in.  The §4 export-table hash pins the *interface* for `release.json`, but it
cannot prove the *absence* of code; only the canary and the module graph can.

**Why grep is not enough either.**  wasm_of_ocaml 6.5.0 stores OCaml string
constants as WasmGC arrays of code points, serialized as `i32.const` init
expressions with a non-canonical two-byte LEB128 per character: for a byte `c`
the binary contains `41 (c|0x80) 00`, not the ASCII byte.  A differential
compilation of `print_endline "ZZCANARYZZ"` versus `print_endline "QQQQQQQQQQ"`
shows this directly.  `check-seal-only.sh` therefore searches the hex dump for
four encodings — raw, UTF-16LE, `(c|0x80) 00`, and `41 (c|0x80) 00` per
character — and fails loudly if the positive control cannot find a canary in
`nmkem.wasm`.  The literals are kept reachable on the decryption error/refusal
paths so the release optimizer cannot drop them from the full artifact.

Measured result (both artifacts):

```
PASS NMSEAL_CANARY_AEAD_OPEN      absent from nmcore.wasm / present in nmkem.wasm
PASS NMSEAL_CANARY_MKEM_DECAP     absent from nmcore.wasm / present in nmkem.wasm
PASS NMSEAL_CANARY_KEM_FROM_SEED  absent from nmcore.wasm / present in nmkem.wasm
PASS NMSEAL_CANARY_KEM_GENERATE   absent from nmcore.wasm / present in nmkem.wasm
PASS NMSEAL_CANARY_ED_FROM_SEED   absent from nmcore.wasm / present in nmkem.wasm
PASS NMSEAL_CANARY_FULL_PROFILE   absent from nmcore.wasm / present in nmkem.wasm
```

The smoke test additionally proves the artifacts actually run: `version`,
`selftest`, an `invoke` of SHA-256("abc") with the exact expected response
bytes, and the cross-process mKEM sequence
`nmkem generate -> nmcore encapsulate -> nmkem decapsulate`, in which the
seal-only artifact performs the lattice encapsulation and the client artifact
recovers the same 32-byte shared secret.

---

## 5. Cloudflare Workers

`wasi/cloudflare/` is a module Worker whose handler is a thin WASI preview1
shim ([`src/wasi.js`](../wasi/cloudflare/src/wasi.js)) around
`dist/nmcore.wasm`:

* the wasm is imported as a `CompiledWasm` module
  (`wrangler.toml`), so the runtime does not compile from bytes per request;
* **one `WebAssembly.Instance` per request**: `runCommand` builds the import
  object, calls `_start` with `argv = ["nmcore.wasm", "invoke", <hex>]`,
  captures `fd_write` output into a buffer, and discards the instance.  There
  is no persistent instance and no shared state between requests;
* `random_get` is `crypto.getRandomValues`, so the ABI's DRBG is seeded from
  the Worker CSPRNG;
* exactly the nine imports measured in §3 are implemented; `fd_seek`,
  `fd_close` and `fd_fstat_get` are stubs because there is no filesystem;
* `POST /invoke` takes `{"op": …, "args": [hex…]}`, re-encodes it as the
  deterministic-CBOR/hex command payload, and returns the decoded
  `{ok, out | err}`; `GET /version` returns the ABI info.

`wasi/cloudflare/test-local.mjs` runs the same shim code under Node 22 against
the real artifact (version, selftest, SHA-256 invoke, and two fresh
instantiations producing different `random`).  It passes here; the gate runs it
as part of `scripts/wasi-smoke.sh` when Node is available.  Wrangler/`workerd`
itself is not part of the dev image, so `wrangler dev`/`deploy` are documented
but not executed in CI.

What is **not** available on Workers: no filesystem, no persistent instances,
no environment-based configuration (the request carries RHO/seeds explicitly),
and a per-request cold-start/instantiation cost plus the AES-GCM cost (P14:
22 MiB/s on the constant-time path, 13–18 on the seal-only one;
[AEAD.md](AEAD.md) §6).  Our module is ~204 KiB, far below the multi-megabyte
class of module discussed in Cloudflare's announcement; the §19 Worker CPU
budget is still an open item.

**WebAssembly SIMD on Workers (P14).** Workers supports the `simd128` proposal,
and since P14 the artifact actually carries `v128` code: the `nmsimd` runtime
module is merged in and the AEAD hot path calls its bulk exports (§3.1). The
`wasi/cloudflare/test-local.mjs` check runs the same artifact under Node 22 and
passes with it; `workerd` is not in the dev image, so the Workers-specific
engine is still not exercised in CI, and that remains the one environmental
risk for the SIMD path (V8 in Workers supports SIMD; the shim is unchanged).

**The arena on Workers (P16).** `nmbuf` grows the artifact's single linear
memory and owns those pages; for a 1 MiB object the arena uses a few MiB (the
message plus its scratch) and releases them before the call returns, so the
128 MB/isolate limit is not approached differently from the pre-P16 copy
budget. The arena does **not** use the multi-memory proposal, precisely because
Workers support for it has not been verified — the module imports the memory
the artifact already exports. P16's `bench` reports the allocator's
`grown_pages` and high-water mark, so the Worker's staging cost is measured, not
assumed.

Background: Cloudflare, *Announcing WASI on Workers*,
<https://blog.cloudflare.com/announcing-wasi-on-workers/> — the WASI preview1
command model (one instance per request, no filesystem) is what this shim
implements.

---

## 6. Known limitations of this path

* The `--enable wasi` backend of wasm_of_ocaml 6.5.0 is a prototype; it is not
  the project's supported production target, and its WasmGC output needs a
  runtime with GC/stringref proposal support (`wasmtime -W=all-proposals=y`).
* OCaml `int` is 31-bit on wasm32.  `nmcbor` now fails closed above `max_int`,
  so CBOR integers in ABI-decoded values must be `< 2^30`; §7.1's slot-based
  mKEM `ctx` fits, Unix-second values in `ctx` do not (ABI.md §6).  NMC3
  headers with `s_created` are native-side and unaffected.
* No `simd128` flag is used: the wasm_of_ocaml WASI output is scalar.  This was
  true through P13; **P14 changed it** — the artifact is built with
  `NMSIMD_BACKEND=v128` and the `nmsimd` runtime module is merged in (§3.1).
  wasmtime and Node both accept it; `workerd` is not exercised here, so the
  Workers engine remains a documented, supported-but-unverified target for the
  SIMD instructions.
* One instance per request is deliberate (§3.4), but it means the mKEM matrix
  expansion and handle setup are per-request costs; the §3.7.4 amortisation
  applies only within a request.
* dudect/constant-time measurement of the wasm build (§3.6, §19) is not yet
  run; WASM/JIT gives no constant-time guarantee.
* `nmkem.wasm`'s handle lifetime and lock/destroy protocol in a dedicated
  worker (§3.5) is not implemented; the command form re-imports the seed per
  call, which is exactly what the stateless protocol below enables.
* The §4 release pipeline (reproducible GitHub Actions build, Immutable
  Releases, Sigstore + `release_key`, Service Worker pinning) is out of scope
  here; `dist/*.sha256` and the export-table hash are the inputs it would use.

---

## 7. Development workflow

The image is built from [`docker/Dockerfile`](../docker/Dockerfile) on top of
the Tarides OCaml devcontainer
(<https://github.com/tarides/ocaml-devcontainer>, image
`cuihtlauac/ocaml-devcontainer`) and is driven through WSL containers
(`wslc`, no Docker Desktop):

```powershell
wslc build -t nerdmail/core-dev:latest -f core/docker/Dockerfile core/docker
wslc run --rm -v C:\...\core:/src -v nerdmail-work:/work `
  nerdmail/core-dev:latest bash /src/scripts/in-container.sh check
wslc run --rm -v C:\...\core:/src -v nerdmail-work:/work `
  nerdmail/core-dev:latest bash /src/scripts/in-container.sh wasi
```

`in-container.sh` rsyncs `core/` into the container-local volume and builds
there, so WASI builds and the `_build` tree never touch the Windows bind mount.
The Tarides devcontainer supplies the opam switch, Coq and the wasm_of_ocaml
compiler; the Dockerfile adds wabt, wasmtime and binaryen.