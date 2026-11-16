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
executables, then `wasm_of_ocaml --enable wasi <exe>.bc -o <stem>.js`.  The
compiler writes `<stem>.js` plus `<stem>.assets/code.wasm`; the script copies
the latter to `dist/nmcore.wasm` / `dist/nmkem.wasm`, keeps the JS wrapper and
its assets directory next to it, and records the flags in `dist/BUILD-INFO.txt`.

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

**Measured artifacts** (2026-11-16, this machine):

| artifact | size | SHA-256 |
|---|---|---|
| `dist/nmcore.wasm` | 166,714 B (~163 KiB) | `67e462c47459bb5aed789bc2367d6546246ba9efda623d9ecd81dd8fabc9c18e` |
| `dist/nmkem.wasm` | 180,209 B (~176 KiB) | `9297ec3d85d9546fcec848205c0472999d0ea17cbf41cb107bda3f9d2f08a920` |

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
`wasi_snapshot_preview1`:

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
`dist/nmcore.exports.txt` and its SHA-256 is printed and stored.  P11 measured
`19f61aa6939c204a24e29923ac2f11742c5a471ee5f18db12d307436e88c5df0`; the final
gate re-measures it.

---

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
and a per-request cold-start/instantiation cost plus the table-free AES-GCM
cost of ~0.7 MiB/s measured in [AEAD.md](AEAD.md).  Our module is ~163 KiB, far
below the multi-megabyte class of module discussed in Cloudflare's
announcement; the §19 Worker CPU budget is still an open item.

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
* No `simd128` flag is used: the wasm_of_ocaml WASI output is scalar.  The
  specification's "enable simd128" is therefore not claimed for this artifact;
  the table-free AES-GCM does not vectorize anyway.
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