# NerdMail nmcore.wasm on Cloudflare Workers

This directory is the Worker glue for the seal-only WASI artifact.

```
wrangler.toml        module worker + CompiledWasm rule
src/index.js         fetch handler (POST /invoke, GET /version)
src/wasi.js          WASI preview1 shim + the command protocol's CBOR codec
src/nmcore.wasm      copied here by scripts/build-wasi.sh (not committed)
test-local.mjs       local Node check of the shim against the same wasm
```

## Build and run

From `core/`:

```bash
scripts/build-wasi.sh          # builds dist/nmcore.wasm and copies it to
                               # wasi/cloudflare/src/nmcore.wasm
cd wasi/cloudflare
npx wrangler dev               # local workerd
npx wrangler deploy            # production
```

The copy step exists because Wrangler's `CompiledWasm` rule is resolved
relative to this project directory; the canonical artifact stays in `dist/`.

## What the shim does

`runCommand` instantiates the module once per request with
`new WebAssembly.Instance(module, imports)`, supplies the WASI preview1 imports
the artifact actually uses (fd\_write, fd\_read, fd\_seek, proc\_exit,
random\_get, args\_get, args\_sizes\_get, environ\_get, environ\_sizes\_get),
passes `argv = ["nmcore.wasm", "invoke", <hex>]`, calls the `_start` export and
returns the captured stdout.  `random_get` is `crypto.getRandomValues`, which is
the entropy source behind the ABI's SHAKE-256 DRBG.

## What is NOT available on Workers

* **No filesystem.**  The module is compiled from code that never uses one; the
  shim reports success for `fd_seek`/`fd_close` and has no path mapping.
* **No persistent instance.**  Every request is a fresh instantiation.  ABI
  handles are process-local and the RHO table is registered per call, so the
  request format passes RHO (and seeds for the client module) explicitly.
* **Cold start.**  `nmcore.wasm` is ~170 KB (measured: see docs/WASI.md); the
  Cloudflare announcement's "7 MB class module" is the ceiling we are well
  under.  Each request pays instantiation plus the ~0.7 MiB/s table-free
  AES-GCM cost of docs/AEAD.md; the §19 Worker CPU budget is still open.
* **No decryption.**  Only nmcore.wasm may be bundled here.  nmkem.wasm is the
  client artifact; deploy neither its exports nor its canaries to the Worker.