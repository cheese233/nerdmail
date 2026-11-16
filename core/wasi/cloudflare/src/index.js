// Cloudflare Worker shim for dist/nmcore.wasm (docs/WASI.md §5).
//
// The Worker is a thin, stateless adapter: one WASI *command* invocation per
// request, no filesystem, no persistent instance.  The wasm module is imported
// as a CompiledWasm module (see wrangler.toml) and instantiated fresh for each
// call; `_start` reads its subcommand and payload from `argv`, writes the CBOR
// response to stdout, and the instance is discarded.
//
// Routes:
//   POST /invoke   {"op":"sha256","args":["616263"]} -> {"ok":true,"out":"…"}
//   GET  /version  -> the ABI info lines
//
// The shim is intentionally seal-only: this bundle ships nmcore.wasm, which
// scripts/check-seal-only.sh proves contains none of the decryption canaries.
// nmkem.wasm is a client artifact and must never be deployed to the Worker.

import nmcoreModule from "./nmcore.wasm";
import { runCommand, encodeInvoke, decodeResult, bytesFromHex } from "./wasi.js";

function hexOf(bytes) {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}

function jsonResponse(value, status = 200) {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/version") {
      const r = runCommand(nmcoreModule, ["nmcore.wasm", "version"]);
      if (r.exitCode !== 0) {
        return jsonResponse({ ok: false, err: "version failed", stderr: r.stderrText }, 500);
      }
      return new Response(r.stdoutText, {
        headers: { "content-type": "text/plain; charset=utf-8" },
      });
    }
    if (url.pathname !== "/invoke") {
      return jsonResponse({ ok: false, err: "not found" }, 404);
    }
    if (request.method !== "POST") {
      return jsonResponse({ ok: false, err: "use POST /invoke" }, 405);
    }
    let body;
    try {
      body = await request.json();
    } catch {
      return jsonResponse({ ok: false, err: "body must be JSON" }, 400);
    }
    if (typeof body.op !== "string" || !Array.isArray(body.args)) {
      return jsonResponse({ ok: false, err: "expected {op:string, args:[hex]}" }, 400);
    }
    let args;
    try {
      args = body.args.map((h) => (typeof h === "string" ? bytesFromHex(h) : new Uint8Array(0)));
    } catch {
      return jsonResponse({ ok: false, err: "args must be hex strings" }, 400);
    }
    const payload = encodeInvoke(body.op, args);
    const r = runCommand(nmcoreModule, ["nmcore.wasm", "invoke", hexOf(payload)]);
    if (r.exitCode !== 0) {
      return jsonResponse({ ok: false, err: "malformed request", stderr: r.stderrText }, 400);
    }
    let decoded;
    try {
      decoded = decodeResult(bytesFromHex(r.stdoutText.trim()));
    } catch {
      return jsonResponse({ ok: false, err: "malformed module response" }, 500);
    }
    if (decoded.ok) {
      return jsonResponse({ ok: true, out: hexOf(decoded.out) });
    }
    return jsonResponse({ ok: false, err: decoded.err });
  },
};