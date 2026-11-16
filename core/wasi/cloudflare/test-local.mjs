// Local (Node) check of the Cloudflare shim against the real nmcore.wasm.
//
// It exercises the same code path as src/index.js: compile the artifact as a
// WebAssembly.Module, run the WASI command with the shim, encode the CBOR
// request and decode the CBOR response.  No workerd or Wrangler needed.
//
// Usage: node wasi/cloudflare/test-local.mjs [path-to-nmcore.wasm]

import { readFile } from "node:fs/promises";
import { runCommand, encodeInvoke, decodeResult, bytesFromHex } from "./src/wasi.js";

const wasmPath = process.argv[2] ?? new URL("./src/nmcore.wasm", import.meta.url);
const bytes = await readFile(wasmPath);
const module = await WebAssembly.compile(bytes);

let failures = 0;
const check = (name, cond, detail = "") => {
  if (cond) {
    console.log(`PASS: ${name}${detail ? " " + detail : ""}`);
  } else {
    console.error(`FAIL: ${name}${detail ? " " + detail : ""}`);
    failures += 1;
  }
};
const hexOf = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");
const enc = new TextEncoder();

const version = runCommand(module, ["nmcore.wasm", "version"]);
check("exit 0", version.exitCode === 0);
check("seal profile", version.stdoutText.includes("profile seal"));
check("no aead_open op", !version.stdoutText.includes("op aead_open"));

const selftest = runCommand(module, ["nmcore.wasm", "selftest"]);
check("selftest ok", selftest.exitCode === 0 && selftest.stdoutText.trim() === "selftest ok");

const request = encodeInvoke("sha256", [enc.encode("abc")]);
const response = runCommand(module, ["nmcore.wasm", "invoke", hexOf(request)]);
check("invoke exit 0", response.exitCode === 0, `exit=${response.exitCode} stderr=${JSON.stringify(response.stderrText)} stdout=${JSON.stringify(response.stdoutText)}`);
const decoded = decodeResult(bytesFromHex(response.stdoutText.trim()));
check("invoke ok", decoded.ok === true);
check(
  "sha256(abc)",
  hexOf(decoded.out) ===
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  hexOf(decoded.out),
);

// The entropy seam: two instances must not return the same 32 bytes.
const randomReq = encodeInvoke("random", [enc.encode("32")]);
const r1 = decodeResult(bytesFromHex(runCommand(module, ["nmcore.wasm", "invoke", hexOf(randomReq)]).stdoutText.trim()));
const r2 = decodeResult(bytesFromHex(runCommand(module, ["nmcore.wasm", "invoke", hexOf(randomReq)]).stdoutText.trim()));
check("random length", r1.out.length === 32 && r2.out.length === 32);
check("random differs across instances", hexOf(r1.out) !== hexOf(r2.out));

if (failures > 0) {
  console.error(`cloudflare-shim: FAIL (${failures})`);
  process.exit(1);
}
console.log("cloudflare-shim: PASS");