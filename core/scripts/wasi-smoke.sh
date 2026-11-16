#!/usr/bin/env bash
# Run the WASI artifacts under wasmtime and assert real behaviour.
#
#   * nmcore.wasm: version (seal profile, §3.4 op set), selftest, and an
#     `invoke` of SHA-256("abc") with the exact expected response bytes.
#   * nmkem.wasm: version (full profile), selftest.
#   * cross-process mKEM: nmkem generates a deterministic KEM key, nmcore
#     encapsulates to it (the seal-only artifact does the lattice work), and a
#     third nmkem process decapsulates the header.  Nothing but bytes crosses
#     the processes, which is exactly the Worker -> client flow of §3.5/§3.7.6.
#
# The request/response are deterministic CBOR.  Python 3 (present in the dev
# image) is used only as the test driver's CBOR codec; every cryptographic
# operation happens inside the two wasm modules.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
DIST="$ROOT/dist"
WASMTIME="${WASMTIME:-wasmtime}"
WASMTIME_FLAGS=(-W=all-proposals=y)

if [ ! -f "$DIST/nmcore.wasm" ] || [ ! -f "$DIST/nmkem.wasm" ]; then
  echo "wasi-smoke: artifacts absent, building"
  bash "$ROOT/scripts/build-wasi.sh"
fi

FAILURES=0
pass() { echo "PASS: $*"; }
fail() {
  echo "FAIL: $*" >&2
  FAILURES=$((FAILURES + 1))
}

run() {
  local wasm=$1
  shift
  "$WASMTIME" "${WASMTIME_FLAGS[@]}" "$DIST/$wasm" "$@"
}

echo "== nmcore.wasm"
version_out=$(run nmcore.wasm version)
echo "$version_out" | sed 's/^/  /'
for expected in "impl nmcore-wasm" "abi 3" "profile seal" "ops 12" "op mkem_encap"; do
  if echo "$version_out" | grep -qx -- "$expected"; then
    pass "nmcore version: $expected"
  else
    fail "nmcore version lacks '$expected'"
  fi
done
if echo "$version_out" | grep -qx -- "op aead_open"; then
  fail "nmcore version advertises aead_open"
else
  pass "nmcore version advertises no aead_open"
fi

if [ "$(run nmcore.wasm selftest)" = "selftest ok" ]; then
  pass "nmcore selftest"
else
  fail "nmcore selftest did not print 'selftest ok'"
fi

# {"op": "sha256", "args": ["abc"]} -> {"ok": true, "out": sha256(abc)}
sha_req="a2626f706673686132353664617267738143616263"
sha_want="a2626f6bf5636f75745820ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
sha_got=$(run nmcore.wasm invoke "$sha_req")
if [ "$sha_got" = "$sha_want" ]; then
  pass "nmcore invoke sha256(abc) -> $sha_got"
else
  fail "nmcore invoke sha256(abc): wanted $sha_want, got $sha_got"
fi

echo "== nmcore.wasm bench (AEAD throughput, P12)"
bench_out=$(run nmcore.wasm bench 1024)
if echo "$bench_out" | grep -q '^1024 '; then
  pass "nmcore bench prints a 1 KiB row"
else
  fail "nmcore bench did not print a 1 KiB row"
fi
echo "$bench_out" | sed 's/^/  /'

echo "== nmkem.wasm"
version_out=$(run nmkem.wasm version)
echo "$version_out" | sed 's/^/  /'
for expected in "impl nmcore-wasm" "abi 3" "profile full" "ops 21" "op mkem_decap" "op kem_from_seed"; do
  if echo "$version_out" | grep -qx -- "$expected"; then
    pass "nmkem version: $expected"
  else
    fail "nmkem version lacks '$expected'"
  fi
done

if [ "$(run nmkem.wasm selftest)" = "selftest ok" ]; then
  pass "nmkem selftest (includes an in-process KEM roundtrip)"
else
  fail "nmkem selftest did not print 'selftest ok'"
fi

echo "== cross-process mKEM (nmkem generate -> nmcore encap -> nmkem decap)"
if python3 - "$DIST/nmcore.wasm" "$DIST/nmkem.wasm" <<'PY'
import hashlib
import os
import subprocess
import sys

NMCORE, NMKEM = sys.argv[1], sys.argv[2]
WASMTIME = os.environ.get("WASMTIME", "wasmtime")


def head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    if n < 256:
        return bytes([major << 5 | 24, n])
    if n < 65536:
        return bytes([major << 5 | 25]) + n.to_bytes(2, "big")
    return bytes([major << 5 | 26]) + n.to_bytes(4, "big")


def enc(v):
    if isinstance(v, bool):
        return b"\xf5" if v else b"\xf4"
    if isinstance(v, int):
        return head(0, v)
    if isinstance(v, (bytes, bytearray)):
        return head(2, len(v)) + bytes(v)
    if isinstance(v, str):
        b = v.encode()
        return head(3, len(b)) + b
    if isinstance(v, list):
        return head(4, len(v)) + b"".join(enc(x) for x in v)
    if isinstance(v, dict):
        items = sorted(((enc(k), enc(val)) for k, val in v.items()), key=lambda kv: kv[0])
        return head(5, len(items)) + b"".join(k + val for k, val in items)
    raise TypeError(type(v))


def dec(b, i=0):
    ib = b[i]
    major, ai = ib >> 5, ib & 31
    i += 1
    if ai < 24:
        n = ai
    elif ai == 24:
        n = b[i]
        i += 1
    elif ai == 25:
        n = int.from_bytes(b[i:i + 2], "big")
        i += 2
    elif ai == 26:
        n = int.from_bytes(b[i:i + 4], "big")
        i += 4
    else:
        raise ValueError("unsupported additional-info %d" % ai)
    if major == 0:
        return n, i
    if major == 1:
        return -1 - n, i
    if major == 2:
        return b[i:i + n], i + n
    if major == 3:
        return b[i:i + n].decode(), i + n
    if major == 4:
        out = []
        for _ in range(n):
            v, i = dec(b, i)
            out.append(v)
        return out, i
    if major == 5:
        out = {}
        for _ in range(n):
            k, i = dec(b, i)
            v, i = dec(b, i)
            out[k] = v
        return out, i
    if major == 7:
        return {20: False, 21: True}[n], i
    raise ValueError("major %d" % major)


def invoke(wasm, op, *args):
    req = enc({"op": op, "args": list(args)})
    proc = subprocess.run(
        [WASMTIME, "-W=all-proposals=y", wasm, "invoke", req.hex()],
        capture_output=True,
    )
    if proc.returncode != 0:
        raise SystemExit("invoke %s failed: %s" % (op, proc.stderr.decode(errors="replace")))
    raw = bytes.fromhex(proc.stdout.decode().strip())
    value, end = dec(raw)
    if end != len(raw):
        raise SystemExit("response has trailing bytes")
    if not value.get("ok"):
        raise SystemExit("invoke %s returned %r" % (op, value.get("err")))
    return value["out"]


rho = bytes((i * 7 + 1) & 0xFF for i in range(32))
rho_id = hashlib.sha256(enc(["nm/v3/h/mkem-rho", rho])).digest()[:8]
seed = bytes((i * 11 + 5) & 0xFF for i in range(32))

generated, _ = dec(invoke(NMKEM, "kem_from_seed", rho, rho_id, seed))
pk = generated["pk"]
assert len(pk) == 1186, len(pk)
assert generated["kid"] == hashlib.sha256(
    enc(["nm/v3/h/kid", [0xFF01, rho_id, pk]])
).digest()[:16]
print("  generated kid", generated["kid"].hex(), "pk", len(pk), "bytes")

ctx = enc(["nm/v3/mkem", bytes(16), 0, 15608491])
encapped, _ = dec(invoke(NMCORE, "mkem_encap", rho, rho_id, ctx, pk))
header = encapped["header"]
to = encapped["to"]
assert len(to) == 1 and len(to[0][1]) == 32
print("  nmcore encap -> grp", encapped["grp"].hex(), "header", len(header), "bytes")

ss, _ = dec(invoke(NMKEM, "mkem_decap", rho, rho_id, seed, header))
assert len(ss) == 1, ss
assert ss[0] == to[0][1], "decapsulated ss differs from the encap share"
print("  nmkem decap -> ss", ss[0].hex(), "(matches)")
print("CROSS-PROCESS KEM OK")
PY
then
  pass "cross-process mKEM roundtrip"
else
  fail "cross-process mKEM roundtrip"
fi

echo "== Cloudflare shim (Node, same wasm)"
if command -v node >/dev/null 2>&1; then
  if node "$ROOT/wasi/cloudflare/test-local.mjs" "$DIST/nmcore.wasm"; then
    pass "Cloudflare shim local check"
  else
    fail "Cloudflare shim local check"
  fi
else
  echo "SKIP: node not available"
fi

if [ "$FAILURES" -ne 0 ]; then
  echo "wasi-smoke: FAIL ($FAILURES failure(s))" >&2
  exit 1
fi
echo "wasi-smoke: PASS"