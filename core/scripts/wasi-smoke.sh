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

if [ ! -f "$DIST/nmcore.wasm" ] || [ ! -f "$DIST/nmkem.wasm" ] || [ ! -f "$DIST/nmlc.wasm" ]; then
  echo "wasi-smoke: artifacts absent, building"
  bash "$ROOT/scripts/build-wasi.sh"
fi

FAILURES=0
TMPD="$(mktemp -d)"
trap 'rm -rf "$TMPD"' EXIT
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

# ---- P14: the v128 runtime module is in the artifact, and both GHASH paths
# ---- of the shipped AEAD produce the same GCM bytes through it ----
echo "== nmsimd v128 backend (P14)"
GCM_AX="cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"
if command -v wasm-dis >/dev/null 2>&1; then
  for art in nmcore nmkem; do
    if wasm-dis "$DIST/$art.wasm" -o "$TMPD/$art.dis" 2>/dev/null; then
      n=$(grep -oE 'i8x16\.[a-z_]+|i64x2\.[a-z_]+|i32x4\.[a-z_]+|v128\.[a-z]+' \
        "$TMPD/$art.dis" | wc -l)
      if [ "$n" -gt 0 ]; then
        pass "$art.wasm carries nmsimd v128 code ($n SIMD instructions)"
      else
        fail "$art.wasm has no SIMD instruction"
      fi
    else
      echo "SKIP: wasm-dis could not read $art.wasm"
    fi
  done
else
  echo "SKIP: wasm-dis not available"
fi
# nmcore's seal profile selects the (table) GHASH and nmkem's full profile the
# strict one; the bulk v128 CTR is behind both.  Same bytes => the two GHASH
# paths agree inside the artifact, which is the P12 property preserved.
ax_seal=$(run nmcore.wasm kat | awk '$1 == "aead-gcm-14" { print $2 }')
ax_full=$(run nmkem.wasm kat | awk '$1 == "aead-ct" { print $2 }')
if [ "$ax_seal" = "$GCM_AX" ]; then
  pass "nmcore aead-gcm-14 (bulk CTR + table GHASH) = $GCM_AX"
else
  fail "nmcore aead-gcm-14: wanted $GCM_AX, got '$ax_seal'"
fi
if [ "$ax_full" = "$GCM_AX" ]; then
  pass "nmkem aead-ct (bulk CTR + strict v128 GHASH) = $GCM_AX"
else
  fail "nmkem aead-ct: wanted $GCM_AX, got '$ax_full'"
fi
# Throughput floor: the P14 artifact measures CTR ~69 and strict GHASH ~32
# MiB/s on the dev host; these floors only catch the module silently dropping
# off the hot path (the P13 artifact was 10.8 / 3.1).
bench_line=$(run nmcore.wasm bench 1048576 | awk '$1 == "1048576"')
b_ctr=$(echo "$bench_line" | awk '{ print $3 }')
b_ghash=$(echo "$bench_line" | awk '{ print $4 }')
if awk -v x="${b_ctr:-0}" 'BEGIN { exit !(x + 0 >= 20) }'; then
  pass "artifact CTR >= 20 MiB/s ($b_ctr)"
else
  fail "artifact CTR below the v128 floor (got '$b_ctr')"
fi
if awk -v x="${b_ghash:-0}" 'BEGIN { exit !(x + 0 >= 8) }'; then
  pass "artifact GHASH >= 8 MiB/s ($b_ghash)"
else
  fail "artifact GHASH below the v128 floor (got '$b_ghash')"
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

echo "== nmlc.wasm (Light Client: BLS12-381 + SSZ + fork gindex)"
lc_ver=$(run nmlc.wasm version)
echo "$lc_ver" | sed 's/^/  /'
for expected in "impl nmlc-wasm" "abi 3" "profile light-client" "op bls_fast_aggregate_verify" "op lc_verify_block_root"; do
  if echo "$lc_ver" | grep -qx -- "$expected"; then
    pass "nmlc version: $expected"
  else
    fail "nmlc version lacks '$expected'"
  fi
done
if [ "$(run nmlc.wasm selftest)" = "selftest ok" ]; then
  pass "nmlc selftest (BLS12-381 + SSZ + Electra gindex)"
else
  fail "nmlc selftest did not print 'selftest ok'"
fi
if python3 - "$DIST/nmlc.wasm" <<'PY'
import os, subprocess, sys
NMLC = sys.argv[1]
WASMTIME = os.environ.get("WASMTIME", "wasmtime")
def head(major, n):
    if n < 24: return bytes([major << 5 | n])
    if n < 256: return bytes([major << 5 | 24, n])
    return bytes([major << 5 | 25]) + n.to_bytes(2, "big")
def enc(v):
    if isinstance(v, bool): return b"\xf5" if v else b"\xf4"
    if isinstance(v, int): return head(0, v)
    if isinstance(v, (bytes, bytearray)): return head(2, len(v)) + bytes(v)
    if isinstance(v, str): b = v.encode(); return head(3, len(b)) + b
    if isinstance(v, list): return head(4, len(v)) + b"".join(enc(x) for x in v)
    if isinstance(v, dict):
        items = sorted(((enc(k), enc(val)) for k, val in v.items()), key=lambda kv: kv[0])
        return head(5, len(items)) + b"".join(k + val for k, val in items)
def dec(b, i=0):
    ib = b[i]; major, ai = ib >> 5, ib & 31; i += 1
    if ai < 24: n = ai
    elif ai == 24: n = b[i]; i += 1
    elif ai == 25: n = int.from_bytes(b[i:i+2], "big"); i += 2
    else: raise ValueError(ai)
    if major == 0: return n, i
    if major == 2: return b[i:i+n], i + n
    if major == 3: return b[i:i+n].decode(), i + n
    if major == 5:
        out = {}
        for _ in range(n): k, i = dec(b, i); v, i = dec(b, i); out[k] = v
        return out, i
    if major == 7: return {20: False, 21: True}[n], i
    raise ValueError(major)
def invoke(op, *args):
    req = enc({"op": op, "args": list(args)})
    proc = subprocess.run([WASMTIME, "-W=all-proposals=y", NMLC, "invoke", req.hex()], capture_output=True)
    if proc.returncode != 0: raise SystemExit(proc.stderr.decode())
    val, _ = dec(bytes.fromhex(proc.stdout.decode().strip()))
    assert val.get("ok"), val
    return val["out"]
g, _ = dec(invoke("lc_gindex", b"electra"))
assert g["finalized_root"] == 169 and g["current_sc"] == 86 and g["next_sc"] == 87, g
sk = bytes.fromhex("00"*31 + "05")
pk = invoke("bls_sk_to_pk", sk)
sig = invoke("bls_sign", sk, b"beacon-head")
assert invoke("bls_fast_aggregate_verify", b"beacon-head", sig, pk) == b"\x01"
assert invoke("bls_fast_aggregate_verify", b"wrong-head", sig, pk) == b"\x00"
print("NMLC WASI INVOKE OK")
PY
then
  pass "nmlc invoke (Electra gindex + BLS12-381 FastAggregateVerify)"
else
  fail "nmlc invoke"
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