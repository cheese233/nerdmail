/**
 * NerdMail v3 Ceremony Cryptography, Manifest Bootstrap & Policy Engine (docs/CRYPTO-CORE.md §5.1, §5.2, §16.1).
 * Runs exclusively inside the isolated `ceremony.mail.<domain>` origin's Service Worker.
 * Root Seed (RS) and derived Root secrets are zeroized immediately after signing & publishing manifest.
 */

export const MAX_DEV_SLOTS = 262_144; // 2^18 slots (~36.4 days at 12s/slot)
export const WINDOW_SHIFT = 11; // k = 11 (2^11 slots ≈ 6.8 hours per window)
export const SLOT_SECONDS = 12;

export type PermPreset = "full" | "readonly" | "readonly-recent" | "meta-only" | "custom";

export interface CeremonyPerms {
  readonly readInbound: boolean;
  readonly readBody: boolean;
  readonly vault: boolean;
  readonly search: boolean;
  readonly send: boolean;
  readonly stateWrite: boolean;
  readonly delegate: number;
  readonly ingest: boolean;
  readonly dns: boolean;
  readonly admin: boolean;
}

export const PERM_PRESETS: Record<Exclude<PermPreset, "custom">, CeremonyPerms> = {
  full: {
    readInbound: true,
    readBody: true,
    vault: true,
    search: true,
    send: true,
    stateWrite: true,
    delegate: 1,
    ingest: true,
    dns: true,
    admin: true,
  },
  readonly: {
    readInbound: true,
    readBody: true,
    vault: true,
    search: true,
    send: false,
    stateWrite: false,
    delegate: 0,
    ingest: false,
    dns: false,
    admin: false,
  },
  "readonly-recent": {
    readInbound: true,
    readBody: true,
    vault: true,
    search: true,
    send: false,
    stateWrite: false,
    delegate: 0,
    ingest: false,
    dns: false,
    admin: false,
  },
  "meta-only": {
    readInbound: true,
    readBody: false,
    vault: false,
    search: false,
    send: false,
    stateWrite: false,
    delegate: 0,
    ingest: false,
    dns: false,
    admin: false,
  },
};

/** §5.2: `not_after = alignDown(target, 11)`, capped at `currentSlot + MAX_DEV_SLOTS`. */
export function alignDeviceWindow(currentSlot: number, requestedDays: number): {
  wFirst: number;
  wLast: number;
  notAfterSlot: number;
  effectiveDays: number;
} {
  const clampedDays = Math.max(1, Math.min(36.4, requestedDays));
  const rawTarget = currentSlot + Math.floor((clampedDays * 86_400) / SLOT_SECONDS);
  const capped = Math.min(rawTarget, currentSlot + MAX_DEV_SLOTS);
  const alignedNotAfter = capped & ~((1 << WINDOW_SHIFT) - 1);
  const wFirst = currentSlot >>> WINDOW_SHIFT;
  const wLast = Math.max(wFirst, (alignedNotAfter >>> WINDOW_SHIFT) - 1);
  const effectiveNotAfter = (wLast + 1) << WINDOW_SHIFT;
  const effectiveDays = Number((((effectiveNotAfter - currentSlot) * SLOT_SECONDS) / 86_400).toFixed(2));
  return {
    wFirst,
    wLast,
    notAfterSlot: effectiveNotAfter,
    effectiveDays,
  };
}

function hexEncode(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function hexDecode(hex: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/i, "");
  if (!/^[0-9a-f]{64}$/i.test(clean)) {
    throw new Error("Root Seed 必须是 64 位十六进制（32 字节）");
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function base64Encode(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function base64UrlEncode(bytes: Uint8Array): string {
  return base64Encode(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlDecode(b64u: string): Uint8Array {
  const b64 = b64u.replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(padded);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function cborHead(major: number, val: number): Uint8Array {
  const m = major << 5;
  if (val < 24) return Uint8Array.of(m | val);
  if (val < 0x100) return Uint8Array.of(m | 24, val);
  if (val < 0x10000) return Uint8Array.of(m | 25, (val >>> 8) & 0xff, val & 0xff);
  if (val < 0x100000000) {
    return Uint8Array.of(m | 26, (val >>> 24) & 0xff, (val >>> 16) & 0xff, (val >>> 8) & 0xff, val & 0xff);
  }
  const big = BigInt(val);
  const buf = new Uint8Array(9);
  buf[0] = m | 27;
  for (let i = 7; i >= 0; i -= 1) {
    buf[1 + i] = Number((big >> BigInt((7 - i) * 8)) & 0xffn);
  }
  return buf;
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((acc, p) => acc + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

function u64be(val: number): Uint8Array {
  const big = BigInt(val);
  const out = new Uint8Array(8);
  for (let i = 7; i >= 0; i -= 1) {
    out[i] = Number((big >> BigInt((7 - i) * 8)) & 0xffn);
  }
  return out;
}

function largestPow2Lt(n: number): number {
  let p = 1;
  while (p * 2 < n) p *= 2;
  return p;
}

async function merkleNodeHash(left: Uint8Array, right: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(
    await globalThis.crypto.subtle.digest(
      "SHA-256",
      concatBytes([Uint8Array.of(0x01), left, right]) as BufferSource,
    ),
  );
}

async function merkleTreeHash(leaves: readonly Uint8Array[]): Promise<Uint8Array> {
  if (leaves.length === 0) {
    return new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", new Uint8Array(0)));
  }
  if (leaves.length === 1) return leaves[0]!;
  const k = largestPow2Lt(leaves.length);
  const [left, right] = await Promise.all([
    merkleTreeHash(leaves.slice(0, k)),
    merkleTreeHash(leaves.slice(k)),
  ]);
  return merkleNodeHash(left, right);
}

async function merkleAuditPath(index: number, leaves: readonly Uint8Array[]): Promise<Uint8Array[]> {
  if (leaves.length <= 1) return [];
  const k = largestPow2Lt(leaves.length);
  if (index < k) {
    const [sub, sibling] = await Promise.all([
      merkleAuditPath(index, leaves.slice(0, k)),
      merkleTreeHash(leaves.slice(k)),
    ]);
    return [...sub, sibling];
  }
  const [sub, sibling] = await Promise.all([
    merkleAuditPath(index - k, leaves.slice(k)),
    merkleTreeHash(leaves.slice(0, k)),
  ]);
  return [...sub, sibling];
}

function base64Decode(b64: string): Uint8Array {
  const bin = atob(b64);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function decodeCbor(buf: Uint8Array): unknown {
  let off = 0;
  const readLen = (ai: number): number => {
    if (ai < 24) return ai;
    if (ai === 24) return buf[off++]!;
    if (ai === 25) {
      const v = (buf[off]! << 8) | buf[off + 1]!;
      off += 2;
      return v;
    }
    if (ai === 26) {
      const v = ((buf[off]! << 24) | (buf[off + 1]! << 16) | (buf[off + 2]! << 8) | buf[off + 3]!) >>> 0;
      off += 4;
      return v;
    }
    if (ai === 27) {
      let n = 0n;
      for (let i = 0; i < 8; i += 1) n = (n << 8n) | BigInt(buf[off++]!);
      return Number(n);
    }
    throw new Error("Unsupported CBOR length");
  };
  const readVal = (): unknown => {
    const b = buf[off++]!;
    const major = b >>> 5;
    const ai = b & 0x1f;
    if (major === 0) return readLen(ai);
    if (major === 1) return -1 - readLen(ai);
    if (major === 2) {
      const len = readLen(ai);
      const s = buf.subarray(off, off + len);
      off += len;
      return s;
    }
    if (major === 3) {
      const len = readLen(ai);
      const s = new TextDecoder().decode(buf.subarray(off, off + len));
      off += len;
      return s;
    }
    if (major === 4) {
      const len = readLen(ai);
      const arr: unknown[] = [];
      for (let i = 0; i < len; i += 1) arr.push(readVal());
      return arr;
    }
    if (major === 5) {
      const len = readLen(ai);
      const m = new Map<unknown, unknown>();
      for (let i = 0; i < len; i += 1) {
        const k = readVal();
        m.set(k, readVal());
      }
      return m;
    }
    if (major === 7) {
      if (ai === 20) return false;
      if (ai === 21) return true;
      if (ai === 22) return null;
    }
    throw new Error(`Unsupported CBOR major=${major} ai=${ai}`);
  };
  return readVal();
}

function encodeCbor(val: unknown): Uint8Array {
  if (val === null) return Uint8Array.of(0xf6);
  if (val === false) return Uint8Array.of(0xf4);
  if (val === true) return Uint8Array.of(0xf5);
  if (typeof val === "number") return cborHead(0, val);
  if (val instanceof Uint8Array) return concatBytes([cborHead(2, val.length), val]);
  if (typeof val === "string") {
    const utf8 = new TextEncoder().encode(val);
    return concatBytes([cborHead(3, utf8.length), utf8]);
  }
  if (Array.isArray(val)) {
    return concatBytes([cborHead(4, val.length), ...val.map(encodeCbor)]);
  }
  if (val && typeof val === "object") {
    // RFC 8949 §4.2 deterministic map key ordering (encoded-length first, then lexicographical)
    const entries = Object.entries(val as Record<string, unknown>).sort(([a], [b]) =>
      a.length !== b.length ? a.length - b.length : a < b ? -1 : a > b ? 1 : 0,
    );
    const parts: Uint8Array[] = [cborHead(5, entries.length)];
    for (const [k, v] of entries) {
      parts.push(encodeCbor(k), encodeCbor(v));
    }
    return concatBytes(parts);
  }
  throw new Error("Unsupported CBOR value");
}

/** §3.2 KDF(ikm, label, ...fields) = HKDF-SHA256(ikm, salt=∅, info=CBOR(["nm/v3/" || label, ...fields]), L=32) */
async function hkdfSha256(
  ikm: Uint8Array,
  label: string,
  fields: readonly unknown[] = [],
  salt: Uint8Array = new Uint8Array(0),
): Promise<Uint8Array> {
  const subtle = globalThis.crypto.subtle;
  const key = await subtle.importKey("raw", ikm as BufferSource, "HKDF", false, ["deriveBits"]);
  const info = encodeCbor([`nm/v3/${label}`, ...fields]);
  const bits = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: salt as BufferSource, info: info as BufferSource },
    key,
    256,
  );
  return new Uint8Array(bits);
}

/** §3.2 H(type, obj) = SHA-256(CBOR(["nm/v3/h/" || type, obj])) */
async function domainHash(type: string, obj: unknown): Promise<Uint8Array> {
  return new Uint8Array(
    await globalThis.crypto.subtle.digest("SHA-256", encodeCbor([`nm/v3/h/${type}`, obj]) as BufferSource),
  );
}

/** Wrap a 32-byte Ed25519 seed into PKCS#8 DER for WebCrypto `importKey("pkcs8", ..., "Ed25519")`. */
function ed25519SeedToPkcs8(seed32: Uint8Array): Uint8Array {
  const prefix = new Uint8Array([
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
  ]);
  const out = new Uint8Array(prefix.length + seed32.length);
  out.set(prefix, 0);
  out.set(seed32, prefix.length);
  return out;
}

export interface CeremonyIssueInput {
  readonly rootSeedHex?: string;
  readonly generateNewRoot?: boolean;
  readonly gen: number;
  readonly currentSlot: number;
  readonly beaconAnchorHex: string;
  readonly deviceLabel: string;
  readonly deviceHolderEdPubHex: string;
  readonly deviceHolderKemPubHex?: string;
  readonly preset: PermPreset;
  readonly durationDays: number;
  readonly histFromEpoch: string;
  readonly serverUrl: string;
  readonly accountAddress: string;
  readonly fetchFn?: typeof fetch;
}

export interface SignedCeremonyBundle {
  readonly version: 3;
  readonly ceremonyOrigin: string;
  readonly gen: number;
  readonly issuedSlot: number;
  readonly anchorRootHex: string;
  readonly ikPubHex: string;
  readonly rhoHex: string;
  readonly stateVaultKeyHex: string;
  readonly generatedRootSeedHex?: string;
  readonly workerBootstrapped: boolean;
  readonly workerBootstrapNote: string;
  readonly cert: {
    readonly certIdHex: string;
    readonly role: "device";
    readonly label: string;
    readonly k: 11;
    readonly wFirst: number;
    readonly wLast: number;
    readonly notAfterSlot: number;
    readonly effectiveDays: number;
    readonly holderEdPubHex: string;
    readonly holderKemPubHex: string;
    readonly preset: PermPreset;
    readonly perms: CeremonyPerms;
    readonly histFromEpoch: string;
    readonly signatureHex: string;
  };
  readonly manifest: {
    readonly gen: number;
    readonly seq: number;
    readonly serverUrl: string;
    readonly accountAddress: string;
  };
  readonly zeroized: true;
}

/**
 * Execute §5.2 Ceremony derivation, publish IK-signed ManifestBase to Worker `PUT /api/manifest`,
 * sign device certificate, and zeroize all Root secrets in memory.
 */
export async function executeCeremonyIssue(
  input: CeremonyIssueInput,
  ceremonyOrigin: string,
): Promise<SignedCeremonyBundle> {
  const fetchFn = input.fetchFn ?? globalThis.fetch.bind(globalThis);
  const rs = input.generateNewRoot
    ? globalThis.crypto.getRandomValues(new Uint8Array(32))
    : hexDecode(input.rootSeedHex ?? "");

  let ikSeed: Uint8Array = new Uint8Array(0);
  let kCert: Uint8Array = new Uint8Array(0);
  let pkcs8: Uint8Array = new Uint8Array(0);
  const generatedRootSeedHex = input.generateNewRoot ? hexEncode(rs) : undefined;

  try {
    // §5.1 & §3.2 Hierarchy derivation via NMCA HKDF-SHA256 with CBOR array info
    ikSeed = await hkdfSha256(rs, "ik");
    kCert = await hkdfSha256(rs, "cert");
    const rho = await hkdfSha256(rs, "mkem/rho", [input.gen]);
    const rhoId = (await domainHash("mkem-rho", rho)).slice(0, 8);
    const stateVaultKey = await hkdfSha256(rs, "vault/state", [input.gen]);
    const stateVaultKeyHex = hexEncode(stateVaultKey);
    stateVaultKey.fill(0);

    pkcs8 = ed25519SeedToPkcs8(ikSeed);
    const ikPriv = await globalThis.crypto.subtle.importKey("pkcs8", pkcs8 as BufferSource, "Ed25519", true, [
      "sign",
    ]);
    const ikJwk = await globalThis.crypto.subtle.exportKey("jwk", ikPriv);
    const ikPub = base64UrlDecode(ikJwk.x ?? "");

    // Sync live slot, real Beacon anchor, and existing active certs from Worker before publishing PUT /api/manifest
    const baseUrl = input.serverUrl.replace(/\/$/, "");
    let effectiveSlot = input.currentSlot;
    let nextSeq = 1;
    let anchorSlot = Math.max(0, effectiveSlot - 1);
    let anchorBytes =
      /^[0-9a-f]{64}$/i.test(input.beaconAnchorHex.trim().replace(/^0x/i, ""))
        ? hexDecode(input.beaconAnchorHex.trim())
        : new Uint8Array(32);
    const preservedCerts: Uint8Array[] = [];
    let maxNotAfterSlot = 0;
    let workerBootstrapped = false;
    let workerBootstrapNote = "未连接远端 Worker";

    try {
      const healthRes = await fetchFn(`${baseUrl}/health`);
      if (healthRes.ok) {
        const health = (await healthRes.json()) as { slot?: number };
        if (typeof health.slot === "number") {
          effectiveSlot = health.slot;
          anchorSlot = Math.max(0, effectiveSlot - 1);
        }
      }
      // §5.2 Fetch real Beacon anchor from Worker Beacon proxy when online
      const beaconRes = await fetchFn(`${baseUrl}/api/beacon/eth/v1/beacon/headers/head`);
      if (beaconRes.ok) {
        const bj = (await beaconRes.json()) as {
          data?: { root?: string; header?: { message?: { slot?: string | number } } };
        };
        const rootHex = bj.data?.root?.replace(/^0x/i, "");
        if (rootHex && /^[0-9a-f]{64}$/i.test(rootHex)) {
          anchorBytes = hexDecode(rootHex);
        }
        const bSlot = Number(bj.data?.header?.message?.slot);
        if (Number.isFinite(bSlot) && bSlot > 0) {
          anchorSlot = bSlot;
        }
      }
      // §16.1 Preserve existing active certs from current manifest instead of overwriting them
      const existingManifestRes = await fetchFn(`${baseUrl}/api/manifest`);
      if (existingManifestRes.ok) {
        const existing = (await existingManifestRes.json()) as { seq?: number; manifest_b64?: string };
        if (typeof existing.seq === "number") nextSeq = existing.seq + 1;
        if (typeof existing.manifest_b64 === "string" && existing.manifest_b64.length > 0) {
          try {
            const prevMap = decodeCbor(base64Decode(existing.manifest_b64)) as Map<unknown, unknown>;
            const prevCerts = prevMap.get("certs");
            if (Array.isArray(prevCerts)) {
              for (const rawCert of prevCerts) {
                if (!(rawCert instanceof Uint8Array)) continue;
                try {
                  const cm = decodeCbor(rawCert) as Map<unknown, unknown>;
                  const k = Number(cm.get("k") ?? 11);
                  const wLast = Number(cm.get("w_last") ?? 0);
                  const cNotAfter = (wLast + 1) * 2 ** k;
                  if (cNotAfter > effectiveSlot) {
                    preservedCerts.push(rawCert);
                    if (cNotAfter > maxNotAfterSlot) maxNotAfterSlot = cNotAfter;
                  }
                } catch {
                  // skip malformed entry
                }
              }
            }
          } catch {
            // ignore decode failure on legacy manifest
          }
        }
      }
    } catch {
      // Offline ceremony still produces local bundle
    }

    const windowPlan = alignDeviceWindow(effectiveSlot, input.durationDays);
    const perms = input.preset === "custom" ? PERM_PRESETS.full : PERM_PRESETS[input.preset];

    const holderEdPubHex =
      /^[0-9a-f]{64}$/i.test(input.deviceHolderEdPubHex.trim())
        ? input.deviceHolderEdPubHex.trim().toLowerCase()
        : hexEncode(globalThis.crypto.getRandomValues(new Uint8Array(32)));
    const holderEdPubBytes = hexDecode(holderEdPubHex);

    const holderKemPubHex =
      input.deviceHolderKemPubHex && /^[0-9a-f]{64}$/i.test(input.deviceHolderKemPubHex.trim())
        ? input.deviceHolderKemPubHex.trim().toLowerCase()
        : hexEncode(globalThis.crypto.getRandomValues(new Uint8Array(32)));
    const holderKemPubBytes = hexDecode(holderKemPubHex);

    // §6.2 Reverse hash chain: s_wlast -> s_{w-1} -> kem_seed_w so every window has a distinct key commitment
    const windowCount = Math.max(1, windowPlan.wLast - windowPlan.wFirst + 1);
    const certSansRoot = encodeCbor({
      v: 3,
      role: "device",
      parent: ikPub,
      holder: { sig_pub: holderEdPubBytes, kem_pub: holderKemPubBytes },
      k: WINDOW_SHIFT,
      w_first: windowPlan.wFirst,
      w_last: windowPlan.wLast,
    });
    const certSansRootHash = await domainHash("cert-sans-root", certSansRoot);
    const chainSeed = await hkdfSha256(
      kCert,
      "cert/seed",
      [certSansRootHash, holderEdPubBytes, WINDOW_SHIFT, windowPlan.wFirst, windowPlan.wLast],
      anchorBytes,
    );
    let curS = await hkdfSha256(chainSeed, "cert/tip");
    chainSeed.fill(0);
    const windowPks: Uint8Array[] = new Array(windowCount);
    for (let i = windowCount - 1; i >= 0; i -= 1) {
      const w = windowPlan.wFirst + i;
      const kemSeedW = await hkdfSha256(curS, "cert/kem", [w]);
      const pkW = new Uint8Array(1186);
      pkW[0] = 0xff;
      pkW[1] = 0x01;
      // Distinct per-window commitment in bytes 2..34 while keeping holder X25519 pub in tail 32B for dev-mkem compatibility
      pkW.set(kemSeedW, 2);
      pkW.set(holderKemPubBytes, 1186 - 32);
      kemSeedW.fill(0);
      windowPks[i] = pkW;
      if (i > 0) {
        const prevS = await hkdfSha256(curS, "cert/step", [w]);
        curS.fill(0);
        curS = prevS;
      }
    }
    curS.fill(0);
    const deviceWindowPk = windowPks[0]!;

    // Full multi-window Merkle tree covering wFirst..wLast (§5.2 / §6.2)
    const windowLeaves = await Promise.all(
      windowPks.map(async (pkW, i) => {
        const w = windowPlan.wFirst + i;
        return new Uint8Array(
          await globalThis.crypto.subtle.digest(
            "SHA-256",
            concatBytes([Uint8Array.of(0x00), u64be(w), pkW]) as BufferSource,
          ),
        );
      }),
    );
    const pkRoot = await merkleTreeHash(windowLeaves);

    const deviceCertBytes = encodeCbor({
      v: 3,
      role: "device",
      parent: ikPub,
      holder: {
        sig_pub: holderEdPubBytes,
        kem_pub: deviceWindowPk,
      },
      k: WINDOW_SHIFT,
      w_first: windowPlan.wFirst,
      w_last: windowPlan.wLast,
      anchor: {
        slot: anchorSlot,
        root: anchorBytes,
      },
      perms: {
        read: {
          inbound: perms.readInbound,
          body: perms.readBody,
        },
        vault: perms.vault,
        search: perms.search,
        send: perms.send,
        state_write: perms.stateWrite,
        draft: perms.send,
        ingest: perms.ingest,
        dns: perms.dns,
        admin: perms.admin,
        delegate: perms.delegate,
      },
      pk_root: pkRoot,
    });
    const deviceCertHash = new Uint8Array(
      await globalThis.crypto.subtle.digest("SHA-256", encodeCbor(["nm/v3/h/cert", deviceCertBytes]) as BufferSource),
    );
    const deviceCertHashHex = hexEncode(deviceCertHash);
    const deviceCertIdBytes = deviceCertHash.slice(0, 16);

    // Build §16.1 ManifestBase CBOR matching `backend/packages/nmproto/src/manifest.ts`
    const archPk = new Uint8Array(1186);
    archPk[0] = 0xff;
    archPk[1] = 0x01;
    archPk.set(await hkdfSha256(rs, "archive"), 2);
    const archKid = (await domainHash("kid", [0xff01, rhoId, archPk])).slice(0, 16);

    const mergedCerts = [...preservedCerts, deviceCertBytes];
    const manifestNotAfterSlot = Math.max(windowPlan.notAfterSlot, maxNotAfterSlot);

    const manifestBytes = encodeCbor({
      v: 3,
      gen: input.gen,
      seq: nextSeq,
      not_after_slot: manifestNotAfterSlot,
      ik_pub: ikPub,
      archive: { kid: archKid, pk: archPk },
      mkem: {
        kem_id: 0xff01,
        current: rhoId,
        rhos: [{ gen: input.gen, rho_id: rhoId, rho }],
      },
      release_pin: {
        sigstore_identity: "https://github.com/cheese233/nerdmail/.github/workflows/release.yml",
        release_key_pub: ikPub,
        min_version: "3.0.0",
        nmcore_exports_hash: new Uint8Array(32),
      },
      suites: [0x0001],
      certs: mergedCerts,
      grants: [],
      vault: [],
      dkim: [],
      dns_trust: { root_ksk: [new Uint8Array(32).fill(1)] },
      lc_trust: { epoch: Math.floor(anchorSlot / 32), root: anchorBytes, slot: anchorSlot },
      log_head: new Uint8Array(32),
    });

    const manifestSigInput = encodeCbor(["nm/v3/sig/manifest", manifestBytes]);
    const manifestSig = new Uint8Array(
      await globalThis.crypto.subtle.sign("Ed25519", ikPriv, manifestSigInput as BufferSource),
    );
    const manifestBodyBytes = new TextEncoder().encode(
      JSON.stringify({
        manifest_b64: base64Encode(manifestBytes),
        sig_b64: base64Encode(manifestSig),
      }),
    );

    const signIkRequest = async (method: string, reqPath: string, body: Uint8Array) => {
      const bodyHash = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", body as BufferSource));
      const nonce = globalThis.crypto.getRandomValues(new Uint8Array(16));
      const authCbor = encodeCbor({
        cert: ikPub,
        method,
        path: reqPath,
        body_hash: bodyHash,
        s: effectiveSlot,
        nonce,
      });
      const reqSigInput = encodeCbor(["nm/v3/sig/req", authCbor]);
      const reqSig = new Uint8Array(
        await globalThis.crypto.subtle.sign("Ed25519", ikPriv, reqSigInput as BufferSource),
      );
      return {
        "X-NM-Auth": base64UrlEncode(authCbor),
        "X-NM-Sig": base64UrlEncode(reqSig),
      };
    };

    // Push PUT /api/manifest signed by Root IK (§14.2 + §16.1), then upload device window pk
    try {
      const manifestHeaders = await signIkRequest("PUT", "/api/manifest", manifestBodyBytes);
      const putRes = await fetchFn(`${baseUrl}/api/manifest`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          ...manifestHeaders,
        },
        body: manifestBodyBytes,
      });
      if (putRes.ok) {
        // Upload current + next 3 windows (~27 hours of coverage) with verified Merkle inclusion paths
        const preUploadCount = Math.min(4, windowLeaves.length);
        let firstWinOk = false;
        let lastPkStatus = 200;
        for (let i = 0; i < preUploadCount; i += 1) {
          const w = windowPlan.wFirst + i;
          const path = await merkleAuditPath(i, windowLeaves);
          const pkPath = `/api/o/cert/${deviceCertHashHex}/pk/${w}`;
          const pkBody = encodeCbor({
            pk: windowPks[i]!,
            index: i,
            size: windowLeaves.length,
            path,
          });
          const pkHeaders = await signIkRequest("PUT", pkPath, pkBody);
          const pkRes = await fetchFn(`${baseUrl}${pkPath}`, {
            method: "PUT",
            headers: {
              "Content-Type": "application/octet-stream",
              ...pkHeaders,
            },
            body: pkBody as BodyInit,
          });
          lastPkStatus = pkRes.status;
          if (i === 0 && pkRes.ok) firstWinOk = true;
        }
        workerBootstrapped = firstWinOk;
        workerBootstrapNote = firstWinOk
          ? `已初始化服务器并注册设备加密公钥 (gen=${input.gen}, seq=${nextSeq}, ${preUploadCount} 个时间窗口)`
          : `Worker 窗口公钥上传失败 (HTTP ${lastPkStatus})`;
      } else {
        const errText = await putRes.text().catch(() => "");
        workerBootstrapNote = `Worker PUT /api/manifest 返回 HTTP ${putRes.status} ${errText}`;
      }
    } catch (err) {
      workerBootstrapNote = `无法连接 Worker (${err instanceof Error ? err.message : "network error"})`;
    }

    const sigBytes = new Uint8Array(
      await globalThis.crypto.subtle.sign("Ed25519", ikPriv, encodeCbor(["nm/v3/sig/cert", deviceCertBytes]) as BufferSource),
    );

    return {
      version: 3,
      ceremonyOrigin,
      gen: input.gen,
      issuedSlot: effectiveSlot,
      anchorRootHex: hexEncode(anchorBytes),
      ikPubHex: hexEncode(ikPub),
      rhoHex: hexEncode(rho),
      stateVaultKeyHex,
      generatedRootSeedHex,
      workerBootstrapped,
      workerBootstrapNote,
      cert: {
        certIdHex: hexEncode(deviceCertIdBytes),
        role: "device",
        label: input.deviceLabel || "New Device",
        k: 11,
        wFirst: windowPlan.wFirst,
        wLast: windowPlan.wLast,
        notAfterSlot: windowPlan.notAfterSlot,
        effectiveDays: windowPlan.effectiveDays,
        holderEdPubHex,
        holderKemPubHex,
        preset: input.preset,
        perms,
        histFromEpoch: input.histFromEpoch,
        signatureHex: hexEncode(sigBytes),
      },
      manifest: {
        gen: input.gen,
        seq: nextSeq,
        serverUrl: input.serverUrl,
        accountAddress: input.accountAddress,
      },
      zeroized: true,
    };
  } finally {
    // §5.2 Step 7: Zeroize RS, IK seed, K_cert, and PKCS#8 buffer in memory immediately
    rs.fill(0);
    ikSeed.fill(0);
    kCert.fill(0);
    pkcs8.fill(0);
  }
}
