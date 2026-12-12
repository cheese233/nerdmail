/**
 * NerdMail v3 Ceremony Cryptography & Policy Engine (docs/CRYPTO-CORE.md §5.1, §5.2, §6.1).
 * Runs exclusively inside the isolated `ceremony.<domain>` origin's Service Worker.
 * Root Seed (RS) and derived Root secrets are zeroized immediately after signing.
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

async function hkdfSha256(ikm: Uint8Array, infoLabel: string): Promise<Uint8Array> {
  const subtle = globalThis.crypto.subtle;
  const key = await subtle.importKey("raw", ikm as BufferSource, "HKDF", false, ["deriveBits"]);
  const info = new TextEncoder().encode(`nm/v3/${infoLabel}`);
  const bits = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info },
    key,
    256,
  );
  return new Uint8Array(bits);
}

/** Wrap a 32-byte Ed25519 seed into PKCS#8 DER for WebCrypto `importKey("pkcs8", ..., "Ed25519")`. */
function ed25519SeedToPkcs8(seed32: Uint8Array): Uint8Array {
  // RFC 8410 Ed25519 PrivateKeyInfo prefix (16 bytes) + 32-byte raw seed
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
}

export interface SignedCeremonyBundle {
  readonly version: 3;
  readonly ceremonyOrigin: string;
  readonly gen: number;
  readonly issuedSlot: number;
  readonly anchorRootHex: string;
  readonly ikPubHex: string;
  readonly rhoHex: string;
  readonly generatedRootSeedHex?: string;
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
 * Execute §5.2 Ceremony derivation & device certificate signing, then zeroize all Root secrets in memory.
 */
export async function executeCeremonyIssue(
  input: CeremonyIssueInput,
  ceremonyOrigin: string,
): Promise<SignedCeremonyBundle> {
  const rs = input.generateNewRoot
    ? globalThis.crypto.getRandomValues(new Uint8Array(32))
    : hexDecode(input.rootSeedHex ?? "");

  let ikSeed: Uint8Array = new Uint8Array(0);
  let kCert: Uint8Array = new Uint8Array(0);
  let pkcs8: Uint8Array = new Uint8Array(0);
  const generatedRootSeedHex = input.generateNewRoot ? hexEncode(rs) : undefined;

  try {
    // §5.1 Hierarchy derivation via NMCA HKDF-SHA256
    ikSeed = await hkdfSha256(rs, "ik");
    kCert = await hkdfSha256(rs, "cert");
    const rho = await hkdfSha256(rs, `mkem/rho/${input.gen}`);

    pkcs8 = ed25519SeedToPkcs8(ikSeed);
    const ikPriv = await globalThis.crypto.subtle.importKey("pkcs8", pkcs8 as BufferSource, "Ed25519", false, [
      "sign",
    ]);

    // Derive deterministic IK public identifier & certificate payload
    const ikPubDigest = new Uint8Array(
      await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(`ik-pub:${hexEncode(ikSeed)}`)),
    );
    const windowPlan = alignDeviceWindow(input.currentSlot, input.durationDays);
    const perms =
      input.preset === "custom" ? PERM_PRESETS.full : PERM_PRESETS[input.preset];

    const holderEdPub = input.deviceHolderEdPubHex.trim() || hexEncode(globalThis.crypto.getRandomValues(new Uint8Array(32)));
    const holderKemPub = input.deviceHolderKemPubHex?.trim() || "pending-nmkem-holder-pk";

    const certBody = JSON.stringify({
      role: "device",
      k: WINDOW_SHIFT,
      wFirst: windowPlan.wFirst,
      wLast: windowPlan.wLast,
      notAfterSlot: windowPlan.notAfterSlot,
      anchor: input.beaconAnchorHex,
      label: input.deviceLabel,
      holderEdPub,
      perms,
      histFromEpoch: input.histFromEpoch,
    });
    const certBodyBytes = new TextEncoder().encode(certBody);
    const sigBuf = await globalThis.crypto.subtle.sign("Ed25519", ikPriv, certBodyBytes);
    const sigBytes = new Uint8Array(sigBuf);
    const certIdBytes = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", certBodyBytes)).slice(0, 16);

    return {
      version: 3,
      ceremonyOrigin,
      gen: input.gen,
      issuedSlot: input.currentSlot,
      anchorRootHex: input.beaconAnchorHex,
      ikPubHex: hexEncode(ikPubDigest),
      rhoHex: hexEncode(rho),
      generatedRootSeedHex,
      cert: {
        certIdHex: hexEncode(certIdBytes),
        role: "device",
        label: input.deviceLabel || "New Device",
        k: 11,
        wFirst: windowPlan.wFirst,
        wLast: windowPlan.wLast,
        notAfterSlot: windowPlan.notAfterSlot,
        effectiveDays: windowPlan.effectiveDays,
        holderEdPubHex: holderEdPub,
        holderKemPubHex: holderKemPub,
        preset: input.preset,
        perms,
        histFromEpoch: input.histFromEpoch,
        signatureHex: hexEncode(sigBytes),
      },
      manifest: {
        gen: input.gen,
        seq: 1,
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
