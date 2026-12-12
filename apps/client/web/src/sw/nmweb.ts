import { createMimeMessage } from "mimetext/browser";
import PostalMime from "postal-mime";

/**
 * Service-Worker-safe HTML sanitizer (no DOMParser dependency).
 * Strips dangerous elements, event handlers, htmx attributes, and javascript: URIs.
 */
export function sanitizeEmailHtml(rawHtml: string): string {
  return rawHtml
    .replace(/<(script|style|iframe|object|embed|form|meta|link|base)[^>]*>[\s\S]*?<\/\1>/gi, "")
    .replace(/<(script|style|iframe|object|embed|form|meta|link|base)[^>]*\/?>/gi, "")
    .replace(/\son[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, "")
    .replace(/\s(?:data-)?hx-[a-z0-9:_-]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, "")
    .replace(/\s(href|src)\s*=\s*(?:"\s*javascript:[^"]*"|'\s*javascript:[^']*')/gi, ' $1="#"');
}

export async function parseRawMime(raw: Uint8Array): Promise<{
  subject: string;
  fromName: string;
  fromAddress: string;
  to: string[];
  cc: string[];
  textPlain: string;
  htmlSafe: string;
  attachments: Array<{ filename: string; contentType: string; sizeBytes: number }>;
}> {
  const parser = new PostalMime();
  const parsed = await parser.parse(raw);
  const from = parsed.from;
  return {
    subject: parsed.subject ?? "(无主题)",
    fromName: from?.name || from?.address || "Unknown",
    fromAddress: from?.address || "unknown@nerdmail.local",
    to: (parsed.to ?? []).map((a) => a.address).filter((x): x is string => Boolean(x)),
    cc: (parsed.cc ?? []).map((a) => a.address).filter((x): x is string => Boolean(x)),
    textPlain: parsed.text ?? "",
    htmlSafe: parsed.html ? sanitizeEmailHtml(parsed.html) : "",
    attachments: (parsed.attachments ?? []).map((a) => ({
      filename: a.filename ?? "attachment.bin",
      contentType: a.mimeType ?? "application/octet-stream",
      sizeBytes: typeof a.content === "string" ? a.content.length : a.content.byteLength,
    })),
  };
}

export function buildOutboundMime(params: {
  fromName: string;
  fromAddress: string;
  to: string[];
  cc?: string[];
  subject: string;
  body: string;
}): string {
  const msg = createMimeMessage();
  msg.setSender({ name: params.fromName, addr: params.fromAddress });
  for (const addr of params.to) {
    msg.setRecipient(addr);
  }
  for (const addr of params.cc ?? []) {
    msg.setCc(addr);
  }
  msg.setSubject(params.subject);
  msg.addMessage({ contentType: "text/plain", data: params.body });
  return msg.asRaw();
}

export function hexEncode(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function hexDecode(hex: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/i, "");
  if (clean.length % 2 !== 0 || !/^[0-9a-f]*$/i.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function base64UrlEncode(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function cborHead(major: number, len: number): Uint8Array {
  const m = major << 5;
  if (len < 24) return Uint8Array.of(m | len);
  if (len < 0x100) return Uint8Array.of(m | 24, len);
  if (len < 0x10000) return Uint8Array.of(m | 25, (len >>> 8) & 0xff, len & 0xff);
  if (len < 0x100000000) {
    return Uint8Array.of(m | 26, (len >>> 24) & 0xff, (len >>> 16) & 0xff, (len >>> 8) & 0xff, len & 0xff);
  }
  const big = BigInt(len);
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

export function encodeCborValue(val: unknown): Uint8Array {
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
    return concatBytes([cborHead(4, val.length), ...val.map(encodeCborValue)]);
  }
  if (val instanceof Map) {
    const entries = Array.from(val.entries()).sort(([a], [b]) => {
      if (typeof a === "number" && typeof b === "number") return a - b;
      const sa = String(a);
      const sb = String(b);
      return sa.length !== sb.length ? sa.length - sb.length : sa < sb ? -1 : sa > sb ? 1 : 0;
    });
    const parts: Uint8Array[] = [cborHead(5, entries.length)];
    for (const [k, v] of entries) {
      parts.push(encodeCborValue(k), encodeCborValue(v));
    }
    return concatBytes(parts);
  }
  if (val && typeof val === "object") {
    // RFC 8949 §4.2 deterministic map key ordering (length-first, then bytewise)
    const entries = Object.entries(val as Record<string, unknown>).sort(([a], [b]) =>
      a.length !== b.length ? a.length - b.length : a < b ? -1 : a > b ? 1 : 0,
    );
    const parts: Uint8Array[] = [cborHead(5, entries.length)];
    for (const [k, v] of entries) {
      parts.push(encodeCborValue(k), encodeCborValue(v));
    }
    return concatBytes(parts);
  }
  throw new Error("Unsupported CBOR value");
}

/** Minimal deterministic CBOR decoder for NMC3 headers, mKEM headers, and mail/meta payloads. */
export function decodeCborValue(bytes: Uint8Array): unknown {
  let off = 0;
  const readUint = (ai: number): number => {
    if (ai < 24) return ai;
    if (ai === 24) return bytes[off++]!;
    if (ai === 25) {
      const v = (bytes[off]! << 8) | bytes[off + 1]!;
      off += 2;
      return v;
    }
    if (ai === 26) {
      const v =
        ((bytes[off]! << 24) | (bytes[off + 1]! << 16) | (bytes[off + 2]! << 8) | bytes[off + 3]!) >>> 0;
      off += 4;
      return v;
    }
    if (ai === 27) {
      let big = 0n;
      for (let i = 0; i < 8; i += 1) {
        big = (big << 8n) | BigInt(bytes[off + i]!);
      }
      off += 8;
      return Number(big);
    }
    throw new Error(`Unsupported CBOR additional info ${ai}`);
  };

  const readItem = (): unknown => {
    const b = bytes[off++]!;
    const major = b >>> 5;
    const ai = b & 0x1f;
    if (major === 0) return readUint(ai);
    if (major === 1) return -1 - readUint(ai);
    if (major === 2) {
      const len = readUint(ai);
      const slice = bytes.slice(off, off + len);
      off += len;
      return slice;
    }
    if (major === 3) {
      const len = readUint(ai);
      const str = new TextDecoder().decode(bytes.subarray(off, off + len));
      off += len;
      return str;
    }
    if (major === 4) {
      const len = readUint(ai);
      const arr: unknown[] = [];
      for (let i = 0; i < len; i += 1) arr.push(readItem());
      return arr;
    }
    if (major === 5) {
      const len = readUint(ai);
      const map = new Map<unknown, unknown>();
      for (let i = 0; i < len; i += 1) {
        const k = readItem();
        const v = readItem();
        map.set(k, v);
      }
      return map;
    }
    if (major === 7) {
      if (ai === 20) return false;
      if (ai === 21) return true;
      if (ai === 22) return null;
    }
    throw new Error(`Unsupported CBOR major=${major} ai=${ai}`);
  };

  return readItem();
}

export interface PersistedKeyStore {
  get(key: string): Promise<{ key: string; value: unknown } | undefined>;
  put(item: { key: string; value: unknown }): Promise<unknown>;
}

export interface Nmc3OpenOptions {
  readonly expectedCtx?: string;
  readonly expectedObjId?: Uint8Array;
  readonly allowedSuites?: readonly number[];
  readonly resolveSignerPub?: (origin: {
    kind: string;
    signer: Uint8Array;
  }) => Promise<{ pub: Uint8Array; role?: string } | null> | { pub: Uint8Array; role?: string } | null;
}

export interface WebCryptoCapabilities {
  readonly ed25519: boolean;
  readonly aesGcm: boolean;
  readonly chacha20Poly1305: boolean;
  readonly x25519: boolean;
  readonly supported: boolean;
}

/** §3.5 Browser capability gate using SubtleCrypto.supports where available. */
export function checkWebCryptoCapabilities(): WebCryptoCapabilities {
  const subtleCtor = (globalThis as unknown as {
    SubtleCrypto?: { supports?: (op: string, alg: unknown) => boolean };
  }).SubtleCrypto;
  if (typeof subtleCtor?.supports === "function") {
    const ed25519 = Boolean(subtleCtor.supports("sign", "Ed25519"));
    const aesGcm = Boolean(subtleCtor.supports("encrypt", { name: "AES-GCM", length: 256 }));
    const chacha20Poly1305 = Boolean(subtleCtor.supports("encrypt", "ChaCha20-Poly1305"));
    const x25519 = Boolean(subtleCtor.supports("deriveBits", "X25519"));
    return { ed25519, aesGcm, chacha20Poly1305, x25519, supported: ed25519 && aesGcm };
  }
  const hasSubtle = Boolean(globalThis.crypto?.subtle);
  return {
    ed25519: hasSubtle,
    aesGcm: hasSubtle,
    chacha20Poly1305: false,
    x25519: hasSubtle,
    supported: hasSubtle,
  };
}

export interface NmWebSigner {
  readonly crypto: {
    random(n: number): Promise<Uint8Array>;
    sha256(data: Uint8Array): Promise<Uint8Array>;
  };
  certId: Uint8Array;
  readonly pubHex: string;
  readonly kemPubHex: string;
  setCertIdHex(certIdHex: string): void;
  setStateVaultSecretHex(secretHex: string): Promise<void>;
  hasVaultKey(): boolean;
  signHeaders(method: string, path: string, bodyBytes: Uint8Array, slot: number): Promise<Record<string, string>>;
  signEd25519Raw(message: Uint8Array): Promise<Uint8Array>;
  sealNmc3WithVault(ctx: string, plaintext: Uint8Array, sCreated: number): Promise<Uint8Array>;
  openNmc3WithVault(wire: Uint8Array, opts?: Nmc3OpenOptions): Promise<Uint8Array>;
  openNmc3WithMkem(
    wire: Uint8Array,
    fetchMkemHeader: (grpHex: string) => Promise<Uint8Array | null>,
    opts?: Nmc3OpenOptions,
  ): Promise<Uint8Array>;
}

function padmeFrame(plaintext: Uint8Array): Uint8Array {
  const n = 4 + plaintext.length;
  let target = n;
  if (n > 1) {
    let e = 0;
    let p = 2;
    while (p <= n) {
      e += 1;
      p *= 2;
    }
    let s = 0;
    let pe = 2;
    while (pe <= e) {
      s += 1;
      pe *= 2;
    }
    s += 1;
    const size = 2 ** Math.max(0, e - s);
    const mask = size - 1;
    target = Math.floor((n + mask) / size) * size;
  }
  const out = new Uint8Array(target);
  const len = plaintext.length;
  out[0] = (len >>> 24) & 0xff;
  out[1] = (len >>> 16) & 0xff;
  out[2] = (len >>> 8) & 0xff;
  out[3] = len & 0xff;
  out.set(plaintext, 4);
  return out;
}

async function hmacSha256(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const subtle = globalThis.crypto.subtle;
  const ck = await subtle.importKey("raw", key as BufferSource, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await subtle.sign("HMAC", ck, data as BufferSource));
}

async function hkdfExtract(salt: Uint8Array, ikm: Uint8Array): Promise<Uint8Array> {
  const actualSalt = salt.length === 0 ? new Uint8Array(32) : salt;
  return hmacSha256(actualSalt, ikm);
}

async function hkdfExpand(prk: Uint8Array, info: Uint8Array, len: number): Promise<Uint8Array> {
  const blocks: Uint8Array[] = [];
  let prev: Uint8Array = new Uint8Array(0);
  let counter = 1;
  let total = 0;
  while (total < len) {
    const input = new Uint8Array(prev.length + info.length + 1);
    input.set(prev, 0);
    input.set(info, prev.length);
    input[prev.length + info.length] = counter++;
    prev = await hmacSha256(prk, input);
    blocks.push(prev);
    total += prev.length;
  }
  const out = new Uint8Array(len);
  let off = 0;
  for (const b of blocks) {
    const take = Math.min(b.length, len - off);
    out.set(b.subarray(0, take), off);
    off += take;
  }
  return out;
}

function ctEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

const DEFAULT_ALLOWED_SUITES = [0x0001, 0x0002] as const;

/**
 * Native WebCrypto (`crypto.subtle`) implementation of NMCA v3 request signing (§3.5, §14.2)
 * and NMC3 + X25519 dev-mKEM decryption, with non-extractable CryptoKey persistence (§3.5, §17).
 */
export async function createNmWebSigner(kv?: PersistedKeyStore): Promise<NmWebSigner> {
  const subtle = globalThis.crypto.subtle;

  // 1. Load or generate persistent NON-EXTRACTABLE Ed25519 signing keypair (§3.5, §17)
  let edPriv: CryptoKey;
  let pubRaw: Uint8Array;
  const savedEd = (await kv?.get("device_ed25519"))?.value as
    | { privKey?: CryptoKey; pubHex?: string }
    | undefined;
  if (savedEd?.privKey && savedEd?.pubHex) {
    edPriv = savedEd.privKey;
    pubRaw = hexDecode(savedEd.pubHex);
  } else {
    const kp = (await subtle.generateKey("Ed25519", false, ["sign", "verify"])) as CryptoKeyPair;
    pubRaw = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
    edPriv = kp.privateKey;
    await kv?.put({
      key: "device_ed25519",
      value: { privKey: edPriv, pubHex: hexEncode(pubRaw) },
    });
  }

  // 2. Load or generate persistent NON-EXTRACTABLE X25519 KEM keypair (§3.5, §17)
  let kemPriv: CryptoKey | null = null;
  let kemPubRaw: Uint8Array = new Uint8Array(32);
  try {
    const savedKem = (await kv?.get("device_x25519"))?.value as
      | { privKey?: CryptoKey; pubHex?: string }
      | undefined;
    if (savedKem?.privKey && savedKem?.pubHex) {
      kemPriv = savedKem.privKey;
      kemPubRaw = hexDecode(savedKem.pubHex);
    } else {
      const kp = (await subtle.generateKey("X25519", false, ["deriveBits"])) as CryptoKeyPair;
      kemPubRaw = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
      kemPriv = kp.privateKey;
      await kv?.put({
        key: "device_x25519",
        value: { privKey: kemPriv, pubHex: hexEncode(kemPubRaw) },
      });
    }
  } catch {
    kemPubRaw = globalThis.crypto.getRandomValues(new Uint8Array(32));
  }

  // 3. Load or generate non-extractable AES-256-GCM KEK for wrapping the state vault secret in IndexedDB (§14.3, §17)
  let stateKek: CryptoKey;
  const savedKek = (await kv?.get("state_vault_kek"))?.value as CryptoKey | undefined;
  if (savedKek) {
    stateKek = savedKek;
  } else {
    stateKek = (await subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
      "encrypt",
      "decrypt",
    ])) as CryptoKey;
    await kv?.put({ key: "state_vault_kek", value: stateKek });
  }

  const sha256 = async (data: Uint8Array): Promise<Uint8Array> =>
    new Uint8Array(await subtle.digest("SHA-256", data as BufferSource));
  const random = async (n: number): Promise<Uint8Array> => {
    const buf = new Uint8Array(n);
    globalThis.crypto.getRandomValues(buf);
    return buf;
  };

  const savedCertId = (await kv?.get("device_cert_id"))?.value;
  let activeCertId =
    typeof savedCertId === "string" && /^[0-9a-f]{32}$/i.test(savedCertId)
      ? hexDecode(savedCertId)
      : (await sha256(pubRaw)).slice(0, 16);

  // §14.3 State vault key: NEVER derived from public RHO; always from secret Ceremony vault key or device-local CSPRNG secret wrapped by non-extractable KEK.
  let vaultKey: Uint8Array | null = null;
  let vaultKid: Uint8Array | null = null;
  const setVaultKeyBytes = async (secret32: Uint8Array) => {
    const prk = await hkdfExtract(new Uint8Array(0), secret32);
    vaultKey = await hkdfExpand(prk, encodeCborValue(["nm/v3/state-vault"]), 32);
    prk.fill(0);
    vaultKid = (await sha256(encodeCborValue(["nm/v3/h/kid", ["state-vault", vaultKey]]))).slice(0, 16);
  };

  const savedWrappedVault = (await kv?.get("state_vault_wrapped"))?.value as
    | { ivHex?: string; ctHex?: string }
    | undefined;
  if (savedWrappedVault?.ivHex && savedWrappedVault?.ctHex) {
    try {
      const iv = hexDecode(savedWrappedVault.ivHex);
      const ct = hexDecode(savedWrappedVault.ctHex);
      const rawSecret = new Uint8Array(
        await subtle.decrypt({ name: "AES-GCM", iv: iv as BufferSource, tagLength: 128 }, stateKek, ct as BufferSource),
      );
      await setVaultKeyBytes(rawSecret);
      rawSecret.fill(0);
    } catch {
      // KEK mismatch or corrupted wrapped blob
    }
  }

  /** Shared §8.3 6-step NMC3 verification & chunk decryption. */
  const verifyAndOpenNmc3 = async (
    wire: Uint8Array,
    unwrapDek: (
      header: {
        suite: number;
        ctx: string;
        chunk: number;
        objId: Uint8Array;
        salt: Uint8Array;
        commit: Uint8Array;
        origin: { kind: string; signer: Uint8Array };
        sCreated: number;
      },
      aad: Uint8Array,
      recipients: Array<Map<unknown, unknown>>,
    ) => Promise<Uint8Array | null>,
    opts?: Nmc3OpenOptions,
  ): Promise<Uint8Array> => {
    if (wire.length < 115 || wire[0] !== 0x4e || wire[1] !== 0x4d || wire[2] !== 0x43 || wire[3] !== 0x33) {
      throw new Error("Invalid NMC3 envelope");
    }
    let off = 4;
    const hdrLen = (wire[off]! << 8) | wire[off + 1]!;
    off += 2;
    const headerBytes = wire.subarray(off, off + hdrLen);
    off += hdrLen;
    const rcpLen =
      ((wire[off]! << 24) | (wire[off + 1]! << 16) | (wire[off + 2]! << 8) | wire[off + 3]!) >>> 0;
    off += 4;
    const recipientsBytes = wire.subarray(off, off + rcpLen);
    off += rcpLen;
    const trailerLenPos = wire.length - 103 - 2;
    if (trailerLenPos < off) throw new Error("Truncated NMC3 payload/trailer");
    const payloadBytes = wire.subarray(off, trailerLenPos);
    const trlLen = (wire[trailerLenPos]! << 8) | wire[trailerLenPos + 1]!;
    const trailerBytes = wire.subarray(trailerLenPos + 2, trailerLenPos + 2 + trlLen);

    const hMap = decodeCborValue(headerBytes) as Map<unknown, unknown>;
    const v = Number(hMap.get(1));
    if (v !== 3) throw new Error(`Unsupported NMC3 version: ${v}`);
    const suite = Number(hMap.get(2));
    const ctx = String(hMap.get(3));
    const chunk = Number(hMap.get(4));
    const objId = hMap.get(5) as Uint8Array;
    const salt = hMap.get(6) as Uint8Array;
    const headerCommit = hMap.get(7) as Uint8Array;
    const originMap = hMap.get(8) as Map<unknown, unknown>;
    const originKind = String(originMap?.get("kind") ?? "");
    const originSigner = originMap?.get("signer") as Uint8Array;
    const sCreated = Number(hMap.get(10));

    if (!(objId instanceof Uint8Array) || objId.length !== 16) throw new Error("Invalid NMC3 obj_id");
    if (!(salt instanceof Uint8Array) || salt.length !== 32) throw new Error("Invalid NMC3 salt");
    if (!(headerCommit instanceof Uint8Array) || headerCommit.length !== 32) {
      throw new Error("Invalid NMC3 commit");
    }
    if (!(originSigner instanceof Uint8Array) || originSigner.length !== 16) {
      throw new Error("Invalid NMC3 origin.signer");
    }

    // §8.3 Step 1: Verify ctx and obj_id match caller expectations
    if (opts?.expectedCtx !== undefined && ctx !== opts.expectedCtx) {
      throw new Error(`NMC3 ctx mismatch: expected ${opts.expectedCtx}, got ${ctx}`);
    }
    if (opts?.expectedObjId !== undefined && !ctEqualBytes(objId, opts.expectedObjId)) {
      throw new Error("NMC3 obj_id mismatch");
    }

    // §8.3 Step 2: Verify suite is in allowed whitelist
    const allowedSuites = opts?.allowedSuites ?? DEFAULT_ALLOWED_SUITES;
    if (!allowedSuites.includes(suite)) {
      throw new Error(`NMC3 suite 0x${suite.toString(16)} not in whitelist`);
    }

    const aad = await sha256(headerBytes);
    const recipients = decodeCborValue(recipientsBytes) as Array<Map<unknown, unknown>>;

    // §8.3 Step 3: Try all matching recipient entries to unwrap DEK
    const dek = await unwrapDek(
      {
        suite,
        ctx,
        chunk,
        objId,
        salt,
        commit: headerCommit,
        origin: { kind: originKind, signer: originSigner },
        sCreated,
      },
      aad,
      recipients,
    );
    if (!dek) {
      throw new Error("Unable to unwrap NMC3 DEK");
    }

    const prk = await hkdfExtract(salt, dek);
    const kEnc = await hkdfExpand(prk, encodeCborValue(["nm/v3/nmc/enc", suite, ctx, objId]), 32);
    const kCommit = await hkdfExpand(prk, encodeCborValue(["nm/v3/nmc/commit", suite, ctx, objId]), 32);
    const np = await hkdfExpand(prk, encodeCborValue(["nm/v3/nmc/nonce", suite, ctx, objId]), 7);
    try {
      // §8.3 Step 4: Constant-time commit check HMAC(k_commit, CBOR(header \ {7}))
      const headerNoCommitMap = new Map<unknown, unknown>();
      for (const [k, val] of hMap.entries()) {
        if (k !== 7) headerNoCommitMap.set(k, val);
      }
      const expectedCommit = await hmacSha256(kCommit, encodeCborValue(headerNoCommitMap));
      if (!ctEqualBytes(expectedCommit, headerCommit)) {
        throw new Error("NMC3 commit verification failed");
      }

      // §8.3 Step 5: Chunk decrypt + collect tags + Padmé unpad
      const algName = suite === 0x0002 ? "ChaCha20-Poly1305" : "AES-GCM";
      const encKey = await subtle.importKey("raw", kEnc as BufferSource, { name: algName }, false, ["decrypt"]);
      const encChunkStride = chunk + 16;
      const nchunks = Math.max(1, Math.ceil(payloadBytes.length / encChunkStride));
      const plainChunks: Uint8Array[] = [];
      const tags: Uint8Array[] = [];
      for (let i = 0; i < nchunks; i += 1) {
        const start = i * encChunkStride;
        const end = Math.min(payloadBytes.length, start + encChunkStride);
        const ctChunk = payloadBytes.subarray(start, end);
        if (ctChunk.length < 16) throw new Error("Truncated NMC3 chunk");
        const nonce = new Uint8Array(12);
        nonce.set(np, 0);
        nonce[7] = (i >>> 24) & 0xff;
        nonce[8] = (i >>> 16) & 0xff;
        nonce[9] = (i >>> 8) & 0xff;
        nonce[10] = i & 0xff;
        nonce[11] = i === nchunks - 1 ? 0x01 : 0x00;
        const decryptParams =
          suite === 0x0002
            ? { name: "ChaCha20-Poly1305", iv: nonce as BufferSource, additionalData: aad as BufferSource }
            : { name: "AES-GCM", iv: nonce as BufferSource, additionalData: aad as BufferSource, tagLength: 128 };
        const pt = await subtle.decrypt(decryptParams, encKey, ctChunk as BufferSource);
        plainChunks.push(new Uint8Array(pt));
        tags.push(ctChunk.subarray(ctChunk.length - 16));
      }

      // §8.3 Step 6: Recompute payload digest and verify trailer signature
      const trlMap = decodeCborValue(trailerBytes) as Map<unknown, unknown>;
      const trlDigest = trlMap.get(1) as Uint8Array;
      const trlSig = trlMap.get(2) as Uint8Array;
      if (!(trlDigest instanceof Uint8Array) || trlDigest.length !== 32) {
        throw new Error("Invalid NMC3 trailer digest");
      }
      if (!(trlSig instanceof Uint8Array) || trlSig.length !== 64) {
        throw new Error("Invalid NMC3 trailer signature");
      }
      const computedDigest = await sha256(encodeCborValue(["nm/v3/h/payload", [aad, ...tags]]));
      if (!ctEqualBytes(computedDigest, trlDigest)) {
        throw new Error("NMC3 payload digest mismatch");
      }

      let resolvedSigner: { pub: Uint8Array; role?: string } | null = null;
      if (opts?.resolveSignerPub) {
        resolvedSigner = await opts.resolveSignerPub({ kind: originKind, signer: originSigner });
      } else if (originKind === "cert" && ctEqualBytes(originSigner, activeCertId)) {
        resolvedSigner = { pub: pubRaw, role: "device" };
      }
      if (resolvedSigner) {
        if (
          resolvedSigner.role === "agent" &&
          ctx !== "draft" &&
          !ctx.startsWith("draft/") &&
          !ctx.startsWith("relay/")
        ) {
          throw new Error(`NMC3 agent signer forbidden for ctx=${ctx}`);
        }
        const sigKey = await subtle.importKey("raw", resolvedSigner.pub as BufferSource, "Ed25519", false, [
          "verify",
        ]);
        const sigValid = await subtle.verify(
          "Ed25519",
          sigKey,
          trlSig as BufferSource,
          encodeCborValue(["nm/v3/sig/nmc", computedDigest]) as BufferSource,
        );
        if (!sigValid) {
          throw new Error("NMC3 trailer signature verification failed");
        }
      }

      const framed = concatBytes(plainChunks);
      if (framed.length < 4) throw new Error("Truncated PADME frame");
      const plainLen = ((framed[0]! << 24) | (framed[1]! << 16) | (framed[2]! << 8) | framed[3]!) >>> 0;
      if (4 + plainLen > framed.length) throw new Error("Invalid PADME plaintext length");
      return framed.subarray(4, 4 + plainLen);
    } finally {
      dek.fill(0);
      prk.fill(0);
      kEnc.fill(0);
      kCommit.fill(0);
      np.fill(0);
    }
  };

  return {
    crypto: { random, sha256 },
    get certId() {
      return activeCertId;
    },
    set certId(val: Uint8Array) {
      activeCertId = val;
    },
    pubHex: hexEncode(pubRaw),
    kemPubHex: hexEncode(kemPubRaw),
    setCertIdHex(certIdHex: string) {
      if (/^[0-9a-f]{32}$/i.test(certIdHex)) {
        activeCertId = hexDecode(certIdHex);
      }
    },
    async setStateVaultSecretHex(secretHex: string) {
      if (!/^[0-9a-f]{64}$/i.test(secretHex.trim())) {
        throw new Error("State vault secret must be 32 bytes hex");
      }
      const secret = hexDecode(secretHex.trim());
      try {
        await setVaultKeyBytes(secret);
        const iv = await random(12);
        const ct = new Uint8Array(
          await subtle.encrypt({ name: "AES-GCM", iv: iv as BufferSource, tagLength: 128 }, stateKek, secret as BufferSource),
        );
        await kv?.put({
          key: "state_vault_wrapped",
          value: { ivHex: hexEncode(iv), ctHex: hexEncode(ct) },
        });
      } finally {
        secret.fill(0);
      }
    },
    hasVaultKey() {
      return vaultKey !== null && vaultKid !== null;
    },
    async signEd25519Raw(message: Uint8Array) {
      return new Uint8Array(await subtle.sign("Ed25519", edPriv, message as BufferSource));
    },
    async sealNmc3WithVault(ctx, plaintext, sCreated) {
      if (!vaultKey || !vaultKid) throw new Error("State vault key not initialized");
      const suite = 1;
      const chunk = 65536;
      const objId = await random(16);
      const dek = await random(32);
      const salt = await random(32);
      const prk = await hkdfExtract(salt, dek);
      const kEnc = await hkdfExpand(prk, encodeCborValue(["nm/v3/nmc/enc", suite, ctx, objId]), 32);
      const kCommit = await hkdfExpand(prk, encodeCborValue(["nm/v3/nmc/commit", suite, ctx, objId]), 32);
      const np = await hkdfExpand(prk, encodeCborValue(["nm/v3/nmc/nonce", suite, ctx, objId]), 7);

      try {
        const headerNoCommit = encodeCborValue(
          new Map<number, unknown>([
            [1, 3],
            [2, suite],
            [3, ctx],
            [4, chunk],
            [5, objId],
            [6, salt],
            [8, { kind: "cert", signer: activeCertId }],
            [9, "padme"],
            [10, sCreated],
          ]),
        );
        const commit = await hmacSha256(kCommit, headerNoCommit);
        const headerBytes = encodeCborValue(
          new Map<number, unknown>([
            [1, 3],
            [2, suite],
            [3, ctx],
            [4, chunk],
            [5, objId],
            [6, salt],
            [7, commit],
            [8, { kind: "cert", signer: activeCertId }],
            [9, "padme"],
            [10, sCreated],
          ]),
        );
        const aad = await sha256(headerBytes);

        const kvwPrk = await hkdfExtract(new Uint8Array(0), vaultKey);
        const kvw = await hkdfExpand(kvwPrk, encodeCborValue(["nm/v3/vault/wrap", objId]), 32);
        kvwPrk.fill(0);
        const wrapNonce = await random(12);
        const wrapAes = await subtle.importKey("raw", kvw as BufferSource, { name: "AES-GCM" }, false, ["encrypt"]);
        kvw.fill(0);
        const wrappedCt = new Uint8Array(
          await subtle.encrypt(
            { name: "AES-GCM", iv: wrapNonce as BufferSource, additionalData: aad as BufferSource, tagLength: 128 },
            wrapAes,
            dek as BufferSource,
          ),
        );
        const recipientsBytes = encodeCborValue([{ t: 1, kid: vaultKid, nonce: wrapNonce, ct: wrappedCt }]);

        const framed = padmeFrame(plaintext);
        const encAes = await subtle.importKey("raw", kEnc as BufferSource, { name: "AES-GCM" }, false, ["encrypt"]);
        const nchunks = Math.max(1, Math.ceil(framed.length / chunk));
        const encChunks: Uint8Array[] = [];
        const tags: Uint8Array[] = [];
        for (let i = 0; i < nchunks; i += 1) {
          const ptChunk = framed.subarray(i * chunk, Math.min(framed.length, (i + 1) * chunk));
          const nonce = new Uint8Array(12);
          nonce.set(np, 0);
          nonce[7] = (i >>> 24) & 0xff;
          nonce[8] = (i >>> 16) & 0xff;
          nonce[9] = (i >>> 8) & 0xff;
          nonce[10] = i & 0xff;
          nonce[11] = i === nchunks - 1 ? 0x01 : 0x00;
          const ctChunk = new Uint8Array(
            await subtle.encrypt(
              { name: "AES-GCM", iv: nonce as BufferSource, additionalData: aad as BufferSource, tagLength: 128 },
              encAes,
              ptChunk as BufferSource,
            ),
          );
          encChunks.push(ctChunk);
          tags.push(ctChunk.subarray(ctChunk.length - 16));
        }

        const digest = await sha256(encodeCborValue(["nm/v3/h/payload", [aad, ...tags]]));
        const sig = new Uint8Array(
          await subtle.sign("Ed25519", edPriv, encodeCborValue(["nm/v3/sig/nmc", digest]) as BufferSource),
        );
        const trailerBytes = encodeCborValue(
          new Map<number, unknown>([
            [1, digest],
            [2, sig],
          ]),
        );

        const u16be = (v: number) => Uint8Array.of((v >>> 8) & 0xff, v & 0xff);
        const u32be = (v: number) =>
          Uint8Array.of((v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff);
        return concatBytes([
          Uint8Array.of(0x4e, 0x4d, 0x43, 0x33),
          u16be(headerBytes.length),
          headerBytes,
          u32be(recipientsBytes.length),
          recipientsBytes,
          ...encChunks,
          u16be(trailerBytes.length),
          trailerBytes,
        ]);
      } finally {
        dek.fill(0);
        prk.fill(0);
        kEnc.fill(0);
        kCommit.fill(0);
        np.fill(0);
      }
    },
    async openNmc3WithVault(wire, opts) {
      if (!vaultKey) throw new Error("State vault key not initialized");
      const currentVaultKey = vaultKey;
      return verifyAndOpenNmc3(
        wire,
        async (header, aad, recipients) => {
          const kvwPrk = await hkdfExtract(new Uint8Array(0), currentVaultKey);
          const kvw = await hkdfExpand(kvwPrk, encodeCborValue(["nm/v3/vault/wrap", header.objId]), 32);
          kvwPrk.fill(0);
          const wrapAes = await subtle.importKey("raw", kvw as BufferSource, { name: "AES-GCM" }, false, ["decrypt"]);
          kvw.fill(0);
          for (const entry of recipients) {
            if (Number(entry.get("t")) !== 1) continue;
            const nonce = entry.get("nonce") as Uint8Array;
            const ct = entry.get("ct") as Uint8Array;
            try {
              return new Uint8Array(
                await subtle.decrypt(
                  { name: "AES-GCM", iv: nonce as BufferSource, additionalData: aad as BufferSource, tagLength: 128 },
                  wrapAes,
                  ct as BufferSource,
                ),
              );
            } catch {
              // §8.3 Step 3: continue trying all matching entries
            }
          }
          return null;
        },
        opts,
      );
    },
    async signHeaders(method, path, bodyBytes, slot) {
      const bodyHash = await sha256(bodyBytes);
      const nonce = await random(16);
      const authCbor = encodeCborValue({
        cert: activeCertId,
        method: method.toUpperCase(),
        path,
        body_hash: bodyHash,
        s: slot,
        nonce,
      });
      const sigInput = encodeCborValue(["nm/v3/sig/req", authCbor]);
      const sig = new Uint8Array(await subtle.sign("Ed25519", edPriv, sigInput as BufferSource));
      return {
        "X-NM-Auth": base64UrlEncode(authCbor),
        "X-NM-Sig": base64UrlEncode(sig),
      };
    },
    async openNmc3WithMkem(wire, fetchMkemHeader, opts) {
      if (!kemPriv) throw new Error("X25519 unavailable in this runtime");
      const activeKemPriv = kemPriv;
      return verifyAndOpenNmc3(
        wire,
        async (header, aad, recipients) => {
          for (const entry of recipients) {
            if (Number(entry.get("t")) !== 2) continue;
            const grp = entry.get("grp") as Uint8Array;
            const grpHex = hexEncode(grp);
            const mkemBytes = await fetchMkemHeader(grpHex);
            if (!mkemBytes) continue;
            const mkemMap = decodeCborValue(mkemBytes) as Map<unknown, unknown>;
            const rhoId = mkemMap.get("rho_id") as Uint8Array;
            const epk = mkemMap.get("epk") as Uint8Array;
            if (!(epk instanceof Uint8Array) || epk.length !== 32) continue;

            const ephPubKey = await subtle.importKey("raw", epk as BufferSource, "X25519", false, []);
            const ecdhBits = new Uint8Array(
              await subtle.deriveBits({ name: "X25519", public: ephPubKey }, activeKemPriv, 256),
            );
            try {
              const hkdfKey = await subtle.importKey("raw", ecdhBits as BufferSource, "HKDF", false, ["deriveBits"]);
              const wrappedList = entry.get("w") as Array<Map<unknown, unknown>>;
              for (const wItem of wrappedList) {
                const kid = wItem.get("kid") as Uint8Array;
                const ct = wItem.get("ct") as Uint8Array;
                let ss: Uint8Array | null = null;
                let wrapPrk: Uint8Array | null = null;
                let wrapKey: Uint8Array | null = null;
                try {
                  const devInfo = encodeCborValue(["nm/v3/dev-mkem", kid]);
                  ss = new Uint8Array(
                    await subtle.deriveBits(
                      { name: "HKDF", hash: "SHA-256", salt: rhoId as BufferSource, info: devInfo as BufferSource },
                      hkdfKey,
                      256,
                    ),
                  );
                  wrapPrk = await hkdfExtract(new Uint8Array(0), ss);
                  wrapKey = await hkdfExpand(
                    wrapPrk,
                    encodeCborValue(["nm/v3/mkem/wrap", grp, header.ctx, header.objId]),
                    32,
                  );
                  const wrapAes = await subtle.importKey("raw", wrapKey as BufferSource, { name: "AES-GCM" }, false, [
                    "decrypt",
                  ]);
                  const pt = await subtle.decrypt(
                    { name: "AES-GCM", iv: new Uint8Array(12), additionalData: aad as BufferSource, tagLength: 128 },
                    wrapAes,
                    ct as BufferSource,
                  );
                  return new Uint8Array(pt);
                } catch {
                  // §8.3 Step 3: try next kid in this group
                } finally {
                  ss?.fill(0);
                  wrapPrk?.fill(0);
                  wrapKey?.fill(0);
                }
              }
            } finally {
              ecdhBits.fill(0);
            }
          }
          return null;
        },
        opts,
      );
    },
  };
}
