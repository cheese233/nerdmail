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

export interface NmWebSigner {
  readonly crypto: {
    random(n: number): Promise<Uint8Array>;
    sha256(data: Uint8Array): Promise<Uint8Array>;
  };
  certId: Uint8Array;
  readonly pubHex: string;
  readonly kemPubHex: string;
  setCertIdHex(certIdHex: string): void;
  setVaultKeyFromRhoHex(rhoHex: string): Promise<void>;
  hasVaultKey(): boolean;
  signHeaders(method: string, path: string, bodyBytes: Uint8Array, slot: number): Promise<Record<string, string>>;
  sealNmc3WithVault(ctx: string, plaintext: Uint8Array, sCreated: number): Promise<Uint8Array>;
  openNmc3WithVault(wire: Uint8Array): Promise<Uint8Array>;
  openNmc3WithMkem(
    wire: Uint8Array,
    fetchMkemHeader: (grpHex: string) => Promise<Uint8Array | null>,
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

/**
 * Native WebCrypto (`crypto.subtle`) implementation of NMCA v3 request signing (§3.5, §14.2)
 * and NMC3 + X25519 dev-mKEM decryption, with persistent IndexedDB key storage.
 */
export async function createNmWebSigner(kv?: PersistedKeyStore): Promise<NmWebSigner> {
  const subtle = globalThis.crypto.subtle;

  // 1. Load or generate persistent Ed25519 signing keypair
  let edPriv: CryptoKey;
  let pubRaw: Uint8Array;
  const savedEd = (await kv?.get("device_ed25519"))?.value as { pkcs8Hex?: string; pubHex?: string } | undefined;
  if (savedEd?.pkcs8Hex && savedEd?.pubHex) {
    edPriv = await subtle.importKey("pkcs8", hexDecode(savedEd.pkcs8Hex) as BufferSource, "Ed25519", false, ["sign"]);
    pubRaw = hexDecode(savedEd.pubHex);
  } else {
    const kp = (await subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
    const pkcs8 = new Uint8Array(await subtle.exportKey("pkcs8", kp.privateKey));
    pubRaw = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
    edPriv = await subtle.importKey("pkcs8", pkcs8 as BufferSource, "Ed25519", false, ["sign"]);
    await kv?.put({
      key: "device_ed25519",
      value: { pkcs8Hex: hexEncode(pkcs8), pubHex: hexEncode(pubRaw) },
    });
  }

  // 2. Load or generate persistent X25519 KEM keypair for dev-mKEM decapsulation
  let kemPriv: CryptoKey | null = null;
  let kemPubRaw: Uint8Array = new Uint8Array(32);
  try {
    const savedKem = (await kv?.get("device_x25519"))?.value as { pkcs8Hex?: string; pubHex?: string } | undefined;
    if (savedKem?.pkcs8Hex && savedKem?.pubHex) {
      kemPriv = await subtle.importKey("pkcs8", hexDecode(savedKem.pkcs8Hex) as BufferSource, "X25519", false, [
        "deriveBits",
      ]);
      kemPubRaw = hexDecode(savedKem.pubHex);
    } else {
      const kp = (await subtle.generateKey("X25519", true, ["deriveBits"])) as CryptoKeyPair;
      const pkcs8 = new Uint8Array(await subtle.exportKey("pkcs8", kp.privateKey));
      kemPubRaw = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
      kemPriv = await subtle.importKey("pkcs8", pkcs8 as BufferSource, "X25519", false, ["deriveBits"]);
      await kv?.put({
        key: "device_x25519",
        value: { pkcs8Hex: hexEncode(pkcs8), pubHex: hexEncode(kemPubRaw) },
      });
    }
  } catch {
    kemPubRaw = globalThis.crypto.getRandomValues(new Uint8Array(32));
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

  let vaultKey: Uint8Array | null = null;
  let vaultKid: Uint8Array | null = null;
  const deriveVaultFromRho = async (rhoHex: string) => {
    if (!/^[0-9a-f]{64}$/i.test(rhoHex.trim())) return;
    const rho = hexDecode(rhoHex.trim());
    const prk = await hkdfExtract(new Uint8Array(0), rho);
    vaultKey = await hkdfExpand(prk, encodeCborValue(["nm/v3/state-vault"]), 32);
    vaultKid = (await sha256(encodeCborValue(["nm/v3/h/kid", ["state-vault", vaultKey]]))).slice(0, 16);
  };
  const savedRho = (await kv?.get("account_rho_hex"))?.value;
  if (typeof savedRho === "string") {
    await deriveVaultFromRho(savedRho);
  }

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
    async setVaultKeyFromRhoHex(rhoHex: string) {
      await deriveVaultFromRho(rhoHex);
      await kv?.put({ key: "account_rho_hex", value: rhoHex.trim().toLowerCase() });
    },
    hasVaultKey() {
      return vaultKey !== null && vaultKid !== null;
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
      const wrapNonce = await random(12);
      const wrapAes = await subtle.importKey("raw", kvw as BufferSource, { name: "AES-GCM" }, false, ["encrypt"]);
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
    },
    async openNmc3WithVault(wire) {
      if (!vaultKey) throw new Error("State vault key not initialized");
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
      const payloadBytes = wire.subarray(off, trailerLenPos);

      const hMap = decodeCborValue(headerBytes) as Map<unknown, unknown>;
      const suite = Number(hMap.get(2));
      const ctx = String(hMap.get(3));
      const chunk = Number(hMap.get(4));
      const objId = hMap.get(5) as Uint8Array;
      const salt = hMap.get(6) as Uint8Array;
      const aad = await sha256(headerBytes);

      const recipients = decodeCborValue(recipientsBytes) as Array<Map<unknown, unknown>>;
      const kvwPrk = await hkdfExtract(new Uint8Array(0), vaultKey);
      const kvw = await hkdfExpand(kvwPrk, encodeCborValue(["nm/v3/vault/wrap", objId]), 32);
      const wrapAes = await subtle.importKey("raw", kvw as BufferSource, { name: "AES-GCM" }, false, ["decrypt"]);
      let dek: Uint8Array | null = null;
      for (const entry of recipients) {
        if (Number(entry.get("t")) !== 1) continue;
        const nonce = entry.get("nonce") as Uint8Array;
        const ct = entry.get("ct") as Uint8Array;
        try {
          dek = new Uint8Array(
            await subtle.decrypt(
              { name: "AES-GCM", iv: nonce as BufferSource, additionalData: aad as BufferSource, tagLength: 128 },
              wrapAes,
              ct as BufferSource,
            ),
          );
          break;
        } catch {
          // try next sym entry
        }
      }
      if (!dek) throw new Error("Unable to unwrap vault NMC3 DEK");

      const prk = await hkdfExtract(salt, dek);
      const kEnc = await hkdfExpand(prk, encodeCborValue(["nm/v3/nmc/enc", suite, ctx, objId]), 32);
      const np = await hkdfExpand(prk, encodeCborValue(["nm/v3/nmc/nonce", suite, ctx, objId]), 7);
      const encAes = await subtle.importKey("raw", kEnc as BufferSource, { name: "AES-GCM" }, false, ["decrypt"]);

      const encChunkStride = chunk + 16;
      const nchunks = Math.max(1, Math.ceil(payloadBytes.length / encChunkStride));
      const plainChunks: Uint8Array[] = [];
      for (let i = 0; i < nchunks; i += 1) {
        const ctChunk = payloadBytes.subarray(i * encChunkStride, Math.min(payloadBytes.length, (i + 1) * encChunkStride));
        const nonce = new Uint8Array(12);
        nonce.set(np, 0);
        nonce[7] = (i >>> 24) & 0xff;
        nonce[8] = (i >>> 16) & 0xff;
        nonce[9] = (i >>> 8) & 0xff;
        nonce[10] = i & 0xff;
        nonce[11] = i === nchunks - 1 ? 0x01 : 0x00;
        const pt = await subtle.decrypt(
          { name: "AES-GCM", iv: nonce as BufferSource, additionalData: aad as BufferSource, tagLength: 128 },
          encAes,
          ctChunk as BufferSource,
        );
        plainChunks.push(new Uint8Array(pt));
      }
      const framed = concatBytes(plainChunks);
      if (framed.length < 4) throw new Error("Truncated PADME frame");
      const plainLen = ((framed[0]! << 24) | (framed[1]! << 16) | (framed[2]! << 8) | framed[3]!) >>> 0;
      return framed.subarray(4, 4 + plainLen);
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
    async openNmc3WithMkem(wire, fetchMkemHeader) {
      if (!kemPriv) throw new Error("X25519 unavailable in this runtime");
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
      const payloadBytes = wire.subarray(off, trailerLenPos);

      const hMap = decodeCborValue(headerBytes) as Map<unknown, unknown>;
      const suite = Number(hMap.get(2));
      const ctx = String(hMap.get(3));
      const chunk = Number(hMap.get(4));
      const objId = hMap.get(5) as Uint8Array;
      const salt = hMap.get(6) as Uint8Array;
      const aad = await sha256(headerBytes);

      const recipients = decodeCborValue(recipientsBytes) as Array<Map<unknown, unknown>>;
      let dek: Uint8Array | null = null;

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
        const ecdhBits = new Uint8Array(await subtle.deriveBits({ name: "X25519", public: ephPubKey }, kemPriv, 256));
        const hkdfKey = await subtle.importKey("raw", ecdhBits as BufferSource, "HKDF", false, ["deriveBits"]);

        const wrappedList = entry.get("w") as Array<Map<unknown, unknown>>;
        for (const wItem of wrappedList) {
          const kid = wItem.get("kid") as Uint8Array;
          const ct = wItem.get("ct") as Uint8Array;
          try {
            const devInfo = encodeCborValue(["nm/v3/dev-mkem", kid]);
            const ss = new Uint8Array(
              await subtle.deriveBits(
                { name: "HKDF", hash: "SHA-256", salt: rhoId as BufferSource, info: devInfo as BufferSource },
                hkdfKey,
                256,
              ),
            );
            const wrapPrk = await hkdfExtract(new Uint8Array(0), ss);
            const wrapKey = await hkdfExpand(
              wrapPrk,
              encodeCborValue(["nm/v3/mkem/wrap", grp, ctx, objId]),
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
            dek = new Uint8Array(pt);
            break;
          } catch {
            // Try next kid in this group (e.g. ARCH entry won't match device X25519 key)
          }
        }
        if (dek) break;
      }

      if (!dek) {
        throw new Error("Unable to unwrap NMC3 DEK with current device key");
      }

      const prk = await hkdfExtract(salt, dek);
      const kEnc = await hkdfExpand(prk, encodeCborValue(["nm/v3/nmc/enc", suite, ctx, objId]), 32);
      const np = await hkdfExpand(prk, encodeCborValue(["nm/v3/nmc/nonce", suite, ctx, objId]), 7);
      const encAes = await subtle.importKey("raw", kEnc as BufferSource, { name: "AES-GCM" }, false, ["decrypt"]);

      const encChunkStride = chunk + 16;
      const nchunks = Math.max(1, Math.ceil(payloadBytes.length / encChunkStride));
      const plainChunks: Uint8Array[] = [];
      for (let i = 0; i < nchunks; i += 1) {
        const start = i * encChunkStride;
        const end = Math.min(payloadBytes.length, start + encChunkStride);
        const ctChunk = payloadBytes.subarray(start, end);
        const nonce = new Uint8Array(12);
        nonce.set(np, 0);
        nonce[7] = (i >>> 24) & 0xff;
        nonce[8] = (i >>> 16) & 0xff;
        nonce[9] = (i >>> 8) & 0xff;
        nonce[10] = i & 0xff;
        nonce[11] = i === nchunks - 1 ? 0x01 : 0x00;
        const pt = await subtle.decrypt(
          { name: "AES-GCM", iv: nonce as BufferSource, additionalData: aad as BufferSource, tagLength: 128 },
          encAes,
          ctChunk as BufferSource,
        );
        plainChunks.push(new Uint8Array(pt));
      }

      const framed = concatBytes(plainChunks);
      if (framed.length < 4) throw new Error("Truncated PADME frame");
      const plainLen =
        ((framed[0]! << 24) | (framed[1]! << 16) | (framed[2]! << 8) | framed[3]!) >>> 0;
      return framed.subarray(4, 4 + plainLen);
    },
  };
}
