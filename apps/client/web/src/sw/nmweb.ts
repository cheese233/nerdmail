import { createMimeMessage } from "mimetext";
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

function hexEncode(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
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
  if (len < 0x10000) return Uint8Array.of(m | 25, len >> 8, len & 0xff);
  return Uint8Array.of(m | 26, (len >>> 24) & 0xff, (len >>> 16) & 0xff, (len >>> 8) & 0xff, len & 0xff);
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

function encodeCborValue(val: unknown): Uint8Array {
  if (typeof val === "number") return cborHead(0, val);
  if (val instanceof Uint8Array) return concatBytes([cborHead(2, val.length), val]);
  if (typeof val === "string") {
    const utf8 = new TextEncoder().encode(val);
    return concatBytes([cborHead(3, utf8.length), utf8]);
  }
  if (Array.isArray(val)) {
    return concatBytes([cborHead(4, val.length), ...val.map(encodeCborValue)]);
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

export interface NmWebSigner {
  readonly crypto: {
    random(n: number): Promise<Uint8Array>;
    sha256(data: Uint8Array): Promise<Uint8Array>;
  };
  readonly certId: Uint8Array;
  readonly pubHex: string;
  signHeaders(method: string, path: string, bodyBytes: Uint8Array, slot: number): Promise<Record<string, string>>;
}

/**
 * Native WebCrypto (`crypto.subtle`) implementation of NMCA v3 request signing (§3.5, §14.2).
 */
export async function createNmWebSigner(): Promise<NmWebSigner> {
  const subtle = globalThis.crypto.subtle;
  const kp = (await subtle.generateKey("Ed25519", false, ["sign", "verify"])) as CryptoKeyPair;
  const pubRaw = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
  const sha256 = async (data: Uint8Array): Promise<Uint8Array> =>
    new Uint8Array(await subtle.digest("SHA-256", data as BufferSource));
  const random = async (n: number): Promise<Uint8Array> => {
    const buf = new Uint8Array(n);
    globalThis.crypto.getRandomValues(buf);
    return buf;
  };
  const certId = (await sha256(pubRaw)).slice(0, 16);

  return {
    crypto: { random, sha256 },
    certId,
    pubHex: hexEncode(pubRaw),
    async signHeaders(method, path, bodyBytes, slot) {
      const bodyHash = await sha256(bodyBytes);
      const nonce = await random(16);
      const authCbor = encodeCborValue({
        cert: certId,
        method: method.toUpperCase(),
        path,
        body_hash: bodyHash,
        s: slot,
        nonce,
      });
      const sigInput = encodeCborValue(["nm/v3/sig/req", authCbor]);
      const sig = new Uint8Array(await subtle.sign("Ed25519", kp.privateKey, sigInput as BufferSource));
      return {
        "X-NM-Auth": base64UrlEncode(authCbor),
        "X-NM-Sig": base64UrlEncode(sig),
      };
    },
  };
}
