import { createDevSealNmCrypto } from "@nerdmail/nmca-wasm";
import {
  base64UrlEncode,
  encodeRequestAuth,
  hexEncode,
  requestSigInput,
  type NmCrypto,
} from "@nerdmail/nmproto";
import { createMimeMessage } from "mimetext";
import PostalMime from "postal-mime";

/**
 * Service-Worker-safe HTML sanitizer (no DOMParser dependency).
 * Strips dangerous elements, event handlers, and javascript: URIs.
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

export interface NmWebSigner {
  readonly crypto: NmCrypto;
  readonly certId: Uint8Array;
  readonly pubHex: string;
  signHeaders(method: string, path: string, bodyBytes: Uint8Array, slot: number): Promise<Record<string, string>>;
}

export async function createNmWebSigner(): Promise<NmWebSigner> {
  const crypto = createDevSealNmCrypto();
  const { sk, pub } = await crypto.edGenerate("req");
  const certId = (await crypto.sha256(pub)).slice(0, 16);

  return {
    crypto,
    certId,
    pubHex: hexEncode(pub),
    async signHeaders(method, path, bodyBytes, slot) {
      const bodyHash = await crypto.sha256(bodyBytes);
      const nonce = await crypto.random(16);
      const authCbor = encodeRequestAuth({
        cert: certId,
        method: method.toUpperCase(),
        path,
        body_hash: bodyHash,
        s: slot,
        nonce,
      });
      const sig = await crypto.edSign(sk, requestSigInput(authCbor));
      return {
        "X-NM-Auth": base64UrlEncode(authCbor),
        "X-NM-Sig": base64UrlEncode(sig),
      };
    },
  };
}
