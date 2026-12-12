import { decodeCborValue, encodeCborValue, hexEncode, type NmWebSigner } from "./nmweb.ts";

export interface InboundVerifyResult {
  readonly dkimStatus: "verified" | "failed" | "unverified";
  readonly tier: "independent" | "platform_attested" | "weak" | "unaligned" | "failed" | "none";
  readonly dkimDomain: string;
  readonly dkimSelector: string;
  readonly summary: string;
}

function base64Encode(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function base64Decode(b64: string): Uint8Array {
  const clean = b64.replace(/\s+/g, "");
  const bin = atob(clean);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function ctEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i += 1) d |= a[i]! ^ b[i]!;
  return d === 0;
}

/** RFC 6376 relaxed body canonicalization. */
export function canonicalizeBodyRelaxed(body: string): string {
  const normalized = body.replace(/\r?\n/g, "\r\n");
  const lines = normalized.split("\r\n").map((line) => line.replace(/[ \t]+/g, " ").replace(/[ \t]+$/, ""));
  while (lines.length > 0 && lines[lines.length - 1] === "") {
    lines.pop();
  }
  return lines.length === 0 ? "" : `${lines.join("\r\n")}\r\n`;
}

/** RFC 6376 relaxed header canonicalization. */
export function canonicalizeHeaderRelaxed(name: string, value: string): string {
  const unfolded = value.replace(/\r?\n[ \t]+/g, " ").replace(/[ \t]+/g, " ").trim();
  return `${name.toLowerCase()}:${unfolded}`;
}

function splitHeadersAndBody(rawText: string): { headers: Array<{ name: string; value: string }>; body: string } {
  const sepIdx = rawText.indexOf("\r\n\r\n");
  const sepIdxLf = sepIdx >= 0 ? sepIdx : rawText.indexOf("\n\n");
  const sepLen = sepIdx >= 0 ? 4 : 2;
  const headerPart = sepIdxLf >= 0 ? rawText.slice(0, sepIdxLf) : rawText;
  const bodyPart = sepIdxLf >= 0 ? rawText.slice(sepIdxLf + sepLen) : "";

  const headers: Array<{ name: string; value: string }> = [];
  const lines = headerPart.split(/\r?\n/);
  for (const line of lines) {
    if (/^[ \t]/.test(line) && headers.length > 0) {
      headers[headers.length - 1]!.value += `\r\n${line}`;
    } else {
      const colon = line.indexOf(":");
      if (colon > 0) {
        headers.push({ name: line.slice(0, colon).trim(), value: line.slice(colon + 1) });
      }
    }
  }
  return { headers, body: bodyPart };
}

function parseDkimTags(raw: string): Record<string, string> {
  const unfolded = raw.replace(/\r?\n[ \t]+/g, " ");
  const out: Record<string, string> = {};
  for (const part of unfolded.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const k = part.slice(0, eq).trim().toLowerCase();
    const v = part.slice(eq + 1).trim();
    out[k] = v;
  }
  return out;
}

function domainAlignedRelaxed(fromDomain: string, dkimDomain: string): boolean {
  const f = fromDomain.toLowerCase().replace(/\.+$/, "");
  const d = dkimDomain.toLowerCase().replace(/\.+$/, "");
  if (!f || !d) return false;
  return f === d || f.endsWith(`.${d}`) || d.endsWith(`.${f}`);
}

/**
 * §10.1–§10.3 Client inbound cryptographic verification:
 * - Verifies SHA-256(raw) == ev.raw_hash
 * - Verifies DKIM-Signature (Ed25519 & RSA-SHA256; rejects rsa-sha1)
 * - Checks T_lo <= s_recv <= T_lo + 32 and DMARC domain alignment
 */
export async function verifyInboundEvidence(params: {
  rawBody: Uint8Array;
  evPlain: Uint8Array | null;
  fromAddress: string;
  currentSlot: number;
}): Promise<InboundVerifyResult> {
  const subtle = globalThis.crypto.subtle;
  const rawHash = new Uint8Array(await subtle.digest("SHA-256", params.rawBody as BufferSource));
  const rawText = new TextDecoder().decode(params.rawBody);
  const { headers, body } = splitHeadersAndBody(rawText);

  const dkimHdr = headers.find((h) => h.name.toLowerCase() === "dkim-signature");
  if (!dkimHdr) {
    return {
      dkimStatus: "unverified",
      tier: "none",
      dkimDomain: "",
      dkimSelector: "",
      summary: "邮件未携带 DKIM 签名",
    };
  }

  const tags = parseDkimTags(dkimHdr.value);
  const alg = (tags.a ?? "").toLowerCase();
  const dkimDomain = (tags.d ?? "").toLowerCase();
  const dkimSelector = tags.s ?? "";
  const bh = (tags.bh ?? "").replace(/\s+/g, "");
  const bSig = (tags.b ?? "").replace(/\s+/g, "");
  const hList = (tags.h ?? "").split(":").map((s) => s.trim().toLowerCase()).filter(Boolean);

  // §10.1 RFC 8301: reject rsa-sha1
  if (alg === "rsa-sha1" || alg.endsWith("-sha1")) {
    return {
      dkimStatus: "failed",
      tier: "failed",
      dkimDomain,
      dkimSelector,
      summary: `DKIM 使用已废弃的弱算法 (${alg})，已拒绝`,
    };
  }

  if (!params.evPlain) {
    return {
      dkimStatus: "unverified",
      tier: "weak",
      dkimDomain,
      dkimSelector,
      summary: `发现 DKIM 签名 (${dkimDomain})，但缺少入站证据 mail/ev`,
    };
  }

  let evMap: Map<unknown, unknown>;
  try {
    evMap = decodeCborValue(params.evPlain) as Map<unknown, unknown>;
  } catch {
    return {
      dkimStatus: "failed",
      tier: "failed",
      dkimDomain,
      dkimSelector,
      summary: "入站证据 mail/ev CBOR 解码失败",
    };
  }

  // §10.1 Step 1: SHA-256(body) == ev.raw_hash
  const evRawHash = evMap.get("raw_hash");
  if (!(evRawHash instanceof Uint8Array) || !ctEqual(rawHash, evRawHash)) {
    return {
      dkimStatus: "failed",
      tier: "failed",
      dkimDomain,
      dkimSelector,
      summary: "原文 SHA-256 与入站证据 raw_hash 不符（可能被篡改）",
    };
  }

  // §10.2 Time bounds: T_lo = anchor.slot, check T_lo <= s_recv <= T_lo + 32
  const sRecv = Number(evMap.get("s_recv") ?? 0);
  const anchorVal = evMap.get("anchor") as Map<unknown, unknown> | null | undefined;
  const tLo = anchorVal instanceof Map ? Number(anchorVal.get("slot") ?? 0) : null;
  const timeBounded = tLo !== null && sRecv >= tLo && sRecv <= tLo + 32;

  // Verify body hash (bh=)
  const canonBody = canonicalizeBodyRelaxed(body);
  const computedBh = base64Encode(
    new Uint8Array(await subtle.digest("SHA-256", new TextEncoder().encode(canonBody) as BufferSource)),
  );
  if (computedBh !== bh) {
    return {
      dkimStatus: "failed",
      tier: "failed",
      dkimDomain,
      dkimSelector,
      summary: `DKIM 正文哈希 (bh=) 不匹配 (${dkimDomain})`,
    };
  }

  // Find matching DNS record in ev.dns
  const targetQname = `${dkimSelector}._domainkey.${dkimDomain}`.toLowerCase();
  const dnsEntries = (evMap.get("dns") as Array<Map<unknown, unknown>> | undefined) ?? [];
  const dnsEntry = dnsEntries.find((e) => String(e.get("qname") ?? "").toLowerCase() === targetQname);
  if (!dnsEntry) {
    return {
      dkimStatus: "unverified",
      tier: "weak",
      dkimDomain,
      dkimSelector,
      summary: `入站证据中缺少 ${targetQname} TXT 记录`,
    };
  }

  const dnsStatus = String(dnsEntry.get("status") ?? "fail");
  const rrset = (dnsEntry.get("rrset") as string[] | undefined) ?? [];
  const txtJoined = rrset.join("");
  const pMatch = /(?:^|;)\s*p=([A-Za-z0-9+/=\s]+)/i.exec(txtJoined);
  if (!pMatch?.[1] || !pMatch[1].trim()) {
    return {
      dkimStatus: "failed",
      tier: "failed",
      dkimDomain,
      dkimSelector,
      summary: `DKIM 公钥已置空或缺失 (${targetQname})`,
    };
  }

  // Build RFC 6376 signing input
  const signedLines: string[] = [];
  const usedIdx = new Set<number>();
  for (const hName of hList) {
    for (let i = headers.length - 1; i >= 0; i -= 1) {
      if (!usedIdx.has(i) && headers[i]!.name.toLowerCase() === hName) {
        usedIdx.add(i);
        signedLines.push(canonicalizeHeaderRelaxed(headers[i]!.name, headers[i]!.value));
        break;
      }
    }
  }
  const dkimWithoutB = dkimHdr.value.replace(/(\bb\s*=\s*)[^;]*/i, "$1");
  signedLines.push(canonicalizeHeaderRelaxed("dkim-signature", dkimWithoutB));
  const signingInput = new TextEncoder().encode(signedLines.join("\r\n"));

  let sigValid = false;
  try {
    const pubBytes = base64Decode(pMatch[1]);
    const sigBytes = base64Decode(bSig);
    if (alg === "ed25519-sha256") {
      const edKey = await subtle.importKey("raw", pubBytes as BufferSource, "Ed25519", false, ["verify"]);
      sigValid = await subtle.verify("Ed25519", edKey, sigBytes as BufferSource, signingInput as BufferSource);
    } else if (alg === "rsa-sha256") {
      const rsaKey = await subtle.importKey(
        "spki",
        pubBytes as BufferSource,
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["verify"],
      );
      sigValid = await subtle.verify(
        "RSASSA-PKCS1-v1_5",
        rsaKey,
        sigBytes as BufferSource,
        signingInput as BufferSource,
      );
    }
  } catch {
    sigValid = false;
  }

  if (!sigValid) {
    return {
      dkimStatus: "failed",
      tier: "failed",
      dkimDomain,
      dkimSelector,
      summary: `DKIM 密码学验签失败 (${alg}, ${dkimDomain})`,
    };
  }

  const fromDomain = params.fromAddress.split("@")[1]?.toLowerCase() ?? "";
  const aligned = domainAlignedRelaxed(fromDomain, dkimDomain);
  if (!aligned) {
    return {
      dkimStatus: "unverified",
      tier: "unaligned",
      dkimDomain,
      dkimSelector,
      summary: `⚠ DKIM 通过但与发件域 ${fromDomain} 不对齐（签名域: ${dkimDomain}）`,
    };
  }

  if (dnsStatus === "collected" && timeBounded) {
    return {
      dkimStatus: "verified",
      tier: "independent",
      dkimDomain,
      dkimSelector,
      summary: `✅ DKIM + DNSSEC 证据链通过 (${dkimDomain}, slot ${sRecv})`,
    };
  }
  if (dnsStatus === "insecure" && timeBounded) {
    return {
      dkimStatus: "verified",
      tier: "platform_attested",
      dkimDomain,
      dkimSelector,
      summary: `☑ 平台取证通过 (${dkimDomain}, 发件域未启用 DNSSEC)`,
    };
  }
  return {
    dkimStatus: "unverified",
    tier: "weak",
    dkimDomain,
    dkimSelector,
    summary: `◐ 弱取证 (${dkimDomain}, dns=${dnsStatus}, anchor=${timeBounded ? "ok" : "missing"})`,
  };
}

/**
 * §12.2 Outbound Ed25519 DKIM signing (RFC 8463, c=relaxed/relaxed) using the device's non-extractable Ed25519 key.
 */
export async function signMimeWithEd25519Dkim(params: {
  rawMime: string;
  domain: string;
  selector: string;
  signer: NmWebSigner;
  nowUnixSec?: number;
}): Promise<string> {
  const { headers, body } = splitHeadersAndBody(params.rawMime);
  const canonBody = canonicalizeBodyRelaxed(body);
  const bhBytes = await params.signer.crypto.sha256(new TextEncoder().encode(canonBody));
  const bh = base64Encode(bhBytes);

  const t = params.nowUnixSec ?? Math.floor(Date.now() / 1000);
  const x = t + 7 * 86_400;
  const hNames = headers.map((h) => h.name.toLowerCase());
  const hList = Array.from(new Set(hNames));

  const dkimPrefix =
    `v=1; a=ed25519-sha256; c=relaxed/relaxed; d=${params.domain}; s=${params.selector}; ` +
    `t=${t}; x=${x}; h=${hList.join(":")}; bh=${bh}; b=`;

  const signedLines: string[] = [];
  for (const hName of hList) {
    const found = headers.find((h) => h.name.toLowerCase() === hName);
    if (found) {
      signedLines.push(canonicalizeHeaderRelaxed(found.name, found.value));
    }
  }
  signedLines.push(canonicalizeHeaderRelaxed("dkim-signature", dkimPrefix));
  const sigInput = new TextEncoder().encode(signedLines.join("\r\n"));
  const sig = await params.signer.signEd25519Raw(sigInput);
  const dkimHeader = `DKIM-Signature: ${dkimPrefix}${base64Encode(sig)}\r\n`;
  return `${dkimHeader}${params.rawMime}`;
}

export interface AntiRollbackState {
  readonly gen: number;
  readonly seq: number;
  readonly logLen: number;
  readonly logHead: string;
}

/** §16.2 Monotonic anti-rollback check against persisted (gen, seq, logLen, logHead). */
export function checkAntiRollback(
  prev: AntiRollbackState | null,
  next: AntiRollbackState,
): { ok: true } | { ok: false; reason: string } {
  if (!prev) return { ok: true };
  if (next.gen < prev.gen) {
    return { ok: false, reason: `manifest gen rollback: ${next.gen} < ${prev.gen}` };
  }
  if (next.gen === prev.gen && next.seq < prev.seq) {
    return { ok: false, reason: `manifest seq rollback: ${next.seq} < ${prev.seq}` };
  }
  if (next.logLen < prev.logLen) {
    return { ok: false, reason: `log length rollback: ${next.logLen} < ${prev.logLen}` };
  }
  if (next.logLen === prev.logLen && prev.logHead && next.logHead && next.logHead !== prev.logHead) {
    return { ok: false, reason: `log head fork detected at seq=${next.logLen}` };
  }
  return { ok: true };
}

/** §9.3 Build a signed `countersign` log entry payload for POST /api/log. */
export async function buildCountersignLogPayload(params: {
  signer: NmWebSigner;
  prevLogHeadHex: string;
  cpHashHex: string;
  sDev: number;
  rootDevHex: string;
}): Promise<{ entry_b64: string; sig_b64: string }> {
  const hexToBytes = (h: string) => {
    const clean = h.replace(/^0x/i, "");
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i += 1) {
      out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  };
  const body = encodeCborValue({
    cp_hash: hexToBytes(params.cpHashHex),
    s_dev: params.sDev,
    root_dev: hexToBytes(params.rootDevHex),
  });
  const entryBytes = encodeCborValue({
    prev: hexToBytes(params.prevLogHeadHex),
    s: params.sDev,
    type: "countersign",
    body,
  });
  const sig = await params.signer.signEd25519Raw(encodeCborValue(["nm/v3/sig/log", entryBytes]));
  return {
    entry_b64: base64Encode(entryBytes),
    sig_b64: base64Encode(sig),
  };
}
