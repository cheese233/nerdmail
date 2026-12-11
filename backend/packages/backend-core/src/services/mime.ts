import { SEARCH_BUCKETS, utf8Decode, utf8Encode, type NmCrypto } from "@nerdmail/nmproto";

export interface ParsedMimeSummary {
  readonly from: string;
  readonly fromDomain: string | null;
  readonly to: readonly string[];
  readonly subject: string;
  readonly date: string;
  readonly messageId: string;
  readonly dkimSignatures: ReadonlyArray<{ readonly selector: string; readonly domain: string }>;
  readonly arcHeaders: readonly string[];
  readonly spfResult: string;
  readonly textSample: string;
}

function unfoldHeaders(headerBlock: string): Array<{ name: string; value: string; rawValue: string }> {
  const lines = headerBlock.split(/\r?\n/);
  const unfolded: string[] = [];
  for (const line of lines) {
    if ((line.startsWith(" ") || line.startsWith("\t")) && unfolded.length > 0) {
      unfolded[unfolded.length - 1] += " " + line.trim();
    } else if (line.length > 0) {
      unfolded.push(line);
    }
  }

  const headers: Array<{ name: string; value: string; rawValue: string }> = [];
  for (const line of unfolded) {
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    const name = line.slice(0, colon).trim().toLowerCase();
    const rawValue = line.slice(colon + 1).trim();
    headers.push({ name, value: rawValue, rawValue });
  }
  return headers;
}

export function extractDomainFromAddress(headerVal: string): string | null {
  const bracketMatch = /<[^<>@]+@([A-Za-z0-9.-]+)>/i.exec(headerVal);
  if (bracketMatch?.[1]) return bracketMatch[1].toLowerCase();
  const bareMatch = /[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+)/i.exec(headerVal);
  return bareMatch?.[1] ? bareMatch[1].toLowerCase() : null;
}

function parseDkimTagList(value: string): { selector: string; domain: string } | null {
  const tags = new Map<string, string>();
  for (const part of value.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const k = part.slice(0, eq).trim().toLowerCase();
    const v = part.slice(eq + 1).replace(/\s+/g, "");
    tags.set(k, v);
  }
  const s = tags.get("s");
  const d = tags.get("d")?.toLowerCase();
  if (!s || !d) return null;
  return { selector: s, domain: d };
}

export function parseMimeSummary(rawBytes: Uint8Array): ParsedMimeSummary {
  const text = utf8DecodeSafe(rawBytes);
  const splitIdx = text.search(/\r?\n\r?\n/);
  const headerPart = splitIdx >= 0 ? text.slice(0, splitIdx) : text;
  const bodyPart = splitIdx >= 0 ? text.slice(splitIdx).replace(/^\r?\n\r?\n/, "") : "";

  const headers = unfoldHeaders(headerPart);
  let from = "";
  const to: string[] = [];
  let subject = "";
  let date = "";
  let messageId = "";
  const dkimSignatures: Array<{ selector: string; domain: string }> = [];
  const arcHeaders: string[] = [];
  let spfResult = "none";

  for (const h of headers) {
    switch (h.name) {
      case "from":
        if (!from) from = h.value;
        break;
      case "to":
      case "cc":
        to.push(h.value);
        break;
      case "subject":
        if (!subject) subject = h.value;
        break;
      case "date":
        if (!date) date = h.value;
        break;
      case "message-id":
        if (!messageId) messageId = h.value;
        break;
      case "dkim-signature": {
        if (dkimSignatures.length < 8) {
          const parsed = parseDkimTagList(h.value);
          if (parsed) dkimSignatures.push(parsed);
        }
        break;
      }
      case "arc-seal":
      case "arc-message-signature":
      case "arc-authentication-results": {
        if (arcHeaders.length < 64) {
          arcHeaders.push(`${h.name}: ${h.rawValue}`.slice(0, 8192));
        }
        break;
      }
      case "received-spf": {
        const m = /^(pass|fail|softfail|neutral|none|temperror|permerror)/i.exec(h.value);
        if (m?.[1]) spfResult = m[1].toLowerCase();
        break;
      }
      case "authentication-results": {
        const m = /\bspf=(pass|fail|softfail|neutral|none|temperror|permerror)\b/i.exec(h.value);
        if (m?.[1] && spfResult === "none") spfResult = m[1].toLowerCase();
        break;
      }
    }
  }

  return {
    from,
    fromDomain: extractDomainFromAddress(from),
    to,
    subject,
    date,
    messageId,
    dkimSignatures,
    arcHeaders,
    spfResult,
    textSample: bodyPart.slice(0, 64 * 1024),
  };
}

function utf8DecodeSafe(bytes: Uint8Array): string {
  try {
    return utf8Decode(bytes);
  } catch {
    return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  }
}

/** NFKC + ASCII word + CJK bigram tokenizer mapped to SEARCH_BUCKETS (§11). */
export async function tokenizeForSearchIndex(
  crypto: NmCrypto,
  summary: ParsedMimeSummary,
): Promise<Array<{ bucket: number; term: string }>> {
  const combined = `${summary.from} ${summary.to.join(" ")} ${summary.subject} ${summary.textSample}`
    .normalize("NFKC")
    .toLowerCase();

  const terms = new Set<string>();
  const asciiWords = combined.match(/[a-z0-9._@-]{2,64}/g) ?? [];
  for (const w of asciiWords) {
    terms.add(w);
    if (terms.size >= 512) break;
  }

  const cjkRuns = combined.match(/[\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af]+/g) ?? [];
  for (const run of cjkRuns) {
    const chars = Array.from(run);
    for (let i = 0; i < chars.length; i++) {
      if (i + 1 < chars.length) {
        terms.add(chars[i]! + chars[i + 1]!);
      } else if (chars.length === 1) {
        terms.add(chars[0]!);
      }
      if (terms.size >= 512) break;
    }
  }

  const out: Array<{ bucket: number; term: string }> = [];
  for (const term of terms) {
    const h = await crypto.sha256(utf8Encode(`nm/v3/term-bucket:${term}`));
    const bucket = h[0]! % SEARCH_BUCKETS;
    out.push({ bucket, term });
  }
  return out;
}
