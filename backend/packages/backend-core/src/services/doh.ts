import {
  encodeCbor,
  utf8Decode,
  utf8Encode,
  type CborValue,
  type DnsEvidenceEntry,
  type DnsEvidenceStatus,
} from "@nerdmail/nmproto";

export const DNS_TYPE_DS = 43;
export const DNS_TYPE_RRSIG = 46;
export const DNS_TYPE_NSEC = 47;
export const DNS_TYPE_DNSKEY = 48;
export const DNS_TYPE_NSEC3 = 50;
export const DNS_TYPE_TXT = 16;

interface ParsedRr {
  readonly name: string;
  readonly type: number;
  readonly ttl: number;
  readonly rdata: Uint8Array;
  readonly txtStrings?: readonly string[];
}

interface ParsedDnsMessage {
  readonly rcode: number;
  readonly answers: readonly ParsedRr[];
  readonly authorities: readonly ParsedRr[];
}

function encodeDnsName(qname: string): Uint8Array {
  const clean = qname.replace(/\.+$/, "");
  if (clean.length === 0) return Uint8Array.of(0);
  const labels = clean.split(".");
  const out: number[] = [];
  for (const label of labels) {
    const bytes = utf8Encode(label);
    if (bytes.length === 0 || bytes.length > 63) {
      throw new Error(`invalid DNS label: ${label}`);
    }
    out.push(bytes.length, ...bytes);
  }
  out.push(0);
  return new Uint8Array(out);
}

/** Build an RFC 8484 DNS wire query with RD=1, DO=1, CD=1. */
export function buildDnsWireQuery(qname: string, qtype: number): Uint8Array {
  const qnameBytes = encodeDnsName(qname);
  // Header (12 B) + qname + qtype (2 B) + qclass IN (2 B) + EDNS0 OPT (11 B)
  const msg = new Uint8Array(12 + qnameBytes.length + 4 + 11);
  const dv = new DataView(msg.buffer);
  dv.setUint16(0, 0, false); // ID = 0 per RFC 8484 caching recommendation
  dv.setUint16(2, 0x0110, false); // RD=1, CD=1
  dv.setUint16(4, 1, false); // QDCOUNT = 1
  dv.setUint16(6, 0, false);
  dv.setUint16(8, 0, false);
  dv.setUint16(10, 1, false); // ARCOUNT = 1 (EDNS0 OPT)

  let off = 12;
  msg.set(qnameBytes, off);
  off += qnameBytes.length;
  dv.setUint16(off, qtype, false);
  dv.setUint16(off + 2, 1, false); // IN
  off += 4;

  // OPT record: root (0x00), type 41, UDP payload 4096, extRcode 0, version 0, DO=1 (0x8000), rdlen 0
  msg[off++] = 0;
  dv.setUint16(off, 41, false);
  dv.setUint16(off + 2, 4096, false);
  dv.setUint32(off + 4, 0x00008000, false); // DO=1
  dv.setUint16(off + 8, 0, false);
  return msg;
}

function readDnsName(msg: Uint8Array, startOffset: number): { name: string; nextOffset: number } {
  const labels: string[] = [];
  let off = startOffset;
  let jumped = false;
  let nextOffset = startOffset;
  let hops = 0;

  while (off < msg.length) {
    if (hops++ > 128) throw new Error("DNS pointer loop");
    const len = msg[off]!;
    if (len === 0) {
      if (!jumped) nextOffset = off + 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      if (off + 1 >= msg.length) throw new Error("truncated DNS pointer");
      const ptr = ((len & 0x3f) << 8) | msg[off + 1]!;
      if (!jumped) nextOffset = off + 2;
      jumped = true;
      off = ptr;
      continue;
    }
    off++;
    if (off + len > msg.length) throw new Error("truncated DNS label");
    labels.push(utf8Decode(msg.subarray(off, off + len)));
    off += len;
    if (!jumped) nextOffset = off;
  }
  return { name: labels.join(".").toLowerCase(), nextOffset };
}

function parseTxtRdata(rdata: Uint8Array): string {
  const chunks: string[] = [];
  let off = 0;
  while (off < rdata.length) {
    const len = rdata[off++]!;
    if (off + len > rdata.length) throw new Error("truncated TXT rdata");
    chunks.push(utf8Decode(rdata.subarray(off, off + len)));
    off += len;
  }
  return chunks.join("");
}

export function parseDnsWireMessage(msg: Uint8Array): ParsedDnsMessage {
  if (msg.length < 12) throw new Error("truncated DNS header");
  const dv = new DataView(msg.buffer, msg.byteOffset, msg.byteLength);
  const flags = dv.getUint16(2, false);
  const rcode = flags & 0x0f;
  const qdcount = dv.getUint16(4, false);
  const ancount = dv.getUint16(6, false);
  const nscount = dv.getUint16(8, false);

  let off = 12;
  for (let i = 0; i < qdcount; i++) {
    const q = readDnsName(msg, off);
    off = q.nextOffset + 4;
  }

  const readRrSection = (count: number): ParsedRr[] => {
    const rrs: ParsedRr[] = [];
    for (let i = 0; i < count; i++) {
      const { name, nextOffset } = readDnsName(msg, off);
      off = nextOffset;
      if (off + 10 > msg.length) throw new Error("truncated DNS RR");
      const type = dv.getUint16(off, false);
      const ttl = dv.getUint32(off + 4, false);
      const rdlen = dv.getUint16(off + 8, false);
      off += 10;
      if (off + rdlen > msg.length) throw new Error("truncated DNS RDATA");
      const rdata = msg.slice(off, off + rdlen);
      off += rdlen;
      const rr: ParsedRr = {
        name,
        type,
        ttl,
        rdata,
        ...(type === DNS_TYPE_TXT ? { txtStrings: [parseTxtRdata(rdata)] } : {}),
      };
      rrs.push(rr);
    }
    return rrs;
  };

  const answers = readRrSection(ancount);
  const authorities = readRrSection(nscount);
  return { rcode, answers, authorities };
}

async function queryDohWire(
  endpoint: string,
  qname: string,
  qtype: number,
  fetchFn: typeof fetch,
  timeoutMs = 2000,
): Promise<ParsedDnsMessage | null> {
  const wire = buildDnsWireQuery(qname, qtype);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchFn(endpoint, {
      method: "POST",
      headers: {
        "content-type": "application/dns-message",
        accept: "application/dns-message",
      },
      body: wire as unknown as BodyInit,
      signal: controller.signal,
    });
    if (!res.ok) return null;
    const buf = new Uint8Array(await res.arrayBuffer());
    return parseDnsWireMessage(buf);
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function normalizeRrset(rrs: readonly ParsedRr[], targetType: number): string[] {
  const out: string[] = [];
  for (const rr of rrs) {
    if (rr.type === targetType && rr.txtStrings) {
      out.push(...rr.txtStrings);
    }
  }
  return out.sort();
}

function zoneCuts(qname: string): string[] {
  const labels = qname.replace(/\.+$/, "").toLowerCase().split(".").filter(Boolean);
  const cuts: string[] = [];
  for (let i = labels.length - 1; i >= 0; i--) {
    cuts.push(labels.slice(i).join("."));
  }
  return cuts;
}

const TWO_LEVEL_PUBLIC_SUFFIXES = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk", "com.cn", "net.cn", "org.cn", "gov.cn",
  "com.au", "net.au", "org.au", "co.jp", "ne.jp", "or.jp", "go.jp", "co.kr",
  "com.tw", "com.hk", "com.sg", "com.br", "co.in", "co.nz", "co.za", "com.mx",
]);

/** §9.2 Minimal PSL organizational-domain extraction for DMARC fallback (`_dmarc.<org_domain>`). */
function getOrgDomain(domain: string): string | null {
  const labels = domain.replace(/\.+$/, "").toLowerCase().split(".").filter(Boolean);
  if (labels.length <= 2) return null;
  const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
  if (TWO_LEVEL_PUBLIC_SUFFIXES.has(lastTwo)) {
    return labels.length > 3 ? labels.slice(-3).join(".") : null;
  }
  return lastTwo;
}

async function collectDnssecChain(
  qname: string,
  primaryAnswers: readonly ParsedRr[],
  primaryAuthorities: readonly ParsedRr[],
  endpoint: string,
  fetchFn: typeof fetch,
  deadlineMs = Date.now() + 2000,
): Promise<Uint8Array | null> {
  const targetRrsigs = [...primaryAnswers, ...primaryAuthorities]
    .filter(
      (rr) =>
        rr.type === DNS_TYPE_RRSIG || rr.type === DNS_TYPE_NSEC || rr.type === DNS_TYPE_NSEC3,
    )
    .map((rr): CborValue => ({ name: rr.name, type: rr.type, ttl: rr.ttl, rdata: rr.rdata }));

  if (targetRrsigs.length === 0) {
    return null;
  }

  const zones = zoneCuts(qname);
  const chainLinks: CborValue[] = [];
  for (const zone of zones) {
    const remaining = deadlineMs - Date.now();
    if (remaining <= 50) break;
    const perCallTimeout = Math.min(1500, remaining);
    const [dsMsg, keyMsg] = await Promise.all([
      queryDohWire(endpoint, zone, DNS_TYPE_DS, fetchFn, perCallTimeout),
      queryDohWire(endpoint, zone, DNS_TYPE_DNSKEY, fetchFn, perCallTimeout),
    ]);
    const ds = dsMsg
      ? [...dsMsg.answers, ...dsMsg.authorities]
          .filter((r) => r.type === DNS_TYPE_DS || r.type === DNS_TYPE_RRSIG)
          .map((r): CborValue => ({ type: r.type, ttl: r.ttl, rdata: r.rdata }))
      : [];
    const dnskey = keyMsg
      ? [...keyMsg.answers, ...keyMsg.authorities]
          .filter((r) => r.type === DNS_TYPE_DNSKEY || r.type === DNS_TYPE_RRSIG)
          .map((r): CborValue => ({ type: r.type, ttl: r.ttl, rdata: r.rdata }))
      : [];
    if (ds.length > 0 || dnskey.length > 0) {
      chainLinks.push({ zone, ds, dnskey });
    }
  }

  return encodeCbor({
    v: 1,
    target: targetRrsigs,
    chain: chainLinks,
  });
}

export async function queryTxtWithEvidence(
  qname: string,
  dohEndpoints: readonly string[],
  fetchFn: typeof fetch = fetch,
): Promise<DnsEvidenceEntry> {
  const endpoints = Array.from(new Set(dohEndpoints)).slice(0, 3);
  if (endpoints.length < 2) {
    return {
      qname,
      rrtype: "TXT",
      rrset: [],
      ttl: 0,
      resolvers: endpoints,
      dnssec: null,
      status: "fail",
    };
  }

  const responses = await Promise.all(
    endpoints.map(async (ep) => ({
      ep,
      msg: await queryDohWire(ep, qname, DNS_TYPE_TXT, fetchFn, 2000),
    })),
  );

  const succeeded = responses.filter(
    (r): r is { ep: string; msg: ParsedDnsMessage } => r.msg !== null,
  );
  if (succeeded.length < 2) {
    return {
      qname,
      rrtype: "TXT",
      rrset: [],
      ttl: 0,
      resolvers: succeeded.map((s) => s.ep),
      dnssec: null,
      status: "fail",
    };
  }

  const normalizedPerResolver = succeeded.map((s) => ({
    ep: s.ep,
    msg: s.msg,
    rrset: normalizeRrset(s.msg.answers, DNS_TYPE_TXT),
    ttl: s.msg.answers.find((a) => a.type === DNS_TYPE_TXT)?.ttl ?? 0,
  }));

  const firstKey = JSON.stringify(normalizedPerResolver[0]!.rrset);
  const allMatch = normalizedPerResolver.every((r) => JSON.stringify(r.rrset) === firstKey);

  if (!allMatch) {
    return {
      qname,
      rrtype: "TXT",
      rrset: normalizedPerResolver[0]!.rrset.slice(0, 32),
      ttl: Math.min(0x7fffffff, normalizedPerResolver[0]!.ttl),
      resolvers: normalizedPerResolver.map((r) => r.ep),
      dnssec: null,
      status: "split",
    };
  }

  const primary = normalizedPerResolver[0]!;
  const dnssec = await collectDnssecChain(
    qname,
    primary.msg.answers,
    primary.msg.authorities,
    primary.ep,
    fetchFn,
  );
  const status: DnsEvidenceStatus = dnssec !== null ? "collected" : "insecure";

  return {
    qname,
    rrtype: "TXT",
    rrset: primary.rrset.slice(0, 32),
    ttl: Math.min(0x7fffffff, primary.ttl),
    resolvers: normalizedPerResolver.map((r) => r.ep),
    dnssec,
    status,
  };
}

export async function collectInboundDnsEvidence(
  dkimTargets: ReadonlyArray<{ selector: string; domain: string }>,
  fromDomain: string | null,
  dohEndpoints: readonly string[],
  fetchFn: typeof fetch = fetch,
): Promise<DnsEvidenceEntry[]> {
  const qnames: string[] = [];
  const seen = new Set<string>();

  for (const d of dkimTargets.slice(0, 7)) {
    const q = `${d.selector}._domainkey.${d.domain}`.toLowerCase();
    if (!seen.has(q)) {
      seen.add(q);
      qnames.push(q);
    }
  }
  if (fromDomain && qnames.length < 8) {
    const dmarcQ = `_dmarc.${fromDomain}`.toLowerCase();
    if (!seen.has(dmarcQ)) {
      seen.add(dmarcQ);
      qnames.push(dmarcQ);
    }
    // §9.2 PSL org-domain fallback for DMARC
    const orgDomain = getOrgDomain(fromDomain);
    if (orgDomain && qnames.length < 8) {
      const orgDmarcQ = `_dmarc.${orgDomain}`;
      if (!seen.has(orgDmarcQ)) {
        seen.add(orgDmarcQ);
        qnames.push(orgDmarcQ);
      }
    }
  }

  return Promise.all(qnames.slice(0, 8).map((q) => queryTxtWithEvidence(q, dohEndpoints, fetchFn)));
}
