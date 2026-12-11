import {
  asArray,
  asBool,
  asBytes,
  asMap,
  asText,
  asUint,
  decodeCbor,
  encodeCbor,
  requireExactKeys,
  type CborValue,
} from "./cbor.ts";
import { MAX_EVIDENCE_BYTES, MAX_EVIDENCE_DNS } from "./constants.ts";
import type { NmCrypto } from "./crypto.ts";
import { domainHash } from "./domain.ts";

export type DnsEvidenceStatus = "collected" | "insecure" | "split" | "fail";

export interface EvidenceAnchor {
  readonly slot: number;
  readonly root: Uint8Array; // 32 B
}

export interface DnsEvidenceEntry {
  readonly qname: string;
  readonly rrtype: "TXT";
  readonly rrset: readonly string[];
  readonly ttl: number;
  readonly resolvers: readonly string[];
  readonly dnssec: Uint8Array | null;
  readonly status: DnsEvidenceStatus;
}

export interface EvidenceEnv {
  readonly mail_from: string;
  readonly rcpt_to: readonly string[];
  readonly client_ip: string;
  readonly helo: string;
}

export interface EvidenceSpf {
  readonly result: string;
  readonly asserted: boolean;
}

export interface EvidenceRecord {
  readonly v: 3;
  readonly obj_id: Uint8Array; // 16 B
  readonly raw_hash: Uint8Array; // 32 B
  readonly env: EvidenceEnv;
  readonly s_recv: number;
  readonly anchor: EvidenceAnchor | null;
  readonly dns: readonly DnsEvidenceEntry[];
  readonly spf: EvidenceSpf;
  readonly arc: readonly string[];
}

const VALID_STATUSES = new Set<string>(["collected", "insecure", "split", "fail"]);

export function validateEvidence(ev: EvidenceRecord): void {
  if (ev.v !== 3) throw new Error("evidence.v must be 3");
  if (ev.obj_id.length !== 16) throw new Error("evidence.obj_id must be 16 bytes");
  if (ev.raw_hash.length !== 32) throw new Error("evidence.raw_hash must be 32 bytes");
  if (ev.env.mail_from.length > 1024) throw new Error("evidence.env.mail_from > 1024");
  if (ev.env.rcpt_to.length < 1 || ev.env.rcpt_to.length > 256) {
    throw new Error("evidence.env.rcpt_to must have 1..256 entries");
  }
  for (const r of ev.env.rcpt_to) {
    if (r.length < 1 || r.length > 1024) throw new Error("evidence.env.rcpt_to entry length invalid");
  }
  if (ev.env.client_ip.length < 1 || ev.env.client_ip.length > 1024) {
    throw new Error("evidence.env.client_ip length invalid");
  }
  if (ev.env.helo.length > 1024) throw new Error("evidence.env.helo > 1024");
  if (!Number.isInteger(ev.s_recv) || ev.s_recv < 0) {
    throw new Error("evidence.s_recv must be >= 0");
  }
  if (ev.anchor !== null) {
    if (!Number.isInteger(ev.anchor.slot) || ev.anchor.slot < 0 || ev.anchor.root.length !== 32) {
      throw new Error("evidence.anchor invalid");
    }
  }
  if (ev.dns.length > MAX_EVIDENCE_DNS) {
    throw new Error(`evidence.dns exceeds ${MAX_EVIDENCE_DNS} entries`);
  }
  for (let i = 0; i < ev.dns.length; i++) {
    const d = ev.dns[i]!;
    if (d.qname.length < 1 || d.qname.length > 1024) throw new Error(`dns[${i}].qname invalid`);
    if (d.rrtype !== "TXT") throw new Error(`dns[${i}].rrtype must be TXT`);
    if (d.rrset.length > 32) throw new Error(`dns[${i}].rrset > 32`);
    for (const s of d.rrset) {
      if (s.length > 4096) throw new Error(`dns[${i}].rrset item > 4096`);
    }
    if (!Number.isInteger(d.ttl) || d.ttl < 0 || d.ttl > 0x7fffffff) {
      throw new Error(`dns[${i}].ttl out of range`);
    }
    if (!VALID_STATUSES.has(d.status)) {
      throw new Error(`dns[${i}].status invalid: ${d.status}`);
    }
    const distinct = new Set(d.resolvers);
    if (distinct.size !== d.resolvers.length) {
      throw new Error(`dns[${i}].resolvers must be distinct`);
    }
    if (d.status !== "fail" && d.resolvers.length < 2) {
      throw new Error(`dns[${i}] requires >= 2 resolvers unless status is fail`);
    }
    if (d.dnssec !== null) {
      // Must be valid deterministic CBOR (INGEST.md §2)
      decodeCbor(d.dnssec);
    }
  }
  if (ev.spf.result.length < 1 || ev.spf.result.length > 64) {
    throw new Error("evidence.spf.result length invalid");
  }
  if (ev.arc.length > 64) throw new Error("evidence.arc > 64");
  for (const a of ev.arc) {
    if (a.length > 8192) throw new Error("evidence.arc item > 8192");
  }
}

export function encodeEvidence(ev: EvidenceRecord): Uint8Array {
  validateEvidence(ev);
  const cbor = encodeCbor({
    v: 3,
    obj_id: ev.obj_id,
    raw_hash: ev.raw_hash,
    env: {
      mail_from: ev.env.mail_from,
      rcpt_to: [...ev.env.rcpt_to],
      client_ip: ev.env.client_ip,
      helo: ev.env.helo,
    },
    s_recv: ev.s_recv,
    anchor: ev.anchor ? { slot: ev.anchor.slot, root: ev.anchor.root } : null,
    dns: ev.dns.map(
      (d): CborValue => ({
        qname: d.qname,
        rrtype: d.rrtype,
        rrset: [...d.rrset],
        ttl: d.ttl,
        resolvers: [...d.resolvers],
        dnssec: d.dnssec,
        status: d.status,
      }),
    ),
    spf: {
      result: ev.spf.result,
      asserted: ev.spf.asserted,
    },
    arc: [...ev.arc],
  });
  if (cbor.length > MAX_EVIDENCE_BYTES) {
    throw new Error(`evidence exceeds ${MAX_EVIDENCE_BYTES} bytes (${cbor.length})`);
  }
  return cbor;
}

export function decodeEvidence(bytes: Uint8Array): EvidenceRecord {
  if (bytes.length > MAX_EVIDENCE_BYTES) {
    throw new Error(`evidence exceeds ${MAX_EVIDENCE_BYTES} bytes`);
  }
  const m = asMap(decodeCbor(bytes), "evidence");
  requireExactKeys(
    m,
    ["v", "obj_id", "raw_hash", "env", "s_recv", "anchor", "dns", "spf", "arc"],
    [],
    "evidence",
  );
  const envMap = asMap(m.get("env") ?? null, "evidence.env");
  requireExactKeys(envMap, ["mail_from", "rcpt_to", "client_ip", "helo"], [], "evidence.env");

  const rawAnchor = m.get("anchor");
  let anchor: EvidenceAnchor | null = null;
  if (rawAnchor !== null) {
    const am = asMap(rawAnchor ?? null, "evidence.anchor");
    requireExactKeys(am, ["slot", "root"], [], "evidence.anchor");
    anchor = {
      slot: asUint(am.get("slot") ?? -1, "anchor.slot"),
      root: asBytes(am.get("root") ?? null, "anchor.root"),
    };
  }

  const dnsArr = asArray(m.get("dns") ?? null, "evidence.dns").map((item, idx) => {
    const dm = asMap(item, `evidence.dns[${idx}]`);
    requireExactKeys(
      dm,
      ["qname", "rrtype", "rrset", "ttl", "resolvers", "dnssec", "status"],
      [],
      `evidence.dns[${idx}]`,
    );
    const rrtype = asText(dm.get("rrtype") ?? null, "dns.rrtype");
    if (rrtype !== "TXT") throw new Error("dns.rrtype must be TXT");
    const rawDnssec = dm.get("dnssec");
    const dnssec = rawDnssec === null ? null : asBytes(rawDnssec ?? null, "dns.dnssec");
    const status = asText(dm.get("status") ?? null, "dns.status");
    if (!VALID_STATUSES.has(status)) throw new Error(`invalid dns.status ${status}`);
    return {
      qname: asText(dm.get("qname") ?? null, "dns.qname"),
      rrtype: "TXT" as const,
      rrset: asArray(dm.get("rrset") ?? null, "dns.rrset").map((x) => asText(x, "rrset")),
      ttl: asUint(dm.get("ttl") ?? -1, "dns.ttl"),
      resolvers: asArray(dm.get("resolvers") ?? null, "dns.resolvers").map((x) =>
        asText(x, "resolver"),
      ),
      dnssec,
      status: status as DnsEvidenceStatus,
    };
  });

  const spfMap = asMap(m.get("spf") ?? null, "evidence.spf");
  requireExactKeys(spfMap, ["result", "asserted"], [], "evidence.spf");

  const ev: EvidenceRecord = {
    v: asUint(m.get("v") ?? -1, "evidence.v") as 3,
    obj_id: asBytes(m.get("obj_id") ?? null, "evidence.obj_id"),
    raw_hash: asBytes(m.get("raw_hash") ?? null, "evidence.raw_hash"),
    env: {
      mail_from: asText(envMap.get("mail_from") ?? null, "env.mail_from"),
      rcpt_to: asArray(envMap.get("rcpt_to") ?? null, "env.rcpt_to").map((x) =>
        asText(x, "rcpt_to"),
      ),
      client_ip: asText(envMap.get("client_ip") ?? null, "env.client_ip"),
      helo: asText(envMap.get("helo") ?? null, "env.helo"),
    },
    s_recv: asUint(m.get("s_recv") ?? -1, "evidence.s_recv"),
    anchor,
    dns: dnsArr,
    spf: {
      result: asText(spfMap.get("result") ?? null, "spf.result"),
      asserted: asBool(spfMap.get("asserted") ?? null, "spf.asserted"),
    },
    arc: asArray(m.get("arc") ?? null, "evidence.arc").map((x) => asText(x, "arc")),
  };
  validateEvidence(ev);
  return ev;
}

/** §9.3 / INGEST.md §2 leaf = H("ingest-leaf", [obj_id, ctx, digest, s_created]). */
export async function evidenceLeaf(
  crypto: NmCrypto,
  params: {
    objId: Uint8Array;
    ctx: string;
    digest: Uint8Array;
    sCreated: number;
  },
): Promise<Uint8Array> {
  if (params.objId.length !== 16 || params.digest.length !== 32) {
    throw new RangeError("evidenceLeaf requires 16-byte objId and 32-byte digest");
  }
  return domainHash(crypto, "ingest-leaf", [
    params.objId,
    params.ctx,
    params.digest,
    params.sCreated,
  ]);
}
