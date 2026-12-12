import {
  CHECKPOINT_INTERVAL,
  checkpointHash,
  checkpointSigInput,
  encodeCbor,
  encodeCheckpoint,
  encodeLogEntry,
  equalBytes,
  hexDecode,
  hexEncode,
  logEntryHash,
  logSigInput,
  mth,
  type IngestSigner,
  type NmCrypto,
} from "@nerdmail/nmproto";
import type {
  CertRecord,
  ClockPort,
  CoordinatorPort,
  GrantRecord,
  IngestCsr,
  JobQueuePort,
  ListObjectsPage,
  MailEnvelope,
  MailSendResult,
  MailSenderPort,
  MetadataStore,
  ObjectStore,
  OutboundJob,
  OutboundQueueMessage,
  RealtimeEvent,
  RealtimeHubPort,
  StoredLogEntry,
  StoredManifest,
  StoredObjectMeta,
} from "../ports/index.ts";

export class InMemoryObjectStore implements ObjectStore {
  private readonly store = new Map<string, Uint8Array>();

  async get(key: string): Promise<Uint8Array | null> {
    return this.store.get(key)?.slice() ?? null;
  }

  async put(key: string, body: Uint8Array): Promise<void> {
    this.store.set(key, body.slice());
  }

  async delete(key: string): Promise<void> {
    this.store.delete(key);
  }

  async head(key: string): Promise<{ size: number } | null> {
    const v = this.store.get(key);
    return v ? { size: v.length } : null;
  }
}

export class InMemoryMetadataStore implements MetadataStore {
  private readonly objects = new Map<string, StoredObjectMeta>();
  private readonly certsByHash = new Map<string, CertRecord>();
  private readonly certsById = new Map<string, CertRecord>();
  private readonly grants = new Map<string, GrantRecord>();
  private readonly outbound = new Map<string, OutboundJob>();
  private readonly dkim = new Map<string, string>();

  async putObjectMeta(meta: StoredObjectMeta): Promise<void> {
    this.objects.set(`${meta.ns}:${meta.id}`, meta);
  }

  async getObjectMeta(ns: string, id: string): Promise<StoredObjectMeta | null> {
    return this.objects.get(`${ns}:${id}`) ?? null;
  }

  async listObjects(
    ns: string,
    afterCursor?: string | null,
    limit = 50,
  ): Promise<ListObjectsPage> {
    const matching = Array.from(this.objects.values())
      .filter((o) => o.ns === ns)
      .sort((a, b) => a.sCreated - b.sCreated || a.id.localeCompare(b.id));
    const startIdx = afterCursor
      ? matching.findIndex((o) => o.id > afterCursor)
      : 0;
    if (startIdx < 0) return { items: [], nextCursor: null };
    const items = matching.slice(startIdx, startIdx + limit);
    const nextCursor =
      startIdx + limit < matching.length ? (items[items.length - 1]?.id ?? null) : null;
    return { items, nextCursor };
  }

  async deleteObjectMeta(ns: string, id: string): Promise<void> {
    this.objects.delete(`${ns}:${id}`);
  }

  async upsertCert(record: CertRecord): Promise<void> {
    this.certsByHash.set(record.certHashHex, record);
    this.certsById.set(record.certIdHex, record);
  }

  async getCertByHash(certHashHex: string): Promise<CertRecord | null> {
    return this.certsByHash.get(certHashHex) ?? null;
  }

  async getCertById(certIdHex: string): Promise<CertRecord | null> {
    return this.certsById.get(certIdHex) ?? null;
  }

  async listActiveCerts(slot: number): Promise<readonly CertRecord[]> {
    return Array.from(this.certsByHash.values()).filter(
      (c) => !c.revoked && c.startSlot <= slot && slot < c.notAfterSlot,
    );
  }

  async markCertRevoked(certHashHex: string): Promise<void> {
    const visited = new Set<string>();
    const queue: string[] = [certHashHex];
    while (queue.length > 0) {
      const curHash = queue.shift()!;
      if (visited.has(curHash)) continue;
      visited.add(curHash);
      const rec = this.certsByHash.get(curHash);
      if (!rec) continue;
      const updated = { ...rec, revoked: true };
      this.certsByHash.set(curHash, updated);
      this.certsById.set(rec.certIdHex, updated);

      // §6.5 Cascade to descendant certs
      for (const child of this.certsByHash.values()) {
        if (
          !visited.has(child.certHashHex) &&
          (child.parentHex === rec.certHashHex || child.parentHex === rec.certIdHex)
        ) {
          queue.push(child.certHashHex);
        }
      }
      // §6.5 Cascade to grants issued by this cert and any agent certs under them
      for (const [gHash, gRec] of this.grants.entries()) {
        if (gRec.issuerHex === rec.certHashHex || gRec.issuerHex === rec.certIdHex) {
          if (!gRec.revoked) {
            this.grants.set(gHash, { ...gRec, revoked: true });
          }
          for (const child of this.certsByHash.values()) {
            if (!visited.has(child.certHashHex) && child.grantHashHex === gHash) {
              queue.push(child.certHashHex);
            }
          }
        }
      }
    }
  }

  async upsertGrant(record: GrantRecord): Promise<void> {
    this.grants.set(record.grantHashHex, record);
  }

  async getGrant(grantHashHex: string): Promise<GrantRecord | null> {
    return this.grants.get(grantHashHex) ?? null;
  }

  async markGrantRevoked(grantHashHex: string): Promise<void> {
    const rec = this.grants.get(grantHashHex);
    if (rec) {
      this.grants.set(grantHashHex, { ...rec, revoked: true });
    }
  }

  async enqueueOutbound(job: OutboundJob): Promise<void> {
    this.outbound.set(job.id, job);
  }

  async listDueOutbound(nowUnixSec: number): Promise<readonly OutboundJob[]> {
    return Array.from(this.outbound.values()).filter((j) => j.holdUntilUnix <= nowUnixSec);
  }

  async deleteOutbound(id: string): Promise<void> {
    this.outbound.delete(id);
  }

  async putPublishedDkim(gen: number, sel: string, payloadJson: string): Promise<void> {
    this.dkim.set(`${gen}:${sel}`, payloadJson);
  }

  async getPublishedDkim(gen: number, sel: string): Promise<string | null> {
    return this.dkim.get(`${gen}:${sel}`) ?? null;
  }
}

export class InMemoryCoordinator implements CoordinatorPort {
  private readonly nonces = new Map<string, number>();
  private readonly rateCounts = new Map<string, number>();
  private manifest: StoredManifest | null = null;
  private readonly logs: StoredLogEntry[] = [];
  private ingestKey: { sk: number; pub: Uint8Array } | null = null;
  private activeIngestCert: Uint8Array | null = null;
  private readonly pendingLeaves: Array<{ leaf: Uint8Array; sCreated: number }> = [];
  private cpCount = 0;
  private prevCpHash: Uint8Array = new Uint8Array(32);
  private lastCpTo = 0;

  constructor(private readonly crypto: NmCrypto) {}

  async checkAndRecordNonce(
    certIdHex: string,
    nonceHex: string,
    slot: number,
    delta: number,
  ): Promise<boolean> {
    const cutoff = slot - 2 * delta;
    for (const [k, s] of this.nonces.entries()) {
      if (s < cutoff) this.nonces.delete(k);
    }
    const key = `${certIdHex}:${nonceHex}`;
    if (this.nonces.has(key)) return false;
    this.nonces.set(key, slot);
    return true;
  }

  async checkRelayRateLimit(
    grantHashHex: string,
    limitPerHour: number,
    nowUnixSec: number,
  ): Promise<boolean> {
    const hourBucket = Math.floor(nowUnixSec / 3600);
    const key = `${grantHashHex}:${hourBucket}`;
    const cur = this.rateCounts.get(key) ?? 0;
    if (cur >= limitPerHour) return false;
    this.rateCounts.set(key, cur + 1);
    return true;
  }

  async getManifest(): Promise<StoredManifest | null> {
    return this.manifest;
  }

  async putManifest(
    manifest: StoredManifest,
  ): Promise<{ ok: true } | { ok: false; reason: string }> {
    if (this.manifest) {
      if (manifest.gen < this.manifest.gen) return { ok: false, reason: "gen rollback" };
      if (manifest.gen === this.manifest.gen && manifest.seq <= this.manifest.seq) {
        return { ok: false, reason: "seq must advance" };
      }
    }
    this.manifest = manifest;
    return { ok: true };
  }

  async getLogEntries(afterSeq = 0, limit = 100): Promise<readonly StoredLogEntry[]> {
    return this.logs.filter((e) => e.seq > afterSeq).slice(0, limit);
  }

  async getLogHead(): Promise<{ seq: number; hashHex: string }> {
    const last = this.logs[this.logs.length - 1];
    return {
      seq: last?.seq ?? 0,
      hashHex: last?.entryHashHex ?? "00".repeat(32),
    };
  }

  async appendLogEntry(params: {
    entryBytes: Uint8Array;
    entryHashHex: string;
    signature: Uint8Array;
    prevHex: string;
    s: number;
    type: string;
  }): Promise<{ ok: true; seq: number } | { ok: false; reason: string }> {
    const last = this.logs[this.logs.length - 1];
    const expectedPrev = last?.entryHashHex ?? "00".repeat(32);
    if (params.prevHex !== expectedPrev) {
      return { ok: false, reason: "prev mismatch" };
    }
    if (last && params.s < last.s) {
      return { ok: false, reason: "non-monotonic s" };
    }
    const seq = (last?.seq ?? 0) + 1;
    this.logs.push({
      seq,
      entryHashHex: params.entryHashHex,
      entryBytes: params.entryBytes.slice(),
      signature: params.signature.slice(),
      s: params.s,
      type: params.type,
    });
    return { ok: true, seq };
  }

  async getIngestSigner(): Promise<IngestSigner> {
    if (!this.ingestKey) {
      this.ingestKey = await this.crypto.edGenerate("ingest");
    }
    const key = this.ingestKey;
    return {
      pub: key.pub,
      sign: (msg) => this.crypto.edSign(key.sk, msg),
    };
  }

  async getIngestCsr(
    anchor: { slot: number; root: Uint8Array } | null,
    sCreated: number,
  ): Promise<IngestCsr> {
    const signer = await this.getIngestSigner();
    return { sig_pub: signer.pub, anchor, s_created: sCreated };
  }

  async setActiveIngestCert(certId16: Uint8Array): Promise<void> {
    this.activeIngestCert = certId16.slice();
  }

  async getActiveIngestCert(): Promise<Uint8Array | null> {
    return this.activeIngestCert;
  }

  async appendIngestLeaves(
    leaves: ReadonlyArray<{ leaf: Uint8Array; sCreated: number }>,
  ): Promise<void> {
    this.pendingLeaves.push(...leaves);
  }

  async flushIngestCheckpoint(
    nowSlot: number,
    anchor: { readonly slot: number; readonly root: Uint8Array } | null,
  ): Promise<{ created: boolean; cpSeq?: number; logHeadHex?: string }> {
    if (this.pendingLeaves.length === 0) return { created: false };
    const signer = await this.getIngestSigner();
    const ingestCertId =
      this.activeIngestCert ?? (await this.crypto.sha256(signer.pub)).subarray(0, 16);

    const minSlot = Math.min(...this.pendingLeaves.map((l) => l.sCreated));
    const sFrom = Math.max(this.lastCpTo, minSlot);
    const sTo = Math.min(sFrom + CHECKPOINT_INTERVAL, Math.max(sFrom + 1, nowSlot));
    const leafHashes = this.pendingLeaves.map((l) => l.leaf);
    const root = await mth(this.crypto, leafHashes);

    const cp = {
      ingest_cert: ingestCertId,
      n: this.cpCount,
      prev: this.prevCpHash,
      s_from: sFrom,
      s_to: sTo,
      root,
      anchor,
    };
    const cpCbor = encodeCheckpoint(cp);
    const cpHash = await checkpointHash(this.crypto, cpCbor);
    const cpSig = await signer.sign(checkpointSigInput(cpCbor));

    const head = await this.getLogHead();
    const entryBytes = encodeLogEntry({
      prev: hexDecode(head.hashHex),
      s: nowSlot,
      type: "ingest_cp",
      body: encodeCbor({ cp: cpCbor, sig: cpSig }),
    });
    const eHash = await logEntryHash(this.crypto, entryBytes);
    const eHashHex = hexEncode(eHash);
    const eSig = await signer.sign(logSigInput(entryBytes));

    const res = await this.appendLogEntry({
      entryBytes,
      entryHashHex: eHashHex,
      signature: eSig,
      prevHex: head.hashHex,
      s: nowSlot,
      type: "ingest_cp",
    });
    if (!res.ok) return { created: false };

    this.pendingLeaves.length = 0;
    this.cpCount++;
    this.prevCpHash = cpHash;
    this.lastCpTo = sTo;
    return { created: true, cpSeq: res.seq, logHeadHex: eHashHex };
  }
}

export class InMemoryRealtimeHub implements RealtimeHubPort {
  public readonly events: RealtimeEvent[] = [];

  async broadcast(event: RealtimeEvent): Promise<void> {
    this.events.push(event);
  }
}

export class InMemoryMailSender implements MailSenderPort {
  public readonly sent: Array<{ envelope: MailEnvelope; rawMime: Uint8Array }> = [];

  async sendRawMime(envelope: MailEnvelope, rawMime: Uint8Array): Promise<MailSendResult> {
    this.sent.push({ envelope, rawMime: rawMime.slice() });
    return { messageId: `mock-${this.sent.length}` };
  }
}

export class InMemoryJobQueue<T = OutboundQueueMessage> implements JobQueuePort<T> {
  public readonly messages: Array<{ message: T; delaySeconds?: number }> = [];

  async enqueue(message: T, opts?: { readonly delaySeconds?: number }): Promise<void> {
    this.messages.push({ message, delaySeconds: opts?.delaySeconds });
  }
}

export class FixedClock implements ClockPort {
  constructor(public unixSec: number) {}
  nowUnixSec(): number {
    return this.unixSec;
  }
}

export { equalBytes };
