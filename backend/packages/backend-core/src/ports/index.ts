import type { IngestSigner, SubCert, Grant } from "@nerdmail/nmproto";

export interface StoredObjectMeta {
  readonly key: string;
  readonly ns: string;
  readonly id: string;
  readonly sizeClass: number;
  readonly sCreated: number;
  readonly createdAtMs: number;
}

export interface ListObjectsPage {
  readonly items: readonly StoredObjectMeta[];
  readonly nextCursor: string | null;
}

export interface CertRecord {
  readonly certHashHex: string;
  readonly certIdHex: string;
  readonly role: SubCert["role"];
  readonly certBytes: Uint8Array;
  readonly signature: Uint8Array;
  readonly startSlot: number;
  readonly notAfterSlot: number;
  readonly revoked: boolean;
  readonly parentHex: string;
  readonly grantHashHex: string | null;
}

export interface GrantRecord {
  readonly grantHashHex: string;
  readonly grantBytes: Uint8Array;
  readonly signature: Uint8Array;
  readonly issuerHex: string;
  readonly notAfterSlot: number;
  readonly revoked: boolean;
  readonly parsed?: Grant;
}

export interface OutboundJob {
  readonly id: string;
  readonly objectKey: string;
  readonly mailFrom: string;
  readonly rcptTo: readonly string[];
  readonly certIdHex: string;
  readonly holdUntilUnix: number;
  readonly createdAtUnix: number;
}

export interface ObjectStore {
  get(key: string): Promise<Uint8Array | null>;
  put(key: string, body: Uint8Array, contentType?: string): Promise<void>;
  delete(key: string): Promise<void>;
  head(key: string): Promise<{ size: number } | null>;
}

export interface MetadataStore {
  putObjectMeta(meta: StoredObjectMeta): Promise<void>;
  getObjectMeta(ns: string, id: string): Promise<StoredObjectMeta | null>;
  listObjects(ns: string, afterCursor?: string | null, limit?: number): Promise<ListObjectsPage>;
  deleteObjectMeta(ns: string, id: string): Promise<void>;

  upsertCert(record: CertRecord): Promise<void>;
  getCertByHash(certHashHex: string): Promise<CertRecord | null>;
  getCertById(certIdHex: string): Promise<CertRecord | null>;
  listActiveCerts(slot: number): Promise<readonly CertRecord[]>;
  markCertRevoked(certHashHex: string): Promise<void>;

  upsertGrant(record: GrantRecord): Promise<void>;
  getGrant(grantHashHex: string): Promise<GrantRecord | null>;
  markGrantRevoked(grantHashHex: string): Promise<void>;

  enqueueOutbound(job: OutboundJob): Promise<void>;
  listDueOutbound(nowUnixSec: number): Promise<readonly OutboundJob[]>;
  deleteOutbound(id: string): Promise<void>;

  putPublishedDkim(gen: number, sel: string, payloadJson: string): Promise<void>;
  getPublishedDkim(gen: number, sel: string): Promise<string | null>;
}

export interface StoredLogEntry {
  readonly seq: number;
  readonly entryHashHex: string;
  readonly entryBytes: Uint8Array;
  readonly signature: Uint8Array;
  readonly s: number;
  readonly type: string;
}

export interface StoredManifest {
  readonly manifestBytes: Uint8Array;
  readonly signature: Uint8Array;
  readonly gen: number;
  readonly seq: number;
}

export interface IngestCsr {
  readonly sig_pub: Uint8Array;
  readonly anchor: { readonly slot: number; readonly root: Uint8Array } | null;
  readonly s_created: number;
}

export interface CoordinatorPort {
  checkAndRecordNonce(
    certIdHex: string,
    nonceHex: string,
    slot: number,
    delta: number,
  ): Promise<boolean>;

  checkRelayRateLimit(
    grantHashHex: string,
    limitPerHour: number,
    nowUnixSec: number,
  ): Promise<boolean>;

  getManifest(): Promise<StoredManifest | null>;
  putManifest(manifest: StoredManifest): Promise<{ ok: true } | { ok: false; reason: string }>;

  getLogEntries(afterSeq?: number, limit?: number): Promise<readonly StoredLogEntry[]>;
  getLogHead(): Promise<{ seq: number; hashHex: string }>;
  appendLogEntry(params: {
    entryBytes: Uint8Array;
    entryHashHex: string;
    signature: Uint8Array;
    prevHex: string;
    s: number;
    type: string;
  }): Promise<{ ok: true; seq: number } | { ok: false; reason: string }>;

  getIngestSigner(): Promise<IngestSigner>;
  getIngestCsr(anchor: { slot: number; root: Uint8Array } | null, sCreated: number): Promise<IngestCsr>;
  setActiveIngestCert(certId16: Uint8Array): Promise<void>;
  getActiveIngestCert(): Promise<Uint8Array | null>;

  appendIngestLeaves(leaves: ReadonlyArray<{ leaf: Uint8Array; sCreated: number }>): Promise<void>;
  flushIngestCheckpoint(
    nowSlot: number,
    anchor: { readonly slot: number; readonly root: Uint8Array } | null,
  ): Promise<{ created: boolean; cpSeq?: number; logHeadHex?: string }>;
}

export type RealtimeEvent =
  | { readonly type: "object"; readonly ns: string; readonly id: string; readonly sCreated: number }
  | { readonly type: "log"; readonly seq: number; readonly headHex: string };

export interface RealtimeHubPort {
  broadcast(event: RealtimeEvent): Promise<void>;
}

export interface MailEnvelope {
  readonly mailFrom: string;
  readonly rcptTo: readonly string[];
}

export interface MailSendResult {
  readonly messageId: string;
}

export interface MailSenderPort {
  sendRawMime(envelope: MailEnvelope, rawMime: Uint8Array): Promise<MailSendResult>;
}

export interface OutboundQueueMessage {
  readonly id: string;
  readonly objectKey: string;
  readonly mailFrom: string;
  readonly rcptTo: readonly string[];
}

export interface JobQueuePort<T = OutboundQueueMessage> {
  enqueue(message: T, opts?: { readonly delaySeconds?: number }): Promise<void>;
}

export interface CachePort {
  match(request: Request): Promise<Response | null>;
  put(request: Request, response: Response): Promise<void>;
}

export interface ClockPort {
  nowUnixSec(): number;
}
