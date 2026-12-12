import type {
  CertRecord,
  GrantRecord,
  ListObjectsPage,
  MetadataStore,
  OutboundJob,
  StoredObjectMeta,
} from "@nerdmail/backend-core";
import initSql from "../../migrations/0001_init.sql?raw";

const INIT_STATEMENTS = initSql
  .split(";")
  .map((s) => s.replace(/--[^\n]*/g, "").trim())
  .filter(Boolean);

let schemaInitialized = false;

function toBytes(val: unknown): Uint8Array {
  if (val instanceof Uint8Array) return val;
  if (val instanceof ArrayBuffer) return new Uint8Array(val);
  if (Array.isArray(val)) return new Uint8Array(val);
  throw new Error("unexpected D1 blob representation");
}

export class D1MetadataStore implements MetadataStore {
  constructor(private readonly db: D1Database) {}

  async ensureSchema(): Promise<void> {
    if (schemaInitialized) return;
    await this.db.batch(INIT_STATEMENTS.map((sql) => this.db.prepare(sql)));
    schemaInitialized = true;
  }

  async putObjectMeta(meta: StoredObjectMeta): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO objects (ns, id, key, size_class, s_created, created_at_ms)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(ns, id) DO UPDATE SET
           key = excluded.key,
           size_class = excluded.size_class,
           s_created = excluded.s_created,
           created_at_ms = excluded.created_at_ms`,
      )
      .bind(meta.ns, meta.id, meta.key, meta.sizeClass, meta.sCreated, meta.createdAtMs)
      .run();
  }

  async getObjectMeta(ns: string, id: string): Promise<StoredObjectMeta | null> {
    const row = await this.db
      .prepare(`SELECT ns, id, key, size_class, s_created, created_at_ms FROM objects WHERE ns = ? AND id = ?`)
      .bind(ns, id)
      .first<{
        ns: string;
        id: string;
        key: string;
        size_class: number;
        s_created: number;
        created_at_ms: number;
      }>();
    if (!row) return null;
    return {
      ns: row.ns,
      id: row.id,
      key: row.key,
      sizeClass: row.size_class,
      sCreated: row.s_created,
      createdAtMs: row.created_at_ms,
    };
  }

  async listObjects(
    ns: string,
    afterCursor?: string | null,
    limit = 50,
  ): Promise<ListObjectsPage> {
    const stmt = afterCursor
      ? this.db
          .prepare(
            `SELECT ns, id, key, size_class, s_created, created_at_ms
             FROM objects WHERE ns = ? AND id > ?
             ORDER BY s_created ASC, id ASC LIMIT ?`,
          )
          .bind(ns, afterCursor, limit + 1)
      : this.db
          .prepare(
            `SELECT ns, id, key, size_class, s_created, created_at_ms
             FROM objects WHERE ns = ?
             ORDER BY s_created ASC, id ASC LIMIT ?`,
          )
          .bind(ns, limit + 1);

    const res = await stmt.all<{
      ns: string;
      id: string;
      key: string;
      size_class: number;
      s_created: number;
      created_at_ms: number;
    }>();

    const rows = res.results ?? [];
    const hasMore = rows.length > limit;
    const sliced = hasMore ? rows.slice(0, limit) : rows;
    const items: StoredObjectMeta[] = sliced.map((r) => ({
      ns: r.ns,
      id: r.id,
      key: r.key,
      sizeClass: r.size_class,
      sCreated: r.s_created,
      createdAtMs: r.created_at_ms,
    }));
    const nextCursor = hasMore ? (items[items.length - 1]?.id ?? null) : null;
    return { items, nextCursor };
  }

  async deleteObjectMeta(ns: string, id: string): Promise<void> {
    await this.db.prepare(`DELETE FROM objects WHERE ns = ? AND id = ?`).bind(ns, id).run();
  }

  async upsertCert(record: CertRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO certs (cert_hash, cert_id, role, cert_bytes, signature, start_slot, not_after_slot, revoked, parent_hex, grant_hash)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(cert_hash) DO UPDATE SET
           revoked = excluded.revoked`,
      )
      .bind(
        record.certHashHex,
        record.certIdHex,
        record.role,
        record.certBytes,
        record.signature,
        record.startSlot,
        record.notAfterSlot,
        record.revoked ? 1 : 0,
        record.parentHex,
        record.grantHashHex,
      )
      .run();
  }

  private mapCertRow(row: {
    cert_hash: string;
    cert_id: string;
    role: string;
    cert_bytes: unknown;
    signature: unknown;
    start_slot: number;
    not_after_slot: number;
    revoked: number;
    parent_hex: string;
    grant_hash: string | null;
  }): CertRecord {
    return {
      certHashHex: row.cert_hash,
      certIdHex: row.cert_id,
      role: row.role as CertRecord["role"],
      certBytes: toBytes(row.cert_bytes),
      signature: toBytes(row.signature),
      startSlot: row.start_slot,
      notAfterSlot: row.not_after_slot,
      revoked: row.revoked !== 0,
      parentHex: row.parent_hex,
      grantHashHex: row.grant_hash,
    };
  }

  async getCertByHash(certHashHex: string): Promise<CertRecord | null> {
    const row = await this.db
      .prepare(`SELECT * FROM certs WHERE cert_hash = ?`)
      .bind(certHashHex)
      .first<Parameters<D1MetadataStore["mapCertRow"]>[0]>();
    return row ? this.mapCertRow(row) : null;
  }

  async getCertById(certIdHex: string): Promise<CertRecord | null> {
    const row = await this.db
      .prepare(`SELECT * FROM certs WHERE cert_id = ?`)
      .bind(certIdHex)
      .first<Parameters<D1MetadataStore["mapCertRow"]>[0]>();
    return row ? this.mapCertRow(row) : null;
  }

  async listActiveCerts(slot: number): Promise<readonly CertRecord[]> {
    const res = await this.db
      .prepare(
        `SELECT * FROM certs WHERE revoked = 0 AND start_slot <= ? AND not_after_slot > ?`,
      )
      .bind(slot, slot)
      .all<Parameters<D1MetadataStore["mapCertRow"]>[0]>();
    return (res.results ?? []).map((r) => this.mapCertRow(r));
  }

  async markCertRevoked(certHashHex: string): Promise<void> {
    const visited = new Set<string>();
    const queue: string[] = [certHashHex];
    while (queue.length > 0) {
      const curHash = queue.shift()!;
      if (visited.has(curHash)) continue;
      visited.add(curHash);
      const rec = await this.getCertByHash(curHash);
      if (!rec) continue;
      await this.db
        .prepare(`UPDATE certs SET revoked = 1 WHERE cert_hash = ?`)
        .bind(curHash)
        .run();

      // §6.5 Cascade to descendant certs
      const children = await this.db
        .prepare(`SELECT cert_hash FROM certs WHERE parent_hex = ? OR parent_hex = ?`)
        .bind(rec.certHashHex, rec.certIdHex)
        .all<{ cert_hash: string }>();
      for (const row of children.results ?? []) {
        if (!visited.has(row.cert_hash)) queue.push(row.cert_hash);
      }

      // §6.5 Cascade to grants issued by this cert and agent certs bound to them
      const issuedGrants = await this.db
        .prepare(`SELECT grant_hash FROM grants WHERE issuer_hex = ? OR issuer_hex = ?`)
        .bind(rec.certHashHex, rec.certIdHex)
        .all<{ grant_hash: string }>();
      for (const g of issuedGrants.results ?? []) {
        await this.markGrantRevoked(g.grant_hash);
        const boundCerts = await this.db
          .prepare(`SELECT cert_hash FROM certs WHERE grant_hash = ?`)
          .bind(g.grant_hash)
          .all<{ cert_hash: string }>();
        for (const c of boundCerts.results ?? []) {
          if (!visited.has(c.cert_hash)) queue.push(c.cert_hash);
        }
      }
    }
  }

  async upsertGrant(record: GrantRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO grants (grant_hash, grant_bytes, signature, issuer_hex, not_after_slot, revoked)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(grant_hash) DO UPDATE SET
           revoked = excluded.revoked`,
      )
      .bind(
        record.grantHashHex,
        record.grantBytes,
        record.signature,
        record.issuerHex,
        record.notAfterSlot,
        record.revoked ? 1 : 0,
      )
      .run();
  }

  async getGrant(grantHashHex: string): Promise<GrantRecord | null> {
    const row = await this.db
      .prepare(`SELECT * FROM grants WHERE grant_hash = ?`)
      .bind(grantHashHex)
      .first<{
        grant_hash: string;
        grant_bytes: unknown;
        signature: unknown;
        issuer_hex: string;
        not_after_slot: number;
        revoked: number;
      }>();
    if (!row) return null;
    return {
      grantHashHex: row.grant_hash,
      grantBytes: toBytes(row.grant_bytes),
      signature: toBytes(row.signature),
      issuerHex: row.issuer_hex,
      notAfterSlot: row.not_after_slot,
      revoked: row.revoked !== 0,
    };
  }

  async markGrantRevoked(grantHashHex: string): Promise<void> {
    await this.db
      .prepare(`UPDATE grants SET revoked = 1 WHERE grant_hash = ?`)
      .bind(grantHashHex)
      .run();
  }

  async enqueueOutbound(job: OutboundJob): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO outbound_queue (id, object_key, mail_from, rcpt_to_json, cert_id_hex, hold_until_unix, created_at_unix)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        job.id,
        job.objectKey,
        job.mailFrom,
        JSON.stringify(job.rcptTo),
        job.certIdHex,
        job.holdUntilUnix,
        job.createdAtUnix,
      )
      .run();
  }

  async listDueOutbound(nowUnixSec: number): Promise<readonly OutboundJob[]> {
    const res = await this.db
      .prepare(`SELECT * FROM outbound_queue WHERE hold_until_unix <= ?`)
      .bind(nowUnixSec)
      .all<{
        id: string;
        object_key: string;
        mail_from: string;
        rcpt_to_json: string;
        cert_id_hex: string;
        hold_until_unix: number;
        created_at_unix: number;
      }>();
    return (res.results ?? []).map((r) => ({
      id: r.id,
      objectKey: r.object_key,
      mailFrom: r.mail_from,
      rcptTo: JSON.parse(r.rcpt_to_json) as string[],
      certIdHex: r.cert_id_hex,
      holdUntilUnix: r.hold_until_unix,
      createdAtUnix: r.created_at_unix,
    }));
  }

  async deleteOutbound(id: string): Promise<void> {
    await this.db.prepare(`DELETE FROM outbound_queue WHERE id = ?`).bind(id).run();
  }

  async putPublishedDkim(gen: number, sel: string, payloadJson: string): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO dkim_published (gen, sel, payload_json)
         VALUES (?, ?, ?)
         ON CONFLICT(gen, sel) DO UPDATE SET payload_json = excluded.payload_json`,
      )
      .bind(gen, sel, payloadJson)
      .run();
  }

  async getPublishedDkim(gen: number, sel: string): Promise<string | null> {
    const row = await this.db
      .prepare(`SELECT payload_json FROM dkim_published WHERE gen = ? AND sel = ?`)
      .bind(gen, sel)
      .first<{ payload_json: string }>();
    return row?.payload_json ?? null;
  }
}
