import { DurableObject } from "cloudflare:workers";
import type {
  CoordinatorPort,
  IngestCsr,
  StoredLogEntry,
  StoredManifest,
} from "@nerdmail/backend-core";
import {
  base64Decode,
  base64Encode,
  CHECKPOINT_INTERVAL,
  encodeCbor,
  encodeCheckpoint,
  encodeLogEntry,
  hexDecode,
  hexEncode,
  utf8Encode,
  type IngestSigner,
} from "@nerdmail/nmproto";

function toAb(u8: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(u8.length);
  copy.set(u8);
  return copy;
}

async function sha256Bytes(data: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", toAb(data)));
}

function merkleNode(left: Uint8Array, right: Uint8Array): Promise<Uint8Array> {
  const buf = new Uint8Array(1 + left.length + right.length);
  buf[0] = 0x01;
  buf.set(left, 1);
  buf.set(right, 1 + left.length);
  return sha256Bytes(buf);
}

async function computeMth(leaves: readonly Uint8Array[]): Promise<Uint8Array> {
  if (leaves.length === 0) return sha256Bytes(new Uint8Array(0));
  if (leaves.length === 1) return leaves[0]!;
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  const left = await computeMth(leaves.slice(0, k));
  const right = await computeMth(leaves.slice(k));
  return merkleNode(left, right);
}

/**
 * Single-writer SQLite Durable Object handling:
 * - Atomic request nonce replay checks (§14.2)
 * - Relay rate limiting (§13.2)
 * - Manifest storage with monotonic (gen, seq) (§16.1)
 * - Append-only signed log (§16.2)
 * - Ephemeral ingest Ed25519 keypair + ingest leaves + §9.3 checkpoints
 */
export class CoordinatorDO extends DurableObject {
  private ingestKey: CryptoKey | null = null;
  private ingestPubBytes: Uint8Array | null = null;

  constructor(ctx: DurableObjectState, env: Cloudflare.Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS nonces (
          cert_id TEXT NOT NULL,
          nonce TEXT NOT NULL,
          slot INTEGER NOT NULL,
          PRIMARY KEY (cert_id, nonce)
        );
        CREATE INDEX IF NOT EXISTS idx_nonces_slot ON nonces (slot);

        CREATE TABLE IF NOT EXISTS rate_limits (
          bucket_key TEXT PRIMARY KEY,
          cnt INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS kv_state (
          k TEXT PRIMARY KEY,
          v TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS log_entries (
          seq INTEGER PRIMARY KEY AUTOINCREMENT,
          entry_hash TEXT NOT NULL UNIQUE,
          entry_b64 TEXT NOT NULL,
          sig_b64 TEXT NOT NULL,
          s INTEGER NOT NULL,
          type TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS ingest_leaves (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          leaf_b64 TEXT NOT NULL,
          s_created INTEGER NOT NULL
        );
      `);
    });
  }

  private async ensureIngestKey(): Promise<{ privateKey: CryptoKey; pubBytes: Uint8Array }> {
    if (this.ingestKey && this.ingestPubBytes) {
      return { privateKey: this.ingestKey, pubBytes: this.ingestPubBytes };
    }
    const stored = await this.ctx.storage.get<{ pkcs8: Uint8Array; pub: Uint8Array }>(
      "ingest_keypair_bytes",
    );
    if (stored) {
      const privateKey = await globalThis.crypto.subtle.importKey(
        "pkcs8",
        toAb(stored.pkcs8),
        "Ed25519",
        false,
        ["sign"],
      );
      this.ingestKey = privateKey;
      this.ingestPubBytes = new Uint8Array(stored.pub);
      return { privateKey, pubBytes: this.ingestPubBytes };
    }
    const kp = (await globalThis.crypto.subtle.generateKey("Ed25519", true, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    const pkcs8 = new Uint8Array(await globalThis.crypto.subtle.exportKey("pkcs8", kp.privateKey));
    const spki = new Uint8Array(await globalThis.crypto.subtle.exportKey("spki", kp.publicKey));
    const pub = spki.slice(-32);
    await this.ctx.storage.put("ingest_keypair_bytes", { pkcs8, pub });
    const nonExtractable = await globalThis.crypto.subtle.importKey(
      "pkcs8",
      toAb(pkcs8),
      "Ed25519",
      false,
      ["sign"],
    );
    this.ingestKey = nonExtractable;
    this.ingestPubBytes = pub;
    return { privateKey: nonExtractable, pubBytes: pub };
  }

  private getKv(k: string): string | null {
    const rows = this.ctx.storage.sql
      .exec<{ v: string }>(`SELECT v FROM kv_state WHERE k = ?`, k)
      .toArray();
    return rows[0]?.v ?? null;
  }

  private setKv(k: string, v: string): void {
    this.ctx.storage.sql.exec(
      `INSERT INTO kv_state (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`,
      k,
      v,
    );
  }

  async checkAndRecordNonce(
    certIdHex: string,
    nonceHex: string,
    slot: number,
    delta: number,
  ): Promise<boolean> {
    this.ctx.storage.sql.exec(`DELETE FROM nonces WHERE slot < ?`, slot - 2 * delta);
    const existing = this.ctx.storage.sql
      .exec<{ slot: number }>(
        `SELECT slot FROM nonces WHERE cert_id = ? AND nonce = ?`,
        certIdHex,
        nonceHex,
      )
      .toArray();
    if (existing.length > 0) return false;
    this.ctx.storage.sql.exec(
      `INSERT INTO nonces (cert_id, nonce, slot) VALUES (?, ?, ?)`,
      certIdHex,
      nonceHex,
      slot,
    );
    return true;
  }

  async checkRelayRateLimit(
    grantHashHex: string,
    limitPerHour: number,
    nowUnixSec: number,
  ): Promise<boolean> {
    const hourBucket = Math.floor(nowUnixSec / 3600);
    const key = `${grantHashHex}:${hourBucket}`;
    const rows = this.ctx.storage.sql
      .exec<{ cnt: number }>(`SELECT cnt FROM rate_limits WHERE bucket_key = ?`, key)
      .toArray();
    const cur = rows[0]?.cnt ?? 0;
    if (cur >= limitPerHour) return false;
    this.ctx.storage.sql.exec(
      `INSERT INTO rate_limits (bucket_key, cnt) VALUES (?, 1)
       ON CONFLICT(bucket_key) DO UPDATE SET cnt = cnt + 1`,
      key,
    );
    return true;
  }

  async getManifest(): Promise<{
    manifest_b64: string;
    sig_b64: string;
    gen: number;
    seq: number;
  } | null> {
    const raw = this.getKv("manifest");
    return raw ? (JSON.parse(raw) as { manifest_b64: string; sig_b64: string; gen: number; seq: number }) : null;
  }

  async putManifest(m: {
    manifest_b64: string;
    sig_b64: string;
    gen: number;
    seq: number;
  }): Promise<{ ok: true } | { ok: false; reason: string }> {
    const existing = await this.getManifest();
    if (existing) {
      if (m.gen < existing.gen) return { ok: false, reason: "gen rollback" };
      if (m.gen === existing.gen && m.seq <= existing.seq) {
        return { ok: false, reason: "seq must advance" };
      }
    }
    this.setKv("manifest", JSON.stringify(m));
    return { ok: true };
  }

  async getLogHead(): Promise<{ seq: number; hashHex: string }> {
    const rows = this.ctx.storage.sql
      .exec<{ seq: number; entry_hash: string }>(
        `SELECT seq, entry_hash FROM log_entries ORDER BY seq DESC LIMIT 1`,
      )
      .toArray();
    const last = rows[0];
    return {
      seq: last?.seq ?? 0,
      hashHex: last?.entry_hash ?? "00".repeat(32),
    };
  }

  async getLogEntries(afterSeq = 0, limit = 100): Promise<
    Array<{
      seq: number;
      entryHashHex: string;
      entry_b64: string;
      sig_b64: string;
      s: number;
      type: string;
    }>
  > {
    return this.ctx.storage.sql
      .exec<{
        seq: number;
        entry_hash: string;
        entry_b64: string;
        sig_b64: string;
        s: number;
        type: string;
      }>(
        `SELECT seq, entry_hash, entry_b64, sig_b64, s, type
         FROM log_entries WHERE seq > ? ORDER BY seq ASC LIMIT ?`,
        afterSeq,
        limit,
      )
      .toArray()
      .map((r) => ({
        seq: r.seq,
        entryHashHex: r.entry_hash,
        entry_b64: r.entry_b64,
        sig_b64: r.sig_b64,
        s: r.s,
        type: r.type,
      }));
  }

  async appendLogEntry(params: {
    entry_b64: string;
    entryHashHex: string;
    sig_b64: string;
    prevHex: string;
    s: number;
    type: string;
  }): Promise<{ ok: true; seq: number } | { ok: false; reason: string }> {
    const head = await this.getLogHead();
    if (params.prevHex !== head.hashHex) {
      return { ok: false, reason: "prev mismatch" };
    }
    const rows = this.ctx.storage.sql
      .exec<{ s: number }>(`SELECT s FROM log_entries ORDER BY seq DESC LIMIT 1`)
      .toArray();
    const lastS = rows[0]?.s;
    if (lastS !== undefined && params.s < lastS) {
      return { ok: false, reason: "non-monotonic s" };
    }

    this.ctx.storage.sql.exec(
      `INSERT INTO log_entries (entry_hash, entry_b64, sig_b64, s, type) VALUES (?, ?, ?, ?, ?)`,
      params.entryHashHex,
      params.entry_b64,
      params.sig_b64,
      params.s,
      params.type,
    );
    const nextHead = await this.getLogHead();
    return { ok: true, seq: nextHead.seq };
  }

  async getIngestPubB64(): Promise<string> {
    const { pubBytes } = await this.ensureIngestKey();
    return base64Encode(pubBytes);
  }

  async signIngest(msgB64: string): Promise<string> {
    const { privateKey } = await this.ensureIngestKey();
    const msg = base64Decode(msgB64);
    const sig = new Uint8Array(
      await globalThis.crypto.subtle.sign("Ed25519", privateKey, toAb(msg)),
    );
    return base64Encode(sig);
  }

  async setActiveIngestCert(certIdB64: string): Promise<void> {
    this.setKv("active_ingest_cert", certIdB64);
  }

  async getActiveIngestCert(): Promise<string | null> {
    return this.getKv("active_ingest_cert");
  }

  async appendIngestLeaves(
    leaves: Array<{ leaf_b64: string; s_created: number }>,
  ): Promise<void> {
    for (const l of leaves) {
      this.ctx.storage.sql.exec(
        `INSERT INTO ingest_leaves (leaf_b64, s_created) VALUES (?, ?)`,
        l.leaf_b64,
        l.s_created,
      );
    }
  }

  async flushIngestCheckpoint(
    nowSlot: number,
    anchor: { slot: number; root_b64: string } | null,
  ): Promise<{ created: boolean; cpSeq?: number; logHeadHex?: string }> {
    const leafRows = this.ctx.storage.sql
      .exec<{ id: number; leaf_b64: string; s_created: number }>(
        `SELECT id, leaf_b64, s_created FROM ingest_leaves ORDER BY id ASC`,
      )
      .toArray();
    if (leafRows.length === 0) return { created: false };

    const { privateKey, pubBytes } = await this.ensureIngestKey();
    const activeCertB64 = this.getKv("active_ingest_cert");
    const ingestCertId = activeCertB64
      ? base64Decode(activeCertB64)
      : (await sha256Bytes(pubBytes)).subarray(0, 16);

    const cpStateRaw = this.getKv("cp_state");
    const cpState = cpStateRaw
      ? (JSON.parse(cpStateRaw) as { n: number; prevHex: string; lastTo: number })
      : { n: 0, prevHex: "00".repeat(32), lastTo: 0 };

    const minSlot = Math.min(...leafRows.map((l) => l.s_created));
    const sFrom = Math.max(cpState.lastTo, minSlot);
    const sTo = Math.min(sFrom + CHECKPOINT_INTERVAL, Math.max(sFrom + 1, nowSlot));
    const leaves = leafRows.map((l) => base64Decode(l.leaf_b64));
    const root = await computeMth(leaves);

    const cp = {
      ingest_cert: ingestCertId,
      n: cpState.n,
      prev: hexDecode(cpState.prevHex),
      s_from: sFrom,
      s_to: sTo,
      root,
      anchor: anchor ? { slot: anchor.slot, root: base64Decode(anchor.root_b64) } : null,
    };
    const cpCbor = encodeCheckpoint(cp);
    const cpHash = await sha256Bytes(encodeCbor(["nm/v3/h/ingest-cp", cpCbor]));
    const cpSigInput = encodeCbor(["nm/v3/sig/ingest-cp", cpCbor]);
    const cpSig = new Uint8Array(
      await globalThis.crypto.subtle.sign("Ed25519", privateKey, toAb(cpSigInput)),
    );

    const head = await this.getLogHead();
    const entryBytes = encodeLogEntry({
      prev: hexDecode(head.hashHex),
      s: nowSlot,
      type: "ingest_cp",
      body: encodeCbor({ cp: cpCbor, sig: cpSig }),
    });
    const entryHashHex = hexEncode(await sha256Bytes(encodeCbor(["nm/v3/h/log", entryBytes])));
    const entrySigInput = encodeCbor(["nm/v3/sig/log", entryBytes]);
    const entrySig = new Uint8Array(
      await globalThis.crypto.subtle.sign("Ed25519", privateKey, toAb(entrySigInput)),
    );

    const res = await this.appendLogEntry({
      entry_b64: base64Encode(entryBytes),
      entryHashHex,
      sig_b64: base64Encode(entrySig),
      prevHex: head.hashHex,
      s: nowSlot,
      type: "ingest_cp",
    });
    if (!res.ok) return { created: false };

    const maxId = leafRows[leafRows.length - 1]!.id;
    this.ctx.storage.sql.exec(`DELETE FROM ingest_leaves WHERE id <= ?`, maxId);
    this.setKv(
      "cp_state",
      JSON.stringify({ n: cpState.n + 1, prevHex: hexEncode(cpHash), lastTo: sTo }),
    );
    return { created: true, cpSeq: res.seq, logHeadHex: entryHashHex };
  }

  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const action = url.pathname.replace(/^\/+/, "");
    const body = request.method === "POST" ? ((await request.json()) as Record<string, unknown>) : {};

    switch (action) {
      case "nonce":
        return Response.json({
          ok: await this.checkAndRecordNonce(
            String(body.certIdHex),
            String(body.nonceHex),
            Number(body.slot),
            Number(body.delta),
          ),
        });
      case "rate":
        return Response.json({
          ok: await this.checkRelayRateLimit(
            String(body.grantHashHex),
            Number(body.limitPerHour),
            Number(body.nowUnixSec),
          ),
        });
      case "manifest/get":
        return Response.json({ manifest: await this.getManifest() });
      case "manifest/put":
        return Response.json(
          await this.putManifest(
            body as { manifest_b64: string; sig_b64: string; gen: number; seq: number },
          ),
        );
      case "log/head":
        return Response.json(await this.getLogHead());
      case "log/get":
        return Response.json({
          entries: await this.getLogEntries(
            Number(url.searchParams.get("after") ?? 0),
            Number(url.searchParams.get("limit") ?? 100),
          ),
        });
      case "log/append":
        return Response.json(
          await this.appendLogEntry(
            body as {
              entry_b64: string;
              entryHashHex: string;
              sig_b64: string;
              prevHex: string;
              s: number;
              type: string;
            },
          ),
        );
      case "ingest/pub":
        return Response.json({ pub_b64: await this.getIngestPubB64() });
      case "ingest/sign":
        return Response.json({ sig_b64: await this.signIngest(String(body.msg_b64)) });
      case "ingest/cert/set":
        await this.setActiveIngestCert(String(body.certIdB64));
        return Response.json({ ok: true });
      case "ingest/cert/get":
        return Response.json({ certIdB64: await this.getActiveIngestCert() });
      case "ingest/leaves":
        await this.appendIngestLeaves(
          body.leaves as Array<{ leaf_b64: string; s_created: number }>,
        );
        return Response.json({ ok: true });
      case "ingest/flush":
        return Response.json(
          await this.flushIngestCheckpoint(
            Number(body.nowSlot),
            (body.anchor as { slot: number; root_b64: string } | null) ?? null,
          ),
        );
      default:
        return new Response("not found", { status: 404 });
    }
  }
}

export class DoCoordinatorAdapter implements CoordinatorPort {
  private readonly stub: DurableObjectStub;

  constructor(namespace: DurableObjectNamespace, accountKey = "global") {
    const id = namespace.idFromName(accountKey);
    this.stub = namespace.get(id);
  }

  private async call<T>(action: string, body?: unknown): Promise<T> {
    const res = await this.stub.fetch(
      new Request(`https://coordinator.internal/${action}`, {
        method: body === undefined ? "GET" : "POST",
        headers: body === undefined ? undefined : { "content-type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
      }),
    );
    if (!res.ok) throw new Error(`CoordinatorDO ${action} failed: ${res.status}`);
    return (await res.json()) as T;
  }

  async checkAndRecordNonce(
    certIdHex: string,
    nonceHex: string,
    slot: number,
    delta: number,
  ): Promise<boolean> {
    const r = await this.call<{ ok: boolean }>("nonce", { certIdHex, nonceHex, slot, delta });
    return r.ok;
  }

  async checkRelayRateLimit(
    grantHashHex: string,
    limitPerHour: number,
    nowUnixSec: number,
  ): Promise<boolean> {
    const r = await this.call<{ ok: boolean }>("rate", {
      grantHashHex,
      limitPerHour,
      nowUnixSec,
    });
    return r.ok;
  }

  async getManifest(): Promise<StoredManifest | null> {
    const r = await this.call<{
      manifest: { manifest_b64: string; sig_b64: string; gen: number; seq: number } | null;
    }>("manifest/get");
    if (!r.manifest) return null;
    return {
      manifestBytes: base64Decode(r.manifest.manifest_b64),
      signature: base64Decode(r.manifest.sig_b64),
      gen: r.manifest.gen,
      seq: r.manifest.seq,
    };
  }

  async putManifest(
    manifest: StoredManifest,
  ): Promise<{ ok: true } | { ok: false; reason: string }> {
    return this.call("manifest/put", {
      manifest_b64: base64Encode(manifest.manifestBytes),
      sig_b64: base64Encode(manifest.signature),
      gen: manifest.gen,
      seq: manifest.seq,
    });
  }

  async getLogEntries(afterSeq = 0, limit = 100): Promise<readonly StoredLogEntry[]> {
    const r = await this.call<{
      entries: Array<{
        seq: number;
        entryHashHex: string;
        entry_b64: string;
        sig_b64: string;
        s: number;
        type: string;
      }>;
    }>(`log/get?after=${afterSeq}&limit=${limit}`);
    return r.entries.map((e) => ({
      seq: e.seq,
      entryHashHex: e.entryHashHex,
      entryBytes: base64Decode(e.entry_b64),
      signature: base64Decode(e.sig_b64),
      s: e.s,
      type: e.type,
    }));
  }

  async getLogHead(): Promise<{ seq: number; hashHex: string }> {
    return this.call("log/head");
  }

  async appendLogEntry(params: {
    entryBytes: Uint8Array;
    entryHashHex: string;
    signature: Uint8Array;
    prevHex: string;
    s: number;
    type: string;
  }): Promise<{ ok: true; seq: number } | { ok: false; reason: string }> {
    return this.call("log/append", {
      entry_b64: base64Encode(params.entryBytes),
      entryHashHex: params.entryHashHex,
      sig_b64: base64Encode(params.signature),
      prevHex: params.prevHex,
      s: params.s,
      type: params.type,
    });
  }

  async getIngestSigner(): Promise<IngestSigner> {
    const { pub_b64 } = await this.call<{ pub_b64: string }>("ingest/pub");
    const pub = base64Decode(pub_b64);
    return {
      pub,
      sign: async (msg) => {
        const { sig_b64 } = await this.call<{ sig_b64: string }>("ingest/sign", {
          msg_b64: base64Encode(msg),
        });
        return base64Decode(sig_b64);
      },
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
    await this.call("ingest/cert/set", { certIdB64: base64Encode(certId16) });
  }

  async getActiveIngestCert(): Promise<Uint8Array | null> {
    const r = await this.call<{ certIdB64: string | null }>("ingest/cert/get");
    return r.certIdB64 ? base64Decode(r.certIdB64) : null;
  }

  async appendIngestLeaves(
    leaves: ReadonlyArray<{ leaf: Uint8Array; sCreated: number }>,
  ): Promise<void> {
    await this.call("ingest/leaves", {
      leaves: leaves.map((l) => ({
        leaf_b64: base64Encode(l.leaf),
        s_created: l.sCreated,
      })),
    });
  }

  async flushIngestCheckpoint(
    nowSlot: number,
    anchor: { readonly slot: number; readonly root: Uint8Array } | null,
  ): Promise<{ created: boolean; cpSeq?: number; logHeadHex?: string }> {
    return this.call("ingest/flush", {
      nowSlot,
      anchor: anchor ? { slot: anchor.slot, root_b64: base64Encode(anchor.root) } : null,
    });
  }
}
