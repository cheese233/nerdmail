import {
  formatBytesHuman,
  normalizeFolder,
  type ActionFeedbackResponse,
  type AuditResponse,
  type BeaconStatus,
  type BootstrapResponse,
  type CertListResponse,
  type ClientSettings,
  type ConnectionStatus,
  type CryptoStatus,
  type DeviceCertRecord,
  type FolderId,
  type FolderSummary,
  type MailDetail,
  type MailListResponse,
  type OutboxEntry,
  type OutboxListResponse,
} from "@nerdmail/client-contract";
import { Hono } from "hono";
import { streamSSE } from "hono/streaming";
import { DEFAULT_SETTINGS, ensureSeedData, MailSearchIndex, NerdMailDb } from "./db.ts";
import {
  buildOutboundMime,
  checkWebCryptoCapabilities,
  createNmWebSigner,
  decodeCborValue,
  encodeCborValue,
  hexEncode,
  parseRawMime,
  sanitizeEmailHtml,
  type NmWebSigner,
} from "./nmweb.ts";
import { SwRealtimeHub } from "./realtime.ts";
import {
  checkAntiRollback,
  signMimeWithEd25519Dkim,
  verifyInboundEvidence,
  type AntiRollbackState,
} from "./verify.ts";

const FOLDER_META: ReadonlyArray<{ id: FolderId; label: string; icon: string }> = [
  { id: "inbox", label: "收件箱", icon: "inbox" },
  { id: "sent", label: "已发送", icon: "send" },
  { id: "drafts", label: "草稿箱", icon: "drafts" },
  { id: "scheduled", label: "定时发送", icon: "schedule_send" },
  { id: "outbox", label: "离线队列", icon: "outbox" },
  { id: "archive", label: "归档", icon: "archive" },
  { id: "trash", label: "回收站", icon: "delete" },
];

const _caps = checkWebCryptoCapabilities();
const CRYPTO_STATUS: CryptoStatus = {
  abi: 3,
  provider: _caps.supported ? "nmweb-webcrypto" : "nmweb-unsupported",
  pqKem: "dev-x25519 (nmkem.wasm pending)",
  aead: _caps.chacha20Poly1305 ? "AES-256-GCM + ChaCha20-Poly1305" : "AES-256-GCM",
  lightClient: "rest-proxy (nmlc.wasm pending)",
};

export interface SwAppDeps {
  db?: NerdMailDb;
  fetchRemote?: typeof fetch;
}

function parseAddressList(raw: string): string[] {
  return raw
    .split(/[,;\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

async function readBodyParams(req: Request): Promise<Record<string, string>> {
  const ct = req.headers.get("content-type") ?? "";
  if (ct.includes("application/json")) {
    const obj = (await req.json()) as Record<string, unknown>;
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(obj)) {
      if (v !== undefined && v !== null) out[k] = String(v);
    }
    return out;
  }
  const text = await req.text();
  const params = new URLSearchParams(text);
  const out: Record<string, string> = {};
  for (const [k, v] of params.entries()) {
    out[k] = v;
  }
  return out;
}

function normalizeHex(raw: string | null | undefined, fallback = "#4f46e5"): string {
  const s = (raw ?? "").trim();
  return /^#[0-9a-f]{6}$/i.test(s) ? s.toLowerCase() : fallback;
}

function buildMailFrameCss(theme: ClientSettings["theme"], accent: string): string {
  const accentCss = normalizeHex(accent);
  const base =
    `:root{--nm-accent:${accentCss};--nm-bg:#ffffff;--nm-fg:#1c1b1f;--nm-muted:#49454f;--nm-surface:#f3f4f6;--nm-border:#e0e2ec}` +
    `body{margin:0;padding:12px 14px;font-family:system-ui,-apple-system,'Segoe UI',Roboto,'Noto Sans SC',sans-serif;line-height:1.65;word-break:break-word;background:var(--nm-bg);color:var(--nm-fg)}` +
    `a{color:var(--nm-accent);text-decoration-thickness:1.5px}` +
    `blockquote{margin:12px 0;padding:6px 14px;border-left:3px solid var(--nm-accent);background:var(--nm-surface);color:var(--nm-muted);border-radius:0 8px 8px 0}` +
    `pre,code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--nm-surface);border-radius:6px}` +
    `code{padding:1px 5px;font-size:.9em}` +
    `pre{padding:12px;white-space:pre-wrap;border:1px solid var(--nm-border)}` +
    `hr{border:0;border-top:1px solid var(--nm-border);margin:16px 0}` +
    `img{max-width:100%;height:auto;border-radius:6px}` +
    `table{border-collapse:collapse;max-width:100%}th,td{border:1px solid var(--nm-border);padding:6px 10px}`;
  const darkVars = "--nm-bg:#141218;--nm-fg:#e6e0e9;--nm-muted:#cac4d0;--nm-surface:#211f26;--nm-border:#49454f";
  if (theme === "dark") return `:root{color-scheme:dark}${base}:root{${darkVars}}`;
  if (theme === "light") return `:root{color-scheme:light}${base}`;
  return `:root{color-scheme:light dark}${base}@media (prefers-color-scheme:dark){:root{${darkVars}}}`;
}

export function createSwApp(deps: SwAppDeps = {}) {
  const db = deps.db ?? new NerdMailDb();
  const searchIdx = new MailSearchIndex();
  let connection: ConnectionStatus = {
    state: "reconnecting",
    detail: "连接中...",
  };
  const realtime = new SwRealtimeHub((online) => {
    connection = online
      ? { state: "online", detail: "" }
      : { state: "offline", detail: "未连接" };
  });
  const remoteFetch = deps.fetchRemote ?? globalThis.fetch.bind(globalThis);
  let readyPromise: Promise<void> | null = null;
  let signerPromise: Promise<NmWebSigner> | null = null;

  const GENESIS_TIME = 1606824023;
  let slotDriftOffset = 0;
  let activeFolder: FolderId = "inbox";
  let activeQuery = "";

  function liveSlot(): number {
    return Math.floor((Math.floor(Date.now() / 1000) - GENESIS_TIME) / 12) + slotDriftOffset;
  }

  const beacon: BeaconStatus = {
    get slot() {
      return liveSlot();
    },
    set slot(remoteSlot: number) {
      const localSlot = Math.floor((Math.floor(Date.now() / 1000) - GENESIS_TIME) / 12);
      slotDriftOffset = remoteSlot - localSlot;
    },
    finalizedRootHex: "",
    driftSlots: 0,
    synced: false,
    wasmMode: "rest-unverified",
    updatedAt: new Date().toISOString(),
  };

  async function ready() {
    if (!readyPromise) {
      readyPromise = ensureSeedData(db, searchIdx);
    }
    await readyPromise;
    if (!signerPromise) {
      signerPromise = createNmWebSigner(db.kv);
    }
    return signerPromise;
  }

  async function signedRemoteGet(
    baseUrl: string,
    path: string,
    signer: NmWebSigner,
    slot: number,
  ): Promise<Response> {
    const authHeaders = await signer.signHeaders("GET", path, new Uint8Array(0), slot);
    return remoteFetch(`${baseUrl}${path}`, { method: "GET", headers: authHeaders });
  }

  async function getDeletedMailIds(): Promise<Set<string>> {
    const row = await db.kv.get("deleted_mail_ids");
    const arr = Array.isArray(row?.value) ? (row.value as string[]) : [];
    return new Set(arr);
  }

  async function markMailDeletedForever(id: string): Promise<void> {
    const deleted = await getDeletedMailIds();
    deleted.add(id);
    await db.kv.put({ key: "deleted_mail_ids", value: Array.from(deleted) });
  }

  interface StateOpPayload {
    mailId: string;
    ts: number;
    folder?: FolderId;
    unread?: boolean;
    starred?: boolean;
    deleted?: boolean;
  }

  async function publishStateOp(
    settings: ClientSettings,
    signer: NmWebSigner,
    op: StateOpPayload,
  ): Promise<void> {
    if (settings.offlineMode || !signer.hasVaultKey()) return;
    try {
      const seqRow = await db.kv.get("state_seq");
      const nextSeq = (typeof seqRow?.value === "number" ? seqRow.value : 0) + 1;
      await db.kv.put({ key: "state_seq", value: nextSeq });

      const certIdHex = hexEncode(signer.certId);
      const key = `state/${certIdHex}/${nextSeq}`;
      const path = `/api/o/${key}`;
      const opObj: Record<string, unknown> = { mail_id: op.mailId, ts: op.ts };
      if (op.folder !== undefined) opObj.folder = op.folder;
      if (op.unread !== undefined) opObj.unread = op.unread;
      if (op.starred !== undefined) opObj.starred = op.starred;
      if (op.deleted !== undefined) opObj.deleted = op.deleted;

      const sealed = await signer.sealNmc3WithVault("state/op", encodeCborValue(opObj), beacon.slot);
      const authHeaders = await signer.signHeaders("PUT", path, sealed, beacon.slot);
      const res = await remoteFetch(`${settings.serverUrl.replace(/\/$/, "")}${path}`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/octet-stream",
          ...authHeaders,
        },
        body: sealed as BodyInit,
      });
      if (res.ok) {
        const appliedRow = await db.kv.get("applied_state_keys");
        const applied = new Set<string>(Array.isArray(appliedRow?.value) ? (appliedRow.value as string[]) : []);
        applied.add(key);
        await db.kv.put({ key: "applied_state_keys", value: Array.from(applied) });
      }
    } catch {
      // Offline or transient error; local state remains authoritative locally
    }
  }

  async function syncRemoteStateOps(settings: ClientSettings, signer: NmWebSigner): Promise<boolean> {
    if (settings.offlineMode || !signer.hasVaultKey()) return false;
    const baseUrl = settings.serverUrl.replace(/\/$/, "");
    let changed = false;
    try {
      const listRes = await signedRemoteGet(baseUrl, "/api/list/state", signer, beacon.slot);
      if (!listRes.ok) return false;
      const listJson = (await listRes.json()) as { items?: Array<{ key: string }> };
      const items = listJson.items ?? [];
      if (items.length === 0) return false;

      const appliedRow = await db.kv.get("applied_state_keys");
      const applied = new Set<string>(Array.isArray(appliedRow?.value) ? (appliedRow.value as string[]) : []);
      const lwwRow = await db.kv.get("state_lww_ts");
      const lwwTs: Record<string, number> =
        lwwRow?.value && typeof lwwRow.value === "object" ? { ...(lwwRow.value as Record<string, number>) } : {};

      for (const item of items) {
        if (applied.has(item.key)) continue;
        const objRes = await signedRemoteGet(baseUrl, `/api/o/${item.key}`, signer, beacon.slot);
        if (!objRes.ok) continue;
        try {
          const wire = new Uint8Array(await objRes.arrayBuffer());
          const plain = await signer.openNmc3WithVault(wire, { expectedCtx: "state/op" });
          const m = decodeCborValue(plain) as Map<unknown, unknown>;
          const mailId = String(m.get("mail_id") ?? "");
          const ts = Number(m.get("ts") ?? 0);
          if (!mailId) {
            applied.add(item.key);
            continue;
          }
          if (ts >= (lwwTs[mailId] ?? 0)) {
            lwwTs[mailId] = ts;
            if (m.get("deleted") === true) {
              await db.mails.delete(mailId);
              await searchIdx.deleteId(mailId);
              await markMailDeletedForever(mailId);
              changed = true;
            } else {
              const existing = await db.mails.get(mailId);
              if (existing) {
                const updated: MailDetail = {
                  ...existing,
                  ...(typeof m.get("folder") === "string"
                    ? { folder: normalizeFolder(m.get("folder") as string) }
                    : {}),
                  ...(typeof m.get("unread") === "boolean" ? { unread: m.get("unread") as boolean } : {}),
                  ...(typeof m.get("starred") === "boolean" ? { starred: m.get("starred") as boolean } : {}),
                };
                await db.mails.put(updated);
                await searchIdx.upsert(updated);
                changed = true;
              }
            }
          }
          applied.add(item.key);
        } catch {
          // Skip state objects encrypted under another vault key
        }
      }

      await db.kv.put({ key: "applied_state_keys", value: Array.from(applied) });
      await db.kv.put({ key: "state_lww_ts", value: lwwTs });
    } catch {
      // Ignore transient errors
    }
    return changed;
  }

  async function syncRemoteInbox(settings: ClientSettings, signer: NmWebSigner): Promise<boolean> {
    if (settings.offlineMode) return false;
    const baseUrl = settings.serverUrl.replace(/\/$/, "");
    let added = false;
    try {
      // Merge encrypted §14.3 state/{cert}/{seq} ops from other devices before/after pulling mail
      if (await syncRemoteStateOps(settings, signer)) {
        added = true;
      }
      const deletedIds = await getDeletedMailIds();
      const listRes = await signedRemoteGet(baseUrl, "/api/list/mail%2Fmeta", signer, beacon.slot);
      if (!listRes.ok) return false;
      const listJson = (await listRes.json()) as {
        ok?: boolean;
        items?: Array<{ id: string; key: string; s_created: number }>;
      };
      const items = listJson.items ?? [];
      const mkemCache = new Map<string, Uint8Array>();

      const fetchMkem = async (grpHex: string): Promise<Uint8Array | null> => {
        if (mkemCache.has(grpHex)) return mkemCache.get(grpHex)!;
        const r = await signedRemoteGet(baseUrl, `/api/o/mkem/${grpHex}`, signer, beacon.slot);
        if (!r.ok) return null;
        const buf = new Uint8Array(await r.arrayBuffer());
        mkemCache.set(grpHex, buf);
        return buf;
      };

      // §16.2 Anti-rollback check against persisted (gen, seq, log_len, log_head)
      try {
        const [mRes, lRes] = await Promise.all([
          remoteFetch(`${baseUrl}/api/manifest`),
          signedRemoteGet(baseUrl, "/api/log?limit=1", signer, beacon.slot),
        ]);
        if (mRes.ok && lRes.ok) {
          const mj = (await mRes.json()) as { gen?: number; seq?: number };
          const lj = (await lRes.json()) as { head_seq?: number; head_hash?: string };
          const nextState: AntiRollbackState = {
            gen: mj.gen ?? 1,
            seq: mj.seq ?? 0,
            logLen: lj.head_seq ?? 0,
            logHead: lj.head_hash ?? "",
          };
          const prevRow = (await db.kv.get("anti_rollback_state"))?.value as AntiRollbackState | undefined;
          const rbCheck = checkAntiRollback(prevRow ?? null, nextState);
          if (rbCheck.ok) {
            await db.kv.put({ key: "anti_rollback_state", value: nextState });
          } else {
            await db.kv.put({
              key: "anti_rollback_warning",
              value: { slot: beacon.slot, reason: rbCheck.reason, logHead: nextState.logHead },
            });
          }
        }
      } catch {
        // non-fatal during offline/dev sync
      }

      for (const item of items) {
        const mailId = item.id;
        if (deletedIds.has(mailId)) continue;
        if (await db.mails.get(mailId)) continue;

        const [metaRes, bodyRes, evRes] = await Promise.all([
          signedRemoteGet(baseUrl, `/api/o/mail/${encodeURIComponent(mailId)}/meta`, signer, beacon.slot),
          signedRemoteGet(baseUrl, `/api/o/mail/${encodeURIComponent(mailId)}/body`, signer, beacon.slot),
          signedRemoteGet(baseUrl, `/api/o/mail/${encodeURIComponent(mailId)}/ev`, signer, beacon.slot),
        ]);
        if (!metaRes.ok && !bodyRes.ok) continue;

        let subject = "(无主题)";
        let fromName = "Unknown";
        let fromAddress = "unknown@nerdmail.local";
        let to: string[] = [settings.accountAddress];
        let cc: string[] = [];
        let dateIso = new Date().toISOString();
        let textPlain = "";
        let htmlSafe = "";
        let attachments: MailDetail["attachments"] = [];
        let decrypted = false;

        if (metaRes.ok) {
          try {
            const metaWire = new Uint8Array(await metaRes.arrayBuffer());
            const metaPlain = await signer.openNmc3WithMkem(metaWire, fetchMkem, {
              expectedCtx: "mail/meta",
            });
            const metaMap = decodeCborValue(metaPlain) as Map<unknown, unknown>;
            if (typeof metaMap.get("subject") === "string" && metaMap.get("subject")) {
              subject = metaMap.get("subject") as string;
            }
            if (typeof metaMap.get("from") === "string" && metaMap.get("from")) {
              const rawFrom = metaMap.get("from") as string;
              fromName = rawFrom;
              fromAddress = rawFrom;
            }
            if (Array.isArray(metaMap.get("to"))) {
              to = (metaMap.get("to") as unknown[]).map(String);
            }
            if (typeof metaMap.get("date") === "string" && !Number.isNaN(Date.parse(metaMap.get("date") as string))) {
              dateIso = new Date(metaMap.get("date") as string).toISOString();
            }
            decrypted = true;
          } catch {
            // Try decrypting body directly or skip undecryptable older messages
          }
        }

        let evPlain: Uint8Array | null = null;
        if (evRes.ok) {
          try {
            const evWire = new Uint8Array(await evRes.arrayBuffer());
            evPlain = await signer.openNmc3WithMkem(evWire, fetchMkem, { expectedCtx: "mail/ev" });
          } catch {
            evPlain = null;
          }
        }

        let dkimStatus: MailDetail["dkimStatus"] = "unverified";
        let dkimDomain = "";
        let dkimSelector = "";
        let verifySummary = "邮件未携带 DKIM 签名";

        if (bodyRes.ok) {
          try {
            const bodyWire = new Uint8Array(await bodyRes.arrayBuffer());
            const bodyPlain = await signer.openNmc3WithMkem(bodyWire, fetchMkem, {
              expectedCtx: "mail/body",
            });
            const parsed = await parseRawMime(bodyPlain);
            subject = parsed.subject || subject;
            fromName = parsed.fromName || fromName;
            fromAddress = parsed.fromAddress || fromAddress;
            if (parsed.to.length > 0) to = parsed.to;
            cc = parsed.cc;
            textPlain = parsed.textPlain;
            htmlSafe = parsed.htmlSafe;
            attachments = parsed.attachments.map((a, idx) => ({
              id: `${mailId}-att-${idx}`,
              filename: a.filename,
              contentType: a.contentType,
              sizeBytes: a.sizeBytes,
              sizeHuman: formatBytesHuman(a.sizeBytes),
              downloadUrl: `/local/mail/${mailId}`,
            }));
            // §10.1–§10.3 Cryptographic inbound verification against mail/{id}/ev
            const vr = await verifyInboundEvidence({
              rawBody: bodyPlain,
              evPlain,
              fromAddress,
              currentSlot: beacon.slot,
            });
            dkimStatus = vr.dkimStatus;
            dkimDomain = vr.dkimDomain;
            dkimSelector = vr.dkimSelector;
            verifySummary = vr.summary;
            decrypted = true;
          } catch {
            // Keep metadata if body wasn't decryptable
          }
        }

        if (!decrypted) continue;

        const d = new Date(dateIso);
        const dateShort = Number.isNaN(d.getTime())
          ? "刚刚"
          : `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;

        const mail: MailDetail = {
          id: mailId,
          threadId: `thread-${mailId}`,
          folder: "inbox",
          fromName,
          fromAddress,
          to,
          cc,
          subject,
          snippet: (textPlain || htmlSafe.replace(/<[^>]+>/g, " ")).trim().slice(0, 140),
          dateIso,
          dateShort,
          unread: true,
          starred: false,
          hasAttachments: attachments.length > 0,
          encryptedNmc3: true,
          dkimStatus,
          htmlSafe: htmlSafe || sanitizeEmailHtml(`<p>${textPlain.replace(/\n/g, "<br/>")}</p>`),
          textPlain,
          attachments,
          verification: {
            nmc3Valid: true,
            dkimStatus,
            dkimDomain,
            dkimSelector,
            beaconSlot: item.s_created || beacon.slot,
            certIdHex: Array.from(signer.certId, (b) => b.toString(16).padStart(2, "0")).join(""),
            summary: verifySummary,
          },
        };

        await db.mails.put(mail);
        await searchIdx.upsert(mail);
        added = true;
      }
    } catch {
      // Ignore transient remote sync errors
    }
    return added;
  }

  // Pull remote mail automatically whenever /ws pushes a new mail/meta or mail/body object
  realtime.subscribe((eventName, dataJson) => {
    if (eventName !== "object") return;
    try {
      const parsed = JSON.parse(dataJson) as { ns?: string };
      if (parsed.ns === "mail/meta" || parsed.ns === "mail/body" || parsed.ns === "state") {
        void (async () => {
          const signer = await ready();
          const settings = await getSettings();
          const pulled = await syncRemoteInbox(settings, signer);
          if (pulled) {
            realtime.emit("sync", { source: "ws-object" });
          }
        })();
      }
    } catch {
      // ignore
    }
  });

  let lastDetectedSystemAccent = "#4f46e5";

  async function getSettings(systemAccentHeader?: string | null): Promise<ClientSettings> {
    if (systemAccentHeader && /^#[0-9a-f]{6}$/i.test(systemAccentHeader.trim())) {
      lastDetectedSystemAccent = systemAccentHeader.trim().toLowerCase();
    }
    const row = await db.settings.get("settings");
    const base = row?.value ?? DEFAULT_SETTINGS;
    const effectiveAccentColor = base.useSystemAccent
      ? lastDetectedSystemAccent
      : normalizeHex(base.accentColor);
    return { ...base, effectiveAccentColor };
  }

  async function getFolders(): Promise<FolderSummary[]> {
    const mails = await db.mails.toArray();
    const outboxCount = await db.outbox.where("status").anyOf("queued", "scheduled", "failed").count();
    return FOLDER_META.map((meta) => {
      if (meta.id === "outbox") {
        return { ...meta, unread: outboxCount, total: outboxCount };
      }
      const inFolder = mails.filter((m) => m.folder === meta.id);
      return {
        ...meta,
        unread: inFolder.filter((m) => m.unread).length,
        total: inFolder.length,
      };
    });
  }

  async function tryDeliverOutboxEntry(
    entry: OutboxEntry,
    rawMime: string,
    settings: ClientSettings,
    signer: NmWebSigner,
  ): Promise<{ delivered: boolean; error?: string }> {
    if (settings.offlineMode) {
      return { delivered: false, error: "当前处于离线模式，已保留在本地队列" };
    }
    try {
      const path = `/api/o/out/${encodeURIComponent(entry.id)}`;
      const payload = JSON.stringify({
        envelope: {
          mail_from: settings.accountAddress,
          rcpt_to: entry.to,
        },
        signed_mime: btoa(unescape(encodeURIComponent(rawMime))),
        ...(entry.holdUntilIso ? { hold_until: Math.floor(Date.parse(entry.holdUntilIso) / 1000) } : {}),
      });
      const bodyBytes = new TextEncoder().encode(payload);
      const authHeaders = await signer.signHeaders("PUT", path, bodyBytes, beacon.slot);
      const res = await remoteFetch(`${settings.serverUrl.replace(/\/$/, "")}${path}`, {
        method: "PUT",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders,
        },
        body: payload,
      });
      if (!res.ok) {
        return { delivered: false, error: `Worker 返回 HTTP ${res.status}` };
      }
      return { delivered: true };
    } catch (err) {
      return { delivered: false, error: err instanceof Error ? err.message : "网络不可达" };
    }
  }

  const app = new Hono().basePath("/local");

  app.get("/bootstrap", async (c) => {
    await ready();
    const settings = await getSettings(c.req.header("X-NM-System-Accent"));
    const folders = await getFolders();
    const unlocked = Boolean((await db.kv.get("unlocked"))?.value ?? true);
    const outboxPending = await db.outbox.where("status").anyOf("queued", "scheduled", "failed").count();
    const replyToId = c.req.query("replyTo");
    let composeDefaults: { to: string; subject: string; body: string } | undefined;
    if (replyToId) {
      const orig = await db.mails.get(replyToId);
      if (orig) {
        composeDefaults = {
          to: orig.fromAddress,
          subject: orig.subject.toLowerCase().startsWith("re:") ? orig.subject : `Re: ${orig.subject}`,
          body: `\n\n--- 原邮件 (${orig.fromName}) ---\n${orig.textPlain}`,
        };
      }
    }
    const res: BootstrapResponse & { composeDefaults?: { to: string; subject: string; body: string } } = {
      backend: "service-worker",
      unlocked,
      needsSetup: false,
      settings,
      folders,
      beacon,
      crypto: CRYPTO_STATUS,
      outboxPending,
      connection: settings.offlineMode
        ? { state: "offline", detail: "离线模式" }
        : connection,
      ...(composeDefaults ? { composeDefaults } : {}),
    };
    return c.json(res);
  });

  app.post("/unlock", async (c) => {
    await ready();
    await db.kv.put({ key: "unlocked", value: true });
    c.header("HX-Trigger", "nm:refresh");
    return c.json<ActionFeedbackResponse>({ ok: true, message: "本地密钥库已解锁", severity: "success" });
  });

  app.post("/lock", async (c) => {
    await ready();
    await db.kv.put({ key: "unlocked", value: false });
    c.header("HX-Trigger", "nm:refresh");
    return c.json<ActionFeedbackResponse>({ ok: true, message: "本地密钥库已锁定", severity: "info" });
  });

  app.get("/folders", async (c) => {
    await ready();
    return c.json({ folders: await getFolders() });
  });

  app.get("/mail", async (c) => {
    await ready();
    const rawFolder = c.req.query("folder");
    const rawQ = c.req.query("q");
    if (rawFolder !== undefined) {
      activeFolder = normalizeFolder(rawFolder);
      activeQuery = "";
    } else if (rawQ !== undefined) {
      activeQuery = rawQ.trim();
    }
    const folder = activeFolder;
    const q = activeQuery;
    const folderLabel = FOLDER_META.find((f) => f.id === folder)?.label ?? "收件箱";

    let items: MailDetail[];
    if (q) {
      const hitIds = await searchIdx.queryIds(q);
      const found = await db.mails.bulkGet(hitIds);
      items = found.filter((m): m is MailDetail => Boolean(m));
    } else if (folder === "outbox") {
      const outboxEntries = await db.outbox.where("status").anyOf("queued", "scheduled", "failed").toArray();
      const found = await db.mails.bulkGet(outboxEntries.map((e) => e.id));
      items = found
        .filter((m): m is MailDetail => Boolean(m))
        .sort((a, b) => b.dateIso.localeCompare(a.dateIso));
    } else {
      items = (await db.mails.where("folder").equals(folder).toArray()).sort((a, b) =>
        b.dateIso.localeCompare(a.dateIso),
      );
    }

    const res: MailListResponse = {
      folder,
      folderLabel,
      query: q,
      total: items.length,
      items,
    };
    return c.json(res);
  });

  app.get("/mail/:id", async (c) => {
    const signer = await ready();
    const id = c.req.param("id");
    const mail = await db.mails.get(id);
    if (!mail) {
      return c.json({ error: "not_found", message: "邮件不存在" }, 404);
    }
    const settings = await getSettings(c.req.header("X-NM-System-Accent"));
    if (mail.unread) {
      await db.mails.update(id, { unread: false });
      await publishStateOp(settings, signer, { mailId: id, ts: Date.now(), unread: false });
      c.header("HX-Trigger", "nm:refresh");
    }
    const frameCss = buildMailFrameCss(settings.theme, settings.effectiveAccentColor);
    return c.json({ ...mail, unread: false, frameCss });
  });

  app.post("/mail/:id/star", async (c) => {
    const signer = await ready();
    const id = c.req.param("id");
    const mail = await db.mails.get(id);
    if (!mail) {
      return c.json<ActionFeedbackResponse>({ ok: false, message: "邮件不存在", severity: "error" }, 404);
    }
    const nextStarred = !mail.starred;
    await db.mails.update(id, { starred: nextStarred });
    const settings = await getSettings(c.req.header("X-NM-System-Accent"));
    await publishStateOp(settings, signer, { mailId: id, ts: Date.now(), starred: nextStarred });
    c.header("HX-Trigger", "nm:refresh");
    return c.json<ActionFeedbackResponse>({
      ok: true,
      message: nextStarred ? "已加星标" : "已取消星标",
      severity: "info",
      id,
    });
  });

  app.delete("/mail/:id", async (c) => {
    const signer = await ready();
    const id = c.req.param("id");
    const mail = await db.mails.get(id);
    if (!mail) {
      return c.json<ActionFeedbackResponse>({ ok: false, message: "邮件不存在", severity: "error" }, 404);
    }
    const settings = await getSettings(c.req.header("X-NM-System-Accent"));
    if (mail.folder === "trash") {
      await db.mails.delete(id);
      await searchIdx.deleteId(id);
      await markMailDeletedForever(id);
      await publishStateOp(settings, signer, { mailId: id, ts: Date.now(), deleted: true });
    } else {
      const updated = { ...mail, folder: "trash" as const };
      await db.mails.put(updated);
      await searchIdx.upsert(updated);
      await publishStateOp(settings, signer, { mailId: id, ts: Date.now(), folder: "trash" });
    }
    c.header("HX-Trigger", "nm:refresh, nm:mail-deleted");
    return c.json<ActionFeedbackResponse>({
      ok: true,
      message: mail.folder === "trash" ? "已永久删除" : "已移入回收站",
      severity: "info",
      id,
    });
  });

  app.post("/compose", async (c) => {
    const signer = await ready();
    const settings = await getSettings();
    const params = await readBodyParams(c.req.raw);
    const to = parseAddressList(params.to ?? "");
    const cc = parseAddressList(params.cc ?? "");
    const subject = (params.subject ?? "").trim() || "(无主题)";
    const body = params.body ?? "";
    const mode = (params.mode as "send" | "draft" | "schedule") || "send";
    const holdUntilIso = params.holdUntil?.trim() || undefined;

    if (to.length === 0 && mode !== "draft") {
      return c.json<ActionFeedbackResponse>({ ok: false, message: "请填写至少一个收件人", severity: "warning" }, 400);
    }

    const id = `nm-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
    const nowIso = new Date().toISOString();
    const unsignedMime = buildOutboundMime({
      fromName: settings.displayName,
      fromAddress: settings.accountAddress,
      to: to.length > 0 ? to : [settings.accountAddress],
      cc,
      subject,
      body,
    });
    const senderDomain = settings.accountAddress.split("@")[1] ?? "nerdmail.local";
    const dkimSelector = `nm${hexEncode(signer.certId).slice(0, 8)}e`;
    // §12.2 Sign outbound MIME with device Ed25519 key (RFC 8463, c=relaxed/relaxed)
    const rawMime = await signMimeWithEd25519Dkim({
      rawMime: unsignedMime,
      domain: senderDomain,
      selector: dkimSelector,
      signer,
    });

    const folder: FolderId = mode === "draft" ? "drafts" : mode === "schedule" ? "scheduled" : "sent";
    const mail: MailDetail = {
      id,
      threadId: `thread-${id}`,
      folder,
      fromName: settings.displayName,
      fromAddress: settings.accountAddress,
      to,
      cc,
      subject,
      snippet: body.slice(0, 120),
      dateIso: nowIso,
      dateShort: "刚刚",
      unread: false,
      starred: false,
      hasAttachments: false,
      encryptedNmc3: true,
      dkimStatus: "verified",
      holdUntilIso,
      htmlSafe: sanitizeEmailHtml(`<p>${body.replace(/\n/g, "<br/>")}</p>`),
      textPlain: body,
      attachments: [],
      verification: {
        nmc3Valid: true,
        dkimStatus: "verified",
        dkimDomain: senderDomain,
        dkimSelector,
        beaconSlot: beacon.slot,
        certIdHex: hexEncode(signer.certId),
        summary: `已用本设备 Ed25519 私钥签发 DKIM (${dkimSelector}._domainkey.${senderDomain})`,
      },
    };

    await db.mails.put(mail);
    await searchIdx.upsert(mail);

    let message = "已保存草稿到本地";
    let severity: ActionFeedbackResponse["severity"] = "success";

    if (mode !== "draft") {
      // §12.2 Upload NMC3-encrypted copy to mail/sent/{id} when vault key is initialized & online
      if (!settings.offlineMode && settings.serverUrl.trim() && signer.hasVaultKey()) {
        try {
          const baseUrl = settings.serverUrl.replace(/\/$/, "");
          const sentNmc3 = await signer.sealNmc3WithVault(
            "mail/sent",
            new TextEncoder().encode(rawMime),
            beacon.slot,
          );
          const sentPath = `/api/o/mail/sent/${encodeURIComponent(id)}`;
          const sentHeaders = await signer.signHeaders("PUT", sentPath, sentNmc3, beacon.slot);
          await remoteFetch(`${baseUrl}${sentPath}`, {
            method: "PUT",
            headers: { "Content-Type": "application/octet-stream", ...sentHeaders },
            body: sentNmc3 as BodyInit,
          });
        } catch {
          // Best-effort sync of encrypted sent copy
        }
      }
      const baseEntry: OutboxEntry = {
        id,
        to,
        subject,
        createdAtIso: nowIso,
        holdUntilIso,
        status: mode === "schedule" ? "scheduled" : "queued",
        attempts: 1,
      };
      const delivery = await tryDeliverOutboxEntry(baseEntry, rawMime, settings, signer);
      const outboxEntry: OutboxEntry = delivery.delivered
        ? { ...baseEntry, status: mode === "schedule" ? "scheduled" : "sent" }
        : {
            ...baseEntry,
            status: mode === "schedule" ? "scheduled" : "queued",
            lastError: delivery.error,
          };
      if (delivery.delivered) {
        message = mode === "schedule" ? `已提交定时发送 (${holdUntilIso ?? "scheduled"})` : "邮件已签名并提交发送";
      } else {
        message = `已加入离线发件队列（${delivery.error ?? "离线"}）`;
        severity = "warning";
      }
      await db.outbox.put(outboxEntry);
      await db.kv.put({ key: `outbox_mime:${id}`, value: rawMime });
    }

    c.header("HX-Trigger", "nm:refresh");
    return c.json<ActionFeedbackResponse>({ ok: true, message, severity, id });
  });

  app.get("/outbox", async (c) => {
    await ready();
    const items = await db.outbox.toArray();
    const pendingCount = items.filter((i) => i.status !== "sent").length;
    const res: OutboxListResponse = { items, pendingCount };
    return c.json(res);
  });

  app.post("/outbox/flush", async (c) => {
    const signer = await ready();
    const settings = await getSettings();
    const pending = await db.outbox.where("status").anyOf("queued", "failed").toArray();
    let sent = 0;
    for (const item of pending) {
      const mimeRow = await db.kv.get(`outbox_mime:${item.id}`);
      const rawMime = typeof mimeRow?.value === "string" ? mimeRow.value : "";
      const delivery = await tryDeliverOutboxEntry(item, rawMime, settings, signer);
      await db.outbox.put({
        ...item,
        attempts: item.attempts + 1,
        status: delivery.delivered ? "sent" : "failed",
        lastError: delivery.error,
      });
      if (delivery.delivered) sent += 1;
    }
    c.header("HX-Trigger", "nm:refresh");
    return c.json<ActionFeedbackResponse>({
      ok: true,
      message: pending.length === 0 ? "队列为空" : `已重试 ${pending.length} 封，成功 ${sent} 封`,
      severity: sent === pending.length ? "success" : "warning",
    });
  });

  app.get("/certs", async (c) => {
    const signer = await ready();
    const items = await db.certs.toArray();
    const res: CertListResponse = {
      rootIkPubHex: signer.pubHex,
      items,
    };
    return c.json(res);
  });

  app.post("/certs", async (c) => {
    const signer = await ready();
    const params = await readBodyParams(c.req.raw);
    const label = (params.label ?? "").trim() || "New Device";
    const permissions = parseAddressList(params.permissions ?? "read,write,send");
    const rand = await signer.crypto.random(16);
    const certIdHex = Array.from(rand, (b) => b.toString(16).padStart(2, "0")).join("");
    const rec: DeviceCertRecord = {
      certIdHex,
      label,
      pubKeyHex: signer.pubHex,
      permissions,
      issuedSlot: beacon.slot,
      notAfterSlot: beacon.slot + 600_000,
      status: "active",
      isCurrentDevice: false,
    };
    await db.certs.put(rec);
    const nextSeq = (await db.auditLogs.count()) + 1;
    await db.auditLogs.put({
      seq: nextSeq,
      kind: "cert_add",
      slot: beacon.slot,
      hashHex: certIdHex.repeat(2),
      signerHex: "root_ik_ed25519",
      summary: `签发设备证书 ${label}`,
    });
    c.header("HX-Trigger", "nm:refresh");
    return c.json<ActionFeedbackResponse>({ ok: true, message: `已签发设备证书：${label}`, severity: "success", id: certIdHex });
  });

  app.post("/certs/:id/revoke", async (c) => {
    await ready();
    const id = c.req.param("id");
    const cert = await db.certs.get(id);
    if (!cert) {
      return c.json<ActionFeedbackResponse>({ ok: false, message: "证书不存在", severity: "error" }, 404);
    }
    await db.certs.update(id, { status: "revoked" });
    const nextSeq = (await db.auditLogs.count()) + 1;
    await db.auditLogs.put({
      seq: nextSeq,
      kind: "cert_revoke",
      slot: beacon.slot,
      hashHex: id.repeat(2).slice(0, 64),
      signerHex: "root_ik_ed25519",
      summary: `吊销设备证书 ${cert.label}`,
    });
    c.header("HX-Trigger", "nm:refresh");
    return c.json<ActionFeedbackResponse>({ ok: true, message: `已吊销证书：${cert.label}`, severity: "warning", id });
  });

  app.get("/ceremony", async (c) => {
    const signer = await ready();
    const settings = await getSettings(c.req.header("X-NM-System-Accent"));
    return c.json({
      mode: "external-subdomain",
      ceremonyUrl: "http://localhost:5175",
      slot: beacon.slot,
      devicePubHex: signer.pubHex,
      deviceKemPubHex: signer.kemPubHex,
      serverUrl: settings.serverUrl,
      accountAddress: settings.accountAddress,
    });
  });

  app.post("/ceremony/import", async (c) => {
    const signer = await ready();
    const params = await readBodyParams(c.req.raw);
    const raw = (params.bundleJson ?? "").trim();
    try {
      const bundle = JSON.parse(raw) as {
        cert?: {
          certIdHex?: string;
          label?: string;
          holderEdPubHex?: string;
          notAfterSlot?: number;
          preset?: string;
        };
        issuedSlot?: number;
        ikPubHex?: string;
        rhoHex?: string;
        stateVaultKeyHex?: string;
        manifest?: { serverUrl?: string; accountAddress?: string };
      };
      if (!bundle.cert?.certIdHex) {
        return c.json({ ok: false, message: "无效的仪式签发包 JSON" }, 400);
      }
      await db.kv.put({ key: "device_cert_id", value: bundle.cert.certIdHex });
      signer.setCertIdHex(bundle.cert.certIdHex);
      if (bundle.stateVaultKeyHex) {
        await signer.setStateVaultSecretHex(bundle.stateVaultKeyHex);
      }
      await db.certs.put({
        certIdHex: bundle.cert.certIdHex,
        label: bundle.cert.label ?? "Imported Device",
        pubKeyHex: bundle.cert.holderEdPubHex ?? "",
        permissions: [bundle.cert.preset ?? "full"],
        issuedSlot: bundle.issuedSlot ?? beacon.slot,
        notAfterSlot: bundle.cert.notAfterSlot ?? beacon.slot + 200_000,
        status: "active",
        isCurrentDevice: true,
      });
      const current = await getSettings(c.req.header("X-NM-System-Accent"));
      if (bundle.manifest?.serverUrl || bundle.manifest?.accountAddress) {
        await db.settings.put({
          key: "settings",
          value: {
            ...current,
            serverUrl: bundle.manifest.serverUrl || current.serverUrl,
            accountAddress: bundle.manifest.accountAddress || current.accountAddress,
          },
        });
      }
      const nextSeq = (await db.auditLogs.count()) + 1;
      await db.auditLogs.put({
        seq: nextSeq,
        kind: "ceremony_import",
        slot: beacon.slot,
        hashHex: bundle.cert.certIdHex.repeat(2).slice(0, 64),
        signerHex: bundle.ikPubHex ?? "ceremony_ik",
        summary: `从独立仪式源导入设备证书 ${bundle.cert.label ?? bundle.cert.certIdHex}`,
      });
      const updatedSettings = await getSettings(c.req.header("X-NM-System-Accent"));
      await syncRemoteInbox(updatedSettings, signer);
      c.header("HX-Trigger", "nm:refresh");
      return c.json({
        ok: true,
        message: `已导入仪式签发证书：${bundle.cert.label ?? bundle.cert.certIdHex}`,
        certIdHex: bundle.cert.certIdHex,
      });
    } catch {
      return c.json({ ok: false, message: "签发包 JSON 解析失败" }, 400);
    }
  });

  app.get("/audit", async (c) => {
    const signer = await ready();
    const settings = await getSettings();
    const logEntries = (await db.auditLogs.toArray()).sort((a, b) => b.seq - a.seq);
    const res: AuditResponse = {
      beacon,
      crypto: CRYPTO_STATUS,
      manifest: {
        gen: 1,
        seq: logEntries.length,
        ikPubHex: signer.pubHex,
        headHashHex: logEntries[0]?.hashHex ?? "0".repeat(64),
        domains: [settings.accountAddress.split("@")[1] ?? "nerdmail.local"],
      },
      logEntries,
    };
    return c.json(res);
  });

  app.post("/sync", async (c) => {
    const signer = await ready();
    const settings = await getSettings(c.req.header("X-NM-System-Accent"));
    const prevState = connection.state;
    if (settings.offlineMode) {
      connection = { state: "offline", detail: "离线模式" };
      if (prevState !== connection.state) c.header("HX-Trigger", "nm:refresh");
      return c.json<ActionFeedbackResponse>({ ok: true, message: "离线模式", severity: "info" });
    }
    if (typeof navigator !== "undefined" && navigator.onLine === false) {
      connection = { state: "offline", detail: "未连接" };
      if (prevState !== connection.state) c.header("HX-Trigger", "nm:refresh");
      return c.json<ActionFeedbackResponse>({ ok: true, message: "offline", severity: "info" });
    }
    realtime.ensureConnected(settings.serverUrl, settings.offlineMode);
    let changed = false;
    try {
      const res = await remoteFetch(`${settings.serverUrl.replace(/\/$/, "")}/health`);
      if (res.ok) {
        connection = { state: "online", detail: "" };
        const health = (await res.json()) as { slot?: number };
        if (typeof health.slot === "number" && health.slot !== beacon.slot) {
          (beacon as { slot: number }).slot = health.slot;
          changed = true;
        }
        // Pull new encrypted inbound mails from Worker and decrypt locally
        if (await syncRemoteInbox(settings, signer)) {
          changed = true;
        }
        // Silently flush queued offline outbox items when reachable
        const pending = await db.outbox.where("status").anyOf("queued", "failed").toArray();
        for (const item of pending) {
          const mimeRow = await db.kv.get(`outbox_mime:${item.id}`);
          const rawMime = typeof mimeRow?.value === "string" ? mimeRow.value : "";
          const delivery = await tryDeliverOutboxEntry(item, rawMime, settings, signer);
          if (delivery.delivered) {
            await db.outbox.put({ ...item, attempts: item.attempts + 1, status: "sent", lastError: undefined });
            changed = true;
          }
        }
      } else {
        connection = { state: "offline", detail: `未连接 (${res.status})` };
      }
    } catch {
      connection = { state: "offline", detail: "未连接" };
    }
    if (changed || prevState !== connection.state) {
      c.header("HX-Trigger", "nm:refresh");
    }
    return c.json<ActionFeedbackResponse>({ ok: true, message: "auto-sync", severity: "info" });
  });

  app.get("/settings", async (c) => {
    await ready();
    return c.json(await getSettings(c.req.header("X-NM-System-Accent")));
  });

  app.post("/settings", async (c) => {
    await ready();
    const current = await getSettings(c.req.header("X-NM-System-Accent"));
    const params = await readBodyParams(c.req.raw);
    const useSystemAccent = params.useSystemAccent === "true";
    const accentColor = normalizeHex(params.accentColor, current.accentColor);
    const next: ClientSettings = {
      theme: (params.theme as ClientSettings["theme"]) || current.theme,
      accentColor,
      useSystemAccent,
      effectiveAccentColor: useSystemAccent ? lastDetectedSystemAccent : accentColor,
      serverUrl: params.serverUrl?.trim() || current.serverUrl,
      accountAddress: params.accountAddress?.trim() || current.accountAddress,
      displayName: params.displayName?.trim() || current.displayName,
      syncIntervalSec: Number(params.syncIntervalSec) || current.syncIntervalSec,
      shortcutsEnabled: params.shortcutsEnabled === "true",
      offlineMode: params.offlineMode === "true",
    };
    await db.settings.put({ key: "settings", value: next });
    c.header("HX-Trigger", "nm:settings-changed, nm:refresh");
    return c.json<ActionFeedbackResponse>({ ok: true, message: "设置已保存", severity: "success" });
  });

  app.get("/events", async (c) => {
    await ready();
    const settings = await getSettings(c.req.header("X-NM-System-Accent"));
    realtime.ensureConnected(settings.serverUrl, settings.offlineMode);
    return streamSSE(c, async (stream) => {
      await stream.writeSSE({
        event: "beacon",
        data: JSON.stringify(beacon),
      });
      const unsub = realtime.subscribe((eventName, dataJson) => {
        void stream.writeSSE({ event: eventName, data: dataJson });
      });
      stream.onAbort(() => {
        unsub();
      });
      // Keep SSE connection alive until aborted
      await new Promise<void>((resolve) => {
        stream.onAbort(() => resolve());
      });
    });
  });

  return app;
}

// Keep formatBytesHuman referenced for attachment helpers
export { formatBytesHuman };
