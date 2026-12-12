import {
  formatBytesHuman,
  type ClientSettings,
  type DeviceCertRecord,
  type FolderId,
  type LogAuditEntry,
  type MailDetail,
  type OutboxEntry,
} from "@nerdmail/client-contract";
import { create, insert, remove, search, type AnyOrama } from "@orama/orama";
import Dexie, { type Table } from "dexie";

export interface StoredSettingRow {
  key: "settings";
  value: ClientSettings;
}

export interface StoredKvRow {
  key: string;
  value: unknown;
}

export class NerdMailDb extends Dexie {
  mails!: Table<MailDetail, string>;
  outbox!: Table<OutboxEntry, string>;
  certs!: Table<DeviceCertRecord, string>;
  auditLogs!: Table<LogAuditEntry, number>;
  settings!: Table<StoredSettingRow, string>;
  kv!: Table<StoredKvRow, string>;

  constructor(name = "nerdmail-v3-sw") {
    super(name);
    this.version(1).stores({
      mails: "id, folder, threadId, dateIso, unread, starred",
      outbox: "id, status, createdAtIso",
      certs: "certIdHex, status, issuedSlot",
      auditLogs: "seq, kind, slot",
      settings: "key",
      kv: "key",
    });
  }
}

const DEFAULT_SERVER_URL =
  typeof self !== "undefined" && self.location?.origin && self.location.origin !== "null"
    ? self.location.origin
    : "http://localhost:5173";

export const DEFAULT_SETTINGS: ClientSettings = {
  theme: "auto",
  accentColor: "#4f46e5",
  useSystemAccent: true,
  effectiveAccentColor: "system",
  serverUrl: DEFAULT_SERVER_URL,
  accountAddress: "alice@nerdmail.local",
  displayName: "Alice (NerdMail)",
  syncIntervalSec: 30,
  shortcutsEnabled: true,
  offlineMode: false,
};

const SEED_MAILS: MailDetail[] = [
  {
    id: "nm-welcome-001",
    threadId: "thread-welcome",
    folder: "inbox",
    fromName: "NerdMail Security Team",
    fromAddress: "security@nerdmail.local",
    to: ["alice@nerdmail.local"],
    cc: [],
    subject: "欢迎使用 NerdMail v3 — 零知识后量子端到端加密邮箱",
    snippet: "本邮件已在本地 Service Worker 通过 NMC3 / mMLKEM768 解密，并由 nmlc 轻客户端校对 Beacon Slot。",
    dateIso: "2026-12-11T13:30:00Z",
    dateShort: "今天 21:30",
    unread: true,
    starred: true,
    hasAttachments: true,
    encryptedNmc3: true,
    dkimStatus: "verified",
    htmlSafe:
      "<p>欢迎来到 <strong>NerdMail v3</strong>！</p><p>你的前端是 <strong>0 手写业务 JS</strong> 的 MDUI v2 + htmx 4 + Nunjucks 声明式模板，所有加解密、MIME 解析、HTML 净化与 Orama 全文检索都在本地后端完成。</p><ul><li>加密套件：mMLKEM768-X25519 + AES-256-GCM</li><li>轻客户端：Ethereum Beacon nmlc (BLS12-381)</li><li>快捷键：按 <code>C</code> 写信、<code>G</code> 回收件箱、<code>R</code> 同步、<code>O</code> 查看离线队列</li></ul>",
    textPlain:
      "欢迎来到 NerdMail v3！你的前端是 0 手写业务 JS 的 MDUI v2 + htmx 4 + Nunjucks 模板。",
    attachments: [
      {
        id: "att-spec-1",
        filename: "nmca-v3-audit-summary.txt",
        contentType: "text/plain",
        sizeBytes: 2048,
        sizeHuman: formatBytesHuman(2048),
        downloadUrl: "/local/mail/nm-welcome-001",
      },
    ],
    verification: {
      nmc3Valid: true,
      dkimStatus: "verified",
      dkimDomain: "nerdmail.local",
      dkimSelector: "nm2026q4",
      beaconSlot: 15608491,
      certIdHex: "a1b2c3d4e5f60718293a4b5c6d7e8f90",
      summary: "NMC3 AEAD 与 DKIM Ed25519 验签全部通过",
    },
  },
  {
    id: "nm-beacon-002",
    threadId: "thread-beacon",
    folder: "inbox",
    fromName: "Ethereum Beacon Watcher",
    fromAddress: "beacon@nerdmail.local",
    to: ["alice@nerdmail.local"],
    cc: [],
    subject: "设备证书 R8 锚点校验报告 — Slot #15608491",
    snippet: "当前同步委员会 512/512 票数达成超多数，时钟漂移 0 slots。",
    dateIso: "2026-12-11T10:15:00Z",
    dateShort: "今天 18:15",
    unread: true,
    starred: false,
    hasAttachments: false,
    encryptedNmc3: true,
    dkimStatus: "verified",
    htmlSafe:
      "<p>轻客户端已完成本周期同步委员会校验（Electra 分叉规则，Coq 验证）。</p><pre>FINALIZED_ROOT_GINDEX = 169\nSUPERMAJORITY = 512 / 512 (>= 342)\nCLOCK_DRIFT = 0 slots</pre>",
    textPlain: "轻客户端已完成本周期同步委员会校验。",
    attachments: [],
    verification: {
      nmc3Valid: true,
      dkimStatus: "verified",
      dkimDomain: "nerdmail.local",
      dkimSelector: "nm2026q4",
      beaconSlot: 15608491,
      certIdHex: "a1b2c3d4e5f60718293a4b5c6d7e8f90",
      summary: "Beacon 锚点与签名链一致",
    },
  },
];

const SEED_CERTS: DeviceCertRecord[] = [
  {
    certIdHex: "a1b2c3d4e5f60718293a4b5c6d7e8f90",
    label: "Browser PWA (Current)",
    pubKeyHex: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    permissions: ["read", "write", "send", "dkim"],
    issuedSlot: 15600000,
    notAfterSlot: 16200000,
    status: "active",
    isCurrentDevice: true,
  },
  {
    certIdHex: "11223344556677889900aabbccddeeff",
    label: "Workstation Tauri Desktop",
    pubKeyHex: "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
    permissions: ["read", "write", "send", "dkim", "cert"],
    issuedSlot: 15590000,
    notAfterSlot: 16200000,
    status: "active",
    isCurrentDevice: false,
  },
];

const SEED_LOGS: LogAuditEntry[] = [
  {
    seq: 1,
    kind: "manifest_init",
    slot: 15590000,
    hashHex: "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8",
    signerHex: "root_ik_ed25519",
    summary: "初始化 IK 签名 Manifest 基线 (gen=1, seq=1)",
  },
  {
    seq: 2,
    kind: "cert_add",
    slot: 15600000,
    hashHex: "7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730",
    signerHex: "root_ik_ed25519",
    summary: "签发设备证书 Browser PWA (Current)",
  },
];

export class MailSearchIndex {
  private index: AnyOrama | null = null;
  private indexedIds = new Set<string>();

  async rebuild(mails: readonly MailDetail[]): Promise<void> {
    this.index = await create({
      schema: {
        id: "string",
        folder: "string",
        subject: "string",
        fromName: "string",
        fromAddress: "string",
        textPlain: "string",
      } as const,
    });
    this.indexedIds.clear();
    for (const m of mails) {
      await this.upsert(m);
    }
  }

  async upsert(mail: MailDetail): Promise<void> {
    if (!this.index) return;
    if (this.indexedIds.has(mail.id)) {
      await Promise.resolve(remove(this.index, mail.id)).catch(() => {});
    }
    await insert(this.index, {
      id: mail.id,
      folder: mail.folder,
      subject: mail.subject,
      fromName: mail.fromName,
      fromAddress: mail.fromAddress,
      textPlain: mail.textPlain,
    });
    this.indexedIds.add(mail.id);
  }

  async deleteId(id: string): Promise<void> {
    if (!this.index || !this.indexedIds.has(id)) return;
    await Promise.resolve(remove(this.index, id)).catch(() => {});
    this.indexedIds.delete(id);
  }

  async queryIds(term: string, folder?: FolderId): Promise<string[]> {
    if (!this.index || !term.trim()) return [];
    const res = await search(this.index, {
      term,
      limit: 100,
      where: folder ? { folder } : undefined,
    });
    return res.hits.map((h) => String(h.document.id));
  }
}

export async function ensureSeedData(db: NerdMailDb, searchIdx: MailSearchIndex): Promise<void> {
  const settingsRow = await db.settings.get("settings");
  if (!settingsRow) {
    await db.settings.put({ key: "settings", value: DEFAULT_SETTINGS });
  }
  if ((await db.mails.count()) === 0) {
    await db.mails.bulkPut(SEED_MAILS);
  }
  if ((await db.certs.count()) === 0) {
    await db.certs.bulkPut(SEED_CERTS);
  }
  if ((await db.auditLogs.count()) === 0) {
    await db.auditLogs.bulkPut(SEED_LOGS);
  }
  const unlocked = await db.kv.get("unlocked");
  if (!unlocked) {
    await db.kv.put({ key: "unlocked", value: true });
  }
  await searchIdx.rebuild(await db.mails.toArray());
}
