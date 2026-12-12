/**
 * Shared local backend HTTP/JSON + SSE contract between:
 * - Browser Service Worker backend (`apps/web`, Hono)
 * - Desktop Tauri v2 backend (`apps/desktop`, in-process Axum Router)
 * - Zero-JS MDUI v2 + htmx 4 + Nunjucks templates (`packages/ui-templates`)
 */

export const LOCAL_API_PREFIX = "/local" as const;

export const LOCAL_ROUTES = {
  bootstrap: "/local/bootstrap",
  setup: "/local/setup",
  unlock: "/local/unlock",
  lock: "/local/lock",
  folders: "/local/folders",
  mailList: "/local/mail",
  mailDetail: "/local/mail/:id",
  mailRead: "/local/mail/:id/read",
  mailStar: "/local/mail/:id/star",
  compose: "/local/compose",
  outbox: "/local/outbox",
  outboxFlush: "/local/outbox/flush",
  certs: "/local/certs",
  certRevoke: "/local/certs/:id/revoke",
  audit: "/local/audit",
  sync: "/local/sync",
  settings: "/local/settings",
  events: "/local/events",
} as const;

export type BackendKind = "service-worker" | "tauri";
export type FolderId = "inbox" | "sent" | "drafts" | "scheduled" | "outbox" | "archive" | "trash";
export type ThemeMode = "auto" | "light" | "dark";
export type VerificationLevel = "verified" | "warning" | "unverified" | "failed";

export interface BeaconStatus {
  readonly slot: number;
  readonly finalizedRootHex: string;
  readonly driftSlots: number;
  readonly synced: boolean;
  readonly wasmMode: "nmlc-aot" | "nmlc-wasm" | "dev-sim" | "rest-unverified";
  readonly updatedAt: string;
}

export interface CryptoStatus {
  readonly abi: 3;
  readonly provider:
    | "nmweb-webcrypto"
    | "nmweb-unsupported"
    | "nmweb-webcrypto+nmkem"
    | "nmrust-rustls-awslc+wasmtime-aot"
    | "dev-seal";
  readonly pqKem: "mMLKEM768-X25519" | "dev-x25519 (nmkem.wasm pending)";
  readonly aead: "AES-256-GCM" | "AES-256-GCM + ChaCha20-Poly1305";
  readonly lightClient: "nmlc-bls12-381" | "rest-proxy (nmlc.wasm pending)";
}

export interface ClientSettings {
  readonly theme: ThemeMode;
  readonly accentColor: string;
  readonly useSystemAccent: boolean;
  readonly effectiveAccentColor: string;
  readonly serverUrl: string;
  readonly accountAddress: string;
  readonly displayName: string;
  readonly syncIntervalSec: number;
  readonly shortcutsEnabled: boolean;
  readonly offlineMode: boolean;
}

export interface FolderSummary {
  readonly id: FolderId;
  readonly label: string;
  readonly icon: string;
  readonly unread: number;
  readonly total: number;
}

export interface MailSummary {
  readonly id: string;
  readonly threadId: string;
  readonly folder: FolderId;
  readonly fromName: string;
  readonly fromAddress: string;
  readonly to: readonly string[];
  readonly subject: string;
  readonly snippet: string;
  readonly dateIso: string;
  readonly dateShort: string;
  readonly unread: boolean;
  readonly starred: boolean;
  readonly hasAttachments: boolean;
  readonly encryptedNmc3: boolean;
  readonly dkimStatus: VerificationLevel;
  readonly holdUntilIso?: string;
}

export interface MailAttachment {
  readonly id: string;
  readonly filename: string;
  readonly contentType: string;
  readonly sizeBytes: number;
  readonly sizeHuman: string;
  readonly downloadUrl: string;
}

export interface MailVerification {
  readonly nmc3Valid: boolean;
  readonly dkimStatus: VerificationLevel;
  readonly dkimDomain: string;
  readonly dkimSelector: string;
  readonly beaconSlot: number;
  readonly certIdHex: string;
  readonly summary: string;
}

export interface MailDetail extends MailSummary {
  readonly cc: readonly string[];
  readonly htmlSafe: string;
  readonly textPlain: string;
  readonly frameCss?: string;
  readonly attachments: readonly MailAttachment[];
  readonly verification: MailVerification;
}

export interface MailListResponse {
  readonly folder: FolderId;
  readonly folderLabel: string;
  readonly query: string;
  readonly total: number;
  readonly items: readonly MailSummary[];
  readonly nextCursor?: string;
}

export interface OutboxEntry {
  readonly id: string;
  readonly to: readonly string[];
  readonly subject: string;
  readonly createdAtIso: string;
  readonly holdUntilIso?: string;
  readonly status: "queued" | "scheduled" | "sending" | "sent" | "failed";
  readonly attempts: number;
  readonly lastError?: string;
}

export interface OutboxListResponse {
  readonly items: readonly OutboxEntry[];
  readonly pendingCount: number;
}

export interface DeviceCertRecord {
  readonly certIdHex: string;
  readonly label: string;
  readonly pubKeyHex: string;
  readonly permissions: readonly string[];
  readonly issuedSlot: number;
  readonly notAfterSlot: number;
  readonly status: "active" | "revoked" | "expired";
  readonly isCurrentDevice: boolean;
}

export interface CertListResponse {
  readonly rootIkPubHex: string;
  readonly items: readonly DeviceCertRecord[];
}

export interface ManifestAuditSummary {
  readonly gen: number;
  readonly seq: number;
  readonly ikPubHex: string;
  readonly headHashHex: string;
  readonly domains: readonly string[];
}

export interface LogAuditEntry {
  readonly seq: number;
  readonly kind: string;
  readonly slot: number;
  readonly hashHex: string;
  readonly signerHex: string;
  readonly summary: string;
}

export interface AuditResponse {
  readonly beacon: BeaconStatus;
  readonly crypto: CryptoStatus;
  readonly manifest: ManifestAuditSummary;
  readonly logEntries: readonly LogAuditEntry[];
}

export type ConnectionState = "online" | "offline" | "reconnecting";

export interface ConnectionStatus {
  readonly state: ConnectionState;
  readonly detail: string;
}

export interface BootstrapResponse {
  readonly backend: BackendKind;
  readonly unlocked: boolean;
  readonly needsSetup: boolean;
  readonly settings: ClientSettings;
  readonly folders: readonly FolderSummary[];
  readonly beacon: BeaconStatus;
  readonly crypto: CryptoStatus;
  readonly outboxPending: number;
  readonly connection: ConnectionStatus;
}

export interface ComposeRequest {
  readonly to: string;
  readonly cc?: string;
  readonly subject: string;
  readonly body: string;
  readonly mode: "send" | "draft" | "schedule";
  readonly holdUntil?: string;
  readonly replyToId?: string;
}

export interface ActionFeedbackResponse {
  readonly ok: boolean;
  readonly message: string;
  readonly severity: "info" | "success" | "warning" | "error";
  readonly id?: string;
}

export interface LocalSseEvent {
  readonly type: "sync" | "mail" | "outbox" | "beacon" | "toast";
  readonly payload: Record<string, unknown>;
  readonly ts: number;
}

export function formatBytesHuman(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

export function normalizeFolder(input: string | null | undefined): FolderId {
  switch (input) {
    case "inbox":
    case "sent":
    case "drafts":
    case "scheduled":
    case "outbox":
    case "archive":
    case "trash":
      return input;
    default:
      return "inbox";
  }
}
