import { asBytes, asMap, asText, asUint, decodeCbor, encodeCbor, requireExactKeys } from "./cbor.ts";
import type { NmCrypto } from "./crypto.ts";
import { domainHash, sigInput } from "./domain.ts";

export const LOG_ENTRY_TYPES = [
  "cert_add",
  "cert_revoke",
  "cert_retire",
  "grant_add",
  "grant_revoke",
  "vault_add",
  "ingest_cp",
  "countersign",
  "dkim_state",
] as const;

export type LogEntryType = (typeof LOG_ENTRY_TYPES)[number];

export type LogSignerKind =
  | "parent"
  | "ceremony"
  | "ancestor"
  | "self"
  | "grant_issuer"
  | "vault_admin"
  | "ingest"
  | "device"
  | "dns_device";

const ALLOWED_SIGNERS: Record<LogEntryType, readonly LogSignerKind[]> = {
  cert_add: ["parent", "ceremony"],
  cert_revoke: ["ancestor"],
  cert_retire: ["self"],
  grant_add: ["grant_issuer"],
  grant_revoke: ["grant_issuer", "ancestor"],
  vault_add: ["vault_admin"],
  ingest_cp: ["ingest"],
  countersign: ["device"],
  dkim_state: ["dns_device", "ceremony"],
};

const VALID_LOG_TYPES = new Set<string>(LOG_ENTRY_TYPES);
const MAX_LOG_BODY_BYTES = 1024 * 1024;

export interface LogEntry {
  readonly prev: Uint8Array; // 32 B
  readonly s: number;
  readonly type: LogEntryType;
  readonly body: Uint8Array; // opaque deterministic CBOR <= 1 MiB
}

export interface SignedLogEntry {
  readonly entry: LogEntry;
  readonly entryBytes: Uint8Array;
  readonly signature: Uint8Array; // 64 B
}

export function validateLogEntry(entry: LogEntry): void {
  if (entry.prev.length !== 32) throw new Error("log.prev must be 32 bytes");
  if (!Number.isInteger(entry.s) || entry.s < 0) throw new Error("log.s must be >= 0");
  if (!VALID_LOG_TYPES.has(entry.type)) throw new Error(`unknown log.type: ${entry.type}`);
  if (entry.body.length > MAX_LOG_BODY_BYTES) throw new Error("log.body exceeds 1 MiB");
  decodeCbor(entry.body);
}

export function encodeLogEntry(entry: LogEntry): Uint8Array {
  validateLogEntry(entry);
  return encodeCbor({
    prev: entry.prev,
    s: entry.s,
    type: entry.type,
    body: entry.body,
  });
}

export function decodeLogEntry(bytes: Uint8Array): LogEntry {
  const m = asMap(decodeCbor(bytes), "log_entry");
  requireExactKeys(m, ["prev", "s", "type", "body"], [], "log_entry");
  const type = asText(m.get("type") ?? null, "log.type");
  if (!VALID_LOG_TYPES.has(type)) {
    throw new Error(`unknown log.type: ${type}`);
  }
  const entry: LogEntry = {
    prev: asBytes(m.get("prev") ?? null, "log.prev"),
    s: asUint(m.get("s") ?? -1, "log.s"),
    type: type as LogEntryType,
    body: asBytes(m.get("body") ?? null, "log.body"),
  };
  validateLogEntry(entry);
  return entry;
}

export async function logEntryHash(crypto: NmCrypto, entryCbor: Uint8Array): Promise<Uint8Array> {
  return domainHash(crypto, "log", entryCbor);
}

export function logSigInput(entryCbor: Uint8Array): Uint8Array {
  return sigInput("log", entryCbor);
}

export function allowedLogSigners(type: LogEntryType): readonly LogSignerKind[] {
  return ALLOWED_SIGNERS[type];
}
