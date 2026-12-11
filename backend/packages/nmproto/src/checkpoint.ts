import { asBytes, asMap, asUint, decodeCbor, encodeCbor, requireExactKeys } from "./cbor.ts";
import { CHECKPOINT_INTERVAL } from "./constants.ts";
import type { NmCrypto } from "./crypto.ts";
import { domainHash, sigInput } from "./domain.ts";
import type { EvidenceAnchor } from "./evidence.ts";

export interface IngestCheckpoint {
  readonly ingest_cert: Uint8Array; // 16 B
  readonly n: number;
  readonly prev: Uint8Array; // 32 B
  readonly s_from: number;
  readonly s_to: number;
  readonly root: Uint8Array; // 32 B
  readonly anchor: EvidenceAnchor | null;
}

export function validateCheckpoint(cp: IngestCheckpoint): void {
  if (cp.ingest_cert.length !== 16) throw new Error("checkpoint.ingest_cert must be 16 bytes");
  if (!Number.isInteger(cp.n) || cp.n < 0) throw new Error("checkpoint.n must be >= 0");
  if (cp.prev.length !== 32) throw new Error("checkpoint.prev must be 32 bytes");
  if (cp.root.length !== 32) throw new Error("checkpoint.root must be 32 bytes");
  if (!Number.isInteger(cp.s_from) || !Number.isInteger(cp.s_to) || cp.s_from < 0 || cp.s_to < 0) {
    throw new Error("checkpoint range must be non-negative");
  }
  if (cp.s_from >= cp.s_to) throw new Error("checkpoint requires s_from < s_to");
  if (cp.s_to - cp.s_from > CHECKPOINT_INTERVAL) {
    throw new Error(`checkpoint interval exceeds ${CHECKPOINT_INTERVAL} slots`);
  }
  if (cp.anchor !== null) {
    if (!Number.isInteger(cp.anchor.slot) || cp.anchor.slot < 0 || cp.anchor.root.length !== 32) {
      throw new Error("checkpoint.anchor invalid");
    }
  }
}

export function encodeCheckpoint(cp: IngestCheckpoint): Uint8Array {
  validateCheckpoint(cp);
  return encodeCbor({
    ingest_cert: cp.ingest_cert,
    n: cp.n,
    prev: cp.prev,
    s_from: cp.s_from,
    s_to: cp.s_to,
    root: cp.root,
    anchor: cp.anchor ? { slot: cp.anchor.slot, root: cp.anchor.root } : null,
  });
}

export function decodeCheckpoint(bytes: Uint8Array): IngestCheckpoint {
  const m = asMap(decodeCbor(bytes), "checkpoint");
  requireExactKeys(
    m,
    ["ingest_cert", "n", "prev", "s_from", "s_to", "root", "anchor"],
    [],
    "checkpoint",
  );
  const rawAnchor = m.get("anchor");
  let anchor: EvidenceAnchor | null = null;
  if (rawAnchor !== null) {
    const am = asMap(rawAnchor ?? null, "checkpoint.anchor");
    requireExactKeys(am, ["slot", "root"], [], "checkpoint.anchor");
    anchor = {
      slot: asUint(am.get("slot") ?? -1, "anchor.slot"),
      root: asBytes(am.get("root") ?? null, "anchor.root"),
    };
  }
  const cp: IngestCheckpoint = {
    ingest_cert: asBytes(m.get("ingest_cert") ?? null, "checkpoint.ingest_cert"),
    n: asUint(m.get("n") ?? -1, "checkpoint.n"),
    prev: asBytes(m.get("prev") ?? null, "checkpoint.prev"),
    s_from: asUint(m.get("s_from") ?? -1, "checkpoint.s_from"),
    s_to: asUint(m.get("s_to") ?? -1, "checkpoint.s_to"),
    root: asBytes(m.get("root") ?? null, "checkpoint.root"),
    anchor,
  };
  validateCheckpoint(cp);
  return cp;
}

/** H("ingest-cp", cp_cbor) (INGEST.md §3). */
export async function checkpointHash(crypto: NmCrypto, cpCbor: Uint8Array): Promise<Uint8Array> {
  return domainHash(crypto, "ingest-cp", cpCbor);
}

/** CBOR(["nm/v3/sig/ingest-cp", Bytes cp_cbor]) (INGEST.md §3). */
export function checkpointSigInput(cpCbor: Uint8Array): Uint8Array {
  return sigInput("ingest-cp", cpCbor);
}
