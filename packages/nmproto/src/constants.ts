/** Protocol constants and slot/window time algebra (CRYPTO-CORE.md §2). */

export const GENESIS_TIME = 1606824023;
export const SECONDS_PER_SLOT = 12;
export const SLOTS_PER_EPOCH = 32;

export const K_AGENT = 6;
export const AGENT_SPAN = 2;
export const K_DEV = 11;
export const K_VAULT = 16;

export const MAX_DEV = 2 ** 18; // 262,144 slots (~36.4 days)
export const MAX_INGEST = 2 ** 13; // 8,192 slots (~27.3 hours)
export const G_REV = 2 ** 16; // 65,536 slots (~9.10 days)
export const G_PUB = 2 ** 16;
export const DELTA = 32;
export const DELTA_LATE = 2 ** 9;
export const N_MAX = 64;

export const MKEM_KEM_ID = 0xff01;
export const MKEM_PK_LEN = 1186;
export const SUITE_AES_256_GCM = 0x0001;
export const SUITE_CHACHA20_POLY1305 = 0x0002;
export const SUITE_AES_256_GCM_SIV = 0x0003;

export const DEFAULT_CHUNK_SIZE = 65536;
export const MAX_CHUNK_SIZE = 1 << 24;
export const MAX_EVIDENCE_BYTES = 65536;
export const MAX_EVIDENCE_DNS = 8;
export const CHECKPOINT_INTERVAL = 1 << K_AGENT; // 64 slots
export const SEARCH_BUCKETS = 256;

export function slotAt(unixSec: number): number {
  return Math.floor((unixSec - GENESIS_TIME) / SECONDS_PER_SLOT);
}

export function unixAtSlot(slot: number): number {
  return GENESIS_TIME + slot * SECONDS_PER_SLOT;
}

export function win(slot: number, k: number): number {
  return Math.floor(slot / 2 ** k);
}

export function expired(slot: number, notAfter: number): boolean {
  return slot >= notAfter;
}

export function alignDown(targetSlot: number, k: number): number {
  const step = 2 ** k;
  return Math.floor(targetSlot / step) * step;
}

export function windowStartSlot(wFirst: number, k: number): number {
  return wFirst * 2 ** k;
}

export function windowNotAfterSlot(wLast: number, k: number): number {
  return (wLast + 1) * 2 ** k;
}

/** F(k) = clamp(2^(k+2), 2^8, 2^15) (CRYPTO-CORE.md §2, INGEST.md §6). */
export function anchorFreshBound(k: number): number {
  if (!Number.isInteger(k) || k < 0 || k > 32) {
    throw new RangeError(`invalid window exponent k=${k}`);
  }
  const raw = 2 ** (k + 2);
  return Math.min(2 ** 15, Math.max(2 ** 8, raw));
}

export function isAnchorFresh(k: number, firstSeenSlot: number, anchorSlot: number): boolean {
  if (anchorSlot < 0 || firstSeenSlot < 0 || anchorSlot > firstSeenSlot) {
    return false;
  }
  return firstSeenSlot - anchorSlot <= anchorFreshBound(k);
}
