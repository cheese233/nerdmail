import { encodeCbor, type CborValue } from "./cbor.ts";
import type { NmCrypto } from "./crypto.ts";

/** KDF(ikm, label, f1...; salt = empty, L = 32) (CRYPTO-CORE.md §3.2). */
export async function kdf(
  crypto: NmCrypto,
  ikm: Uint8Array,
  label: string,
  fields: readonly CborValue[] = [],
  opts: { salt?: Uint8Array; length?: number } = {},
): Promise<Uint8Array> {
  const salt = opts.salt ?? new Uint8Array(0);
  const length = opts.length ?? 32;
  const prk = await crypto.hkdfExtract(salt, ikm);
  try {
    const info = encodeCbor([`nm/v3/${label}`, ...fields]);
    return await crypto.hkdfExpand(prk, info, length);
  } finally {
    prk.fill(0);
  }
}

export async function kdfExpand(
  crypto: NmCrypto,
  prk: Uint8Array,
  label: string,
  fields: readonly CborValue[],
  length = 32,
): Promise<Uint8Array> {
  const info = encodeCbor([`nm/v3/${label}`, ...fields]);
  return crypto.hkdfExpand(prk, info, length);
}

/** H(type, obj) := SHA-256(CBOR(["nm/v3/h/" || type, obj])) (CRYPTO-CORE.md §3.2). */
export async function domainHash(
  crypto: NmCrypto,
  type: string,
  obj: CborValue,
): Promise<Uint8Array> {
  return crypto.sha256(encodeCbor([`nm/v3/h/${type}`, obj]));
}

/** SIG input := CBOR(["nm/v3/sig/" || type, obj]) (CRYPTO-CORE.md §3.2). */
export function sigInput(type: string, obj: CborValue): Uint8Array {
  return encodeCbor([`nm/v3/sig/${type}`, obj]);
}
