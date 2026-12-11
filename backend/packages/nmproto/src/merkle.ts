import { concatBytes, equalBytes, u64be } from "./bytes.ts";
import { MKEM_PK_LEN } from "./constants.ts";
import type { NmCrypto } from "./crypto.ts";

const LEAF_PREFIX = Uint8Array.of(0x00);
const NODE_PREFIX = Uint8Array.of(0x01);

function largestPow2Lt(n: number): number {
  let p = 1;
  while (p * 2 < n) p *= 2;
  return p;
}

export async function leafHash(crypto: NmCrypto, data: Uint8Array): Promise<Uint8Array> {
  return crypto.sha256(concatBytes([LEAF_PREFIX, data]));
}

export async function windowLeafHash(
  crypto: NmCrypto,
  w: number,
  pk: Uint8Array,
): Promise<Uint8Array> {
  if (pk.length !== MKEM_PK_LEN) {
    throw new RangeError(`window pk must be ${MKEM_PK_LEN} bytes`);
  }
  return crypto.sha256(concatBytes([LEAF_PREFIX, u64be(w), pk]));
}

export async function nodeHash(
  crypto: NmCrypto,
  left: Uint8Array,
  right: Uint8Array,
): Promise<Uint8Array> {
  return crypto.sha256(concatBytes([NODE_PREFIX, left, right]));
}

export async function emptyMerkleRoot(crypto: NmCrypto): Promise<Uint8Array> {
  return crypto.sha256(new Uint8Array(0));
}

export async function mth(
  crypto: NmCrypto,
  leaves: readonly Uint8Array[],
): Promise<Uint8Array> {
  if (leaves.length === 0) return emptyMerkleRoot(crypto);
  if (leaves.length === 1) return leaves[0]!;
  const k = largestPow2Lt(leaves.length);
  const left = await mth(crypto, leaves.slice(0, k));
  const right = await mth(crypto, leaves.slice(k));
  return nodeHash(crypto, left, right);
}

export async function buildAuditPath(
  crypto: NmCrypto,
  index: number,
  leaves: readonly Uint8Array[],
): Promise<Uint8Array[]> {
  if (index < 0 || index >= leaves.length) {
    throw new RangeError(`audit path index ${index} out of bounds [0, ${leaves.length})`);
  }
  const go = async (m: number, slice: readonly Uint8Array[]): Promise<Uint8Array[]> => {
    if (slice.length <= 1) return [];
    const k = largestPow2Lt(slice.length);
    if (m < k) {
      const sub = await go(m, slice.slice(0, k));
      const sibling = await mth(crypto, slice.slice(k));
      return [...sub, sibling];
    }
    const sub = await go(m - k, slice.slice(k));
    const sibling = await mth(crypto, slice.slice(0, k));
    return [...sub, sibling];
  };
  return go(index, leaves);
}

export async function verifyInclusion(
  crypto: NmCrypto,
  params: {
    leaf: Uint8Array;
    index: number;
    size: number;
    root: Uint8Array;
    path: readonly Uint8Array[];
  },
): Promise<boolean> {
  const { leaf, index, size, root, path } = params;
  if (
    !Number.isInteger(size) ||
    !Number.isInteger(index) ||
    size <= 0 ||
    index < 0 ||
    index >= size ||
    leaf.length !== 32 ||
    root.length !== 32
  ) {
    return false;
  }

  let fn = index;
  let sn = size - 1;
  let r = leaf;

  for (const p of path) {
    if (p.length !== 32 || sn === 0) return false;
    if ((fn & 1) === 1 || fn === sn) {
      r = await nodeHash(crypto, p, r);
      while ((fn & 1) === 0 && fn !== 0) {
        fn >>>= 1;
        sn >>>= 1;
      }
    } else {
      r = await nodeHash(crypto, r, p);
    }
    fn >>>= 1;
    sn >>>= 1;
  }

  return sn === 0 && equalBytes(r, root);
}
