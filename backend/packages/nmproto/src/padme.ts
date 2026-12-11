import { u32be } from "./bytes.ts";

function nlog2(n: number): number {
  if (n <= 1) return 0;
  let k = 0;
  let p = 2;
  while (p <= n) {
    k++;
    p *= 2;
  }
  return k;
}

export function padmeSize(n: number): number {
  if (n <= 1) return 1;
  const e = nlog2(n);
  const s = nlog2(e) + 1;
  const last = Math.max(0, e - s);
  return 2 ** last;
}

export function padmeLen(n: number): number {
  if (!Number.isInteger(n) || n < 0) {
    throw new RangeError(`invalid padme length: ${n}`);
  }
  if (n === 0) return 0;
  if (n === 1) return 1;
  const size = padmeSize(n);
  const mask = size - 1;
  return Math.floor((n + mask) / size) * size;
}

export function paddedFrameLen(plaintextLen: number): number {
  return padmeLen(4 + plaintextLen);
}

export function padmeFrame(plaintext: Uint8Array): Uint8Array {
  const n = plaintext.length;
  const target = paddedFrameLen(n);
  const out = new Uint8Array(target);
  out.set(u32be(n), 0);
  out.set(plaintext, 4);
  return out;
}
