import { compareBytes, concatBytes, utf8Decode, utf8Encode } from "./bytes.ts";

export type CborMapKey = string | number | bigint;

export type CborValue =
  | number
  | bigint
  | Uint8Array
  | string
  | boolean
  | null
  | CborValue[]
  | Map<CborMapKey, CborValue>
  | { [key: string]: CborValue };

export class CborError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CborError";
  }
}

function encodeHead(major: number, n: number | bigint): Uint8Array {
  const v = typeof n === "bigint" ? n : BigInt(n);
  if (v < 0n || v > 0xffffffffffffffffn) {
    throw new CborError(`integer out of CBOR uint64 range`);
  }
  const m = major << 5;
  if (v < 24n) {
    return Uint8Array.of(m | Number(v));
  }
  if (v <= 0xffn) {
    return Uint8Array.of(m | 24, Number(v));
  }
  if (v <= 0xffffn) {
    const val = Number(v);
    return Uint8Array.of(m | 25, (val >>> 8) & 0xff, val & 0xff);
  }
  if (v <= 0xffffffffn) {
    const val = Number(v);
    return Uint8Array.of(
      m | 26,
      (val >>> 24) & 0xff,
      (val >>> 16) & 0xff,
      (val >>> 8) & 0xff,
      val & 0xff,
    );
  }
  const out = new Uint8Array(9);
  out[0] = m | 27;
  new DataView(out.buffer).setBigUint64(1, v, false);
  return out;
}

function encodeInteger(n: number | bigint): Uint8Array {
  if (typeof n === "number") {
    if (!Number.isInteger(n) || !Number.isSafeInteger(n)) {
      throw new CborError(`non-safe integer in CBOR: ${n}`);
    }
    if (n >= 0) return encodeHead(0, n);
    return encodeHead(1, -1 - n);
  }
  if (n >= 0n) return encodeHead(0, n);
  return encodeHead(1, -1n - n);
}

/** Encode a value into strict RFC 8949 §4.2.1 deterministic CBOR. */
export function encodeCbor(value: CborValue): Uint8Array {
  if (value === null) {
    return Uint8Array.of(0xf6);
  }
  if (typeof value === "boolean") {
    return Uint8Array.of(value ? 0xf5 : 0xf4);
  }
  if (typeof value === "number" || typeof value === "bigint") {
    return encodeInteger(value);
  }
  if (value instanceof Uint8Array) {
    return concatBytes([encodeHead(2, value.length), value]);
  }
  if (typeof value === "string") {
    const utf8 = utf8Encode(value);
    return concatBytes([encodeHead(3, utf8.length), utf8]);
  }
  if (Array.isArray(value)) {
    const parts: Uint8Array[] = [encodeHead(4, value.length)];
    for (const item of value) {
      parts.push(encodeCbor(item));
    }
    return concatBytes(parts);
  }
  if (value instanceof Map) {
    const entries: Array<{ kBytes: Uint8Array; vBytes: Uint8Array }> = [];
    for (const [k, v] of value.entries()) {
      entries.push({ kBytes: encodeCbor(k), vBytes: encodeCbor(v) });
    }
    entries.sort((a, b) => compareBytes(a.kBytes, b.kBytes));
    for (let i = 1; i < entries.length; i++) {
      if (compareBytes(entries[i - 1]!.kBytes, entries[i]!.kBytes) === 0) {
        throw new CborError("duplicate CBOR map key");
      }
    }
    const parts: Uint8Array[] = [encodeHead(5, entries.length)];
    for (const e of entries) {
      parts.push(e.kBytes, e.vBytes);
    }
    return concatBytes(parts);
  }
  if (typeof value === "object") {
    const keys = Object.keys(value);
    const entries: Array<{ kBytes: Uint8Array; vBytes: Uint8Array }> = [];
    for (const k of keys) {
      const v = value[k];
      if (v === undefined) continue;
      entries.push({ kBytes: encodeCbor(k), vBytes: encodeCbor(v) });
    }
    entries.sort((a, b) => compareBytes(a.kBytes, b.kBytes));
    const parts: Uint8Array[] = [encodeHead(5, entries.length)];
    for (const e of entries) {
      parts.push(e.kBytes, e.vBytes);
    }
    return concatBytes(parts);
  }
  throw new CborError(`unsupported CBOR value type: ${typeof value}`);
}

export type DecodedCbor =
  | number
  | bigint
  | Uint8Array
  | string
  | boolean
  | null
  | DecodedCbor[]
  | Map<CborMapKey, DecodedCbor>;

const MAX_DECODE_DEPTH = 64;

/** Decode strict RFC 8949 §4.2.1 deterministic CBOR. */
export function decodeCbor(bytes: Uint8Array): DecodedCbor {
  let pos = 0;

  const readByte = (): number => {
    if (pos >= bytes.length) throw new CborError("truncated CBOR");
    return bytes[pos++]!;
  };

  const readHead = (): { major: number; len: bigint } => {
    const ib = readByte();
    const major = ib >> 5;
    const ai = ib & 31;
    if (ai < 24) return { major, len: BigInt(ai) };
    if (ai === 24) {
      const v = readByte();
      if (v < 24) throw new CborError("non-canonical 1-byte uint");
      return { major, len: BigInt(v) };
    }
    if (ai === 25) {
      if (pos + 2 > bytes.length) throw new CborError("truncated 2-byte uint");
      const v = (bytes[pos]! << 8) | bytes[pos + 1]!;
      pos += 2;
      if (v <= 0xff) throw new CborError("non-canonical 2-byte uint");
      return { major, len: BigInt(v) };
    }
    if (ai === 26) {
      if (pos + 4 > bytes.length) throw new CborError("truncated 4-byte uint");
      const v =
        ((bytes[pos]! << 24) |
          (bytes[pos + 1]! << 16) |
          (bytes[pos + 2]! << 8) |
          bytes[pos + 3]!) >>>
        0;
      pos += 4;
      if (v <= 0xffff) throw new CborError("non-canonical 4-byte uint");
      return { major, len: BigInt(v) };
    }
    if (ai === 27) {
      if (pos + 8 > bytes.length) throw new CborError("truncated 8-byte uint");
      const dv = new DataView(bytes.buffer, bytes.byteOffset + pos, 8);
      const v = dv.getBigUint64(0, false);
      pos += 8;
      if (v <= 0xffffffffn) throw new CborError("non-canonical 8-byte uint");
      return { major, len: v };
    }
    throw new CborError(`unsupported/indefinite additional info ${ai}`);
  };

  const toSafeNumber = (v: bigint): number | bigint => {
    if (v <= BigInt(Number.MAX_SAFE_INTEGER) && v >= BigInt(Number.MIN_SAFE_INTEGER)) {
      return Number(v);
    }
    return v;
  };

  const readValue = (depth: number): DecodedCbor => {
    if (depth > MAX_DECODE_DEPTH) throw new CborError("CBOR nesting too deep");
    const start = pos;
    const { major, len } = readHead();

    switch (major) {
      case 0:
        return toSafeNumber(len);
      case 1:
        return toSafeNumber(-1n - len);
      case 2: {
        const n = Number(len);
        if (len > BigInt(bytes.length - pos)) throw new CborError("truncated bstr");
        const slice = bytes.slice(pos, pos + n);
        pos += n;
        return slice;
      }
      case 3: {
        const n = Number(len);
        if (len > BigInt(bytes.length - pos)) throw new CborError("truncated tstr");
        const slice = bytes.subarray(pos, pos + n);
        pos += n;
        try {
          return utf8Decode(slice);
        } catch {
          throw new CborError("invalid UTF-8 in CBOR text");
        }
      }
      case 4: {
        const n = Number(len);
        if (len > BigInt(bytes.length - pos)) throw new CborError("array exceeds buffer");
        const arr: DecodedCbor[] = [];
        for (let i = 0; i < n; i++) {
          arr.push(readValue(depth + 1));
        }
        return arr;
      }
      case 5: {
        const n = Number(len);
        if (len > BigInt(bytes.length - pos)) throw new CborError("map exceeds buffer");
        const map = new Map<CborMapKey, DecodedCbor>();
        let prevKeyBytes: Uint8Array | null = null;
        for (let i = 0; i < n; i++) {
          const keyStart = pos;
          const k = readValue(depth + 1);
          const keyBytes = bytes.subarray(keyStart, pos);
          if (typeof k !== "string" && typeof k !== "number" && typeof k !== "bigint") {
            throw new CborError("unsupported CBOR map key type");
          }
          if (prevKeyBytes !== null) {
            const cmp = compareBytes(prevKeyBytes, keyBytes);
            if (cmp === 0) throw new CborError("duplicate CBOR map key");
            if (cmp > 0) throw new CborError("non-canonical CBOR map key order");
          }
          prevKeyBytes = keyBytes;
          const v = readValue(depth + 1);
          map.set(k, v);
        }
        return map;
      }
      case 7: {
        if (start + 1 !== pos) throw new CborError("non-canonical simple value");
        if (len === 20n) return false;
        if (len === 21n) return true;
        if (len === 22n) return null;
        throw new CborError(`unsupported simple value ${len}`);
      }
      default:
        throw new CborError(`unsupported CBOR major type ${major}`);
    }
  };

  const val = readValue(0);
  if (pos !== bytes.length) {
    throw new CborError("trailing bytes after CBOR value");
  }
  return val;
}

export function asMap(val: DecodedCbor, ctx = "value"): Map<CborMapKey, DecodedCbor> {
  if (!(val instanceof Map)) throw new CborError(`${ctx}: expected CBOR map`);
  return val;
}

export function asArray(val: DecodedCbor, ctx = "value"): DecodedCbor[] {
  if (!Array.isArray(val)) throw new CborError(`${ctx}: expected CBOR array`);
  return val;
}

export function asText(val: DecodedCbor, ctx = "value"): string {
  if (typeof val !== "string") throw new CborError(`${ctx}: expected CBOR text`);
  return val;
}

export function asBytes(val: DecodedCbor, ctx = "value"): Uint8Array {
  if (!(val instanceof Uint8Array)) throw new CborError(`${ctx}: expected CBOR bytes`);
  return val;
}

export function asBool(val: DecodedCbor, ctx = "value"): boolean {
  if (typeof val !== "boolean") throw new CborError(`${ctx}: expected CBOR bool`);
  return val;
}

export function asUint(val: DecodedCbor, ctx = "value"): number {
  if (typeof val !== "number" || !Number.isInteger(val) || val < 0) {
    throw new CborError(`${ctx}: expected non-negative safe integer`);
  }
  return val;
}

export function requireExactKeys(
  map: Map<CborMapKey, DecodedCbor>,
  required: readonly CborMapKey[],
  optional: readonly CborMapKey[] = [],
  ctx = "map",
): void {
  const allowed = new Set<CborMapKey>([...required, ...optional]);
  for (const k of map.keys()) {
    if (!allowed.has(k)) {
      throw new CborError(`${ctx}: unexpected key ${String(k)}`);
    }
  }
  for (const k of required) {
    if (!map.has(k)) {
      throw new CborError(`${ctx}: missing required key ${String(k)}`);
    }
  }
}
