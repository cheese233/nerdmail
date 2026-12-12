import { concatBytes, equalBytes, hexEncode, readU16be, readU32be, u16be, u32be, zeroize } from "./bytes.ts";
import {
  asArray,
  asBytes,
  asMap,
  asText,
  asUint,
  decodeCbor,
  encodeCbor,
  requireExactKeys,
  type CborMapKey,
  type CborValue,
} from "./cbor.ts";
import { DEFAULT_CHUNK_SIZE, MAX_CHUNK_SIZE, SUITE_AES_256_GCM, SUITE_CHACHA20_POLY1305 } from "./constants.ts";
import type { NmCrypto } from "./crypto.ts";
import { domainHash, kdf, kdfExpand, sigInput } from "./domain.ts";
import { padmeFrame } from "./padme.ts";

const NMC3_MAGIC = new Uint8Array([0x4e, 0x4d, 0x43, 0x33]); // "NMC3"
const NMC3_TRAILER_LEN = 103;
const ZERO_NONCE_12 = new Uint8Array(12);

export interface Nmc3Origin {
  readonly kind: "ingest" | "cert";
  readonly signer: Uint8Array; // 16 bytes
}

export interface Nmc3MkemShareTarget {
  readonly kid: Uint8Array; // 16 bytes
  readonly ss: Uint8Array; // 32 bytes
}

export interface Nmc3MkemGroupTarget {
  readonly kind: "mkem";
  readonly grpId: Uint8Array; // 16 bytes
  readonly targets: readonly Nmc3MkemShareTarget[];
}

export interface Nmc3SymTarget {
  readonly kind: "sym";
  readonly kid: Uint8Array; // 16 bytes
  readonly vaultKey: Uint8Array; // 32 bytes
}

export type Nmc3RecipientTarget = Nmc3MkemGroupTarget | Nmc3SymTarget;

export interface Nmc3MkemRecipientEntry {
  readonly t: 2;
  readonly grp: Uint8Array; // 16 bytes
  readonly w: ReadonlyArray<{ readonly kid: Uint8Array; readonly ct: Uint8Array }>;
}

export interface Nmc3SymRecipientEntry {
  readonly t: 1;
  readonly kid: Uint8Array; // 16 bytes
  readonly nonce: Uint8Array; // 12 bytes
  readonly ct: Uint8Array; // 48 bytes
}

export type Nmc3RecipientEntry = Nmc3MkemRecipientEntry | Nmc3SymRecipientEntry;

export interface Nmc3Header {
  readonly v: 3;
  readonly suite: number;
  readonly ctx: string;
  readonly chunk: number;
  readonly objId: Uint8Array;
  readonly salt: Uint8Array;
  readonly commit: Uint8Array;
  readonly origin: Nmc3Origin;
  readonly pad: "padme";
  readonly sCreated: number;
}

export interface ParsedNmc3Envelope {
  readonly header: Nmc3Header;
  readonly headerBytes: Uint8Array;
  readonly recipients: Nmc3RecipientEntry[];
  readonly payloadBytes: Uint8Array;
  readonly digest: Uint8Array;
  readonly sig: Uint8Array;
  readonly trailerBytes: Uint8Array;
}

export interface SealNmc3Params {
  readonly suite?: number;
  readonly ctx: string;
  readonly objId: Uint8Array; // 16 bytes
  readonly chunk?: number;
  readonly sCreated: number;
  readonly origin: Nmc3Origin;
  readonly plaintext: Uint8Array;
  readonly recipients: readonly Nmc3RecipientTarget[];
  readonly sign: (sigInputBytes: Uint8Array) => Promise<Uint8Array>;
  readonly dek?: Uint8Array;
  readonly salt?: Uint8Array;
}

export interface SealedNmc3Result {
  readonly bytes: Uint8Array;
  readonly header: Nmc3Header;
  readonly digest: Uint8Array;
  readonly sig: Uint8Array;
}

function buildHeaderMap(fields: {
  suite: number;
  ctx: string;
  chunk: number;
  objId: Uint8Array;
  salt: Uint8Array;
  commit?: Uint8Array;
  origin: Nmc3Origin;
  sCreated: number;
}): Map<CborMapKey, CborValue> {
  const m = new Map<CborMapKey, CborValue>();
  m.set(1, 3);
  m.set(2, fields.suite);
  m.set(3, fields.ctx);
  m.set(4, fields.chunk);
  m.set(5, fields.objId);
  m.set(6, fields.salt);
  if (fields.commit) {
    m.set(7, fields.commit);
  }
  m.set(8, { kind: fields.origin.kind, signer: fields.origin.signer });
  m.set(9, "padme");
  m.set(10, fields.sCreated);
  return m;
}

function encodeRecipientEntry(entry: Nmc3RecipientEntry): CborValue {
  if (entry.t === 2) {
    return {
      t: 2,
      grp: entry.grp,
      w: entry.w.map((item) => ({ kid: item.kid, ct: item.ct })),
    };
  }
  return {
    t: 1,
    kid: entry.kid,
    nonce: entry.nonce,
    ct: entry.ct,
  };
}

export function decodeRecipientEntry(raw: ReturnType<typeof decodeCbor>): Nmc3RecipientEntry {
  const map = asMap(raw, "recipient");
  const t = asUint(map.get("t") ?? -1, "recipient.t");
  if (t === 2) {
    requireExactKeys(map, ["t", "grp", "w"], [], "recipient.mkem");
    const grp = asBytes(map.get("grp") ?? null, "recipient.grp");
    if (grp.length !== 16) throw new Error("recipient.grp must be 16 bytes");
    const wArr = asArray(map.get("w") ?? null, "recipient.w");
    const w = wArr.map((entry, idx) => {
      const em = asMap(entry, `recipient.w[${idx}]`);
      requireExactKeys(em, ["kid", "ct"], [], `recipient.w[${idx}]`);
      const kid = asBytes(em.get("kid") ?? null, "kid");
      const ct = asBytes(em.get("ct") ?? null, "ct");
      if (kid.length !== 16) throw new Error("recipient kid must be 16 bytes");
      if (ct.length !== 48) throw new Error("recipient ct must be 48 bytes");
      return { kid, ct };
    });
    return { t: 2, grp, w };
  }
  if (t === 1) {
    requireExactKeys(map, ["t", "kid", "nonce", "ct"], [], "recipient.sym");
    const kid = asBytes(map.get("kid") ?? null, "recipient.kid");
    const nonce = asBytes(map.get("nonce") ?? null, "recipient.nonce");
    const ct = asBytes(map.get("ct") ?? null, "recipient.ct");
    if (kid.length !== 16) throw new Error("sym kid must be 16 bytes");
    if (nonce.length !== 12) throw new Error("sym nonce must be 12 bytes");
    if (ct.length !== 48) throw new Error("sym ct must be 48 bytes");
    return { t: 1, kid, nonce, ct };
  }
  throw new Error(`unknown recipient type: ${t}`);
}

export async function sealNmc3(
  crypto: NmCrypto,
  params: SealNmc3Params,
): Promise<SealedNmc3Result> {
  const suite = params.suite ?? SUITE_AES_256_GCM;
  if (suite !== SUITE_AES_256_GCM && suite !== SUITE_CHACHA20_POLY1305) {
    throw new Error(`unsupported NMC3 suite: ${suite}`);
  }
  const chunk = params.chunk ?? DEFAULT_CHUNK_SIZE;
  if (!Number.isInteger(chunk) || chunk < 1 || chunk > MAX_CHUNK_SIZE) {
    throw new RangeError(`invalid NMC3 chunk size: ${chunk}`);
  }
  if (params.objId.length !== 16) {
    throw new RangeError("NMC3 objId must be 16 bytes");
  }
  if (params.origin.signer.length !== 16) {
    throw new RangeError("NMC3 origin.signer must be 16 bytes");
  }
  if (!Number.isInteger(params.sCreated) || params.sCreated < 0) {
    throw new RangeError("NMC3 sCreated must be non-negative integer");
  }

  const dek = params.dek ? params.dek.slice() : await crypto.random(32);
  const salt = params.salt ? params.salt.slice() : await crypto.random(32);
  if (dek.length !== 32 || salt.length !== 32) {
    zeroize(dek);
    throw new RangeError("NMC3 dek and salt must be 32 bytes");
  }

  let prk: Uint8Array | null = null;
  let kEnc: Uint8Array | null = null;
  let kCommit: Uint8Array | null = null;
  let np: Uint8Array | null = null;
  let encHandle: number | null = null;

  try {
    prk = await crypto.hkdfExtract(salt, dek);
    kEnc = await kdfExpand(crypto, prk, "nmc/enc", [suite, params.ctx, params.objId], 32);
    kCommit = await kdfExpand(crypto, prk, "nmc/commit", [suite, params.ctx, params.objId], 32);
    np = await kdfExpand(crypto, prk, "nmc/nonce", [suite, params.ctx, params.objId], 7);

    const headerWithoutCommit = encodeCbor(
      buildHeaderMap({
        suite,
        ctx: params.ctx,
        chunk,
        objId: params.objId,
        salt,
        origin: params.origin,
        sCreated: params.sCreated,
      }),
    );
    const commit = await crypto.hmac(kCommit, headerWithoutCommit);

    const headerMap = buildHeaderMap({
      suite,
      ctx: params.ctx,
      chunk,
      objId: params.objId,
      salt,
      commit,
      origin: params.origin,
      sCreated: params.sCreated,
    });
    const headerBytes = encodeCbor(headerMap);
    if (headerBytes.length > 0xffff) {
      throw new RangeError("NMC3 header exceeds u16 length");
    }
    const aad = await crypto.sha256(headerBytes);

    // Wrap DEK for all recipient targets
    const recipientEntries: Nmc3RecipientEntry[] = [];
    for (const target of params.recipients) {
      if (target.kind === "mkem") {
        if (target.grpId.length !== 16) {
          throw new RangeError("mkem grpId must be 16 bytes");
        }
        const wrapped: Array<{ kid: Uint8Array; ct: Uint8Array }> = [];
        const seenKids = new Set<string>();
        for (const t of target.targets) {
          if (t.kid.length !== 16 || t.ss.length !== 32) {
            throw new RangeError("mkem target kid=16B and ss=32B required");
          }
          const kh = hexEncode(t.kid);
          if (seenKids.has(kh)) {
            throw new Error(`duplicate kid in mKEM group: ${kh}`);
          }
          seenKids.add(kh);
          const wrapKey = await kdf(crypto, t.ss, "mkem/wrap", [
            target.grpId,
            params.ctx,
            params.objId,
          ]);
          const wh = await crypto.aeadImport(SUITE_AES_256_GCM, wrapKey, "wrap");
          wrapKey.fill(0);
          try {
            const ct = await crypto.aeadSeal(wh, ZERO_NONCE_12, aad, dek);
            wrapped.push({ kid: t.kid, ct });
          } finally {
            await crypto.drop(wh);
          }
        }
        recipientEntries.push({ t: 2, grp: target.grpId, w: wrapped });
      } else {
        if (target.kid.length !== 16 || target.vaultKey.length !== 32) {
          throw new RangeError("sym target kid=16B and vaultKey=32B required");
        }
        const kvw = await kdf(crypto, target.vaultKey, "vault/wrap", [params.objId]);
        const nonce = await crypto.random(12);
        const wh = await crypto.aeadImport(SUITE_AES_256_GCM, kvw, "vault");
        kvw.fill(0);
        try {
          const ct = await crypto.aeadSeal(wh, nonce, aad, dek);
          recipientEntries.push({ t: 1, kid: target.kid, nonce, ct });
        } finally {
          await crypto.drop(wh);
        }
      }
    }

    const recipientsBytes = encodeCbor(recipientEntries.map(encodeRecipientEntry));

    // Frame and encrypt chunks
    const framed = padmeFrame(params.plaintext);
    const nchunks = Math.max(1, Math.ceil(framed.length / chunk));
    encHandle = await crypto.aeadImport(suite, kEnc, "nmc");

    const encryptedChunks: Uint8Array[] = [];
    const tags: Uint8Array[] = [];
    for (let i = 0; i < nchunks; i++) {
      const start = i * chunk;
      const end = Math.min(framed.length, start + chunk);
      const ptChunk = framed.subarray(start, end);
      const nonce = new Uint8Array(12);
      nonce.set(np, 0);
      nonce.set(u32be(i), 7);
      nonce[11] = i === nchunks - 1 ? 0x01 : 0x00;

      const sealedChunk = await crypto.aeadSeal(encHandle, nonce, aad, ptChunk);
      encryptedChunks.push(sealedChunk);
      tags.push(sealedChunk.subarray(sealedChunk.length - 16));
    }

    const digest = await domainHash(crypto, "payload", [aad, ...tags]);
    const sig = await params.sign(sigInput("nmc", digest));
    if (sig.length !== 64) {
      throw new Error(`NMC3 trailer signature must be 64 bytes, got ${sig.length}`);
    }

    const trailerMap = new Map<CborMapKey, CborValue>([
      [1, digest],
      [2, sig],
    ]);
    const trailerBytes = encodeCbor(trailerMap);
    if (trailerBytes.length !== NMC3_TRAILER_LEN) {
      throw new Error(`unexpected NMC3 trailer length: ${trailerBytes.length}`);
    }

    const wire = concatBytes([
      NMC3_MAGIC,
      u16be(headerBytes.length),
      headerBytes,
      u32be(recipientsBytes.length),
      recipientsBytes,
      ...encryptedChunks,
      u16be(trailerBytes.length),
      trailerBytes,
    ]);

    return {
      bytes: wire,
      header: {
        v: 3,
        suite,
        ctx: params.ctx,
        chunk,
        objId: params.objId,
        salt,
        commit,
        origin: params.origin,
        pad: "padme",
        sCreated: params.sCreated,
      },
      digest,
      sig,
    };
  } finally {
    zeroize(dek);
    zeroize(prk);
    zeroize(kEnc);
    zeroize(kCommit);
    zeroize(np);
    if (encHandle !== null) {
      await crypto.drop(encHandle);
    }
  }
}

export function parseNmc3Envelope(wire: Uint8Array): ParsedNmc3Envelope {
  if (wire.length < 4 + 2 + 4 + 2 + NMC3_TRAILER_LEN) {
    throw new Error("NMC3: truncated container");
  }
  if (!equalBytes(wire.subarray(0, 4), NMC3_MAGIC)) {
    throw new Error("NMC3: invalid magic");
  }

  let off = 4;
  const hdrLen = readU16be(wire, off);
  off += 2;
  if (off + hdrLen + 4 > wire.length) {
    throw new Error("NMC3: truncated header");
  }
  const headerBytes = wire.subarray(off, off + hdrLen);
  off += hdrLen;

  const rcpLen = readU32be(wire, off);
  off += 4;
  const trailerLenPos = wire.length - NMC3_TRAILER_LEN - 2;
  if (off + rcpLen > trailerLenPos) {
    throw new Error("NMC3: truncated recipients");
  }
  const recipientsBytes = wire.subarray(off, off + rcpLen);
  off += rcpLen;

  const payloadBytes = wire.subarray(off, trailerLenPos);
  const trlLen = readU16be(wire, trailerLenPos);
  if (trlLen !== NMC3_TRAILER_LEN) {
    throw new Error(`NMC3: invalid trailer length ${trlLen}`);
  }
  const trailerBytes = wire.subarray(trailerLenPos + 2);

  // Validate header CBOR
  const hMap = asMap(decodeCbor(headerBytes), "nmc3.header");
  requireExactKeys(hMap, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10], [], "nmc3.header");
  const v = asUint(hMap.get(1) ?? -1, "header.v");
  if (v !== 3) throw new Error(`NMC3: unsupported version ${v}`);
  const suite = asUint(hMap.get(2) ?? -1, "header.suite");
  const ctx = asText(hMap.get(3) ?? null, "header.ctx");
  const chunk = asUint(hMap.get(4) ?? -1, "header.chunk");
  if (chunk < 1 || chunk > MAX_CHUNK_SIZE) throw new Error("NMC3: invalid chunk");
  const objId = asBytes(hMap.get(5) ?? null, "header.obj_id");
  const salt = asBytes(hMap.get(6) ?? null, "header.salt");
  const commit = asBytes(hMap.get(7) ?? null, "header.commit");
  if (objId.length !== 16 || salt.length !== 32 || commit.length !== 32) {
    throw new Error("NMC3: invalid header byte lengths");
  }
  const oMap = asMap(hMap.get(8) ?? null, "header.origin");
  requireExactKeys(oMap, ["kind", "signer"], [], "header.origin");
  const kind = asText(oMap.get("kind") ?? null, "origin.kind");
  if (kind !== "ingest" && kind !== "cert") {
    throw new Error(`NMC3: invalid origin.kind ${kind}`);
  }
  const signer = asBytes(oMap.get("signer") ?? null, "origin.signer");
  if (signer.length !== 16) throw new Error("NMC3: invalid origin.signer length");
  const pad = asText(hMap.get(9) ?? null, "header.pad");
  if (pad !== "padme") throw new Error(`NMC3: invalid pad ${pad}`);
  const sCreated = asUint(hMap.get(10) ?? -1, "header.s_created");

  // Validate recipients CBOR
  const rArr = asArray(decodeCbor(recipientsBytes), "nmc3.recipients");
  const recipients = rArr.map(decodeRecipientEntry);

  // Validate trailer CBOR
  const tMap = asMap(decodeCbor(trailerBytes), "nmc3.trailer");
  requireExactKeys(tMap, [1, 2], [], "nmc3.trailer");
  const digest = asBytes(tMap.get(1) ?? null, "trailer.digest");
  const sig = asBytes(tMap.get(2) ?? null, "trailer.sig");
  if (digest.length !== 32 || sig.length !== 64) {
    throw new Error("NMC3: invalid trailer field lengths");
  }

  return {
    header: {
      v: 3,
      suite,
      ctx,
      chunk,
      objId,
      salt,
      commit,
      origin: { kind, signer },
      pad: "padme",
      sCreated,
    },
    headerBytes,
    recipients,
    payloadBytes,
    digest,
    sig,
    trailerBytes,
  };
}

/** Append validated recipient entries to an existing NMC3 envelope without touching header/payload/trailer.
 *  §7.2 idempotency: deduplicates existing sym kids and (grp, kid) pairs in mkem entries.
 */
export function appendNmc3Recipients(
  wire: Uint8Array,
  extraEntries: readonly Nmc3RecipientEntry[],
): Uint8Array {
  const parsed = parseNmc3Envelope(wire);
  const existingSymKids = new Set<string>();
  const existingMkemPairs = new Set<string>();

  for (const r of parsed.recipients) {
    if (r.t === 1) {
      existingSymKids.add(hexEncode(r.kid));
    } else if (r.t === 2) {
      const grpHex = hexEncode(r.grp);
      for (const w of r.w) {
        existingMkemPairs.add(`${grpHex}:${hexEncode(w.kid)}`);
      }
    }
  }

  const dedupedExtra: Nmc3RecipientEntry[] = [];
  for (const r of extraEntries) {
    if (r.t === 1) {
      const k = hexEncode(r.kid);
      if (!existingSymKids.has(k)) {
        existingSymKids.add(k);
        dedupedExtra.push(r);
      }
    } else if (r.t === 2) {
      const grpHex = hexEncode(r.grp);
      const filteredW = r.w.filter((w) => {
        const pair = `${grpHex}:${hexEncode(w.kid)}`;
        if (existingMkemPairs.has(pair)) return false;
        existingMkemPairs.add(pair);
        return true;
      });
      if (filteredW.length > 0) {
        dedupedExtra.push({ t: 2, grp: r.grp, w: filteredW });
      }
    }
  }

  const combined = [...parsed.recipients, ...dedupedExtra];
  const recipientsBytes = encodeCbor(combined.map(encodeRecipientEntry));

  return concatBytes([
    NMC3_MAGIC,
    u16be(parsed.headerBytes.length),
    parsed.headerBytes,
    u32be(recipientsBytes.length),
    recipientsBytes,
    parsed.payloadBytes,
    u16be(parsed.trailerBytes.length),
    parsed.trailerBytes,
  ]);
}
