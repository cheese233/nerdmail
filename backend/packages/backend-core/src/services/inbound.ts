import {
  asArray,
  asBytes,
  asMap,
  asUint,
  decodeCbor,
  decodeCert,
  decodeGrant,
  decodeManifestBase,
  encodeCbor,
  encodeEvidence,
  evidenceLeaf,
  hexEncode,
  isCertActiveAt,
  N_MAX,
  paddedFrameLen,
  requireExactKeys,
  sealNmc3,
  slotAt,
  utf8Encode,
  verifyInclusion,
  win,
  windowLeafHash,
  zeroize,
  K_VAULT,
  type MkemEncapResult,
  type NmCrypto,
  type Nmc3MkemGroupTarget,
  type SubCert,
} from "@nerdmail/nmproto";
import type {
  ClockPort,
  CoordinatorPort,
  MetadataStore,
  ObjectStore,
  RealtimeHubPort,
} from "../ports/index.ts";
import { fetchConsensusAnchor } from "./beacon.ts";
import { collectInboundDnsEvidence } from "./doh.ts";
import { parseMimeSummary, tokenizeForSearchIndex } from "./mime.ts";

export interface InboundEmailMessage {
  readonly mailFrom: string;
  readonly rcptTo: readonly string[];
  readonly raw: Uint8Array;
  readonly clientIp?: string;
  readonly helo?: string;
}

export interface InboundServiceDeps {
  readonly crypto: NmCrypto;
  readonly objectStore: ObjectStore;
  readonly metadata: MetadataStore;
  readonly coordinator: CoordinatorPort;
  readonly realtime: RealtimeHubPort;
  readonly clock: ClockPort;
  readonly beaconEndpoints: readonly string[];
  readonly dohEndpoints: readonly string[];
  readonly fetchFn?: typeof fetch;
}

export interface InboundProcessResult {
  readonly mailIdHex: string;
  readonly epoch: number;
  readonly slot: number;
  readonly groupCount: number;
  readonly recipientCount: number;
}

interface RecipientTargetSpec {
  readonly pk: Uint8Array;
  readonly canBody: boolean;
  readonly canIdx: boolean;
}

async function resolveVerifiedWindowPk(
  crypto: NmCrypto,
  objectStore: ObjectStore,
  certHashHex: string,
  cert: SubCert,
  slot: number,
): Promise<Uint8Array | null> {
  if (!cert.pk_root) return null;
  const w = win(slot, cert.k);
  const raw = await objectStore.get(`cert/${certHashHex}/pk/${w}`);
  if (!raw) return null;
  try {
    const m = asMap(decodeCbor(raw), "window_pk");
    requireExactKeys(m, ["pk", "index", "size", "path"], [], "window_pk");
    const pk = asBytes(m.get("pk") ?? null, "window_pk.pk");
    const index = asUint(m.get("index") ?? -1, "window_pk.index");
    const size = asUint(m.get("size") ?? -1, "window_pk.size");
    const path = asArray(m.get("path") ?? null, "window_pk.path").map((p) =>
      asBytes(p, "window_pk.path[]"),
    );
    const leaf = await windowLeafHash(crypto, w, pk);
    const valid = await verifyInclusion(crypto, {
      leaf,
      index,
      size,
      root: cert.pk_root,
      path,
    });
    return valid ? pk : null;
  } catch {
    return null;
  }
}

function matchesFromFilter(
  filter: readonly string[] | undefined,
  fromHeader: string,
): boolean {
  if (!filter || filter.length === 0) return true;
  const lower = fromHeader.toLowerCase();
  return filter.every((clause) => lower.includes(clause.toLowerCase()));
}

/** §7.1 Inbound mail sealing + §9 evidence collection + §9.3 ingest leaf append. */
export async function processInboundEmail(
  deps: InboundServiceDeps,
  msg: InboundEmailMessage,
): Promise<InboundProcessResult> {
  const { crypto, objectStore, metadata, coordinator, realtime, clock } = deps;
  const nowUnix = clock.nowUnixSec();
  const s = slotAt(nowUnix);
  const e = win(s, K_VAULT);
  const idBytes = await crypto.random(16);
  const mailIdHex = hexEncode(idBytes);

  const [manifestRec, anchor, mimeSummary] = await Promise.all([
    coordinator.getManifest(),
    fetchConsensusAnchor(deps.beaconEndpoints, s, deps.fetchFn),
    Promise.resolve(parseMimeSummary(msg.raw)),
  ]);

  if (!manifestRec) {
    throw new Error("cannot accept inbound mail before manifest bootstrap");
  }
  const manifest = decodeManifestBase(manifestRec.manifestBytes);
  const rhoId = manifest.mkem.current;

  // Collect active recipients (§7.1: ARCH + active device certs + active push agent certs)
  const recipients: RecipientTargetSpec[] = [
    { pk: manifest.archive.pk, canBody: true, canIdx: true },
  ];

  const activeCerts = await metadata.listActiveCerts(s);
  for (const rec of activeCerts) {
    const cert = decodeCert(rec.certBytes);
    if (cert.role === "device") {
      if (!isCertActiveAt(cert, s, rec.revoked) || !cert.perms.read.inbound) continue;
      const pk = await resolveVerifiedWindowPk(crypto, objectStore, rec.certHashHex, cert, s);
      if (!pk) continue;
      recipients.push({
        pk,
        canBody: cert.perms.read.body,
        canIdx: cert.perms.search,
      });
    } else if (cert.role === "agent" && rec.grantHashHex) {
      const grantRec = await metadata.getGrant(rec.grantHashHex);
      if (!grantRec || grantRec.revoked) continue;
      const grant = grantRec.parsed ?? decodeGrant(grantRec.grantBytes);
      if (grant.delivery !== "push") continue;
      if (
        !isCertActiveAt(cert, s, rec.revoked, {
          not_after: grant.not_after,
          revoked: grantRec.revoked,
        })
      ) {
        continue;
      }
      if (!matchesFromFilter(grant.perms.read.from_filter, mimeSummary.from)) continue;
      const pk = await resolveVerifiedWindowPk(crypto, objectStore, rec.certHashHex, cert, s);
      if (!pk) continue;
      recipients.push({
        pk,
        canBody: grant.perms.read.body,
        canIdx: grant.perms.search,
      });
    }
  }

  // Deduplicate public keys while keeping widest access per unique key, then group by access(x)
  const uniqueByPk = new Map<string, RecipientTargetSpec>();
  for (const r of recipients) {
    const key = hexEncode(r.pk);
    const existing = uniqueByPk.get(key);
    if (!existing) {
      uniqueByPk.set(key, r);
    } else {
      uniqueByPk.set(key, {
        pk: r.pk,
        canBody: existing.canBody || r.canBody,
        canIdx: existing.canIdx || r.canIdx,
      });
    }
  }

  const accessGroups = new Map<
    string,
    { canBody: boolean; canIdx: boolean; pks: Uint8Array[] }
  >();
  for (const r of uniqueByPk.values()) {
    const accessKey = `${r.canBody ? 1 : 0}:${r.canIdx ? 1 : 0}`;
    let g = accessGroups.get(accessKey);
    if (!g) {
      g = { canBody: r.canBody, canIdx: r.canIdx, pks: [] };
      accessGroups.set(accessKey, g);
    }
    g.pks.push(r.pk);
  }

  interface EncapsulatedGroup {
    readonly canBody: boolean;
    readonly canIdx: boolean;
    readonly target: Nmc3MkemGroupTarget;
    readonly encap: MkemEncapResult;
  }

  const encapsulatedGroups: EncapsulatedGroup[] = [];
  let groupIdx = 0;

  try {
    for (const g of accessGroups.values()) {
      for (let i = 0; i < g.pks.length; i += N_MAX) {
        const chunkPks = g.pks.slice(i, i + N_MAX);
        const ctxBytes = encodeCbor(["nm/v3/mkem", idBytes, groupIdx, s]);
        const encap = await crypto.mkemEncap(chunkPks, ctxBytes, rhoId);
        const grpHex = hexEncode(encap.grpId);
        await objectStore.put(`mkem/${grpHex}`, encap.headerBytes, "application/cbor");

        const targets = Array.from(encap.shares.entries()).map(([kidHex, ss]) => {
          const kid = new Uint8Array(16);
          for (let b = 0; b < 16; b++) {
            kid[b] = Number.parseInt(kidHex.slice(b * 2, b * 2 + 2), 16);
          }
          return { kid, ss };
        });

        encapsulatedGroups.push({
          canBody: g.canBody,
          canIdx: g.canIdx,
          target: { kind: "mkem", grpId: encap.grpId, targets },
          encap,
        });
        groupIdx++;
      }
    }

    const dnsEntries = await collectInboundDnsEvidence(
      mimeSummary.dkimSignatures,
      mimeSummary.fromDomain,
      deps.dohEndpoints,
      deps.fetchFn,
    );

    const rawHash = await crypto.sha256(msg.raw);
    const evRecord = {
      v: 3 as const,
      obj_id: idBytes,
      raw_hash: rawHash,
      env: {
        mail_from: msg.mailFrom.slice(0, 1024),
        rcpt_to: msg.rcptTo.slice(0, 256).map((r) => r.slice(0, 1024)),
        client_ip: (msg.clientIp ?? "0.0.0.0").slice(0, 1024),
        helo: (msg.helo ?? "unknown").slice(0, 1024),
      },
      s_recv: s,
      anchor,
      dns: dnsEntries,
      spf: { result: mimeSummary.spfResult, asserted: true },
      arc: mimeSummary.arcHeaders,
    };
    const evPlain = encodeEvidence(evRecord);

    const metaPlain = encodeCbor({
      from: mimeSummary.from,
      to: [...mimeSummary.to],
      subject: mimeSummary.subject,
      date: mimeSummary.date,
      message_id: mimeSummary.messageId,
      size: msg.raw.length,
      spf: mimeSummary.spfResult,
    });

    const tokens = await tokenizeForSearchIndex(crypto, mimeSummary);
    const idxPlain = encodeCbor({
      mail_id: idBytes,
      e,
      s,
      tokens: tokens.map((t) => [t.bucket, t.term]),
    });

    const ingestSigner = await coordinator.getIngestSigner();
    const activeIngestCertId = await coordinator.getActiveIngestCert();
    const signerId16 =
      activeIngestCertId ?? (await crypto.sha256(ingestSigner.pub)).subarray(0, 16);
    const origin = { kind: "ingest" as const, signer: signerId16 };

    const metaTargets = encapsulatedGroups.map((g) => g.target);
    const bodyTargets = encapsulatedGroups.filter((g) => g.canBody).map((g) => g.target);
    const idxTargets = encapsulatedGroups.filter((g) => g.canIdx).map((g) => g.target);

    const [sealedMeta, sealedBody, sealedEv, sealedIdx] = await Promise.all([
      sealNmc3(crypto, {
        ctx: "mail/meta",
        objId: idBytes,
        sCreated: nowUnix,
        origin,
        plaintext: metaPlain,
        recipients: metaTargets,
        sign: (m) => ingestSigner.sign(m),
      }),
      sealNmc3(crypto, {
        ctx: "mail/body",
        objId: idBytes,
        sCreated: nowUnix,
        origin,
        plaintext: msg.raw,
        recipients: bodyTargets,
        sign: (m) => ingestSigner.sign(m),
      }),
      sealNmc3(crypto, {
        ctx: "mail/ev",
        objId: idBytes,
        sCreated: nowUnix,
        origin,
        plaintext: evPlain,
        recipients: metaTargets,
        sign: (m) => ingestSigner.sign(m),
      }),
      sealNmc3(crypto, {
        ctx: "idx/delta",
        objId: idBytes,
        sCreated: nowUnix,
        origin,
        plaintext: idxPlain,
        recipients: idxTargets,
        sign: (m) => ingestSigner.sign(m),
      }),
    ]);

    const objectsToStore = [
      {
        key: `mail/${mailIdHex}/meta`,
        ns: "mail/meta",
        id: mailIdHex,
        bytes: sealedMeta.bytes,
        sizeClass: paddedFrameLen(metaPlain.length),
        digest: sealedMeta.digest,
        ctx: "mail/meta",
      },
      {
        key: `mail/${mailIdHex}/body`,
        ns: "mail/body",
        id: mailIdHex,
        bytes: sealedBody.bytes,
        sizeClass: paddedFrameLen(msg.raw.length),
        digest: sealedBody.digest,
        ctx: "mail/body",
      },
      {
        key: `mail/${mailIdHex}/ev`,
        ns: "mail/ev",
        id: mailIdHex,
        bytes: sealedEv.bytes,
        sizeClass: paddedFrameLen(evPlain.length),
        digest: sealedEv.digest,
        ctx: "mail/ev",
      },
      {
        key: `idx/${e}/delta/${mailIdHex}`,
        ns: "idx/delta",
        id: `${e}/${mailIdHex}`,
        bytes: sealedIdx.bytes,
        sizeClass: paddedFrameLen(idxPlain.length),
        digest: sealedIdx.digest,
        ctx: "idx/delta",
      },
    ];

    await Promise.all(
      objectsToStore.map(async (obj) => {
        await objectStore.put(obj.key, obj.bytes, "application/octet-stream");
        await metadata.putObjectMeta({
          key: obj.key,
          ns: obj.ns,
          id: obj.id,
          sizeClass: obj.sizeClass,
          sCreated: s,
          createdAtMs: nowUnix * 1000,
        });
      }),
    );

    const leaves = await Promise.all(
      objectsToStore.map(async (obj) => ({
        leaf: await evidenceLeaf(crypto, {
          objId: idBytes,
          ctx: obj.ctx,
          digest: obj.digest,
          sCreated: nowUnix,
        }),
        sCreated: s,
      })),
    );
    await coordinator.appendIngestLeaves(leaves);

    await Promise.all(
      objectsToStore.map((obj) =>
        realtime.broadcast({
          type: "object",
          ns: obj.ns,
          id: obj.id,
          sCreated: s,
        }),
      ),
    );

    return {
      mailIdHex,
      epoch: e,
      slot: s,
      groupCount: encapsulatedGroups.length,
      recipientCount: uniqueByPk.size,
    };
  } finally {
    for (const g of encapsulatedGroups) {
      for (const ss of g.encap.shares.values()) {
        zeroize(ss);
      }
    }
  }
}
