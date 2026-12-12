import {
  asArray,
  asBytes,
  asMap,
  asText,
  asUint,
  appendNmc3Recipients,
  base64Decode,
  base64Encode,
  certHash,
  certId,
  certNotAfterSlot,
  certStartSlot,
  decodeCbor,
  decodeCert,
  decodeGrant,
  decodeLogEntry,
  decodeManifestBase,
  decodeRecipientEntry,
  encodeCert,
  encodeGrant,
  encodeCbor,
  equalBytes,
  grantHash,
  hexDecode,
  hexEncode,
  logEntryHash,
  logSigInput,
  manifestSigInput,
  padmeFrame,
  parseNmc3Envelope,
  requireExactKeys,
  slotAt,
  verifySubCert,
  type NmCrypto,
  type Nmc3RecipientEntry,
} from "@nerdmail/nmproto";
import type {
  CachePort,
  ClockPort,
  CoordinatorPort,
  JobQueuePort,
  MailSenderPort,
  MetadataStore,
  ObjectStore,
  OutboundQueueMessage,
  RealtimeHubPort,
} from "../ports/index.ts";
import { authenticateHttpRequest, canDeleteNamespace, canWriteNamespace } from "./auth.ts";
import { anchorToJson, fetchConsensusAnchor, proxyBeaconRequest } from "./beacon.ts";
import { processInboundEmail, type InboundEmailMessage } from "./inbound.ts";
import {
  deliverQueuedOutbound,
  flushDueOutboundJobs,
  submitOutboundMail,
} from "./outbound.ts";

export interface BackendAppConfig {
  readonly crypto: NmCrypto;
  readonly objectStore: ObjectStore;
  readonly metadata: MetadataStore;
  readonly coordinator: CoordinatorPort;
  readonly realtime: RealtimeHubPort;
  readonly mailSender: MailSenderPort;
  readonly outboundQueue?: JobQueuePort<OutboundQueueMessage>;
  readonly clock: ClockPort;
  readonly cache?: CachePort;
  readonly allowedDomains: readonly string[];
  readonly beaconEndpoints: readonly string[];
  readonly dohEndpoints: readonly string[];
  readonly openApiYaml?: string;
  readonly fetchFn?: typeof fetch;
}

function renderSwaggerHtml(specUrl: string): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>NerdMail v3 API — Swagger UI</title>
  <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css" />
</head>
<body>
  <div id="swagger-ui"></div>
  <script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
  <script>
    window.ui = SwaggerUIBundle({
      url: ${JSON.stringify(specUrl)},
      dom_id: "#swagger-ui",
      presets: [SwaggerUIBundle.presets.apis, SwaggerUIBundle.SwaggerUIStandalonePreset],
      layout: "BaseLayout"
    });
  </script>
</body>
</html>`;
}

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

function extractObjectLocation(objectPath: string): { key: string; ns: string; id: string } | null {
  const clean = objectPath.replace(/^\/+/, "");
  if (!clean || clean.includes("..")) return null;
  const parts = clean.split("/").filter(Boolean);
  if (parts.length < 2) return null;

  if (parts[0] === "mail" && parts[1] === "sent" && parts.length >= 3) {
    return { key: clean, ns: "mail/sent", id: parts.slice(2).join("/") };
  }
  if (parts[0] === "mail" && parts.length === 3) {
    return { key: clean, ns: `mail/${parts[2]}`, id: parts[1]! };
  }
  if (parts[0] === "idx" && parts.length >= 4) {
    return { key: clean, ns: `idx/${parts[2]}`, id: `${parts[1]}/${parts.slice(3).join("/")}` };
  }
  return { key: clean, ns: parts[0]!, id: parts.slice(1).join("/") };
}

const CORS_HEADERS: Record<string, string> = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, PUT, POST, DELETE, OPTIONS",
  "access-control-allow-headers": "Content-Type, X-NM-Auth, X-NM-Sig",
};

function withCors(res: Response): Response {
  const headers = new Headers(res.headers);
  for (const [k, v] of Object.entries(CORS_HEADERS)) {
    if (!headers.has(k)) headers.set(k, v);
  }
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
}

export function createBackendApp(cfg: BackendAppConfig) {
  const fetchInner = async (request: Request): Promise<Response> => {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method.toUpperCase();
    if (method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }
    const nowUnix = cfg.clock.nowUnixSec();
    const workerSlot = slotAt(nowUnix);

    if (method === "GET" && path === "/health") {
      const info = cfg.crypto.info();
      return jsonResponse({
        ok: true,
        slot: workerSlot,
        crypto: { impl: info.impl, abi: info.abi, profile: info.profile },
      });
    }

    if (method === "GET" && path === "/openapi.yaml" && cfg.openApiYaml) {
      return new Response(cfg.openApiYaml, {
        status: 200,
        headers: {
          "content-type": "application/yaml; charset=utf-8",
          "cache-control": "public, max-age=300",
        },
      });
    }

    if (method === "GET" && (path === "/docs" || path === "/docs/") && cfg.openApiYaml) {
      return new Response(renderSwaggerHtml("/openapi.yaml"), {
        status: 200,
        headers: {
          "content-type": "text/html; charset=utf-8",
          "cache-control": "public, max-age=300",
        },
      });
    }

    // §12.3 Published retired DKIM keys for deniability
    const dkimWellKnown = /^\/\.well-known\/nerdmail\/dkim\/(\d+)\/([a-z0-9]+)\.json$/i.exec(path);
    if (method === "GET" && dkimWellKnown) {
      const gen = Number.parseInt(dkimWellKnown[1]!, 10);
      const sel = dkimWellKnown[2]!;
      const payload = await cfg.metadata.getPublishedDkim(gen, sel);
      if (!payload) return jsonResponse({ ok: false, err: "not found" }, 404);
      return new Response(payload, {
        status: 200,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "cache-control": "public, max-age=86400",
        },
      });
    }

    // §14.1 / §15.2 Cached Beacon REST proxy (unauthenticated, self-verifying by LC)
    if (method === "GET" && path.startsWith("/api/beacon/")) {
      const sub = path.slice("/api/beacon".length) + url.search;
      return proxyBeaconRequest(cfg.beaconEndpoints, request, sub, cfg.cache, cfg.fetchFn);
    }

    // §14.1 Public manifest read (signed by IK)
    if (method === "GET" && path === "/api/manifest") {
      const stored = await cfg.coordinator.getManifest();
      if (!stored) return jsonResponse({ ok: false, err: "manifest not initialized" }, 404);
      return jsonResponse({
        ok: true,
        gen: stored.gen,
        seq: stored.seq,
        manifest_b64: base64Encode(stored.manifestBytes),
        sig_b64: base64Encode(stored.signature),
      });
    }

    // §9.1 Current ingest CSR for online ingest devices
    if (method === "GET" && path === "/api/ingest/csr") {
      const anchor = await fetchConsensusAnchor(cfg.beaconEndpoints, workerSlot, cfg.fetchFn);
      const csr = await cfg.coordinator.getIngestCsr(anchor, workerSlot);
      return jsonResponse({
        ok: true,
        sig_pub_hex: hexEncode(csr.sig_pub),
        anchor: anchorToJson(csr.anchor),
        s_created: csr.s_created,
      });
    }

    // Read body bytes once for §14.2 request auth
    const bodyBytes =
      method === "GET" || method === "HEAD" || method === "DELETE"
        ? new Uint8Array(0)
        : new Uint8Array(await request.arrayBuffer());

    // All remaining /api/* routes require §14.2 request authentication
    if (!path.startsWith("/api/")) {
      return jsonResponse({ ok: false, err: "not found" }, 404);
    }

    const authRes = await authenticateHttpRequest(
      cfg.crypto,
      cfg.coordinator,
      cfg.metadata,
      request,
      path,
      bodyBytes,
      nowUnix,
    );
    if (!authRes.ok) {
      return jsonResponse({ ok: false, err: authRes.err }, authRes.status);
    }
    const caller = authRes.caller;

    // §16.1 Manifest update (must be signed by IK)
    if (method === "PUT" && path === "/api/manifest") {
      if (!caller.isRootIk) {
        return jsonResponse({ ok: false, err: "only IK may update manifest" }, 403);
      }
      let manifestBytes: Uint8Array;
      let signature: Uint8Array;
      try {
        const body = JSON.parse(new TextDecoder().decode(bodyBytes)) as {
          manifest_b64: string;
          sig_b64: string;
        };
        manifestBytes = base64Decode(body.manifest_b64);
        signature = base64Decode(body.sig_b64);
      } catch {
        return jsonResponse({ ok: false, err: "invalid manifest JSON body" }, 400);
      }

      let base;
      try {
        base = decodeManifestBase(manifestBytes);
      } catch (e) {
        return jsonResponse({ ok: false, err: `invalid manifest CBOR: ${(e as Error).message}` }, 400);
      }
      if (!equalBytes(base.ik_pub, caller.auth.cert)) {
        return jsonResponse({ ok: false, err: "manifest ik_pub != caller cert" }, 403);
      }
      const sigOk = await cfg.crypto.edVerify(base.ik_pub, manifestSigInput(manifestBytes), signature);
      if (!sigOk) {
        return jsonResponse({ ok: false, err: "manifest signature verification failed" }, 401);
      }

      const stored = await cfg.coordinator.putManifest({
        manifestBytes,
        signature,
        gen: base.gen,
        seq: base.seq,
      });
      if (!stored.ok) {
        return jsonResponse({ ok: false, err: stored.reason }, 409);
      }

      // Index ceremony certs & grants into MetadataStore
      for (const c of base.certs) {
        const cBytes = encodeCert(c);
        const cHash = await certHash(cfg.crypto, cBytes);
        const cId = await certId(cfg.crypto, cBytes);
        await cfg.metadata.upsertCert({
          certHashHex: hexEncode(cHash),
          certIdHex: hexEncode(cId),
          role: c.role,
          certBytes: cBytes,
          signature: new Uint8Array(64),
          startSlot: certStartSlot(c),
          notAfterSlot: certNotAfterSlot(c),
          revoked: false,
          parentHex: hexEncode(c.parent),
          grantHashHex: c.grant ? hexEncode(c.grant) : null,
        });
      }
      for (const g of base.grants) {
        const gBytes = encodeGrant(g);
        const gh = await grantHash(cfg.crypto, gBytes);
        await cfg.metadata.upsertGrant({
          grantHashHex: hexEncode(gh),
          grantBytes: gBytes,
          signature: new Uint8Array(64),
          issuerHex: hexEncode(g.issuer),
          notAfterSlot: g.not_after,
          revoked: false,
          parsed: g,
        });
      }

      return jsonResponse({ ok: true, gen: base.gen, seq: base.seq });
    }

    // §14.1 List objects in namespace
    if (method === "GET" && path.startsWith("/api/list/")) {
      const ns = decodeURIComponent(path.slice("/api/list/".length));
      const after = url.searchParams.get("after");
      const limit = Math.min(200, Math.max(1, Number.parseInt(url.searchParams.get("limit") ?? "50", 10) || 50));
      const page = await cfg.metadata.listObjects(ns, after, limit);
      return jsonResponse({
        ok: true,
        items: page.items.map((item) => ({
          key: item.key,
          id: item.id,
          size: item.sizeClass,
          s_created: item.sCreated,
        })),
        next_cursor: page.nextCursor,
      });
    }

    // §16.2 Signed log read & append
    if (path === "/api/log") {
      if (method === "GET") {
        const afterSeq = Number.parseInt(url.searchParams.get("after") ?? "0", 10) || 0;
        const limit = Math.min(500, Math.max(1, Number.parseInt(url.searchParams.get("limit") ?? "100", 10) || 100));
        const entries = await cfg.coordinator.getLogEntries(afterSeq, limit);
        const head = await cfg.coordinator.getLogHead();
        return jsonResponse({
          ok: true,
          head_seq: head.seq,
          head_hash: head.hashHex,
          entries: entries.map((e) => ({
            seq: e.seq,
            hash: e.entryHashHex,
            s: e.s,
            type: e.type,
            entry_b64: base64Encode(e.entryBytes),
            sig_b64: base64Encode(e.signature),
          })),
        });
      }

      if (method === "POST") {
        let entryBytes: Uint8Array;
        let signature: Uint8Array;
        try {
          const parsed = JSON.parse(new TextDecoder().decode(bodyBytes)) as {
            entry_b64: string;
            sig_b64: string;
          };
          entryBytes = base64Decode(parsed.entry_b64);
          signature = base64Decode(parsed.sig_b64);
        } catch {
          return jsonResponse({ ok: false, err: "invalid log JSON payload" }, 400);
        }

        let entry;
        try {
          entry = decodeLogEntry(entryBytes);
        } catch (e) {
          return jsonResponse({ ok: false, err: `invalid log entry CBOR: ${(e as Error).message}` }, 400);
        }

        const signerPub = caller.isRootIk
          ? caller.auth.cert
          : caller.cert?.holder.sig_pub;
        if (!signerPub) {
          return jsonResponse({ ok: false, err: "signer key not resolved" }, 401);
        }
        const sigOk = await cfg.crypto.edVerify(signerPub, logSigInput(entryBytes), signature);
        if (!sigOk) {
          return jsonResponse({ ok: false, err: "log entry signature verification failed" }, 401);
        }

        // Apply state side effects for cert_add, cert_revoke, cert_retire, grant_add, grant_revoke, dkim_state
        const bodyCbor = decodeCbor(entry.body);
        if (entry.type === "cert_add") {
          const bm = asMap(bodyCbor, "cert_add");
          requireExactKeys(bm, ["cert", "sig"], [], "cert_add");
          const cBytes = asBytes(bm.get("cert") ?? null, "cert_add.cert");
          const cSig = asBytes(bm.get("sig") ?? null, "cert_add.sig");
          const cert = decodeCert(cBytes);

          const manifestRec = await cfg.coordinator.getManifest();
          const ikPub = manifestRec
            ? decodeManifestBase(manifestRec.manifestBytes).ik_pub
            : caller.auth.cert;
          let parentArg: { cert: ReturnType<typeof decodeCert>; certBytes: Uint8Array } | undefined;
          if (cert.role !== "device") {
            const pRec = await cfg.metadata.getCertById(hexEncode(cert.parent));
            if (!pRec) return jsonResponse({ ok: false, err: "parent cert not found" }, 400);
            parentArg = { cert: decodeCert(pRec.certBytes), certBytes: pRec.certBytes };
          }
          let grantArg: { grant: ReturnType<typeof decodeGrant>; grantBytes: Uint8Array } | undefined;
          if (cert.role === "agent" && cert.grant) {
            const gRec = await cfg.metadata.getGrant(hexEncode(cert.grant));
            if (!gRec) return jsonResponse({ ok: false, err: "grant not found" }, 400);
            grantArg = { grant: decodeGrant(gRec.grantBytes), grantBytes: gRec.grantBytes };
          }

          const check = await verifySubCert(cfg.crypto, {
            cert,
            certBytes: cBytes,
            signature: cSig,
            ikPub,
            parent: parentArg,
            grant: grantArg,
            firstSeenSlot: workerSlot,
          });
          if (!check.ok) {
            return jsonResponse({ ok: false, err: check.error }, 400);
          }

          const cHash = await certHash(cfg.crypto, cBytes);
          const cId = await certId(cfg.crypto, cBytes);
          await cfg.metadata.upsertCert({
            certHashHex: hexEncode(cHash),
            certIdHex: hexEncode(cId),
            role: cert.role,
            certBytes: cBytes,
            signature: cSig,
            startSlot: certStartSlot(cert),
            notAfterSlot: certNotAfterSlot(cert),
            revoked: false,
            parentHex: hexEncode(cert.parent),
            grantHashHex: cert.grant ? hexEncode(cert.grant) : null,
          });

          if (cert.role === "ingest") {
            await cfg.coordinator.setActiveIngestCert(cId);
          }
        } else if (entry.type === "cert_revoke" || entry.type === "cert_retire") {
          const bm = asMap(bodyCbor, entry.type);
          const targetHash = hexEncode(asBytes(bm.get("cert_hash") ?? null, "cert_hash"));
          await cfg.metadata.markCertRevoked(targetHash);
        } else if (entry.type === "grant_add") {
          const bm = asMap(bodyCbor, "grant_add");
          requireExactKeys(bm, ["grant", "sig"], [], "grant_add");
          const gBytes = asBytes(bm.get("grant") ?? null, "grant_add.grant");
          const gSig = asBytes(bm.get("sig") ?? null, "grant_add.sig");
          const g = decodeGrant(gBytes);
          const gHash = await grantHash(cfg.crypto, gBytes);
          await cfg.metadata.upsertGrant({
            grantHashHex: hexEncode(gHash),
            grantBytes: gBytes,
            signature: gSig,
            issuerHex: hexEncode(g.issuer),
            notAfterSlot: g.not_after,
            revoked: false,
            parsed: g,
          });
        } else if (entry.type === "grant_revoke") {
          const bm = asMap(bodyCbor, "grant_revoke");
          const targetHash = hexEncode(asBytes(bm.get("grant_hash") ?? null, "grant_hash"));
          await cfg.metadata.markGrantRevoked(targetHash);
        } else if (entry.type === "dkim_state") {
          const bm = asMap(bodyCbor, "dkim_state");
          const state = asText(bm.get("state") ?? null, "dkim_state.state");
          if (state === "published") {
            const gen = asUint(bm.get("gen") ?? -1, "dkim_state.gen");
            const sel = asText(bm.get("sel") ?? null, "dkim_state.sel");
            const jsonStr = asText(bm.get("key_json") ?? null, "dkim_state.key_json");
            await cfg.metadata.putPublishedDkim(gen, sel, jsonStr);
          }
        }

        const eHash = await logEntryHash(cfg.crypto, entryBytes);
        const eHashHex = hexEncode(eHash);
        const appendRes = await cfg.coordinator.appendLogEntry({
          entryBytes,
          entryHashHex: eHashHex,
          signature,
          prevHex: hexEncode(entry.prev),
          s: entry.s,
          type: entry.type,
        });
        if (!appendRes.ok) {
          return jsonResponse({ ok: false, err: appendRes.reason }, 409);
        }
        await cfg.realtime.broadcast({
          type: "log",
          seq: appendRes.seq,
          headHex: eHashHex,
        });
        return jsonResponse({ ok: true, seq: appendRes.seq, hash: eHashHex });
      }
    }

    // §14.1 Recipient append: POST /api/o/{ns}/{id...}/rcpt
    if (method === "POST" && path.startsWith("/api/o/") && path.endsWith("/rcpt")) {
      const objPath = path.slice("/api/o/".length, -"/rcpt".length);
      const loc = extractObjectLocation(objPath);
      if (!loc) return jsonResponse({ ok: false, err: "invalid object path" }, 400);

      // Relay rate check if caller is an agent
      if (caller.cert?.role === "agent" && caller.certRecord?.grantHashHex) {
        const gRec = await cfg.metadata.getGrant(caller.certRecord.grantHashHex);
        if (gRec) {
          const grant = gRec.parsed ?? decodeGrant(gRec.grantBytes);
          const allowed = await cfg.coordinator.checkRelayRateLimit(
            caller.certRecord.grantHashHex,
            grant.perms.rate.objects_per_hour,
            nowUnix,
          );
          if (!allowed) {
            return jsonResponse({ ok: false, err: "agent object rate limit exceeded" }, 429);
          }
        }
      }

      const existing = await cfg.objectStore.get(loc.key);
      if (!existing) return jsonResponse({ ok: false, err: "object not found" }, 404);

      let extraEntries: Nmc3RecipientEntry[];
      try {
        const decoded = asArray(decodeCbor(bodyBytes), "rcpt_entries");
        extraEntries = decoded.map(decodeRecipientEntry);
      } catch (e) {
        return jsonResponse(
          { ok: false, err: `invalid CBOR recipient entries: ${(e as Error).message}` },
          400,
        );
      }

      const updated = appendNmc3Recipients(existing, extraEntries);
      await cfg.objectStore.put(loc.key, updated, "application/octet-stream");
      return jsonResponse({ ok: true, key: loc.key, appended: extraEntries.length });
    }

    // §14.1 Object CRUD: GET/PUT/DELETE /api/o/{ns}/{id...}
    if (path.startsWith("/api/o/")) {
      const objPath = path.slice("/api/o/".length);
      const loc = extractObjectLocation(objPath);
      if (!loc) return jsonResponse({ ok: false, err: "invalid object path" }, 400);

      if (method === "GET") {
        const bytes = await cfg.objectStore.get(loc.key);
        if (!bytes) return jsonResponse({ ok: false, err: "not found" }, 404);
        return new Response(bytes as unknown as BodyInit, {
          status: 200,
          headers: { "content-type": "application/octet-stream" },
        });
      }

      if (method === "PUT") {
        if (!canWriteNamespace(caller, loc.key)) {
          return jsonResponse({ ok: false, err: "forbidden for namespace" }, 403);
        }

        // §12.2 / §12.4 Outbound submission
        if (loc.key.startsWith("out/")) {
          if (!caller.cert || !caller.certRecord) {
            return jsonResponse({ ok: false, err: "device cert required for outbound" }, 403);
          }
          const outRes = await submitOutboundMail(
            {
              objectStore: cfg.objectStore,
              metadata: cfg.metadata,
              mailSender: cfg.mailSender,
              outboundQueue: cfg.outboundQueue,
              allowedDomains: cfg.allowedDomains,
            },
            {
              id: loc.id,
              cert: caller.cert,
              certIdHex: caller.certRecord.certIdHex,
              certNotAfterSlot: caller.certRecord.notAfterSlot,
              bodyBytes,
              nowUnixSec: nowUnix,
            },
          );
          if (!outRes.ok) {
            return jsonResponse({ ok: false, err: outRes.err }, outRes.status);
          }
          return jsonResponse(outRes);
        }

        // §13.2 Relay rate limiting
        if (loc.key.startsWith("relay/")) {
          const parts = loc.key.split("/");
          const grantHex = parts[1] ?? "";
          if (/^[0-9a-f]{64}$/i.test(grantHex)) {
            const gRec = await cfg.metadata.getGrant(grantHex.toLowerCase());
            if (gRec) {
              const grant = gRec.parsed ?? decodeGrant(gRec.grantBytes);
              const ok = await cfg.coordinator.checkRelayRateLimit(
                grantHex.toLowerCase(),
                grant.perms.rate.refresh_per_hour,
                nowUnix,
              );
              if (!ok) {
                return jsonResponse({ ok: false, err: "relay rate limit exceeded" }, 429);
              }
            }
          }
        }

        // Validate NMC3 signature & agent ctx restrictions (§6.4, §8.3) when object is NMC3
        if (
          loc.key.startsWith("mail/sent/") ||
          loc.key.startsWith("draft/") ||
          loc.key.startsWith("idx/") ||
          loc.key.startsWith("state/")
        ) {
          let env;
          try {
            env = parseNmc3Envelope(bodyBytes);
          } catch (e) {
            return jsonResponse(
              { ok: false, err: `invalid NMC3 object: ${(e as Error).message}` },
              400,
            );
          }
          if (
            caller.cert?.role === "agent" &&
            !env.header.ctx.startsWith("draft") &&
            !env.header.ctx.startsWith("relay/")
          ) {
            return jsonResponse({ ok: false, err: "agent may only sign draft/relay ctx" }, 403);
          }
        }

        await cfg.objectStore.put(loc.key, bodyBytes, "application/octet-stream");
        await cfg.metadata.putObjectMeta({
          key: loc.key,
          ns: loc.ns,
          id: loc.id,
          sizeClass: padmeFrame(new Uint8Array(Math.min(bodyBytes.length, 4))).length,
          sCreated: workerSlot,
          createdAtMs: nowUnix * 1000,
        });
        await cfg.realtime.broadcast({
          type: "object",
          ns: loc.ns,
          id: loc.id,
          sCreated: workerSlot,
        });
        return jsonResponse({ ok: true, key: loc.key });
      }

      if (method === "DELETE") {
        if (!canDeleteNamespace(caller, loc.key)) {
          return jsonResponse({ ok: false, err: "forbidden for namespace" }, 403);
        }
        await cfg.objectStore.delete(loc.key);
        await cfg.metadata.deleteObjectMeta(loc.ns, loc.id);
        return jsonResponse({ ok: true, key: loc.key });
      }
    }

    return jsonResponse({ ok: false, err: "not found" }, 404);
  };

  const handleInboundEmail = async (msg: InboundEmailMessage) => {
    return processInboundEmail(
      {
        crypto: cfg.crypto,
        objectStore: cfg.objectStore,
        metadata: cfg.metadata,
        coordinator: cfg.coordinator,
        realtime: cfg.realtime,
        clock: cfg.clock,
        beaconEndpoints: cfg.beaconEndpoints,
        dohEndpoints: cfg.dohEndpoints,
        fetchFn: cfg.fetchFn,
      },
      msg,
    );
  };

  const handleScheduled = async (overrideUnixSec?: number) => {
    const nowUnix = overrideUnixSec ?? cfg.clock.nowUnixSec();
    const nowSlot = slotAt(nowUnix);
    const [outboundDelivered, anchor] = await Promise.all([
      flushDueOutboundJobs(
        {
          objectStore: cfg.objectStore,
          metadata: cfg.metadata,
          mailSender: cfg.mailSender,
          outboundQueue: cfg.outboundQueue,
          allowedDomains: cfg.allowedDomains,
        },
        nowUnix,
      ),
      fetchConsensusAnchor(cfg.beaconEndpoints, nowSlot, cfg.fetchFn),
    ]);
    const cp = await cfg.coordinator.flushIngestCheckpoint(nowSlot, anchor);
    if (cp.created && cp.cpSeq !== undefined && cp.logHeadHex) {
      await cfg.realtime.broadcast({
        type: "log",
        seq: cp.cpSeq,
        headHex: cp.logHeadHex,
      });
    }
    return { outboundDelivered, checkpointCreated: cp.created };
  };

  const handleOutboundQueueMessage = async (msg: OutboundQueueMessage) => {
    return deliverQueuedOutbound(
      {
        objectStore: cfg.objectStore,
        mailSender: cfg.mailSender,
      },
      msg,
    );
  };

  return {
    fetch: async (request: Request) => withCors(await fetchInner(request)),
    handleInboundEmail,
    handleScheduled,
    handleOutboundQueueMessage,
  };
}
