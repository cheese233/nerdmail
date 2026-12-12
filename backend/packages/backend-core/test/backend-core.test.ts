import { describe, expect, it } from "vitest";
import { createDevSealNmCrypto } from "@nerdmail/nmca-wasm";
import {
  base64Encode,
  base64UrlEncode,
  buildAuditPath,
  certId,
  certSigInput,
  encodeCbor,
  encodeCert,
  encodeLogEntry,
  encodeManifestBase,
  encodeRequestAuth,
  hexEncode,
  logSigInput,
  manifestSigInput,
  mth,
  parseNmc3Envelope,
  requestSigInput,
  slotAt,
  utf8Encode,
  win,
  windowLeafHash,
  K_DEV,
  type ManifestBase,
  type SubCert,
} from "@nerdmail/nmproto";
import {
  buildDnsWireQuery,
  createBackendApp,
  FixedClock,
  InMemoryCoordinator,
  InMemoryJobQueue,
  InMemoryMailSender,
  InMemoryMetadataStore,
  InMemoryObjectStore,
  InMemoryRealtimeHub,
} from "../src/index.ts";

async function signHttp(
  crypto: ReturnType<typeof createDevSealNmCrypto>,
  sk: number,
  cert: Uint8Array,
  method: string,
  path: string,
  body: Uint8Array,
  s: number,
  nonceByte: number,
) {
  const authBytes = encodeRequestAuth({
    cert,
    method,
    path,
    body_hash: await crypto.sha256(body),
    s,
    nonce: new Uint8Array(16).fill(nonceByte),
  });
  const sig = await crypto.edSign(sk, requestSigInput(authBytes));
  return {
    "x-nm-auth": base64UrlEncode(authBytes),
    "x-nm-sig": base64UrlEncode(sig),
  };
}

describe("@nerdmail/backend-core end-to-end", () => {
  it("handles manifest bootstrap, cert_add, inbound email sealing, outbound SES delivery, scheduled send, and checkpointing", async () => {
    const nowUnix = 1794125915; // slot = 15,608,491
    const nowSlot = slotAt(nowUnix);
    const rhoId = new Uint8Array(8).fill(5);
    const rho = new Uint8Array(32).fill(6);
    const crypto = createDevSealNmCrypto(new Map([[hexEncode(rhoId), rho]]));

    const objectStore = new InMemoryObjectStore();
    const metadata = new InMemoryMetadataStore();
    const coordinator = new InMemoryCoordinator(crypto);
    const realtime = new InMemoryRealtimeHub();
    const mailSender = new InMemoryMailSender();
    const clock = new FixedClock(nowUnix);

    const anchorRoot = new Uint8Array(32).fill(0xaa);
    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.includes("/eth/v1/beacon/headers/head")) {
        return new Response(
          JSON.stringify({
            data: {
              root: "0x" + hexEncode(anchorRoot),
              header: { message: { slot: String(nowSlot - 1) } },
            },
          }),
          { status: 200 },
        );
      }
      // Minimal DNS wire response (header only with NOERROR, 0 answers)
      const q = buildDnsWireQuery("example.com", 16);
      const resp = new Uint8Array(12);
      resp.set(q.subarray(0, 2), 0);
      resp[2] = 0x81;
      resp[3] = 0x80;
      return new Response(resp, { status: 200 });
    };

    const app = createBackendApp({
      crypto,
      objectStore,
      metadata,
      coordinator,
      realtime,
      mailSender,
      clock,
      allowedDomains: ["nerdmail.test"],
      beaconEndpoints: ["https://b1.test", "https://b2.test", "https://b3.test"],
      dohEndpoints: ["https://doh1.test/dns-query", "https://doh2.test/dns-query"],
      fetchFn: mockFetch,
    });

    // 1. Bootstrap manifest with IK
    const ik = await crypto.edGenerate("cert");
    const archPk = new Uint8Array(1186).fill(0);
    archPk[0] = 0xff;
    archPk[1] = 0x01;
    const manifest: ManifestBase = {
      v: 3,
      gen: 1,
      seq: 1,
      not_after_slot: nowSlot + 50000,
      ik_pub: ik.pub,
      archive: { kid: new Uint8Array(16).fill(1), pk: archPk },
      mkem: { kem_id: 0xff01, current: rhoId, rhos: [{ gen: 1, rho_id: rhoId, rho }] },
      release_pin: {
        sigstore_identity: "https://github.com/cheese233/nerdmail/.github/workflows/release.yml",
        release_key_pub: new Uint8Array(32).fill(2),
        min_version: "3.0.0",
        nmcore_exports_hash: new Uint8Array(32).fill(3),
      },
      suites: [0x0001],
      certs: [],
      grants: [],
      vault: [],
      dkim: [],
      dns_trust: { root_ksk: [new Uint8Array(32).fill(4)] },
      lc_trust: { epoch: 487765, root: anchorRoot, slot: nowSlot - 1 },
      log_head: new Uint8Array(32),
    };
    const manifestBytes = encodeManifestBase(manifest);
    const manifestSig = await crypto.edSign(ik.sk, manifestSigInput(manifestBytes));
    const manifestBody = utf8Encode(
      JSON.stringify({
        manifest_b64: base64Encode(manifestBytes),
        sig_b64: base64Encode(manifestSig),
      }),
    );

    const putManifestRes = await app.fetch(
      new Request("https://api.nerdmail.test/api/manifest", {
        method: "PUT",
        headers: await signHttp(crypto, ik.sk, ik.pub, "PUT", "/api/manifest", manifestBody, nowSlot, 1),
        body: manifestBody as unknown as BodyInit,
      }),
    );
    expect(putManifestRes.status).toBe(200);

    // 2. Register a device cert via POST /api/log (cert_add) + upload verified window pk
    const dev = await crypto.edGenerate("cert");
    const w = win(nowSlot, K_DEV);
    const winPk = new Uint8Array(1186).fill(7);
    winPk[0] = 0xff;
    winPk[1] = 0x01;
    const leaf = await windowLeafHash(crypto, w, winPk);
    const pkRoot = await mth(crypto, [leaf]);
    const path = await buildAuditPath(crypto, 0, [leaf]);

    const devCert: SubCert = {
      v: 3,
      role: "device",
      parent: ik.pub,
      grant: null,
      holder: { sig_pub: dev.pub, kem_pub: new Uint8Array(1186).fill(8) },
      k: K_DEV,
      w_first: w,
      w_last: w + 4,
      anchor: { slot: nowSlot - 1, root: anchorRoot },
      perms: {
        read: { inbound: true, body: true },
        vault: true,
        search: true,
        send: true,
        state_write: true,
        draft: true,
        ingest: true,
        dns: true,
        admin: true,
        delegate: 2,
      },
      pk_root: pkRoot,
    };
    const devCertBytes = encodeCert(devCert);
    const devCertSig = await crypto.edSign(ik.sk, certSigInput(devCertBytes));
    const devCertHash = await crypto.sha256(encodeCbor(["nm/v3/h/cert", devCertBytes]));
    const devCertId = await certId(crypto, devCertBytes);

    const logEntryBytes = encodeLogEntry({
      prev: new Uint8Array(32),
      s: nowSlot,
      type: "cert_add",
      body: encodeCbor({ cert: devCertBytes, sig: devCertSig }),
    });
    const logSig = await crypto.edSign(ik.sk, logSigInput(logEntryBytes));
    const logPayload = utf8Encode(
      JSON.stringify({ entry_b64: base64Encode(logEntryBytes), sig_b64: base64Encode(logSig) }),
    );
    const postLogRes = await app.fetch(
      new Request("https://api.nerdmail.test/api/log", {
        method: "POST",
        headers: await signHttp(crypto, ik.sk, ik.pub, "POST", "/api/log", logPayload, nowSlot, 2),
        body: logPayload as unknown as BodyInit,
      }),
    );
    expect(postLogRes.status).toBe(200);

    // Replay check
    const replayRes = await app.fetch(
      new Request("https://api.nerdmail.test/api/log", {
        method: "POST",
        headers: await signHttp(crypto, ik.sk, ik.pub, "POST", "/api/log", logPayload, nowSlot, 2),
        body: logPayload as unknown as BodyInit,
      }),
    );
    expect(replayRes.status).toBe(409);

    // Upload window pk
    const winPath = `/api/o/cert/${hexEncode(devCertHash)}/pk/${w}`;
    const winBody = encodeCbor({ pk: winPk, index: 0, size: 1, path });
    const putWinRes = await app.fetch(
      new Request(`https://api.nerdmail.test${winPath}`, {
        method: "PUT",
        headers: await signHttp(crypto, dev.sk, devCertId, "PUT", winPath, winBody, nowSlot, 3),
        body: winBody as unknown as BodyInit,
      }),
    );
    expect(putWinRes.status).toBe(200);

    // 3. Process inbound email
    const inboundRes = await app.handleInboundEmail({
      mailFrom: "sender@example.org",
      rcptTo: ["alice@nerdmail.test"],
      raw: utf8Encode(
        "From: Sender <sender@example.org>\r\nTo: alice@nerdmail.test\r\nSubject: 测试邮件 Hello\r\nDKIM-Signature: v=1; a=ed25519-sha256; d=example.org; s=s1; bh=AA==; b=BB==\r\n\r\nHello NerdMail 世界",
      ),
      clientIp: "203.0.113.10",
      helo: "mail.example.org",
    });
    expect(inboundRes.recipientCount).toBe(2); // ARCH + device
    expect(inboundRes.groupCount).toBe(1);

    // Fetch sealed mail/body and append a recipient entry
    const mailBodyPath = `/api/o/mail/${inboundRes.mailIdHex}/body`;
    const getBodyRes = await app.fetch(
      new Request(`https://api.nerdmail.test${mailBodyPath}`, {
        method: "GET",
        headers: await signHttp(crypto, dev.sk, devCertId, "GET", mailBodyPath, new Uint8Array(0), nowSlot, 4),
      }),
    );
    expect(getBodyRes.status).toBe(200);
    const bodyWire = new Uint8Array(await getBodyRes.arrayBuffer());
    const parsedMail = parseNmc3Envelope(bodyWire);
    expect(parsedMail.header.ctx).toBe("mail/body");
    expect(parsedMail.recipients.length).toBe(1);

    const extraRcpt = encodeCbor([
      { t: 1, kid: new Uint8Array(16).fill(9), nonce: new Uint8Array(12).fill(1), ct: new Uint8Array(48).fill(2) },
    ]);
    const postRcptRes = await app.fetch(
      new Request(`https://api.nerdmail.test${mailBodyPath}/rcpt`, {
        method: "POST",
        headers: await signHttp(crypto, dev.sk, devCertId, "POST", `${mailBodyPath}/rcpt`, extraRcpt, nowSlot, 5),
        body: extraRcpt as unknown as BodyInit,
      }),
    );
    expect(postRcptRes.status).toBe(200);

    // 4. Outbound immediate send + scheduled send
    const rawMime = utf8Encode("From: alice@nerdmail.test\r\nTo: bob@example.org\r\nSubject: Hi\r\n\r\nSigned");
    const outImmediate = utf8Encode(
      JSON.stringify({
        envelope: { mail_from: "alice@nerdmail.test", rcpt_to: ["bob@example.org"] },
        signed_mime: base64Encode(rawMime),
      }),
    );
    const sendRes = await app.fetch(
      new Request("https://api.nerdmail.test/api/o/out/msg1", {
        method: "PUT",
        headers: await signHttp(crypto, dev.sk, devCertId, "PUT", "/api/o/out/msg1", outImmediate, nowSlot, 6),
        body: outImmediate as unknown as BodyInit,
      }),
    );
    expect(sendRes.status).toBe(200);
    expect(mailSender.sent.length).toBe(1);

    const outScheduled = utf8Encode(
      JSON.stringify({
        envelope: { mail_from: "alice@nerdmail.test", rcpt_to: ["bob@example.org"] },
        signed_mime: base64Encode(rawMime),
        hold_until: nowUnix + 600,
      }),
    );
    const schedRes = await app.fetch(
      new Request("https://api.nerdmail.test/api/o/out/msg2", {
        method: "PUT",
        headers: await signHttp(crypto, dev.sk, devCertId, "PUT", "/api/o/out/msg2", outScheduled, nowSlot, 7),
        body: outScheduled as unknown as BodyInit,
      }),
    );
    expect(schedRes.status).toBe(200);
    expect(mailSender.sent.length).toBe(1);

    // 5. Cron flush delivers due scheduled outbound + flushes ingest checkpoint
    clock.unixSec = nowUnix + 700;
    const cronRes = await app.handleScheduled();
    expect(cronRes.outboundDelivered).toBe(1);
    expect(cronRes.checkpointCreated).toBe(true);
    expect(mailSender.sent.length).toBe(2);
    expect(await objectStore.get("out/msg2")).toBeNull();
  });

  it("enqueues outbound mail onto JobQueuePort, retries transient SES errors, and cleans up staged MIME on ack", async () => {
    const nowUnix = 1794125915;
    const nowSlot = slotAt(nowUnix);
    const rhoId = new Uint8Array(8).fill(5);
    const rho = new Uint8Array(32).fill(6);
    const crypto = createDevSealNmCrypto(new Map([[hexEncode(rhoId), rho]]));

    const objectStore = new InMemoryObjectStore();
    const metadata = new InMemoryMetadataStore();
    const coordinator = new InMemoryCoordinator(crypto);
    const realtime = new InMemoryRealtimeHub();
    const outboundQueue = new InMemoryJobQueue();
    const clock = new FixedClock(nowUnix);

    let failOnce = true;
    const deliveredBodies: Uint8Array[] = [];
    const flakySender = {
      async sendRawMime(_env: { mailFrom: string; rcptTo: readonly string[] }, rawMime: Uint8Array) {
        if (failOnce) {
          failOnce = false;
          throw new Error("SES 429 Throttling");
        }
        deliveredBodies.push(rawMime.slice());
        return { messageId: "ses-queued-1" };
      },
    };

    const app = createBackendApp({
      crypto,
      objectStore,
      metadata,
      coordinator,
      realtime,
      mailSender: flakySender,
      outboundQueue,
      clock,
      allowedDomains: ["nerdmail.test"],
      beaconEndpoints: [],
      dohEndpoints: [],
      openApiYaml: "openapi: 3.1.0\ninfo:\n  title: NerdMail\n",
    });

    const specRes = await app.fetch(new Request("https://api.nerdmail.test/openapi.yaml"));
    expect(specRes.status).toBe(200);
    expect(await specRes.text()).toContain("openapi: 3.1.0");

    const docsRes = await app.fetch(new Request("https://api.nerdmail.test/docs"));
    expect(docsRes.status).toBe(200);
    expect(await docsRes.text()).toContain("SwaggerUIBundle");

    const ik = await crypto.edGenerate("cert");
    const dev = await crypto.edGenerate("cert");
    const w = win(nowSlot, K_DEV);
    const devCert: SubCert = {
      v: 3,
      role: "device",
      parent: ik.pub,
      grant: null,
      holder: { sig_pub: dev.pub, kem_pub: new Uint8Array(1186).fill(8) },
      k: K_DEV,
      w_first: w,
      w_last: w + 4,
      anchor: { slot: nowSlot - 1, root: new Uint8Array(32).fill(1) },
      perms: {
        read: { inbound: true, body: true },
        vault: true,
        search: true,
        send: true,
        state_write: true,
        draft: true,
        ingest: true,
        dns: true,
        admin: true,
        delegate: 2,
      },
      pk_root: new Uint8Array(32).fill(2),
    };
    const devCertBytes = encodeCert(devCert);
    const devCertId = await certId(crypto, devCertBytes);
    const devCertHash = await crypto.sha256(encodeCbor(["nm/v3/h/cert", devCertBytes]));
    await metadata.upsertCert({
      certHashHex: hexEncode(devCertHash),
      certIdHex: hexEncode(devCertId),
      role: "device",
      certBytes: devCertBytes,
      signature: await crypto.edSign(ik.sk, certSigInput(devCertBytes)),
      startSlot: w * 2 ** K_DEV,
      notAfterSlot: (w + 5) * 2 ** K_DEV,
      revoked: false,
      parentHex: hexEncode(ik.pub),
      grantHashHex: null,
    });

    const rawMime = utf8Encode("From: alice@nerdmail.test\r\nTo: bob@example.org\r\n\r\nQueued");
    const body = utf8Encode(
      JSON.stringify({
        envelope: { mail_from: "alice@nerdmail.test", rcpt_to: ["bob@example.org"] },
        signed_mime: base64Encode(rawMime),
      }),
    );
    const putRes = await app.fetch(
      new Request("https://api.nerdmail.test/api/o/out/q1", {
        method: "PUT",
        headers: await signHttp(crypto, dev.sk, devCertId, "PUT", "/api/o/out/q1", body, nowSlot, 1),
        body: body as unknown as BodyInit,
      }),
    );
    expect(putRes.status).toBe(200);
    expect(await putRes.json()).toEqual({ ok: true, status: "queued" });
    expect(outboundQueue.messages.length).toBe(1);
    expect(await objectStore.get("out/q1")).not.toBeNull();

    // First delivery attempt fails -> staged object remains intact for retry
    await expect(app.handleOutboundQueueMessage(outboundQueue.messages[0]!.message)).rejects.toThrow(
      "SES 429 Throttling",
    );
    expect(await objectStore.get("out/q1")).not.toBeNull();

    // Retry succeeds -> SES called and staged MIME cleaned up
    const res = await app.handleOutboundQueueMessage(outboundQueue.messages[0]!.message);
    expect(res).toEqual({ delivered: true, messageId: "ses-queued-1" });
    expect(deliveredBodies.length).toBe(1);
    expect(await objectStore.get("out/q1")).toBeNull();
  });
});
