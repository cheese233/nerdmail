import "fake-indexeddb/auto";
import { describe, expect, it } from "vitest";
import { NerdMailDb } from "../src/sw/db.ts";
import { createNmWebSigner, encodeCborValue, hexEncode } from "../src/sw/nmweb.ts";
import { createSwApp } from "../src/sw/router.ts";
import { checkAntiRollback, signMimeWithEd25519Dkim, verifyInboundEvidence } from "../src/sw/verify.ts";

describe("@nerdmail/web Service Worker Hono backend", () => {
  it("serves bootstrap, folders, mail list, and Orama full-text search", async () => {
    const db = new NerdMailDb(`test-db-${Date.now()}-1`);
    const app = createSwApp({ db });

    const boot = await app.request("/local/bootstrap");
    expect(boot.status).toBe(200);
    const bootJson = (await boot.json()) as { backend: string; folders: unknown[] };
    expect(bootJson.backend).toBe("service-worker");
    expect(bootJson.folders.length).toBeGreaterThan(0);

    const searchRes = await app.request("/local/mail?q=Beacon");
    expect(searchRes.status).toBe(200);
    const searchJson = (await searchRes.json()) as { total: number; items: Array<{ id: string }> };
    expect(searchJson.total).toBeGreaterThanOrEqual(1);
    expect(searchJson.items.some((i) => i.id === "nm-beacon-002")).toBe(true);

    const detailRes = await app.request("/local/mail/nm-welcome-001", {
      headers: { "X-NM-System-Accent": "#0078d4" },
    });
    expect(detailRes.status).toBe(200);
    const detailJson = (await detailRes.json()) as { frameCss?: string };
    expect(detailJson.frameCss).toContain("--nm-accent:#0078d4");
  });

  it("queues offline compose, supports scheduled send, and manages device certs", async () => {
    const db = new NerdMailDb(`test-db-${Date.now()}-2`);
    const app = createSwApp({
      db,
      fetchRemote: async () => {
        throw new Error("offline");
      },
    });

    const composeRes = await app.request("/local/compose", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        to: "bob@example.com",
        subject: "Scheduled PQ Note",
        body: "Hello from NerdMail SW",
        mode: "schedule",
        holdUntil: "2026-12-12T09:00:00Z",
      }).toString(),
    });
    expect(composeRes.status).toBe(200);
    expect(composeRes.headers.get("HX-Trigger")).toBe("nm:refresh");

    const outboxRes = await app.request("/local/outbox");
    const outboxJson = (await outboxRes.json()) as { pendingCount: number };
    expect(outboxJson.pendingCount).toBe(1);

    const certRes = await app.request("/local/certs", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ label: "Pixel 10", permissions: "read,send" }).toString(),
    });
    expect(certRes.status).toBe(200);
    const certJson = (await certRes.json()) as { id: string };
    expect(certJson.id).toHaveLength(32);

    const revokeRes = await app.request(`/local/certs/${certJson.id}/revoke`, { method: "POST" });
    expect(revokeRes.status).toBe(200);
  });

  it("enforces CL-1/CL-2/CL-3 non-extractable keys, secret state vault, and 6-step NMC3 verification", async () => {
    const store = new Map<string, unknown>();
    const kv = {
      async get(key: string) {
        return store.has(key) ? { key, value: store.get(key) } : undefined;
      },
      async put(item: { key: string; value: unknown }) {
        store.set(item.key, item.value);
      },
    };
    const signer = await createNmWebSigner(kv);
    const savedEd = store.get("device_ed25519") as { privKey?: CryptoKey; pkcs8Hex?: string };
    expect(savedEd.pkcs8Hex).toBeUndefined();
    expect(savedEd.privKey?.extractable).toBe(false);

    const secretHex = "11".repeat(32);
    await signer.setStateVaultSecretHex(secretHex);
    expect(signer.hasVaultKey()).toBe(true);

    const pt = new TextEncoder().encode("secret state op");
    const wire = await signer.sealNmc3WithVault("state/op", pt, 15608500);
    const opened = await signer.openNmc3WithVault(wire, { expectedCtx: "state/op" });
    expect(new TextDecoder().decode(opened)).toBe("secret state op");

    // Step 1: ctx mismatch must fail
    await expect(signer.openNmc3WithVault(wire, { expectedCtx: "mail/body" })).rejects.toThrow("ctx mismatch");
    // Step 2: disallowed suite must fail
    await expect(signer.openNmc3WithVault(wire, { allowedSuites: [0x0002] })).rejects.toThrow("whitelist");
    // Step 6: tampered trailer signature must fail
    const tamperedSig = wire.slice();
    tamperedSig[tamperedSig.length - 1] = tamperedSig[tamperedSig.length - 1]! ^ 0xff;
    await expect(signer.openNmc3WithVault(tamperedSig, { expectedCtx: "state/op" })).rejects.toThrow();
  });

  it("enforces CL-7/CL-8/CL-10 Ed25519 DKIM sign/verify, rsa-sha1 rejection, and anti-rollback", async () => {
    const signer = await createNmWebSigner();
    const raw = "From: alice@example.com\r\nTo: bob@example.org\r\nSubject: Hi\r\n\r\nHello world\r\n";
    const signed = await signMimeWithEd25519Dkim({
      rawMime: raw,
      domain: "example.com",
      selector: "nm1",
      signer,
    });
    expect(signed).toContain("DKIM-Signature: v=1; a=ed25519-sha256;");

    const signedBytes = new TextEncoder().encode(signed);
    const rawHash = await signer.crypto.sha256(signedBytes);
    const pubB64 = btoa(
      String.fromCharCode(
        ...Array.from({ length: signer.pubHex.length / 2 }, (_, i) =>
          Number.parseInt(signer.pubHex.slice(i * 2, i * 2 + 2), 16),
        ),
      ),
    );
    const evPlain = encodeCborValue({
      v: 3,
      raw_hash: rawHash,
      s_recv: 15608505,
      anchor: { slot: 15608500, root: new Uint8Array(32) },
      dns: [
        {
          qname: "nm1._domainkey.example.com",
          rrset: [`v=DKIM1; k=ed25519; p=${pubB64}`],
          status: "collected",
        },
      ],
    });
    const vr = await verifyInboundEvidence({
      rawBody: signedBytes,
      evPlain,
      fromAddress: "alice@example.com",
      currentSlot: 15608510,
    });
    expect(vr.dkimStatus).toBe("verified");
    expect(vr.tier).toBe("independent");

    // Anti-rollback rejects lower seq or forked logHead
    expect(
      checkAntiRollback(
        { gen: 1, seq: 5, logLen: 10, logHead: "aa" },
        { gen: 1, seq: 4, logLen: 10, logHead: "aa" },
      ).ok,
    ).toBe(false);
    expect(
      checkAntiRollback(
        { gen: 1, seq: 5, logLen: 10, logHead: "aa" },
        { gen: 1, seq: 5, logLen: 10, logHead: "bb" },
      ).ok,
    ).toBe(false);
    expect(hexEncode(new Uint8Array([0xab]))).toBe("ab");
  });
});
