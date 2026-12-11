import "fake-indexeddb/auto";
import { describe, expect, it } from "vitest";
import { NerdMailDb } from "../src/sw/db.ts";
import { createSwApp } from "../src/sw/router.ts";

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
});
