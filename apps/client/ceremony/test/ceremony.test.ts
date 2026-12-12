import { describe, expect, it } from "vitest";
import { alignDeviceWindow, MAX_DEV_SLOTS } from "../src/sw/ceremony-crypto.ts";
import { createCeremonyApp } from "../src/sw/router.ts";

describe("@nerdmail/ceremony", () => {
  it("aligns device expiry window down to k=11 and caps at MAX_DEV_SLOTS", () => {
    const cur = 15608491;
    const plan = alignDeviceWindow(cur, 999);
    expect(plan.notAfterSlot - cur).toBeLessThanOrEqual(MAX_DEV_SLOTS);
    expect(plan.notAfterSlot % (1 << 11)).toBe(0);
    expect(plan.wLast).toBeGreaterThanOrEqual(plan.wFirst);
  });

  it("issues a signed device certificate bundle and zeroizes Root secrets", async () => {
    const app = createCeremonyApp("https://ceremony.nerdmail.test");
    const res = await app.request("/ceremony-api/issue", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        rootMode: "generate",
        gen: "1",
        preset: "readonly",
        durationDays: "14",
        deviceLabel: "Pixel 10",
        accountAddress: "alice@nerdmail.test",
        serverUrl: "https://api.nerdmail.test",
      }).toString(),
    });
    expect(res.status).toBe(200);
    const json = (await res.json()) as {
      ok: boolean;
      bundle: {
        ceremonyOrigin: string;
        zeroized: boolean;
        cert: { preset: string; perms: { send: boolean; readBody: boolean }; signatureHex: string };
      };
    };
    expect(json.ok).toBe(true);
    expect(json.bundle.ceremonyOrigin).toBe("https://ceremony.nerdmail.test");
    expect(json.bundle.zeroized).toBe(true);
    expect(json.bundle.cert.preset).toBe("readonly");
    expect(json.bundle.cert.perms.send).toBe(false);
    expect(json.bundle.cert.perms.readBody).toBe(true);
    expect(json.bundle.cert.signatureHex).toHaveLength(128);
  });
});
