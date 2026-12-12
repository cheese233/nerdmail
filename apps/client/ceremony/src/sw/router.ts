import { Hono } from "hono";
import { alignDeviceWindow, executeCeremonyIssue, type PermPreset } from "./ceremony-crypto.ts";

async function readForm(req: Request): Promise<Record<string, string>> {
  const text = await req.text();
  const params = new URLSearchParams(text);
  const out: Record<string, string> = {};
  for (const [k, v] of params.entries()) out[k] = v;
  return out;
}

export function createCeremonyApp(ceremonyOrigin = "https://ceremony.nerdmail.local") {
  const app = new Hono().basePath("/ceremony-api");
  const liveSlot = () => Math.floor((Math.floor(Date.now() / 1000) - 1606824023) / 12);
  const anchorRootHex = "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4";

  app.get("/status", (c) => {
    const currentSlot = liveSlot();
    const preview = alignDeviceWindow(currentSlot, 30);
    return c.json({
      ceremonyOrigin,
      rpId: new URL(ceremonyOrigin).hostname,
      slot: currentSlot,
      anchorRootHex,
      releaseAudit: "nmcore.wasm export hash verified (seal-only)",
      maxDevDays: 36.4,
      defaultWindow: preview,
    });
  });

  app.post("/preview-window", async (c) => {
    const form = await readForm(c.req.raw);
    const days = Number(form.durationDays) || 30;
    return c.json(alignDeviceWindow(liveSlot(), days));
  });

  app.post("/issue", async (c) => {
    const form = await readForm(c.req.raw);
    const generateNewRoot = form.rootMode === "generate";
    try {
      const bundle = await executeCeremonyIssue(
        {
          rootSeedHex: form.rootSeedHex,
          generateNewRoot,
          gen: Number(form.gen) || 1,
          currentSlot: liveSlot(),
          beaconAnchorHex: anchorRootHex,
          deviceLabel: form.deviceLabel?.trim() || "NerdMail Device",
          deviceHolderEdPubHex: form.holderEdPubHex ?? "",
          deviceHolderKemPubHex: form.holderKemPubHex,
          preset: (form.preset as PermPreset) || "full",
          durationDays: Number(form.durationDays) || 30,
          histFromEpoch: form.histFromEpoch || "all",
          serverUrl: form.serverUrl?.trim() || "http://localhost:5173",
          accountAddress: form.accountAddress?.trim() || "alice@nerdmail.local",
        },
        ceremonyOrigin,
      );
      return c.json({
        ok: true,
        bundle,
        bundleJson: JSON.stringify(bundle, null, 2),
      });
    } catch (err) {
      return c.json(
        {
          ok: false,
          error: err instanceof Error ? err.message : "仪式签发失败",
        },
        400,
      );
    }
  });

  return app;
}
