import { bindings, defineConfig, exports, triggers } from "@cloudflare/config/public";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

export default defineConfig({
  worker: {
    name: "nerdmail-backend",
    compatibilityDate: "2026-03-01",
    compatibilityFlags: ["nodejs_compat"],
    entrypoint,
    assets: {
      notFoundHandling: "single-page-application",
      runWorkerFirst: [
        "/api/*",
        "/ws",
        "/health",
        "/docs",
        "/docs/*",
        "/openapi.yaml",
        "/.well-known/*",
        "/local/*",
      ],
    },
    exports: {
      CoordinatorDO: exports.durableObject({ storage: "sqlite" }),
      RealtimeHubDO: exports.durableObject({ storage: "sqlite" }),
    },
    env: {
      ASSETS: bindings.assets(),
      OBJECTS: bindings.r2({ name: "nerdmail-objects" }),
      DB: bindings.d1({ name: "nerdmail-metadata" }),
      COORDINATOR: bindings.durableObject({
        worker: "nerdmail-backend",
        exportName: "CoordinatorDO",
      }),
      REALTIME_HUB: bindings.durableObject({
        worker: "nerdmail-backend",
        exportName: "RealtimeHubDO",
      }),
      OUTBOUND_QUEUE: bindings.queue({ name: "nerdmail-outbound" }),
      SEND_EMAIL: bindings.sendEmail(),
      MAIL_PROVIDER: bindings.text("auto"),
      MAIL_DOMAINS: bindings.text("example.com"),
      BEACON_ENDPOINTS: bindings.text(
        "https://ethereum-beacon-api.publicnode.com,https://beaconstate.info,https://lodestar-mainnet.chainsafe.io",
      ),
      DOH_ENDPOINTS: bindings.text(
        "https://cloudflare-dns.com/dns-query,https://dns.google/dns-query",
      ),
      AWS_SES_REGION: bindings.text("us-east-1"),
      ALLOW_DEV_CRYPTO: bindings.text("true"),
      AWS_ACCESS_KEY_ID: bindings.secret(),
      AWS_SECRET_ACCESS_KEY: bindings.secret(),
    },
    triggers: [
      triggers.scheduled({ schedule: "*/12 * * * *" }),
      triggers.queue({
        name: "nerdmail-outbound",
        deadLetterQueue: "nerdmail-outbound-dlq",
        maxBatchSize: 10,
        maxBatchTimeout: 2,
        maxRetries: 5,
        retryDelay: 30,
      }),
    ],
  },
});
