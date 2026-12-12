import {
  createBackendApp,
  type ClockPort,
  type MailSenderPort,
  type OutboundQueueMessage,
} from "@nerdmail/backend-core";
import { SesMailSender } from "@nerdmail/mail-ses";
import { createDevSealNmCrypto, createWasmNmCrypto } from "@nerdmail/nmca-wasm";
import { decodeManifestBase, hexEncode, type NmCrypto } from "@nerdmail/nmproto";
import openApiYaml from "../../../docs/openapi.yaml?raw";
import { CloudflareCacheAdapter } from "./adapters/cf-cache.ts";
import { CloudflareEmailSender } from "./adapters/cf-email-sender.ts";
import { CloudflareQueueAdapter } from "./adapters/cf-queue.ts";
import { CoordinatorDO, DoCoordinatorAdapter } from "./adapters/coordinator-do.ts";
import { D1MetadataStore } from "./adapters/d1-metadata-store.ts";
import { R2ObjectStore } from "./adapters/r2-object-store.ts";
import { DoRealtimeHubAdapter, RealtimeHubDO } from "./adapters/realtime-hub-do.ts";

export { CoordinatorDO, RealtimeHubDO };

export interface Env {
  ASSETS?: Fetcher;
  OBJECTS: R2Bucket;
  DB: D1Database;
  COORDINATOR: DurableObjectNamespace;
  REALTIME_HUB: DurableObjectNamespace;
  OUTBOUND_QUEUE?: Queue<OutboundQueueMessage>;
  SEND_EMAIL?: SendEmail;
  NMCORE_WASM?: WebAssembly.Module;

  MAIL_PROVIDER?: string;
  MAIL_DOMAINS: string;
  BEACON_ENDPOINTS: string;
  DOH_ENDPOINTS: string;
  AWS_SES_REGION?: string;
  AWS_SES_CONFIGURATION_SET?: string;
  AWS_ACCESS_KEY_ID?: string;
  AWS_SECRET_ACCESS_KEY?: string;
  ALLOW_DEV_CRYPTO?: string;
}

class SystemClock implements ClockPort {
  nowUnixSec(): number {
    return Math.floor(Date.now() / 1000);
  }
}

async function resolveNmCrypto(
  env: Env,
  coordinator: DoCoordinatorAdapter,
): Promise<NmCrypto> {
  const rhos = new Map<string, Uint8Array>();
  const storedManifest = await coordinator.getManifest();
  if (storedManifest) {
    const base = decodeManifestBase(storedManifest.manifestBytes);
    for (const r of base.mkem.rhos) {
      rhos.set(hexEncode(r.rho_id), r.rho);
    }
  }

  if (env.NMCORE_WASM) {
    return createWasmNmCrypto(env.NMCORE_WASM, rhos);
  }
  if (env.ALLOW_DEV_CRYPTO === "true") {
    return createDevSealNmCrypto(rhos);
  }
  throw new Error(
    "NMCORE_WASM binding is required unless ALLOW_DEV_CRYPTO=true is explicitly configured",
  );
}

function resolveMailSender(env: Env): MailSenderPort {
  const provider = (env.MAIL_PROVIDER ?? "auto").trim().toLowerCase();
  const hasRealAwsCreds =
    Boolean(env.AWS_ACCESS_KEY_ID && env.AWS_SECRET_ACCESS_KEY) &&
    /^(AKIA|ASIA)[A-Z0-9]{16}$/.test(env.AWS_ACCESS_KEY_ID!.trim());

  const devSimulator: MailSenderPort = {
    async sendRawMime(envelope, rawMime) {
      console.log(
        `[nerdmail/dev-mail-sender] simulated delivery from=${envelope.mailFrom} to=${envelope.rcptTo.join(",")} bytes=${rawMime.length}`,
      );
      return { messageId: `dev-${Date.now().toString(36)}` };
    },
  };

  if (provider === "dev") {
    return devSimulator;
  }
  if (provider === "cloudflare") {
    if (!env.SEND_EMAIL) {
      throw new Error("MAIL_PROVIDER=cloudflare requires the SEND_EMAIL Worker binding");
    }
    return new CloudflareEmailSender(env.SEND_EMAIL);
  }
  if (provider === "ses") {
    return new SesMailSender({
      region: env.AWS_SES_REGION || "us-east-1",
      credentials: {
        accessKeyId: env.AWS_ACCESS_KEY_ID ?? "",
        secretAccessKey: env.AWS_SECRET_ACCESS_KEY ?? "",
      },
      configurationSetName: env.AWS_SES_CONFIGURATION_SET,
    });
  }

  // provider === "auto": prefer real AWS SES if configured, then Cloudflare SendEmail binding, then dev simulator
  if (hasRealAwsCreds) {
    return new SesMailSender({
      region: env.AWS_SES_REGION || "us-east-1",
      credentials: {
        accessKeyId: env.AWS_ACCESS_KEY_ID ?? "",
        secretAccessKey: env.AWS_SECRET_ACCESS_KEY ?? "",
      },
      configurationSetName: env.AWS_SES_CONFIGURATION_SET,
    });
  }
  if (env.SEND_EMAIL) {
    return new CloudflareEmailSender(env.SEND_EMAIL);
  }
  if (env.ALLOW_DEV_CRYPTO === "true") {
    return devSimulator;
  }
  throw new Error(
    "No outbound mail provider configured: bind SEND_EMAIL (Cloudflare) or configure AWS SES credentials",
  );
}

async function createAppForEnv(env: Env) {
  const coordinator = new DoCoordinatorAdapter(env.COORDINATOR);
  const crypto = await resolveNmCrypto(env, coordinator);
  const objectStore = new R2ObjectStore(env.OBJECTS);
  const metadata = new D1MetadataStore(env.DB);
  await metadata.ensureSchema();
  const realtime = new DoRealtimeHubAdapter(env.REALTIME_HUB);
  const cache = new CloudflareCacheAdapter();
  const mailSender = resolveMailSender(env);

  const splitList = (raw: string | undefined) =>
    (raw ?? "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

  const allowedDomains = splitList(env.MAIL_DOMAINS);
  if (env.ALLOW_DEV_CRYPTO === "true" && !allowedDomains.includes("nerdmail.local")) {
    allowedDomains.push("nerdmail.local");
  }

  return createBackendApp({
    crypto,
    objectStore,
    metadata,
    coordinator,
    realtime,
    mailSender,
    outboundQueue: env.OUTBOUND_QUEUE
      ? new CloudflareQueueAdapter(env.OUTBOUND_QUEUE)
      : undefined,
    clock: new SystemClock(),
    cache,
    allowedDomains,
    beaconEndpoints: splitList(env.BEACON_ENDPOINTS),
    dohEndpoints: splitList(env.DOH_ENDPOINTS),
    openApiYaml,
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/ws" && request.headers.get("upgrade")?.toLowerCase() === "websocket") {
      const stub = env.REALTIME_HUB.get(env.REALTIME_HUB.idFromName("global"));
      return stub.fetch(request);
    }
    if (url.pathname.startsWith("/local/")) {
      return new Response(JSON.stringify({ ok: false, error: "sw_not_ready" }), {
        status: 503,
        headers: { "content-type": "application/json; charset=utf-8" },
      });
    }
    const isWorkerRoute =
      url.pathname === "/health" ||
      url.pathname === "/openapi.yaml" ||
      url.pathname === "/docs" ||
      url.pathname.startsWith("/docs/") ||
      url.pathname.startsWith("/api/") ||
      url.pathname.startsWith("/.well-known/");
    if (!isWorkerRoute && env.ASSETS) {
      return env.ASSETS.fetch(request);
    }
    const app = await createAppForEnv(env);
    return app.fetch(request);
  },

  async email(message: ForwardableEmailMessage, env: Env): Promise<void> {
    const app = await createAppForEnv(env);
    const raw = new Uint8Array(await new Response(message.raw).arrayBuffer());
    await app.handleInboundEmail({
      mailFrom: message.from,
      rcptTo: [message.to],
      raw,
      clientIp: message.headers.get("x-originating-ip") ?? "0.0.0.0",
      helo: "cloudflare-email-routing",
    });
  },

  async scheduled(_controller: ScheduledController, env: Env): Promise<void> {
    const app = await createAppForEnv(env);
    await app.handleScheduled();
  },

  async queue(batch: MessageBatch<OutboundQueueMessage>, env: Env): Promise<void> {
    const app = await createAppForEnv(env);
    for (const msg of batch.messages) {
      try {
        await app.handleOutboundQueueMessage(msg.body);
        msg.ack();
      } catch {
        const delaySeconds = Math.min(300, 15 * 2 ** Math.min(msg.attempts, 5));
        msg.retry({ delaySeconds });
      }
    }
  },
};
