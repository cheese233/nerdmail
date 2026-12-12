import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import * as aws from "@pulumi/aws";
import * as cloudflare from "@pulumi/cloudflare";
import * as github from "@pulumi/github";
import * as pulumi from "@pulumi/pulumi";

const config = new pulumi.Config();
const awsConfig = new pulumi.Config("aws");

const cloudflareAccountId = config.require("cloudflareAccountId");
const cloudflareZoneId = config.get("cloudflareZoneId");
const mailDomain = config.require("mailDomain");
const scriptName = config.get("workerName") ?? "nerdmail-backend";
const bucketName = config.get("r2BucketName") ?? `nerdmail-objects-${pulumi.getStack()}`;
const d1Name = config.get("d1DatabaseName") ?? `nerdmail-metadata-${pulumi.getStack()}`;
const outboundQueueName = config.get("outboundQueueName") ?? `nerdmail-outbound-${pulumi.getStack()}`;
const outboundDlqName = config.get("outboundDlqName") ?? `nerdmail-outbound-dlq-${pulumi.getStack()}`;
const apiRoutePattern = config.get("apiRoutePattern");
const enableEmailRouting = config.getBoolean("enableEmailRouting") ?? Boolean(cloudflareZoneId);
const allowDevCrypto = config.get("allowDevCrypto") ?? "false";
const mailProvider = (config.get("mailProvider") ?? "ses").trim().toLowerCase();

const beaconEndpoints =
  config.get("beaconEndpoints") ??
  "https://ethereum-beacon-api.publicnode.com,https://beaconstate.info,https://lodestar-mainnet.chainsafe.io";
const dohEndpoints =
  config.get("dohEndpoints") ??
  "https://cloudflare-dns.com/dns-query,https://dns.google/dns-query";

const awsRegion = awsConfig.get("region") ?? config.get("awsRegion") ?? "us-east-1";

// Bundle emitted by `pnpm --filter @nerdmail/worker build` (Vite+ + @cloudflare/vite-plugin)
const defaultBundlePath = path.resolve(
  __dirname,
  "../backend/worker/.cloudflare/output/v1/workers/default/bundle/index.js",
);
const workerBundlePath = config.get("workerBundlePath") ?? defaultBundlePath;
if (!fs.existsSync(workerBundlePath)) {
  throw new Error(
    `Worker bundle not found at ${workerBundlePath}. Run "pnpm --filter @nerdmail/worker build" first.`,
  );
}
const workerContentSha256 = crypto
  .createHash("sha256")
  .update(fs.readFileSync(workerBundlePath))
  .digest("hex");

const wasmPath = config.get("nmcoreWasmPath");
const hasWasm = Boolean(wasmPath && fs.existsSync(wasmPath));

// Built `@nerdmail/web` PWA directory uploaded directly as Workers Static Assets by Pulumi
const defaultWebAssetsDir = path.resolve(__dirname, "../apps/client/web/dist");
const webAssetsDir = config.get("webAssetsDir") ?? defaultWebAssetsDir;
const hasWebAssets = fs.existsSync(webAssetsDir);

function hashDirectorySha256(dir: string): string {
  const hash = crypto.createHash("sha256");
  const walk = (cur: string) => {
    for (const entry of fs.readdirSync(cur, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const full = path.join(cur, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else {
        hash.update(path.relative(dir, full).replace(/\\/g, "/"));
        hash.update(fs.readFileSync(full));
      }
    }
  };
  walk(dir);
  return hash.digest("hex");
}

// ---------------------------------------------------------------------------
// 1. Outbound Mail Provider: AWS SES v2 (when mailProvider=ses) or Cloudflare Email Send
// ---------------------------------------------------------------------------
let sesIdentity: aws.sesv2.EmailIdentity | undefined;
let sesAccessKey: aws.iam.AccessKey | undefined;

if (mailProvider === "ses") {
  sesIdentity = new aws.sesv2.EmailIdentity("nerdmail-ses-domain", {
    emailIdentity: mailDomain,
  });

  const sesSenderUser = new aws.iam.User("nerdmail-ses-sender", {
    name: `nerdmail-ses-${pulumi.getStack()}`,
    path: "/nerdmail/",
  });

  new aws.iam.UserPolicy("nerdmail-ses-send-policy", {
    user: sesSenderUser.name,
    policy: sesIdentity.arn.apply((identityArn) =>
      JSON.stringify({
        Version: "2012-10-17",
        Statement: [
          {
            Sid: "AllowSesRawSend",
            Effect: "Allow",
            Action: ["ses:SendEmail", "ses:SendRawEmail"],
            Resource: "*",
            Condition: {
              StringEquals: {
                "ses:FromAddress": `*@${mailDomain}`,
              },
            },
          },
          {
            Sid: "AllowSesIdentityReference",
            Effect: "Allow",
            Action: ["ses:GetEmailIdentity"],
            Resource: identityArn,
          },
        ],
      }),
    ),
  });

  sesAccessKey = new aws.iam.AccessKey("nerdmail-ses-key", {
    user: sesSenderUser.name,
  });
}

// ---------------------------------------------------------------------------
// 2. Cloudflare Storage & Database (R2 + D1)
// ---------------------------------------------------------------------------
const objectsBucket = new cloudflare.R2Bucket("nerdmail-objects", {
  accountId: cloudflareAccountId,
  name: bucketName,
  storageClass: "Standard",
});

const metadataDb = new cloudflare.D1Database("nerdmail-metadata", {
  accountId: cloudflareAccountId,
  name: d1Name,
  readReplication: {
    mode: "auto",
  },
});

// ---------------------------------------------------------------------------
// 2b. Cloudflare Queues (Outbound SES Delivery + Exponential Retry + DLQ)
// ---------------------------------------------------------------------------
const outboundDlq = new cloudflare.Queue("nerdmail-outbound-dlq", {
  accountId: cloudflareAccountId,
  queueName: outboundDlqName,
  settings: {
    messageRetentionPeriod: 1209600, // 14 days
  },
});

const outboundQueue = new cloudflare.Queue("nerdmail-outbound-queue", {
  accountId: cloudflareAccountId,
  queueName: outboundQueueName,
  settings: {
    deliveryDelay: 0,
    messageRetentionPeriod: 345600, // 4 days
  },
});

// ---------------------------------------------------------------------------
// 3. Cloudflare Worker + SQLite Durable Objects + Secrets
// ---------------------------------------------------------------------------
const workerBindings: cloudflare.types.input.WorkersScriptBinding[] = [
  {
    name: "OBJECTS",
    type: "r2_bucket",
    bucketName: objectsBucket.name,
  },
  {
    name: "DB",
    type: "d1",
    id: metadataDb.id,
  },
  {
    name: "COORDINATOR",
    type: "durable_object_namespace",
    className: "CoordinatorDO",
  },
  {
    name: "REALTIME_HUB",
    type: "durable_object_namespace",
    className: "RealtimeHubDO",
  },
  {
    name: "OUTBOUND_QUEUE",
    type: "queue",
    queueName: outboundQueue.queueName,
  },
  { name: "MAIL_PROVIDER", type: "plain_text", text: mailProvider },
  { name: "MAIL_DOMAINS", type: "plain_text", text: mailDomain },
  { name: "BEACON_ENDPOINTS", type: "plain_text", text: beaconEndpoints },
  { name: "DOH_ENDPOINTS", type: "plain_text", text: dohEndpoints },
  { name: "ALLOW_DEV_CRYPTO", type: "plain_text", text: allowDevCrypto },
];

if (mailProvider === "cloudflare") {
  workerBindings.push({
    name: "SEND_EMAIL",
    type: "send_email",
  });
} else if (sesAccessKey) {
  workerBindings.push(
    { name: "AWS_SES_REGION", type: "plain_text", text: awsRegion },
    { name: "AWS_ACCESS_KEY_ID", type: "secret_text", text: sesAccessKey.id },
    { name: "AWS_SECRET_ACCESS_KEY", type: "secret_text", text: sesAccessKey.secret },
  );
}

if (hasWebAssets) {
  workerBindings.push({
    name: "ASSETS",
    type: "assets",
  });
}

const workerFiles: Record<string, cloudflare.types.input.WorkersScriptFiles> = {};
if (hasWasm && wasmPath) {
  workerFiles["nmcore.wasm"] = {
    contentBase64: fs.readFileSync(wasmPath).toString("base64"),
    contentType: "application/wasm",
  };
  workerBindings.push({
    name: "NMCORE_WASM",
    type: "wasm_module",
    part: "nmcore.wasm",
  });
}

const worker = new cloudflare.WorkersScript(
  "nerdmail-worker",
  {
    accountId: cloudflareAccountId,
    scriptName,
    mainModule: "index.js",
    contentFile: workerBundlePath,
    contentSha256: workerContentSha256,
    compatibilityDate: "2026-03-01",
    compatibilityFlags: ["nodejs_compat"],
    migrations: {
      newSqliteClasses: ["CoordinatorDO", "RealtimeHubDO"],
      newTag: "v1",
    },
    bindings: workerBindings,
    ...(hasWebAssets
      ? {
          assets: {
            directory: webAssetsDir,
            assetManifestSha256: hashDirectorySha256(webAssetsDir),
            config: {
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
              headers:
                "/*\n" +
                "  Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self' wss: https:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\n" +
                "  X-Content-Type-Options: nosniff\n" +
                "  Referrer-Policy: no-referrer\n" +
                "/sw.js\n" +
                "  Cache-Control: no-cache\n" +
                "  Service-Worker-Allowed: /\n",
            },
          },
        }
      : {}),
    ...(Object.keys(workerFiles).length > 0 ? { files: workerFiles } : {}),
  },
  { dependsOn: [objectsBucket, metadataDb, outboundQueue, ...(sesAccessKey ? [sesAccessKey] : [])] },
);

// ---------------------------------------------------------------------------
// 4. Cron Trigger & Queue Consumer
// ---------------------------------------------------------------------------
new cloudflare.WorkersCronTrigger("nerdmail-cron", {
  accountId: cloudflareAccountId,
  scriptName: worker.scriptName,
  schedules: [{ cron: "*/12 * * * *" }],
});

new cloudflare.QueueConsumer(
  "nerdmail-outbound-consumer",
  {
    accountId: cloudflareAccountId,
    queueId: outboundQueue.queueId,
    scriptName: worker.scriptName,
    type: "worker",
    deadLetterQueue: outboundDlq.queueName,
    settings: {
      batchSize: 10,
      maxConcurrency: 5,
      maxRetries: 5,
      maxWaitTimeMs: 2000,
      retryDelay: 30,
    },
  },
  { dependsOn: [worker, outboundQueue, outboundDlq] },
);

// ---------------------------------------------------------------------------
// 5. Optional Zone Routing & Email Routing Catch-All
// ---------------------------------------------------------------------------
if (cloudflareZoneId && enableEmailRouting) {
  new cloudflare.EmailRoutingRule("nerdmail-inbound-email-rule", {
    zoneId: cloudflareZoneId,
    name: `nerdmail-inbound-${pulumi.getStack()}`,
    enabled: true,
    matchers: [{ type: "all" }],
    actions: [{ type: "worker", values: [worker.scriptName] }],
  });
}

if (cloudflareZoneId && apiRoutePattern) {
  new cloudflare.WorkersRoute("nerdmail-api-route", {
    zoneId: cloudflareZoneId,
    pattern: apiRoutePattern,
    script: worker.scriptName,
  });
}

// ---------------------------------------------------------------------------
// 6. Ceremony Subdomain (ceremony.mail.<mailDomain> -> GitHub Pages, D13)
// ---------------------------------------------------------------------------
const ceremonySubdomain = config.get("ceremonySubdomain") ?? `ceremony.mail.${mailDomain}`;
const ceremonyGithubPagesTarget = config.get("ceremonyGithubPagesTarget"); // e.g. "<owner>.github.io"
const ceremonyGithubRepo = config.get("ceremonyGithubRepo"); // e.g. "nerdmail-ceremony"
const ceremonyGithubPagesBranch = config.get("ceremonyGithubPagesBranch") ?? "gh-pages";
const ceremonyManageRepo = config.getBoolean("ceremonyManageRepo") ?? false;
const ceremonyDistDir = path.resolve(__dirname, "../apps/client/ceremony/dist");

function collectDistFiles(dir: string, baseDir = dir): string[] {
  if (!fs.existsSync(dir)) return [];
  const results: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectDistFiles(full, baseDir));
    } else if (entry.isFile()) {
      results.push(path.relative(baseDir, full).replace(/\\/g, "/"));
    }
  }
  return results;
}

if (cloudflareZoneId && ceremonyGithubPagesTarget) {
  new cloudflare.DnsRecord("nerdmail-ceremony-cname", {
    zoneId: cloudflareZoneId,
    name: ceremonySubdomain,
    type: "CNAME",
    content: ceremonyGithubPagesTarget,
    proxied: false, // D13: DNS-only to GitHub Pages (never proxied through platform origin)
    ttl: 300,
  });
}

if (ceremonyGithubRepo) {
  let repoDependsOn: pulumi.Resource[] = [];

  if (ceremonyManageRepo) {
    const ceremonyRepo = new github.Repository("nerdmail-ceremony-repo", {
      name: ceremonyGithubRepo,
      description: "NerdMail v3 independent Login Ceremony origin (CRYPTO-CORE.md D13)",
      visibility: "public",
      autoInit: true,
      pages: {
        buildType: "legacy",
        cname: ceremonySubdomain,
        source: {
          branch: ceremonyGithubPagesBranch,
          path: "/",
        },
      },
    });
    repoDependsOn = [ceremonyRepo];
  }

  const pagesBranch = new github.Branch(
    "nerdmail-ceremony-gh-pages",
    {
      repository: ceremonyGithubRepo,
      branch: ceremonyGithubPagesBranch,
    },
    { dependsOn: repoDependsOn },
  );

  // Disable Jekyll processing and bind custom subdomain CNAME on gh-pages
  new github.RepositoryFile(
    "nerdmail-ceremony-nojekyll",
    {
      repository: ceremonyGithubRepo,
      branch: pagesBranch.branch,
      file: ".nojekyll",
      content: "",
      commitMessage: "chore(ceremony): manage .nojekyll via Pulumi",
      overwriteOnCreate: true,
    },
    { dependsOn: [pagesBranch] },
  );

  new github.RepositoryFile(
    "nerdmail-ceremony-cname-file",
    {
      repository: ceremonyGithubRepo,
      branch: pagesBranch.branch,
      file: "CNAME",
      content: `${ceremonySubdomain}\n`,
      commitMessage: `chore(ceremony): set CNAME to ${ceremonySubdomain} via Pulumi`,
      overwriteOnCreate: true,
    },
    { dependsOn: [pagesBranch] },
  );

  for (const relPath of collectDistFiles(ceremonyDistDir)) {
    const absPath = path.join(ceremonyDistDir, relPath);
    const resName = `nerdmail-ceremony-file-${relPath.replace(/[^a-zA-Z0-9_-]/g, "-")}`;
    new github.RepositoryFile(
      resName,
      {
        repository: ceremonyGithubRepo,
        branch: pagesBranch.branch,
        file: relPath,
        content: fs.readFileSync(absPath, "utf8"),
        commitMessage: `deploy(ceremony): update ${relPath} via Pulumi`,
        overwriteOnCreate: true,
      },
      { dependsOn: [pagesBranch] },
    );
  }
}

export const exportedWorkerName = worker.scriptName;
export const exportedBucketName = objectsBucket.name;
export const exportedD1DatabaseId = metadataDb.id;
export const exportedOutboundQueueName = outboundQueue.queueName;
export const exportedOutboundDlqName = outboundDlq.queueName;
export const exportedCeremonyDomain = ceremonySubdomain;
export const exportedCeremonyBundleDir = ceremonyDistDir;
export const exportedMailProvider = mailProvider;
export const sesDomainIdentityArn = sesIdentity?.arn;
export const sesDkimTokens = sesIdentity?.dkimSigningAttributes.apply((a) => a?.tokens ?? []);
