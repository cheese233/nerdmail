# NerdMail Infrastructure (Pulumi TypeScript)

Provisions:
- **AWS SES v2**: Domain `EmailIdentity` + least-privilege IAM `User` / `AccessKey` for raw MIME outbound delivery.
- **Cloudflare**:
  - `R2Bucket` (`OBJECTS`) for sealed NMC3 objects and mKEM group headers
  - `D1Database` (`DB`) for object index, certificates, grants, outbound queue, and published DKIM keys
  - `WorkersScript` (`nerdmail-backend`) built by `vite-plus` + `@cloudflare/vite-plugin`, with SQLite Durable Objects (`CoordinatorDO`, `RealtimeHubDO`) and encrypted secret bindings for AWS SES
  - `Queue` + `QueueConsumer` (`nerdmail-outbound` + `nerdmail-outbound-dlq`) for async AWS SES raw MIME delivery with exponential backoff retries and dead-letter queue
  - `WorkersCronTrigger` (`*/12 * * * *`) for ingest checkpoints and scheduled outbound mail
  - Optional `EmailRoutingRule` and `WorkersRoute` when `cloudflareZoneId` is configured

## Deploy Steps (via `just`)

1. Run full backend check and build the Worker bundle:

```bash
just check
```

2. Initialize and configure a Pulumi stack:

```bash
just infra stack-init prod
pulumi -C infra config set cloudflareAccountId <CF_ACCOUNT_ID>
pulumi -C infra config set cloudflareZoneId <CF_ZONE_ID>
pulumi -C infra config set mailDomain example.com
pulumi -C infra config set aws:region us-east-1
# Optional: enable compiled seal-only nmcore.wasm
# pulumi -C infra config set nmcoreWasmPath ../core/dist/nmcore.wasm
```

3. Preview or deploy infrastructure (automatically rebuilds the Worker bundle first):

```bash
just preview
just deploy
```

4. Apply D1 SQL migrations from `apps/worker/migrations/0001_init.sql` to the created D1 database (`just infra outputs exportedD1DatabaseId`), and add the exported `sesDkimTokens` CNAMEs to your DNS provider.
