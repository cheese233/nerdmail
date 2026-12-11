import {
  base64Decode,
  G_REV,
  SECONDS_PER_SLOT,
  slotAt,
  utf8Decode,
  type SubCert,
} from "@nerdmail/nmproto";
import type {
  JobQueuePort,
  MailSenderPort,
  MetadataStore,
  ObjectStore,
  OutboundJob,
  OutboundQueueMessage,
} from "../ports/index.ts";
import { extractDomainFromAddress } from "./mime.ts";

const THREE_DAYS_SLOTS = Math.floor((3 * 86400) / SECONDS_PER_SLOT); // 21,600 slots

export interface OutboundSubmissionPayload {
  readonly envelope: {
    readonly mail_from: string;
    readonly rcpt_to: readonly string[];
  };
  readonly signed_mime: string; // base64 raw MIME
  readonly hold_until?: number; // Unix seconds
}

export interface OutboundServiceDeps {
  readonly objectStore: ObjectStore;
  readonly metadata: MetadataStore;
  readonly mailSender: MailSenderPort;
  readonly allowedDomains: readonly string[];
  readonly outboundQueue?: JobQueuePort<OutboundQueueMessage>;
}

function isAllowedDomain(domain: string | null, allowed: readonly string[]): boolean {
  if (!domain) return false;
  const d = domain.toLowerCase();
  return allowed.some((a) => a.toLowerCase() === d);
}

/** §12.2 / §12.4 Outbound submission handler (PUT /api/o/out/{id}). */
export async function submitOutboundMail(
  deps: OutboundServiceDeps,
  params: {
    id: string;
    cert: SubCert;
    certIdHex: string;
    certNotAfterSlot: number;
    bodyBytes: Uint8Array;
    nowUnixSec: number;
  },
): Promise<
  | { ok: true; status: "sent" | "queued" | "scheduled"; messageId?: string }
  | { ok: false; status: number; err: string }
> {
  if (params.cert.role !== "device" || !params.cert.perms.send) {
    return { ok: false, status: 403, err: "certificate lacks send permission" };
  }

  let payload: OutboundSubmissionPayload;
  let rawMime: Uint8Array;
  try {
    payload = JSON.parse(utf8Decode(params.bodyBytes)) as OutboundSubmissionPayload;
    if (
      !payload.envelope?.mail_from ||
      !Array.isArray(payload.envelope.rcpt_to) ||
      payload.envelope.rcpt_to.length === 0 ||
      typeof payload.signed_mime !== "string"
    ) {
      return { ok: false, status: 400, err: "invalid outbound payload schema" };
    }
    rawMime = base64Decode(payload.signed_mime);
  } catch {
    return { ok: false, status: 400, err: "outbound body must be JSON with base64 signed_mime" };
  }

  // §12.2: verify From domain belongs to configured domains
  const mimeText = utf8Decode(rawMime.subarray(0, Math.min(rawMime.length, 32768)));
  const fromMatch = /^from:\s*(.+)$/im.exec(mimeText);
  const fromDomain = fromMatch?.[1] ? extractDomainFromAddress(fromMatch[1]) : null;
  const envFromDomain = extractDomainFromAddress(payload.envelope.mail_from);
  if (
    !isAllowedDomain(fromDomain, deps.allowedDomains) ||
    !isAllowedDomain(envFromDomain, deps.allowedDomains)
  ) {
    return { ok: false, status: 403, err: "sender domain is not authorized" };
  }

  const objectKey = `out/${params.id}`;

  // §12.4 Scheduled send constraint: hold_until < not_after + G_REV - 3 days
  if (payload.hold_until !== undefined && payload.hold_until > params.nowUnixSec) {
    const holdSlot = slotAt(payload.hold_until);
    const maxSlot = params.certNotAfterSlot + G_REV - THREE_DAYS_SLOTS;
    if (holdSlot >= maxSlot) {
      return {
        ok: false,
        status: 400,
        err: "hold_until exceeds cert.not_after + G_REV - 3 days",
      };
    }

    await deps.objectStore.put(objectKey, rawMime, "message/rfc822");
    const job: OutboundJob = {
      id: params.id,
      objectKey,
      mailFrom: payload.envelope.mail_from,
      rcptTo: payload.envelope.rcpt_to,
      certIdHex: params.certIdHex,
      holdUntilUnix: payload.hold_until,
      createdAtUnix: params.nowUnixSec,
    };
    await deps.metadata.enqueueOutbound(job);
    return { ok: true, status: "scheduled" };
  }

  // When an async JobQueuePort is configured (Cloudflare Queues), stage raw MIME
  // in ObjectStore and enqueue for durable exponential-backoff delivery.
  if (deps.outboundQueue) {
    await deps.objectStore.put(objectKey, rawMime, "message/rfc822");
    await deps.outboundQueue.enqueue({
      id: params.id,
      objectKey,
      mailFrom: payload.envelope.mail_from,
      rcptTo: payload.envelope.rcpt_to,
    });
    return { ok: true, status: "queued" };
  }

  // Synchronous fallback when no queue is attached
  const sent = await deps.mailSender.sendRawMime(
    { mailFrom: payload.envelope.mail_from, rcptTo: payload.envelope.rcpt_to },
    rawMime,
  );
  return { ok: true, status: "sent", messageId: sent.messageId };
}

/** Deliver one queued outbound message and delete its staged MIME on success. */
export async function deliverQueuedOutbound(
  deps: Pick<OutboundServiceDeps, "objectStore" | "mailSender">,
  msg: OutboundQueueMessage,
): Promise<{ delivered: boolean; messageId?: string }> {
  const rawMime = await deps.objectStore.get(msg.objectKey);
  if (!rawMime) {
    return { delivered: false };
  }
  const sent = await deps.mailSender.sendRawMime(
    { mailFrom: msg.mailFrom, rcptTo: msg.rcptTo },
    rawMime,
  );
  await deps.objectStore.delete(msg.objectKey);
  return { delivered: true, messageId: sent.messageId };
}

/** Flush due scheduled outbound jobs (Cron handler). */
export async function flushDueOutboundJobs(
  deps: OutboundServiceDeps,
  nowUnixSec: number,
): Promise<number> {
  const due = await deps.metadata.listDueOutbound(nowUnixSec);
  let delivered = 0;

  for (const job of due) {
    if (deps.outboundQueue) {
      await deps.outboundQueue.enqueue({
        id: job.id,
        objectKey: job.objectKey,
        mailFrom: job.mailFrom,
        rcptTo: job.rcptTo,
      });
      await deps.metadata.deleteOutbound(job.id);
      delivered++;
      continue;
    }

    const rawMime = await deps.objectStore.get(job.objectKey);
    if (!rawMime) {
      await deps.metadata.deleteOutbound(job.id);
      continue;
    }
    await deps.mailSender.sendRawMime(
      { mailFrom: job.mailFrom, rcptTo: job.rcptTo },
      rawMime,
    );
    await deps.objectStore.delete(job.objectKey);
    await deps.metadata.deleteOutbound(job.id);
    delivered++;
  }
  return delivered;
}
