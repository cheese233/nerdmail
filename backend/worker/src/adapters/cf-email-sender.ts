import { EmailMessage } from "cloudflare:email";
import type { MailEnvelope, MailSenderPort, MailSendResult } from "@nerdmail/backend-core";

/**
 * Cloudflare Workers Email Send (`send_email` binding) mail sender.
 * Alternative to AWS SES v2: submits raw client-signed RFC 5322 MIME verbatim
 * via `cloudflare:email` `EmailMessage` so DKIM signatures stay intact.
 */
export class CloudflareEmailSender implements MailSenderPort {
  private readonly binding: SendEmail;

  constructor(binding: SendEmail) {
    this.binding = binding;
  }

  async sendRawMime(envelope: MailEnvelope, rawMime: Uint8Array): Promise<MailSendResult> {
    if (!envelope.mailFrom || envelope.rcptTo.length === 0) {
      throw new Error("Cloudflare Email envelope requires mailFrom and at least one rcptTo");
    }

    let lastMessageId = "";
    for (const rcpt of envelope.rcptTo) {
      const rawStream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(rawMime);
          controller.close();
        },
      });
      const msg = new EmailMessage(envelope.mailFrom, rcpt, rawStream);
      const res = await this.binding.send(msg);
      if (res && typeof res.messageId === "string" && res.messageId) {
        lastMessageId = res.messageId;
      }
    }

    return {
      messageId: lastMessageId || `cf-${Date.now().toString(36)}`,
    };
  }
}
