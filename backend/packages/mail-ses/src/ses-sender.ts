import type { MailEnvelope, MailSenderPort, MailSendResult } from "@nerdmail/backend-core";
import { signAwsSigV4, type AwsCredentials } from "./sigv4.ts";

export interface SesSenderConfig {
  readonly region: string;
  readonly credentials: AwsCredentials;
  readonly configurationSetName?: string;
  readonly endpointOverride?: string;
  readonly fetchFn?: typeof fetch;
}

function encodeBase64(bytes: Uint8Array): string {
  const chunkSize = 0x8000;
  let binary = "";
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

/**
 * AWS SES v2 Raw MIME mail sender (CRYPTO-CORE.md §12.2).
 * Submits the client-signed MIME verbatim without mutating headers or body so
 * Ed25519 + RSA DKIM signatures stay intact.
 */
export class SesMailSender implements MailSenderPort {
  private readonly cfg: SesSenderConfig;

  constructor(cfg: SesSenderConfig) {
    this.cfg = cfg;
  }

  async sendRawMime(envelope: MailEnvelope, rawMime: Uint8Array): Promise<MailSendResult> {
    if (!envelope.mailFrom || envelope.rcptTo.length === 0) {
      throw new Error("SES envelope requires mailFrom and at least one rcptTo");
    }

    const baseEndpoint =
      this.cfg.endpointOverride ?? `https://email.${this.cfg.region}.amazonaws.com`;
    const url = `${baseEndpoint.replace(/\/+$/, "")}/v2/email/outbound-emails`;

    const bodyJson = JSON.stringify({
      FromEmailAddress: envelope.mailFrom,
      Destination: {
        ToAddresses: [...envelope.rcptTo],
      },
      Content: {
        Raw: {
          Data: encodeBase64(rawMime),
        },
      },
      ...(this.cfg.configurationSetName
        ? { ConfigurationSetName: this.cfg.configurationSetName }
        : {}),
    });

    const signedHeaders = await signAwsSigV4({
      method: "POST",
      url,
      region: this.cfg.region,
      service: "ses",
      headers: {
        "content-type": "application/json",
      },
      body: bodyJson,
      credentials: this.cfg.credentials,
    });

    const doFetch = this.cfg.fetchFn ?? fetch;
    const response = await doFetch(url, {
      method: "POST",
      headers: signedHeaders,
      body: bodyJson,
    });

    if (!response.ok) {
      const errText = await response.text().catch(() => "");
      throw new Error(`AWS SES v2 error ${response.status}: ${errText.slice(0, 512)}`);
    }

    const data = (await response.json()) as { MessageId?: string };
    return {
      messageId: data.MessageId ?? "",
    };
  }
}
