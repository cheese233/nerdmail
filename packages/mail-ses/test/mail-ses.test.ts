import { describe, expect, it } from "vitest";
import { SesMailSender, signAwsSigV4 } from "../src/index.ts";

describe("@nerdmail/mail-ses", () => {
  it("computes deterministic AWS SigV4 Authorization headers", async () => {
    const headers = await signAwsSigV4({
      method: "POST",
      url: "https://email.us-east-1.amazonaws.com/v2/email/outbound-emails",
      region: "us-east-1",
      service: "ses",
      headers: { "content-type": "application/json" },
      body: '{"test":true}',
      credentials: {
        accessKeyId: "AKIAIOSFODNN7EXAMPLE",
        secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
      },
      now: new Date("2026-11-08T08:18:35.000Z"),
    });

    expect(headers["x-amz-date"]).toBe("20261108T081835Z");
    expect(headers["authorization"]).toMatch(
      /^AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE\/20261108\/us-east-1\/ses\/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date, Signature=[0-9a-f]{64}$/,
    );
  });

  it("sends raw MIME verbatim to SES v2 outbound-emails", async () => {
    const rawMime = new TextEncoder().encode(
      "DKIM-Signature: v=1; a=ed25519-sha256; d=example.com\r\nFrom: a@example.com\r\n\r\nBody",
    );
    let capturedBody = "";
    let capturedAuth = "";

    const sender = new SesMailSender({
      region: "us-west-2",
      credentials: { accessKeyId: "AKIA_TEST", secretAccessKey: "SECRET_TEST" },
      fetchFn: async (_url, init) => {
        capturedBody = String(init?.body ?? "");
        const h = init?.headers as Record<string, string>;
        capturedAuth = h["authorization"] ?? "";
        return new Response(JSON.stringify({ MessageId: "ses-msg-123" }), { status: 200 });
      },
    });

    const res = await sender.sendRawMime(
      { mailFrom: "a@example.com", rcptTo: ["b@example.org"] },
      rawMime,
    );
    expect(res.messageId).toBe("ses-msg-123");
    expect(capturedAuth).toContain("us-west-2/ses/aws4_request");
    const parsed = JSON.parse(capturedBody) as {
      FromEmailAddress: string;
      Destination: { ToAddresses: string[] };
      Content: { Raw: { Data: string } };
    };
    expect(parsed.FromEmailAddress).toBe("a@example.com");
    expect(parsed.Destination.ToAddresses).toEqual(["b@example.org"]);
    expect(atob(parsed.Content.Raw.Data)).toBe(new TextDecoder().decode(rawMime));
  });
});
