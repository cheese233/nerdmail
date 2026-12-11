const textEncoder = new TextEncoder();

function toAb(u8: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(u8.length);
  copy.set(u8);
  return copy;
}

function hex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const bytes = typeof data === "string" ? textEncoder.encode(data) : data;
  const digest = await globalThis.crypto.subtle.digest("SHA-256", toAb(bytes));
  return hex(new Uint8Array(digest));
}

async function hmacSha256(key: Uint8Array | string, data: string): Promise<Uint8Array> {
  const keyBytes = typeof key === "string" ? textEncoder.encode(key) : key;
  const ck = await globalThis.crypto.subtle.importKey(
    "raw",
    toAb(keyBytes),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await globalThis.crypto.subtle.sign("HMAC", ck, toAb(textEncoder.encode(data)));
  return new Uint8Array(sig);
}

export interface AwsCredentials {
  readonly accessKeyId: string;
  readonly secretAccessKey: string;
  readonly sessionToken?: string;
}

export interface SigV4SignParams {
  readonly method: string;
  readonly url: string;
  readonly region: string;
  readonly service: string;
  readonly headers: Record<string, string>;
  readonly body: Uint8Array | string;
  readonly credentials: AwsCredentials;
  readonly now?: Date;
}

function formatAmzDates(date: Date): { amzDate: string; dateStamp: string } {
  const iso = date.toISOString().replace(/[:-]|\.\d{3}/g, "");
  return {
    amzDate: iso,
    dateStamp: iso.slice(0, 8),
  };
}

/** Sign an AWS HTTP request using SigV4 via WebCrypto (Workers-compatible, zero Node deps). */
export async function signAwsSigV4(params: SigV4SignParams): Promise<Record<string, string>> {
  const u = new URL(params.url);
  const { amzDate, dateStamp } = formatAmzDates(params.now ?? new Date());
  const payloadHash = await sha256Hex(params.body);

  const normalizedHeaders = new Map<string, string>();
  for (const [k, v] of Object.entries(params.headers)) {
    normalizedHeaders.set(k.toLowerCase(), v.trim());
  }
  normalizedHeaders.set("host", u.host);
  normalizedHeaders.set("x-amz-date", amzDate);
  normalizedHeaders.set("x-amz-content-sha256", payloadHash);
  if (params.credentials.sessionToken) {
    normalizedHeaders.set("x-amz-security-token", params.credentials.sessionToken);
  }

  const sortedHeaderNames = Array.from(normalizedHeaders.keys()).sort();
  const canonicalHeaders = sortedHeaderNames
    .map((k) => `${k}:${normalizedHeaders.get(k)!}\n`)
    .join("");
  const signedHeaders = sortedHeaderNames.join(";");

  const sortedQuery = Array.from(u.searchParams.entries())
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join("&");

  const canonicalRequest = [
    params.method.toUpperCase(),
    u.pathname || "/",
    sortedQuery,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");

  const credentialScope = `${dateStamp}/${params.region}/${params.service}/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    credentialScope,
    await sha256Hex(canonicalRequest),
  ].join("\n");

  const kDate = await hmacSha256(`AWS4${params.credentials.secretAccessKey}`, dateStamp);
  const kRegion = await hmacSha256(kDate, params.region);
  const kService = await hmacSha256(kRegion, params.service);
  const kSigning = await hmacSha256(kService, "aws4_request");
  const signature = hex(await hmacSha256(kSigning, stringToSign));

  const authHeader =
    `AWS4-HMAC-SHA256 Credential=${params.credentials.accessKeyId}/${credentialScope}, ` +
    `SignedHeaders=${signedHeaders}, Signature=${signature}`;

  const out: Record<string, string> = {};
  for (const [k, v] of normalizedHeaders.entries()) {
    out[k] = v;
  }
  out["authorization"] = authHeader;
  return out;
}
