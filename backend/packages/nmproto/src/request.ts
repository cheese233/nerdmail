import { equalBytes } from "./bytes.ts";
import { asBytes, asMap, asText, asUint, decodeCbor, encodeCbor, requireExactKeys } from "./cbor.ts";
import { DELTA } from "./constants.ts";
import type { NmCrypto } from "./crypto.ts";
import { sigInput } from "./domain.ts";

export interface RequestAuth {
  readonly cert: Uint8Array; // 16 B cert_id or 32 B ik_pub
  readonly method: string; // 1..16
  readonly path: string; // absolute '/...', 1..1024
  readonly body_hash: Uint8Array; // 32 B
  readonly s: number; // >= 0
  readonly nonce: Uint8Array; // 16..64 B
}

export function validateRequestAuth(auth: RequestAuth): void {
  if (auth.cert.length !== 16 && auth.cert.length !== 32) {
    throw new Error("auth.cert must be 16 or 32 bytes");
  }
  if (auth.method.length < 1 || auth.method.length > 16) {
    throw new Error("auth.method length must be 1..16");
  }
  if (auth.path.length < 1 || auth.path.length > 1024 || !auth.path.startsWith("/")) {
    throw new Error("auth.path must be absolute and 1..1024 bytes");
  }
  if (auth.body_hash.length !== 32) {
    throw new Error("auth.body_hash must be 32 bytes");
  }
  if (!Number.isInteger(auth.s) || auth.s < 0) {
    throw new Error("auth.s must be >= 0");
  }
  if (auth.nonce.length < 16 || auth.nonce.length > 64) {
    throw new Error("auth.nonce must be 16..64 bytes");
  }
}

export function encodeRequestAuth(auth: RequestAuth): Uint8Array {
  validateRequestAuth(auth);
  return encodeCbor({
    cert: auth.cert,
    method: auth.method,
    path: auth.path,
    body_hash: auth.body_hash,
    s: auth.s,
    nonce: auth.nonce,
  });
}

export function decodeRequestAuth(bytes: Uint8Array): RequestAuth {
  const m = asMap(decodeCbor(bytes), "auth");
  requireExactKeys(m, ["cert", "method", "path", "body_hash", "s", "nonce"], [], "auth");
  const auth: RequestAuth = {
    cert: asBytes(m.get("cert") ?? null, "auth.cert"),
    method: asText(m.get("method") ?? null, "auth.method"),
    path: asText(m.get("path") ?? null, "auth.path"),
    body_hash: asBytes(m.get("body_hash") ?? null, "auth.body_hash"),
    s: asUint(m.get("s") ?? -1, "auth.s"),
    nonce: asBytes(m.get("nonce") ?? null, "auth.nonce"),
  };
  validateRequestAuth(auth);
  return auth;
}

export function requestSigInput(authCbor: Uint8Array): Uint8Array {
  return sigInput("req", authCbor);
}

export type RequestCheckError =
  | "malformed"
  | "skew"
  | "replayed"
  | "body_hash_mismatch"
  | "signature";

export async function verifyRequestAuth(
  crypto: NmCrypto,
  params: {
    authBytes: Uint8Array;
    signature: Uint8Array;
    workerSlot: number;
    body?: Uint8Array;
    delta?: number;
    resolveSignerPub: (certId: Uint8Array) => Promise<Uint8Array | null>;
    checkAndRecordNonce: (certId: Uint8Array, nonce: Uint8Array, s: number) => Promise<boolean>;
  },
): Promise<{ ok: true; auth: RequestAuth } | { ok: false; error: RequestCheckError }> {
  let auth: RequestAuth;
  try {
    auth = decodeRequestAuth(params.authBytes);
  } catch {
    return { ok: false, error: "malformed" };
  }

  const delta = params.delta ?? DELTA;
  if (Math.abs(auth.s - params.workerSlot) > delta) {
    return { ok: false, error: "skew" };
  }

  if (params.body !== undefined) {
    const digest = await crypto.sha256(params.body);
    if (!equalBytes(digest, auth.body_hash)) {
      return { ok: false, error: "body_hash_mismatch" };
    }
  }

  if (params.signature.length !== 64) {
    return { ok: false, error: "signature" };
  }

  const pub = await params.resolveSignerPub(auth.cert);
  if (!pub || pub.length !== 32) {
    return { ok: false, error: "signature" };
  }

  const sigOk = await crypto.edVerify(pub, requestSigInput(params.authBytes), params.signature);
  if (!sigOk) {
    return { ok: false, error: "signature" };
  }

  const fresh = await params.checkAndRecordNonce(auth.cert, auth.nonce, auth.s);
  if (!fresh) {
    return { ok: false, error: "replayed" };
  }

  return { ok: true, auth };
}
