import {
  base64UrlDecode,
  decodeCert,
  decodeManifestBase,
  equalBytes,
  hexEncode,
  isCertActiveAt,
  slotAt,
  verifyRequestAuth,
  type NmCrypto,
  type RequestAuth,
  type SubCert,
} from "@nerdmail/nmproto";
import type { CertRecord, CoordinatorPort, MetadataStore } from "../ports/index.ts";

export interface AuthenticatedCaller {
  readonly auth: RequestAuth;
  readonly isRootIk: boolean;
  readonly certRecord: CertRecord | null;
  readonly cert: SubCert | null;
  readonly workerSlot: number;
}

export async function authenticateHttpRequest(
  crypto: NmCrypto,
  coordinator: CoordinatorPort,
  metadata: MetadataStore,
  request: Request,
  path: string,
  bodyBytes: Uint8Array,
  nowUnixSec: number,
): Promise<{ ok: true; caller: AuthenticatedCaller } | { ok: false; status: number; err: string }> {
  let authHdr = request.headers.get("x-nm-auth");
  let sigHdr = request.headers.get("x-nm-sig");
  // §14.2 WebSocket upgrade auth fallback via query params (browsers cannot set custom headers on WebSocket)
  if ((!authHdr || !sigHdr) && request.headers.get("upgrade")?.toLowerCase() === "websocket") {
    const url = new URL(request.url);
    authHdr = authHdr ?? url.searchParams.get("auth");
    sigHdr = sigHdr ?? url.searchParams.get("sig");
  }
  if (!authHdr || !sigHdr) {
    return { ok: false, status: 401, err: "missing x-nm-auth or x-nm-sig" };
  }

  let authBytes: Uint8Array;
  let sigBytes: Uint8Array;
  try {
    authBytes = base64UrlDecode(authHdr.trim());
    sigBytes = base64UrlDecode(sigHdr.trim());
  } catch {
    return { ok: false, status: 400, err: "invalid base64url auth header" };
  }

  const workerSlot = slotAt(nowUnixSec);
  let resolvedCertRecord: CertRecord | null = null;
  let resolvedCert: SubCert | null = null;
  let isRootIk = false;

  const checkRes = await verifyRequestAuth(crypto, {
    authBytes,
    signature: sigBytes,
    workerSlot,
    body: bodyBytes,
    resolveSignerPub: async (certIdBytes) => {
      if (certIdBytes.length === 32) {
        const storedManifest = await coordinator.getManifest();
        if (!storedManifest) {
          // Bootstrap: first manifest upload uses 32-byte IK directly and verifies its own manifest sig
          isRootIk = true;
          return certIdBytes;
        }
        const base = decodeManifestBase(storedManifest.manifestBytes);
        if (equalBytes(base.ik_pub, certIdBytes)) {
          isRootIk = true;
          return base.ik_pub;
        }
        return null;
      }

      const certIdHex = hexEncode(certIdBytes);
      const rec = await metadata.getCertById(certIdHex);
      if (!rec) return null;
      const parsed = decodeCert(rec.certBytes);
      let grantInfo: { not_after: number; revoked?: boolean } | undefined;
      if (rec.grantHashHex) {
        const g = await metadata.getGrant(rec.grantHashHex);
        if (g) grantInfo = { not_after: g.notAfterSlot, revoked: g.revoked };
      }
      if (!isCertActiveAt(parsed, workerSlot, rec.revoked, grantInfo)) {
        return null;
      }
      resolvedCertRecord = rec;
      resolvedCert = parsed;
      return parsed.holder.sig_pub;
    },
    checkAndRecordNonce: async (certIdBytes, nonceBytes, s) => {
      return coordinator.checkAndRecordNonce(hexEncode(certIdBytes), hexEncode(nonceBytes), s, 32);
    },
  });

  if (!checkRes.ok) {
    const status = checkRes.error === "replayed" ? 409 : checkRes.error === "malformed" ? 400 : 401;
    return { ok: false, status, err: `auth failed: ${checkRes.error}` };
  }

  if (checkRes.auth.method !== request.method.toUpperCase() || checkRes.auth.path !== path) {
    return { ok: false, status: 401, err: "auth method or path mismatch" };
  }

  return {
    ok: true,
    caller: {
      auth: checkRes.auth,
      isRootIk,
      certRecord: resolvedCertRecord,
      cert: resolvedCert,
      workerSlot,
    },
  };
}

/** §6.4 / §14.1 namespace write authorization check. */
export function canWriteNamespace(caller: AuthenticatedCaller, objectKey: string): boolean {
  if (caller.isRootIk) return true;
  const cert = caller.cert;
  if (!cert) return false;

  if (objectKey.startsWith("out/")) {
    return cert.role === "device" && cert.perms.send;
  }
  if (objectKey.startsWith("draft/")) {
    return cert.perms.draft;
  }
  if (objectKey.startsWith("mail/sent/")) {
    return cert.role === "device" && cert.perms.send;
  }
  if (objectKey.startsWith("idx/")) {
    return cert.role === "device" && cert.perms.search;
  }
  if (objectKey.startsWith("state/")) {
    return cert.role === "device" && cert.perms.state_write;
  }
  if (objectKey.startsWith("vault/")) {
    return cert.role === "device" && cert.perms.vault;
  }
  if (objectKey.startsWith("cert/")) {
    return cert.role === "device" || cert.perms.delegate >= 1;
  }
  if (objectKey.startsWith("relay/")) {
    return cert.role === "device" || cert.role === "agent";
  }
  if (objectKey.startsWith("dkim/escrow/")) {
    return cert.role === "device" && cert.perms.send;
  }
  return false;
}

/** §6.4 / §13.1 / §14.1 namespace read authorization check for GET /api/o/* and GET /api/list/*. */
export function canReadNamespace(caller: AuthenticatedCaller, nsOrKey: string): boolean {
  if (caller.isRootIk) return true;
  const cert = caller.cert;
  if (!cert) return false;

  if (cert.role === "ingest") {
    return nsOrKey.startsWith("cert/") || nsOrKey === "cert" || nsOrKey.startsWith("mkem/") || nsOrKey === "mkem";
  }
  if (nsOrKey === "mail/body" || (nsOrKey.startsWith("mail/") && nsOrKey.endsWith("/body"))) {
    return cert.perms.read.body;
  }
  if (
    nsOrKey === "mail/meta" ||
    nsOrKey === "mail/ev" ||
    nsOrKey === "mail/sent" ||
    nsOrKey.startsWith("mail/")
  ) {
    return cert.perms.read.inbound;
  }
  if (nsOrKey === "idx" || nsOrKey.startsWith("idx/")) {
    return cert.role === "device" && cert.perms.search;
  }
  if (nsOrKey === "vault" || nsOrKey.startsWith("vault/")) {
    return cert.role === "device" && cert.perms.vault;
  }
  if (nsOrKey === "state" || nsOrKey.startsWith("state/")) {
    return cert.role === "device";
  }
  if (nsOrKey === "draft" || nsOrKey.startsWith("draft/")) {
    return cert.role === "device" || cert.perms.draft;
  }
  if (
    nsOrKey === "relay" ||
    nsOrKey.startsWith("relay/") ||
    nsOrKey === "mkem" ||
    nsOrKey.startsWith("mkem/") ||
    nsOrKey === "cert" ||
    nsOrKey.startsWith("cert/")
  ) {
    return cert.role === "device" || cert.role === "agent";
  }
  return false;
}
