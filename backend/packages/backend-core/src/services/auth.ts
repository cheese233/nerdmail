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
  const authHdr = request.headers.get("x-nm-auth");
  const sigHdr = request.headers.get("x-nm-sig");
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

/** §14.1 namespace delete authorization check (allows state_write devices to purge mail/* objects). */
export function canDeleteNamespace(caller: AuthenticatedCaller, objectKey: string): boolean {
  if (canWriteNamespace(caller, objectKey)) return true;
  if (objectKey.startsWith("mail/") && caller.cert?.role === "device" && caller.cert.perms.state_write) {
    return true;
  }
  return false;
}
