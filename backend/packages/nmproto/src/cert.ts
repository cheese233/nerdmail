import { equalBytes } from "./bytes.ts";
import {
  asArray,
  asBool,
  asBytes,
  asMap,
  asText,
  asUint,
  decodeCbor,
  encodeCbor,
  requireExactKeys,
  type CborValue,
  type DecodedCbor,
} from "./cbor.ts";
import {
  AGENT_SPAN,
  K_AGENT,
  K_DEV,
  MAX_DEV,
  MAX_INGEST,
  MKEM_PK_LEN,
  expired,
  isAnchorFresh,
  windowNotAfterSlot,
  windowStartSlot,
} from "./constants.ts";
import type { NmCrypto } from "./crypto.ts";
import { domainHash, sigInput } from "./domain.ts";

export type CertRole = "device" | "agent" | "ingest";

export interface ReadPerms {
  readonly inbound: boolean;
  readonly body: boolean;
  readonly mailboxes?: readonly string[];
  readonly from_filter?: readonly string[];
  readonly since_s?: number;
  readonly max_msgs?: number;
  readonly hist_from_e?: number;
}

export interface Perms {
  readonly read: ReadPerms;
  readonly vault: boolean;
  readonly search: boolean;
  readonly send: boolean;
  readonly state_write: boolean;
  readonly draft: boolean;
  readonly ingest: boolean;
  readonly dns: boolean;
  readonly admin: boolean;
  readonly delegate: number;
}

export interface CertHolder {
  readonly sig_pub: Uint8Array; // 32 B
  readonly kem_pub: Uint8Array; // 1186 B
}

export interface CertAnchor {
  readonly slot: number;
  readonly root: Uint8Array; // 32 B
}

export interface SubCert {
  readonly v: 3;
  readonly role: CertRole;
  readonly parent: Uint8Array; // 32 B ik_pub (device) or 16 B cert_id
  readonly grant: Uint8Array | null; // 32 B grant_hash (agent only)
  readonly holder: CertHolder;
  readonly k: number;
  readonly w_first: number;
  readonly w_last: number;
  readonly anchor: CertAnchor;
  readonly perms: Perms;
  readonly pk_root: Uint8Array | null; // 32 B (device/agent) or null (ingest)
}

export interface Grant {
  readonly v: 3;
  readonly issuer: Uint8Array; // 16 B cert_id or 32 B ik_pub
  readonly agent: CertHolder;
  readonly not_after: number;
  readonly perms: {
    readonly read: {
      readonly meta: boolean;
      readonly body: boolean;
      readonly mailboxes?: readonly string[];
      readonly from_filter?: readonly string[];
      readonly since_s?: number;
      readonly max_msgs?: number;
      readonly history: boolean;
    };
    readonly search: boolean;
    readonly draft: boolean;
    readonly send: "none" | "approve" | "auto";
    readonly rate: {
      readonly refresh_per_hour: number;
      readonly objects_per_hour: number;
    };
  };
  readonly delivery: "pull" | "push";
  readonly refresh: {
    readonly approve: "auto" | "each";
    readonly max_idle: number;
  };
}

function encodeReadPerms(r: ReadPerms): CborValue {
  const out: Record<string, CborValue> = {
    inbound: r.inbound,
    body: r.body,
  };
  if (r.mailboxes !== undefined) out.mailboxes = [...r.mailboxes];
  if (r.from_filter !== undefined) out.from_filter = [...r.from_filter];
  if (r.since_s !== undefined) out.since_s = r.since_s;
  if (r.max_msgs !== undefined) out.max_msgs = r.max_msgs;
  if (r.hist_from_e !== undefined) out.hist_from_e = r.hist_from_e;
  return out;
}

export function encodePerms(p: Perms): CborValue {
  return {
    read: encodeReadPerms(p.read),
    vault: p.vault,
    search: p.search,
    send: p.send,
    state_write: p.state_write,
    draft: p.draft,
    ingest: p.ingest,
    dns: p.dns,
    admin: p.admin,
    delegate: p.delegate,
  };
}

export function decodePerms(raw: DecodedCbor): Perms {
  const m = asMap(raw, "perms");
  requireExactKeys(
    m,
    ["read", "vault", "search", "send", "state_write", "draft", "ingest", "dns", "admin", "delegate"],
    [],
    "perms",
  );
  const rm = asMap(m.get("read") ?? null, "perms.read");
  requireExactKeys(
    rm,
    ["inbound", "body"],
    ["mailboxes", "from_filter", "since_s", "max_msgs", "hist_from_e"],
    "perms.read",
  );
  const delegate = asUint(m.get("delegate") ?? -1, "perms.delegate");
  if (delegate > 255) throw new Error("perms.delegate out of range 0..255");

  const read: ReadPerms = {
    inbound: asBool(rm.get("inbound") ?? null, "perms.read.inbound"),
    body: asBool(rm.get("body") ?? null, "perms.read.body"),
    ...(rm.has("mailboxes")
      ? { mailboxes: asArray(rm.get("mailboxes")!, "mailboxes").map((x) => asText(x, "mailbox")) }
      : {}),
    ...(rm.has("from_filter")
      ? { from_filter: asArray(rm.get("from_filter")!, "from_filter").map((x) => asText(x, "from_filter")) }
      : {}),
    ...(rm.has("since_s") ? { since_s: asUint(rm.get("since_s")!, "since_s") } : {}),
    ...(rm.has("max_msgs") ? { max_msgs: asUint(rm.get("max_msgs")!, "max_msgs") } : {}),
    ...(rm.has("hist_from_e") ? { hist_from_e: asUint(rm.get("hist_from_e")!, "hist_from_e") } : {}),
  };

  return {
    read,
    vault: asBool(m.get("vault") ?? null, "perms.vault"),
    search: asBool(m.get("search") ?? null, "perms.search"),
    send: asBool(m.get("send") ?? null, "perms.send"),
    state_write: asBool(m.get("state_write") ?? null, "perms.state_write"),
    draft: asBool(m.get("draft") ?? null, "perms.draft"),
    ingest: asBool(m.get("ingest") ?? null, "perms.ingest"),
    dns: asBool(m.get("dns") ?? null, "perms.dns"),
    admin: asBool(m.get("admin") ?? null, "perms.admin"),
    delegate,
  };
}

export function encodeCert(cert: SubCert): Uint8Array {
  const obj: Record<string, CborValue> = {
    v: 3,
    role: cert.role,
    parent: cert.parent,
    holder: {
      sig_pub: cert.holder.sig_pub,
      kem_pub: cert.holder.kem_pub,
    },
    k: cert.k,
    w_first: cert.w_first,
    w_last: cert.w_last,
    anchor: {
      slot: cert.anchor.slot,
      root: cert.anchor.root,
    },
    perms: encodePerms(cert.perms),
  };
  if (cert.role === "agent") {
    if (!cert.grant || cert.grant.length !== 32) {
      throw new Error("agent cert requires 32-byte grant hash");
    }
    obj.grant = cert.grant;
  }
  if (cert.role !== "ingest") {
    if (!cert.pk_root || cert.pk_root.length !== 32) {
      throw new Error(`${cert.role} cert requires 32-byte pk_root`);
    }
    obj.pk_root = cert.pk_root;
  }
  return encodeCbor(obj);
}

export function decodeCert(bytes: Uint8Array): SubCert {
  const m = asMap(decodeCbor(bytes), "cert");
  const roleText = asText(m.get("role") ?? null, "cert.role");
  if (roleText !== "device" && roleText !== "agent" && roleText !== "ingest") {
    throw new Error(`unknown cert role: ${roleText}`);
  }
  const required = ["v", "role", "parent", "holder", "k", "w_first", "w_last", "anchor", "perms"];
  if (roleText === "agent") required.push("grant");
  if (roleText !== "ingest") required.push("pk_root");
  requireExactKeys(m, required, [], "cert");

  const v = asUint(m.get("v") ?? -1, "cert.v");
  if (v !== 3) throw new Error(`cert version must be 3, got ${v}`);

  const parent = asBytes(m.get("parent") ?? null, "cert.parent");
  const expectedParentLen = roleText === "device" ? 32 : 16;
  if (parent.length !== expectedParentLen) {
    throw new Error(`cert.parent must be ${expectedParentLen} bytes`);
  }

  const hm = asMap(m.get("holder") ?? null, "cert.holder");
  requireExactKeys(hm, ["sig_pub", "kem_pub"], [], "cert.holder");
  const sig_pub = asBytes(hm.get("sig_pub") ?? null, "holder.sig_pub");
  const kem_pub = asBytes(hm.get("kem_pub") ?? null, "holder.kem_pub");
  if (sig_pub.length !== 32 || kem_pub.length !== MKEM_PK_LEN) {
    throw new Error("cert.holder key length mismatch");
  }

  const am = asMap(m.get("anchor") ?? null, "cert.anchor");
  requireExactKeys(am, ["slot", "root"], [], "cert.anchor");
  const slot = asUint(am.get("slot") ?? -1, "anchor.slot");
  const root = asBytes(am.get("root") ?? null, "anchor.root");
  if (root.length !== 32) throw new Error("cert.anchor.root must be 32 bytes");

  const grant = roleText === "agent" ? asBytes(m.get("grant") ?? null, "cert.grant") : null;
  if (grant !== null && grant.length !== 32) throw new Error("cert.grant must be 32 bytes");

  const pk_root = roleText !== "ingest" ? asBytes(m.get("pk_root") ?? null, "cert.pk_root") : null;
  if (pk_root !== null && pk_root.length !== 32) throw new Error("cert.pk_root must be 32 bytes");

  return {
    v: 3,
    role: roleText,
    parent,
    grant,
    holder: { sig_pub, kem_pub },
    k: asUint(m.get("k") ?? -1, "cert.k"),
    w_first: asUint(m.get("w_first") ?? -1, "cert.w_first"),
    w_last: asUint(m.get("w_last") ?? -1, "cert.w_last"),
    anchor: { slot, root },
    perms: decodePerms(m.get("perms") ?? null),
    pk_root,
  };
}

export async function certHash(crypto: NmCrypto, certBytes: Uint8Array): Promise<Uint8Array> {
  return domainHash(crypto, "cert", certBytes);
}

export async function certId(crypto: NmCrypto, certBytes: Uint8Array): Promise<Uint8Array> {
  const h = await certHash(crypto, certBytes);
  return h.subarray(0, 16);
}

export function certSigInput(certBytes: Uint8Array): Uint8Array {
  return sigInput("cert", certBytes);
}

export function certStartSlot(cert: Pick<SubCert, "k" | "w_first">): number {
  return windowStartSlot(cert.w_first, cert.k);
}

export function certNotAfterSlot(cert: Pick<SubCert, "k" | "w_last">): number {
  return windowNotAfterSlot(cert.w_last, cert.k);
}

export function encodeGrant(grant: Grant): Uint8Array {
  const readObj: Record<string, CborValue> = {
    meta: grant.perms.read.meta,
    body: grant.perms.read.body,
    history: grant.perms.read.history,
  };
  if (grant.perms.read.mailboxes !== undefined) readObj.mailboxes = [...grant.perms.read.mailboxes];
  if (grant.perms.read.from_filter !== undefined) {
    readObj.from_filter = [...grant.perms.read.from_filter];
  }
  if (grant.perms.read.since_s !== undefined) readObj.since_s = grant.perms.read.since_s;
  if (grant.perms.read.max_msgs !== undefined) readObj.max_msgs = grant.perms.read.max_msgs;

  return encodeCbor({
    v: 3,
    issuer: grant.issuer,
    agent: {
      sig_pub: grant.agent.sig_pub,
      kem_pub: grant.agent.kem_pub,
    },
    not_after: grant.not_after,
    perms: {
      read: readObj,
      search: grant.perms.search,
      draft: grant.perms.draft,
      send: grant.perms.send,
      rate: {
        refresh_per_hour: grant.perms.rate.refresh_per_hour,
        objects_per_hour: grant.perms.rate.objects_per_hour,
      },
    },
    delivery: grant.delivery,
    refresh: {
      approve: grant.refresh.approve,
      max_idle: grant.refresh.max_idle,
    },
  });
}

export function decodeGrant(bytes: Uint8Array): Grant {
  const m = asMap(decodeCbor(bytes), "grant");
  requireExactKeys(m, ["v", "issuer", "agent", "not_after", "perms", "delivery", "refresh"], [], "grant");
  const v = asUint(m.get("v") ?? -1, "grant.v");
  if (v !== 3) throw new Error(`grant version must be 3`);
  const issuer = asBytes(m.get("issuer") ?? null, "grant.issuer");
  if (issuer.length !== 16 && issuer.length !== 32) {
    throw new Error("grant.issuer must be 16 or 32 bytes");
  }
  const am = asMap(m.get("agent") ?? null, "grant.agent");
  requireExactKeys(am, ["sig_pub", "kem_pub"], [], "grant.agent");
  const sig_pub = asBytes(am.get("sig_pub") ?? null, "agent.sig_pub");
  const kem_pub = asBytes(am.get("kem_pub") ?? null, "agent.kem_pub");
  if (sig_pub.length !== 32 || kem_pub.length !== MKEM_PK_LEN) {
    throw new Error("grant.agent key length mismatch");
  }

  const not_after = asUint(m.get("not_after") ?? -1, "grant.not_after");
  if (not_after <= 0 || (not_after & 63) !== 0) {
    throw new Error("grant.not_after must be > 0 and aligned to 2^6");
  }

  const pm = asMap(m.get("perms") ?? null, "grant.perms");
  requireExactKeys(pm, ["read", "search", "draft", "send", "rate"], [], "grant.perms");
  const rm = asMap(pm.get("read") ?? null, "grant.perms.read");
  requireExactKeys(
    rm,
    ["meta", "body", "history"],
    ["mailboxes", "from_filter", "since_s", "max_msgs"],
    "grant.perms.read",
  );
  const send = asText(pm.get("send") ?? null, "grant.perms.send");
  if (send !== "none" && send !== "approve" && send !== "auto") {
    throw new Error(`invalid grant send: ${send}`);
  }
  const rateMap = asMap(pm.get("rate") ?? null, "grant.perms.rate");
  requireExactKeys(rateMap, ["refresh_per_hour", "objects_per_hour"], [], "grant.perms.rate");
  const refresh_per_hour = asUint(rateMap.get("refresh_per_hour") ?? -1, "refresh_per_hour");
  const objects_per_hour = asUint(rateMap.get("objects_per_hour") ?? -1, "objects_per_hour");
  if (refresh_per_hour <= 0 || objects_per_hour <= 0) {
    throw new Error("grant rate limits must be > 0");
  }

  const delivery = asText(m.get("delivery") ?? null, "grant.delivery");
  if (delivery !== "pull" && delivery !== "push") {
    throw new Error(`invalid grant delivery: ${delivery}`);
  }
  const refMap = asMap(m.get("refresh") ?? null, "grant.refresh");
  requireExactKeys(refMap, ["approve", "max_idle"], [], "grant.refresh");
  const approve = asText(refMap.get("approve") ?? null, "grant.refresh.approve");
  if (approve !== "auto" && approve !== "each") {
    throw new Error(`invalid grant refresh.approve: ${approve}`);
  }

  return {
    v: 3,
    issuer,
    agent: { sig_pub, kem_pub },
    not_after,
    perms: {
      read: {
        meta: asBool(rm.get("meta") ?? null, "read.meta"),
        body: asBool(rm.get("body") ?? null, "read.body"),
        history: asBool(rm.get("history") ?? null, "read.history"),
        ...(rm.has("mailboxes")
          ? { mailboxes: asArray(rm.get("mailboxes")!, "mailboxes").map((x) => asText(x, "mailbox")) }
          : {}),
        ...(rm.has("from_filter")
          ? { from_filter: asArray(rm.get("from_filter")!, "from_filter").map((x) => asText(x, "from_filter")) }
          : {}),
        ...(rm.has("since_s") ? { since_s: asUint(rm.get("since_s")!, "since_s") } : {}),
        ...(rm.has("max_msgs") ? { max_msgs: asUint(rm.get("max_msgs")!, "max_msgs") } : {}),
      },
      search: asBool(pm.get("search") ?? null, "search"),
      draft: asBool(pm.get("draft") ?? null, "draft"),
      send,
      rate: { refresh_per_hour, objects_per_hour },
    },
    delivery,
    refresh: {
      approve,
      max_idle: asUint(refMap.get("max_idle") ?? -1, "refresh.max_idle"),
    },
  };
}

export async function grantHash(crypto: NmCrypto, grantBytes: Uint8Array): Promise<Uint8Array> {
  return domainHash(crypto, "grant", grantBytes);
}

export function grantSigInput(grantBytes: Uint8Array): Uint8Array {
  return sigInput("grant", grantBytes);
}

function isSubsetPerms(child: Perms, parent: Perms): boolean {
  const boolFlags: Array<keyof Omit<Perms, "read" | "delegate">> = [
    "vault",
    "search",
    "send",
    "state_write",
    "draft",
    "ingest",
    "dns",
    "admin",
  ];
  for (const flag of boolFlags) {
    if (child[flag] && !parent[flag]) return false;
  }
  if (child.delegate > parent.delegate) return false;
  if (child.read.inbound && !parent.read.inbound) return false;
  if (child.read.body && !parent.read.body) return false;

  if (parent.read.since_s !== undefined) {
    if (child.read.since_s === undefined || child.read.since_s < parent.read.since_s) return false;
  }
  if (parent.read.hist_from_e !== undefined) {
    if (child.read.hist_from_e === undefined || child.read.hist_from_e < parent.read.hist_from_e) {
      return false;
    }
  }
  if (parent.read.max_msgs !== undefined) {
    if (child.read.max_msgs === undefined || child.read.max_msgs > parent.read.max_msgs) {
      return false;
    }
  }
  if (parent.read.mailboxes !== undefined) {
    if (child.read.mailboxes === undefined) return false;
    const pSet = new Set(parent.read.mailboxes);
    for (const mb of child.read.mailboxes) {
      if (!pSet.has(mb)) return false;
    }
  }
  if (parent.read.from_filter !== undefined) {
    if (child.read.from_filter === undefined) return false;
    const cSet = new Set(child.read.from_filter);
    for (const clause of parent.read.from_filter) {
      if (!cSet.has(clause)) return false;
    }
  }
  return true;
}

export interface CertVerificationContext {
  readonly cert: SubCert;
  readonly certBytes: Uint8Array;
  readonly signature: Uint8Array;
  readonly ikPub: Uint8Array;
  readonly parent?: {
    readonly cert: SubCert;
    readonly certBytes: Uint8Array;
  };
  readonly grant?: {
    readonly grant: Grant;
    readonly grantBytes: Uint8Array;
  };
  readonly firstSeenSlot?: number;
}

/** Verify §6.3 rules R1–R11 for a sub-certificate. */
export async function verifySubCert(
  crypto: NmCrypto,
  ctx: CertVerificationContext,
): Promise<{ ok: true } | { ok: false; error: string }> {
  const { cert, certBytes, signature, ikPub, parent, grant, firstSeenSlot } = ctx;

  if (signature.length !== 64) {
    return { ok: false, error: "R2: invalid signature length" };
  }

  let signerPub: Uint8Array;
  let parentPerms: Perms;
  let parentK: number;
  let parentStart: number;
  let parentNotAfter: number;
  let parentAnchorSlot: number;

  if (cert.role === "device") {
    if (parent !== undefined) {
      return { ok: false, error: "R9: device cert must be anchored at Root" };
    }
    if (!equalBytes(cert.parent, ikPub)) {
      return { ok: false, error: "R1: device cert parent != ik_pub" };
    }
    signerPub = ikPub;
    parentK = 32;
    parentStart = 0;
    parentNotAfter = Number.MAX_SAFE_INTEGER;
    parentAnchorSlot = 0;
    parentPerms = {
      read: { inbound: true, body: true },
      vault: true,
      search: true,
      send: true,
      state_write: true,
      draft: true,
      ingest: true,
      dns: true,
      admin: true,
      delegate: 255,
    };
  } else {
    if (!parent) {
      return { ok: false, error: "R1: missing parent certificate" };
    }
    const pId = await certId(crypto, parent.certBytes);
    if (!equalBytes(cert.parent, pId)) {
      return { ok: false, error: "R1: parent cert id mismatch" };
    }
    signerPub = parent.cert.holder.sig_pub;
    parentPerms = parent.cert.perms;
    parentK = parent.cert.k;
    parentStart = certStartSlot(parent.cert);
    parentNotAfter = certNotAfterSlot(parent.cert);
    parentAnchorSlot = parent.cert.anchor.slot;
  }

  // R2: strict Ed25519 signature check
  const sigOk = await crypto.edVerify(signerPub, certSigInput(certBytes), signature);
  if (!sigOk) {
    return { ok: false, error: "R2: certificate signature verification failed" };
  }

  // R3: delegation / ingest check
  if (cert.role === "ingest") {
    if (!parentPerms.ingest) {
      return { ok: false, error: "R3: parent lacks ingest permission" };
    }
  } else if (cert.role !== "device") {
    if (parentPerms.delegate < 1 || cert.perms.delegate >= parentPerms.delegate) {
      return { ok: false, error: "R3: delegation level invalid" };
    }
  }

  // R4: k <= parent.k and w_first <= w_last
  if (cert.k > parentK || cert.w_first > cert.w_last) {
    return { ok: false, error: "R4: invalid k or window order" };
  }

  // R5: lifetime containment
  const cStart = certStartSlot(cert);
  const cNotAfter = certNotAfterSlot(cert);
  if (cStart < parentStart || cNotAfter > parentNotAfter) {
    return { ok: false, error: "R5: certificate lifetime exceeds parent" };
  }

  // R6: permission subset
  if (!isSubsetPerms(cert.perms, parentPerms)) {
    return { ok: false, error: "R6: certificate permissions exceed parent" };
  }

  // R7: anchor slot monotonicity and start lower bound
  if (cert.role !== "device" && cert.anchor.slot < parentAnchorSlot) {
    return { ok: false, error: "R7: anchor.slot < parent.anchor.slot" };
  }
  const alignedAnchor = Math.floor(cert.anchor.slot / 2 ** cert.k) * 2 ** cert.k;
  if (cStart < alignedAnchor) {
    return { ok: false, error: "R7: cert start precedes aligned anchor slot" };
  }

  // R8: anchor freshness (when firstSeenSlot is supplied)
  if (firstSeenSlot !== undefined && !isAnchorFresh(cert.k, firstSeenSlot, cert.anchor.slot)) {
    return { ok: false, error: "R8: anchor fails freshness check" };
  }

  // R9 / R10 / R11 role-specific rules
  if (cert.role === "device") {
    if (cert.k !== K_DEV || cNotAfter - cStart > MAX_DEV) {
      return { ok: false, error: "R9: invalid device k or lifetime" };
    }
  } else if (cert.role === "agent") {
    if (cert.k !== K_AGENT || cert.w_last - cert.w_first + 1 > AGENT_SPAN) {
      return { ok: false, error: "R10: invalid agent k or span" };
    }
    if (!grant || !cert.grant) {
      return { ok: false, error: "R10: agent cert requires grant" };
    }
    const gHash = await grantHash(crypto, grant.grantBytes);
    if (!equalBytes(cert.grant, gHash)) {
      return { ok: false, error: "R10: grant hash mismatch" };
    }
    if (
      !equalBytes(cert.holder.sig_pub, grant.grant.agent.sig_pub) ||
      !equalBytes(cert.holder.kem_pub, grant.grant.agent.kem_pub)
    ) {
      return { ok: false, error: "R10: holder != grant.agent" };
    }
    if (cNotAfter > grant.grant.not_after) {
      return { ok: false, error: "R10: cert not_after > grant.not_after" };
    }
    const issuerOk =
      equalBytes(grant.grant.issuer, ikPub) || equalBytes(grant.grant.issuer, cert.parent);
    if (!issuerOk) {
      return { ok: false, error: "R10: grant issuer is neither parent nor Root" };
    }
    if (
      cert.perms.vault ||
      cert.perms.search ||
      cert.perms.send ||
      cert.perms.ingest ||
      cert.perms.dns ||
      cert.perms.admin ||
      cert.perms.state_write
    ) {
      return { ok: false, error: "R10: agent cert has forbidden permissions" };
    }
  } else {
    // ingest (R11)
    if (cert.k !== K_DEV || cNotAfter - cStart > MAX_INGEST) {
      return { ok: false, error: "R11: invalid ingest k or lifetime" };
    }
    if (
      !cert.perms.ingest ||
      cert.perms.delegate !== 0 ||
      cert.perms.read.inbound ||
      cert.perms.read.body ||
      cert.perms.vault ||
      cert.perms.search ||
      cert.perms.send ||
      cert.perms.state_write ||
      cert.perms.draft ||
      cert.perms.dns ||
      cert.perms.admin ||
      cert.pk_root !== null
    ) {
      return { ok: false, error: "R11: invalid ingest permissions or pk_root" };
    }
  }

  return { ok: true };
}

export function isCertActiveAt(
  cert: SubCert,
  slot: number,
  revoked = false,
  grant?: { not_after: number; revoked?: boolean },
): boolean {
  if (revoked) return false;
  if (slot < certStartSlot(cert) || expired(slot, certNotAfterSlot(cert))) {
    return false;
  }
  if (cert.role === "agent") {
    if (!grant || grant.revoked || expired(slot, grant.not_after)) {
      return false;
    }
  }
  return true;
}
