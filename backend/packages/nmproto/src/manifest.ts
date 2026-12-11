import {
  asArray,
  asBytes,
  asMap,
  asText,
  asUint,
  decodeCbor,
  encodeCbor,
  requireExactKeys,
  type CborValue,
} from "./cbor.ts";
import { sigInput } from "./domain.ts";
import { decodeCert, decodeGrant, encodeCert, encodeGrant, type Grant, type SubCert } from "./cert.ts";

export interface ManifestRhoEntry {
  readonly gen: number;
  readonly rho_id: Uint8Array; // 8 B
  readonly rho: Uint8Array; // 32 B
}

export interface ManifestVaultEntry {
  readonly e: number;
  readonly vv: number;
  readonly kid: Uint8Array; // 16 B
}

export interface ManifestDkimEntry {
  readonly cert_hash: Uint8Array; // 32 B
  readonly sel_ed: string;
  readonly sel_rsa: string;
  readonly state: "active" | "nulled" | "published";
}

export interface ManifestBase {
  readonly v: 3;
  readonly gen: number;
  readonly seq: number;
  readonly not_after_slot: number;
  readonly ik_pub: Uint8Array; // 32 B
  readonly archive: { readonly kid: Uint8Array; readonly pk: Uint8Array };
  readonly mkem: {
    readonly kem_id: number;
    readonly current: Uint8Array; // 8 B rho_id
    readonly rhos: readonly ManifestRhoEntry[];
  };
  readonly release_pin: {
    readonly sigstore_identity: string;
    readonly release_key_pub: Uint8Array;
    readonly min_version: string;
    readonly nmcore_exports_hash: Uint8Array;
  };
  readonly suites: readonly number[];
  readonly certs: readonly SubCert[];
  readonly grants: readonly Grant[];
  readonly vault: readonly ManifestVaultEntry[];
  readonly dkim: readonly ManifestDkimEntry[];
  readonly dns_trust: { readonly root_ksk: readonly Uint8Array[] };
  readonly lc_trust: { readonly epoch: number; readonly root: Uint8Array; readonly slot: number };
  readonly log_head: Uint8Array; // 32 B
}

export function encodeManifestBase(base: ManifestBase): Uint8Array {
  return encodeCbor({
    v: 3,
    gen: base.gen,
    seq: base.seq,
    not_after_slot: base.not_after_slot,
    ik_pub: base.ik_pub,
    archive: { kid: base.archive.kid, pk: base.archive.pk },
    mkem: {
      kem_id: base.mkem.kem_id,
      current: base.mkem.current,
      rhos: base.mkem.rhos.map(
        (r): CborValue => ({
          gen: r.gen,
          rho_id: r.rho_id,
          rho: r.rho,
        }),
      ),
    },
    release_pin: {
      sigstore_identity: base.release_pin.sigstore_identity,
      release_key_pub: base.release_pin.release_key_pub,
      min_version: base.release_pin.min_version,
      nmcore_exports_hash: base.release_pin.nmcore_exports_hash,
    },
    suites: [...base.suites],
    certs: base.certs.map((c) => encodeCert(c)),
    grants: base.grants.map((g) => encodeGrant(g)),
    vault: base.vault.map((v): CborValue => ({ e: v.e, vv: v.vv, kid: v.kid })),
    dkim: base.dkim.map(
      (d): CborValue => ({
        cert_hash: d.cert_hash,
        sel_ed: d.sel_ed,
        sel_rsa: d.sel_rsa,
        state: d.state,
      }),
    ),
    dns_trust: { root_ksk: [...base.dns_trust.root_ksk] },
    lc_trust: {
      epoch: base.lc_trust.epoch,
      root: base.lc_trust.root,
      slot: base.lc_trust.slot,
    },
    log_head: base.log_head,
  });
}

export function decodeManifestBase(bytes: Uint8Array): ManifestBase {
  const m = asMap(decodeCbor(bytes), "manifest");
  requireExactKeys(
    m,
    [
      "v",
      "gen",
      "seq",
      "not_after_slot",
      "ik_pub",
      "archive",
      "mkem",
      "release_pin",
      "suites",
      "certs",
      "grants",
      "vault",
      "dkim",
      "dns_trust",
      "lc_trust",
      "log_head",
    ],
    [],
    "manifest",
  );
  const v = asUint(m.get("v") ?? -1, "manifest.v");
  if (v !== 3) throw new Error(`manifest.v must be 3, got ${v}`);

  const archMap = asMap(m.get("archive") ?? null, "manifest.archive");
  requireExactKeys(archMap, ["kid", "pk"], [], "manifest.archive");

  const mkemMap = asMap(m.get("mkem") ?? null, "manifest.mkem");
  requireExactKeys(mkemMap, ["kem_id", "current", "rhos"], [], "manifest.mkem");

  const pinMap = asMap(m.get("release_pin") ?? null, "manifest.release_pin");
  requireExactKeys(
    pinMap,
    ["sigstore_identity", "release_key_pub", "min_version", "nmcore_exports_hash"],
    [],
    "manifest.release_pin",
  );

  const dnsTrustMap = asMap(m.get("dns_trust") ?? null, "manifest.dns_trust");
  requireExactKeys(dnsTrustMap, ["root_ksk"], [], "manifest.dns_trust");

  const lcTrustMap = asMap(m.get("lc_trust") ?? null, "manifest.lc_trust");
  requireExactKeys(lcTrustMap, ["epoch", "root", "slot"], [], "manifest.lc_trust");

  return {
    v: 3,
    gen: asUint(m.get("gen") ?? -1, "manifest.gen"),
    seq: asUint(m.get("seq") ?? -1, "manifest.seq"),
    not_after_slot: asUint(m.get("not_after_slot") ?? -1, "manifest.not_after_slot"),
    ik_pub: asBytes(m.get("ik_pub") ?? null, "manifest.ik_pub"),
    archive: {
      kid: asBytes(archMap.get("kid") ?? null, "archive.kid"),
      pk: asBytes(archMap.get("pk") ?? null, "archive.pk"),
    },
    mkem: {
      kem_id: asUint(mkemMap.get("kem_id") ?? -1, "mkem.kem_id"),
      current: asBytes(mkemMap.get("current") ?? null, "mkem.current"),
      rhos: asArray(mkemMap.get("rhos") ?? null, "mkem.rhos").map((r) => {
        const rm = asMap(r, "rho");
        requireExactKeys(rm, ["gen", "rho_id", "rho"], [], "rho");
        return {
          gen: asUint(rm.get("gen") ?? -1, "rho.gen"),
          rho_id: asBytes(rm.get("rho_id") ?? null, "rho.rho_id"),
          rho: asBytes(rm.get("rho") ?? null, "rho.rho"),
        };
      }),
    },
    release_pin: {
      sigstore_identity: asText(pinMap.get("sigstore_identity") ?? null, "sigstore_identity"),
      release_key_pub: asBytes(pinMap.get("release_key_pub") ?? null, "release_key_pub"),
      min_version: asText(pinMap.get("min_version") ?? null, "min_version"),
      nmcore_exports_hash: asBytes(
        pinMap.get("nmcore_exports_hash") ?? null,
        "nmcore_exports_hash",
      ),
    },
    suites: asArray(m.get("suites") ?? null, "manifest.suites").map((s) => asUint(s, "suite")),
    certs: asArray(m.get("certs") ?? null, "manifest.certs").map((c) =>
      decodeCert(asBytes(c, "cert_bytes")),
    ),
    grants: asArray(m.get("grants") ?? null, "manifest.grants").map((g) =>
      decodeGrant(asBytes(g, "grant_bytes")),
    ),
    vault: asArray(m.get("vault") ?? null, "manifest.vault").map((vEntry) => {
      const vm = asMap(vEntry, "vault");
      requireExactKeys(vm, ["e", "vv", "kid"], [], "vault");
      return {
        e: asUint(vm.get("e") ?? -1, "vault.e"),
        vv: asUint(vm.get("vv") ?? -1, "vault.vv"),
        kid: asBytes(vm.get("kid") ?? null, "vault.kid"),
      };
    }),
    dkim: asArray(m.get("dkim") ?? null, "manifest.dkim").map((d) => {
      const dm = asMap(d, "dkim");
      requireExactKeys(dm, ["cert_hash", "sel_ed", "sel_rsa", "state"], [], "dkim");
      const state = asText(dm.get("state") ?? null, "dkim.state");
      if (state !== "active" && state !== "nulled" && state !== "published") {
        throw new Error(`invalid dkim state: ${state}`);
      }
      return {
        cert_hash: asBytes(dm.get("cert_hash") ?? null, "dkim.cert_hash"),
        sel_ed: asText(dm.get("sel_ed") ?? null, "dkim.sel_ed"),
        sel_rsa: asText(dm.get("sel_rsa") ?? null, "dkim.sel_rsa"),
        state,
      };
    }),
    dns_trust: {
      root_ksk: asArray(dnsTrustMap.get("root_ksk") ?? null, "root_ksk").map((k) =>
        asBytes(k, "ksk"),
      ),
    },
    lc_trust: {
      epoch: asUint(lcTrustMap.get("epoch") ?? -1, "lc_trust.epoch"),
      root: asBytes(lcTrustMap.get("root") ?? null, "lc_trust.root"),
      slot: asUint(lcTrustMap.get("slot") ?? -1, "lc_trust.slot"),
    },
    log_head: asBytes(m.get("log_head") ?? null, "manifest.log_head"),
  };
}

export function manifestSigInput(baseCbor: Uint8Array): Uint8Array {
  return sigInput("manifest", baseCbor);
}
