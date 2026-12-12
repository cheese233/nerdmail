import {
  asArray,
  asBytes,
  asMap,
  asText,
  decodeCbor,
  encodeCbor,
  hexDecode,
  hexEncode,
  utf8Encode,
  type CryptoInfo,
  type KeyHandle,
  type KeyUsage,
  type MkemEncapResult,
  type NmCrypto,
} from "@nerdmail/nmproto";
import { runWasiCommand } from "./wasi.ts";

interface HandleEntry {
  readonly kind: "aead" | "hmac" | "ed_sk";
  readonly usage: KeyUsage;
  readonly suite?: number;
  readonly keyBytes?: Uint8Array;
  readonly cryptoKey?: CryptoKey;
}

const selftestCache = new WeakMap<WebAssembly.Module, boolean>();

function toArrayBufferView(u8: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(u8.length);
  out.set(u8);
  return out;
}

/**
 * Seal-only NmCrypto backed by the audited `nmcore.wasm` WASI artifact (CRYPTO-CORE.md §3.4).
 */
export function createWasmNmCrypto(
  module: WebAssembly.Module,
  rhos: ReadonlyMap<string, Uint8Array>,
): NmCrypto {
  // Run selftest once per isolate per module (CRYPTO-CORE.md §3.4)
  if (!selftestCache.has(module)) {
    const res = runWasiCommand(module, ["nmcore.wasm", "selftest"]);
    if (res.exitCode !== 0) {
      throw new Error(`nmcore.wasm selftest failed: ${res.stderrText.trim()}`);
    }
    selftestCache.set(module, true);
  }

  const handles = new Map<KeyHandle, HandleEntry>();
  let nextHandle = 1;

  const invoke = (op: string, args: readonly Uint8Array[]): Uint8Array => {
    const reqCbor = encodeCbor({ op, args: [...args] });
    const reqHex = utf8Encode(hexEncode(reqCbor));
    const res = runWasiCommand(module, ["nmcore.wasm", "invoke", "-"], reqHex);
    if (res.exitCode !== 0) {
      throw new Error(`nmcore.wasm ${op} failed with exit ${res.exitCode}`);
    }
    const decoded = asMap(decodeCbor(hexDecode(res.stdoutText.trim())), "nmcore.resp");
    if (decoded.get("ok") !== true) {
      const errCode = asText(decoded.get("err") ?? "ERR_INTERNAL", "nmcore.err");
      throw new Error(`nmcore.wasm ${op} returned ${errCode}`);
    }
    return asBytes(decoded.get("out") ?? null, "nmcore.out");
  };

  return {
    info(): CryptoInfo {
      return {
        impl: "nmcore-wasm",
        abi: 3,
        profile: "seal",
        ops: new Set([
          "aead_import",
          "aead_seal",
          "ed_generate",
          "ed_sign",
          "ed_verify",
          "hkdf_expand",
          "hkdf_extract",
          "hmac",
          "hmac_import",
          "mkem_encap",
          "random",
          "sha256",
        ]),
      };
    },

    async random(n: number): Promise<Uint8Array> {
      return invoke("random", [utf8Encode(String(n))]);
    },

    async sha256(data: Uint8Array): Promise<Uint8Array> {
      return invoke("sha256", [data]);
    },

    async hmacImport(key: Uint8Array, usage: KeyUsage): Promise<KeyHandle> {
      if (usage !== "nmc" && usage !== "wrap" && usage !== "vault") {
        throw new Error("ERR_USAGE");
      }
      const id = nextHandle++;
      handles.set(id, { kind: "hmac", usage, keyBytes: key.slice() });
      return id;
    },

    async hmac(key: KeyHandle | Uint8Array, data: Uint8Array): Promise<Uint8Array> {
      let keyBytes: Uint8Array;
      if (typeof key === "number") {
        const entry = handles.get(key);
        if (!entry || entry.kind !== "hmac" || !entry.keyBytes) {
          throw new Error("ERR_USAGE");
        }
        keyBytes = entry.keyBytes;
      } else {
        keyBytes = key;
      }
      return invoke("hmac", [keyBytes, data]);
    },

    async hkdfExtract(salt: Uint8Array, ikm: Uint8Array): Promise<Uint8Array> {
      return invoke("hkdf_extract", [salt, ikm]);
    },

    async hkdfExpand(prk: Uint8Array, info: Uint8Array, len: number): Promise<Uint8Array> {
      return invoke("hkdf_expand", [prk, info, utf8Encode(String(len))]);
    },

    async aeadImport(suite: number, key32: Uint8Array, usage: KeyUsage): Promise<KeyHandle> {
      if (suite !== 0x0001 && suite !== 0x0002) throw new Error("ERR_UNSUPPORTED");
      if (key32.length !== 32) throw new Error("ERR_INPUT");
      if (usage !== "nmc" && usage !== "wrap" && usage !== "vault") {
        throw new Error("ERR_USAGE");
      }
      const id = nextHandle++;
      handles.set(id, { kind: "aead", usage, suite, keyBytes: key32.slice() });
      return id;
    },

    async aeadSeal(
      handle: KeyHandle,
      nonce12: Uint8Array,
      aad: Uint8Array,
      plaintext: Uint8Array,
    ): Promise<Uint8Array> {
      const entry = handles.get(handle);
      if (!entry || entry.kind !== "aead" || !entry.keyBytes) {
        throw new Error("ERR_USAGE");
      }
      return invoke("aead_seal", [
        utf8Encode(String(entry.suite ?? 1)),
        entry.keyBytes,
        nonce12,
        aad,
        plaintext,
      ]);
    },

    async mkemEncap(
      pks: readonly Uint8Array[],
      ctxCborBytes: Uint8Array,
      rhoId: Uint8Array,
    ): Promise<MkemEncapResult> {
      const rho = rhos.get(hexEncode(rhoId));
      if (!rho) {
        throw new Error("ERR_INPUT");
      }
      const out = invoke("mkem_encap", [rho, rhoId, ctxCborBytes, ...pks]);
      const parsed = asMap(decodeCbor(out), "mkem_out");
      const headerBytes = asBytes(parsed.get("header") ?? null, "mkem_out.header");
      const grpId = asBytes(parsed.get("grp") ?? null, "mkem_out.grp");
      const toArr = asArray(parsed.get("to") ?? null, "mkem_out.to");
      const shares = new Map<string, Uint8Array>();
      for (const pairRaw of toArr) {
        const pair = asArray(pairRaw, "mkem_out.to[]");
        const kid = asBytes(pair[0] ?? null, "kid");
        const ss = asBytes(pair[1] ?? null, "ss");
        shares.set(hexEncode(kid), ss);
      }
      return { headerBytes, grpId, shares };
    },

    async edGenerate(usage: KeyUsage): Promise<{ sk: KeyHandle; pub: Uint8Array }> {
      if (
        usage !== "cert" &&
        usage !== "log" &&
        usage !== "ingest" &&
        usage !== "req" &&
        usage !== "dkim"
      ) {
        throw new Error("ERR_USAGE");
      }
      const kp = (await globalThis.crypto.subtle.generateKey("Ed25519", false, [
        "sign",
        "verify",
      ])) as CryptoKeyPair;
      const spki = new Uint8Array(await globalThis.crypto.subtle.exportKey("spki", kp.publicKey));
      const id = nextHandle++;
      handles.set(id, { kind: "ed_sk", usage, cryptoKey: kp.privateKey });
      return { sk: id, pub: spki.slice(-32) };
    },

    async edSign(sk: KeyHandle, msg: Uint8Array): Promise<Uint8Array> {
      const entry = handles.get(sk);
      if (!entry || entry.kind !== "ed_sk" || !entry.cryptoKey) {
        throw new Error("ERR_USAGE");
      }
      return new Uint8Array(
        await globalThis.crypto.subtle.sign("Ed25519", entry.cryptoKey, toArrayBufferView(msg)),
      );
    },

    async edVerify(pub: Uint8Array, msg: Uint8Array, sig: Uint8Array): Promise<boolean> {
      const out = invoke("ed_verify", [pub, msg, sig]);
      return out.length === 1 && out[0] === 1;
    },

    async drop(handle: KeyHandle): Promise<void> {
      const entry = handles.get(handle);
      if (entry) {
        entry.keyBytes?.fill(0);
        handles.delete(handle);
      }
    },
  };
}
