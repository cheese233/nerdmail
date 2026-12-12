import {
  decodeCbor,
  encodeCbor,
  hexDecode,
  hexEncode,
  MKEM_KEM_ID,
  MKEM_PK_LEN,
  N_MAX,
  SUITE_AES_256_GCM,
  type CryptoInfo,
  type KeyHandle,
  type KeyUsage,
  type MkemEncapResult,
  type NmCrypto,
} from "@nerdmail/nmproto";

interface DevHandleEntry {
  readonly kind: "aead" | "hmac" | "ed_sk";
  readonly usage: KeyUsage;
  readonly key: CryptoKey;
}

const ED25519_SPKI_PREFIX = hexDecode("302a300506032b6570032100");

function ab(u8: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(u8.length);
  copy.set(u8);
  return copy;
}

/**
 * Development/test-only seal-only NmCrypto using WebCrypto.
 * Used when the compiled `nmcore.wasm` artifact is unavailable (e.g. unit tests
 * or local dev without WSL/Docker toolchain). Never use in production when
 * `nmcore.wasm` is required by `release_pin`.
 */
export function createDevSealNmCrypto(rhos?: ReadonlyMap<string, Uint8Array>): NmCrypto {
  const handles = new Map<KeyHandle, DevHandleEntry>();
  let nextHandle = 1;
  const subtle = globalThis.crypto.subtle;

  return {
    info(): CryptoInfo {
      return {
        impl: "dev-seal",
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
      if (!Number.isInteger(n) || n < 0) throw new Error("ERR_INPUT");
      const out = new Uint8Array(n);
      for (let off = 0; off < n; off += 65536) {
        const len = Math.min(65536, n - off);
        globalThis.crypto.getRandomValues(out.subarray(off, off + len));
      }
      return out;
    },

    async sha256(data: Uint8Array): Promise<Uint8Array> {
      return new Uint8Array(await subtle.digest("SHA-256", ab(data)));
    },

    async hmacImport(key: Uint8Array, usage: KeyUsage): Promise<KeyHandle> {
      if (usage !== "nmc" && usage !== "wrap" && usage !== "vault") {
        throw new Error("ERR_USAGE");
      }
      const ck = await subtle.importKey(
        "raw",
        ab(key),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"],
      );
      const id = nextHandle++;
      handles.set(id, { kind: "hmac", usage, key: ck });
      return id;
    },

    async hmac(key: KeyHandle | Uint8Array, data: Uint8Array): Promise<Uint8Array> {
      let ck: CryptoKey;
      if (typeof key === "number") {
        const entry = handles.get(key);
        if (!entry || entry.kind !== "hmac") throw new Error("ERR_USAGE");
        ck = entry.key;
      } else {
        ck = await subtle.importKey(
          "raw",
          ab(key),
          { name: "HMAC", hash: "SHA-256" },
          false,
          ["sign"],
        );
      }
      return new Uint8Array(await subtle.sign("HMAC", ck, ab(data)));
    },

    async hkdfExtract(salt: Uint8Array, ikm: Uint8Array): Promise<Uint8Array> {
      const actualSalt = salt.length === 0 ? new Uint8Array(32) : salt;
      const ck = await subtle.importKey(
        "raw",
        ab(actualSalt),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"],
      );
      return new Uint8Array(await subtle.sign("HMAC", ck, ab(ikm)));
    },

    async hkdfExpand(prk: Uint8Array, info: Uint8Array, len: number): Promise<Uint8Array> {
      if (!Number.isInteger(len) || len <= 0 || len > 255 * 32) {
        throw new Error("ERR_INPUT");
      }
      const ck = await subtle.importKey(
        "raw",
        ab(prk),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"],
      );
      const blocks: Uint8Array[] = [];
      let prev = new Uint8Array(0);
      let counter = 1;
      let total = 0;
      while (total < len) {
        const input = new Uint8Array(prev.length + info.length + 1);
        input.set(prev, 0);
        input.set(info, prev.length);
        input[prev.length + info.length] = counter++;
        prev = new Uint8Array(await subtle.sign("HMAC", ck, input));
        blocks.push(prev);
        total += prev.length;
      }
      const out = new Uint8Array(len);
      let off = 0;
      for (const b of blocks) {
        const take = Math.min(b.length, len - off);
        out.set(b.subarray(0, take), off);
        off += take;
      }
      return out;
    },

    async aeadImport(suite: number, key32: Uint8Array, usage: KeyUsage): Promise<KeyHandle> {
      if (suite !== SUITE_AES_256_GCM) throw new Error("ERR_UNSUPPORTED");
      if (key32.length !== 32) throw new Error("ERR_INPUT");
      if (usage !== "nmc" && usage !== "wrap" && usage !== "vault") {
        throw new Error("ERR_USAGE");
      }
      const ck = await subtle.importKey(
        "raw",
        ab(key32),
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt"],
      );
      const id = nextHandle++;
      handles.set(id, { kind: "aead", usage, key: ck });
      return id;
    },

    async aeadSeal(
      handle: KeyHandle,
      nonce12: Uint8Array,
      aad: Uint8Array,
      plaintext: Uint8Array,
    ): Promise<Uint8Array> {
      const entry = handles.get(handle);
      if (!entry || entry.kind !== "aead") throw new Error("ERR_USAGE");
      if (nonce12.length !== 12) throw new Error("ERR_INPUT");
      const ct = await subtle.encrypt(
        { name: "AES-GCM", iv: ab(nonce12), additionalData: ab(aad), tagLength: 128 },
        entry.key,
        ab(plaintext),
      );
      return new Uint8Array(ct);
    },

    async mkemEncap(
      pks: readonly Uint8Array[],
      ctxCborBytes: Uint8Array,
      rhoId: Uint8Array,
    ): Promise<MkemEncapResult> {
      if (pks.length < 1 || pks.length > N_MAX || rhoId.length !== 8) {
        throw new Error("ERR_INPUT");
      }
      if (rhos && !rhos.has(hexEncode(rhoId))) {
        throw new Error("ERR_INPUT");
      }
      const seen = new Set<string>();
      for (const pk of pks) {
        if (pk.length !== MKEM_PK_LEN || pk[0] !== 0xff || pk[1] !== 0x01) {
          throw new Error("ERR_INPUT");
        }
        const h = hexEncode(pk);
        if (seen.has(h)) throw new Error("ERR_INPUT");
        seen.add(h);
      }

      const shares = new Map<string, Uint8Array>();
      const to: Array<{ kid: Uint8Array; c2: Uint8Array }> = [];
      // Generate an ephemeral X25519 keypair so dev-mode clients can genuinely decapsulate
      // using the 32-byte X25519 public key embedded in the tail of each 1218-byte mKEM pk.
      let epk = globalThis.crypto.getRandomValues(new Uint8Array(32));
      let ephPriv: CryptoKey | null = null;
      try {
        const ephKp = (await subtle.generateKey("X25519", false, ["deriveBits"])) as CryptoKeyPair;
        epk = new Uint8Array(await subtle.exportKey("raw", ephKp.publicKey));
        ephPriv = ephKp.privateKey;
      } catch {
        // Fallback for runtimes without WebCrypto X25519
      }

      for (const pk of pks) {
        const kidInput = encodeCbor(["nm/v3/h/kid", [MKEM_KEM_ID, rhoId, pk]]);
        const kid = new Uint8Array(await subtle.digest("SHA-256", ab(kidInput))).subarray(0, 16);
        let ss: Uint8Array | null = null;
        if (ephPriv) {
          try {
            const rcptX25519 = pk.subarray(MKEM_PK_LEN - 32, MKEM_PK_LEN);
            const rcptPubKey = await subtle.importKey("raw", ab(rcptX25519), "X25519", false, []);
            const ecdhBits = new Uint8Array(
              await subtle.deriveBits({ name: "X25519", public: rcptPubKey }, ephPriv, 256),
            );
            const hkdfKey = await subtle.importKey("raw", ab(ecdhBits), "HKDF", false, ["deriveBits"]);
            const info = encodeCbor(["nm/v3/dev-mkem", kid]);
            ss = new Uint8Array(
              await subtle.deriveBits(
                { name: "HKDF", hash: "SHA-256", salt: ab(rhoId), info: ab(info) },
                hkdfKey,
                256,
              ),
            );
          } catch {
            ss = null;
          }
        }
        if (!ss) {
          ss = globalThis.crypto.getRandomValues(new Uint8Array(32));
        }
        shares.set(hexEncode(kid), ss);
        to.push({ kid, c2: globalThis.crypto.getRandomValues(new Uint8Array(128)) });
      }
      const headerBytes = encodeCbor({
        kem: MKEM_KEM_ID,
        rho_id: rhoId,
        ctx: decodeCbor(ctxCborBytes),
        c1: globalThis.crypto.getRandomValues(new Uint8Array(960)),
        epk,
        to,
      });
      const grpHashInput = encodeCbor(["nm/v3/h/mkem-grp", headerBytes]);
      const grpId = new Uint8Array(await subtle.digest("SHA-256", ab(grpHashInput))).subarray(
        0,
        16,
      );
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
      const kp = (await subtle.generateKey("Ed25519", false, [
        "sign",
        "verify",
      ])) as CryptoKeyPair;
      const spki = new Uint8Array(await subtle.exportKey("spki", kp.publicKey));
      const id = nextHandle++;
      handles.set(id, { kind: "ed_sk", usage, key: kp.privateKey });
      return { sk: id, pub: spki.slice(-32) };
    },

    async edSign(sk: KeyHandle, msg: Uint8Array): Promise<Uint8Array> {
      const entry = handles.get(sk);
      if (!entry || entry.kind !== "ed_sk") throw new Error("ERR_USAGE");
      return new Uint8Array(await subtle.sign("Ed25519", entry.key, ab(msg)));
    },

    async edVerify(pub: Uint8Array, msg: Uint8Array, sig: Uint8Array): Promise<boolean> {
      if (pub.length !== 32 || sig.length !== 64) return false;
      const spki = new Uint8Array(ED25519_SPKI_PREFIX.length + 32);
      spki.set(ED25519_SPKI_PREFIX, 0);
      spki.set(pub, ED25519_SPKI_PREFIX.length);
      try {
        const ck = await subtle.importKey("spki", spki, "Ed25519", false, ["verify"]);
        return await subtle.verify("Ed25519", ck, ab(sig), ab(msg));
      } catch {
        return false;
      }
    },

    async drop(handle: KeyHandle): Promise<void> {
      handles.delete(handle);
    },
  };
}
