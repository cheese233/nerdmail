/** NMCA v3 seal-only primitive ABI (CRYPTO-CORE.md §3.3, §3.4; ABI.md). */

export type KeyKind = "aead" | "hmac" | "kem_sk" | "ed_sk" | "rsa_sk";
export type KeyUsage = "nmc" | "wrap" | "vault" | "cert" | "log" | "ingest" | "req" | "dkim";

export type KeyHandle = number;

export interface CryptoInfo {
  readonly impl: "nmcore-wasm" | "dev-seal";
  readonly abi: 3;
  readonly profile: "seal";
  readonly ops: ReadonlySet<string>;
}

export interface MkemRecipientEntry {
  readonly kid: Uint8Array; // 16 bytes
  readonly c2: Uint8Array; // 128 bytes
}

export interface MkemHeader {
  readonly kem: number; // 0xFF01
  readonly rho_id: Uint8Array; // 8 bytes
  readonly ctx: unknown;
  readonly c1: Uint8Array; // 960 bytes
  readonly epk: Uint8Array; // 32 bytes
  readonly to: readonly MkemRecipientEntry[];
}

export interface MkemEncapResult {
  readonly headerBytes: Uint8Array;
  readonly grpId: Uint8Array; // 16 bytes
  readonly shares: ReadonlyMap<string, Uint8Array>; // hex(kid) -> 32-byte ss_i
}

/**
 * Seal-only cryptographic ABI injected into nmproto.
 * nmproto never calls crypto.subtle or WASM directly (CRYPTO-CORE.md §3.0).
 */
export interface NmCrypto {
  info(): CryptoInfo;

  random(n: number): Promise<Uint8Array>;
  sha256(data: Uint8Array): Promise<Uint8Array>;
  hmacImport(key: Uint8Array, usage: KeyUsage): Promise<KeyHandle>;
  hmac(key: KeyHandle | Uint8Array, data: Uint8Array): Promise<Uint8Array>;
  hkdfExtract(salt: Uint8Array, ikm: Uint8Array): Promise<Uint8Array>;
  hkdfExpand(prk: Uint8Array, info: Uint8Array, len: number): Promise<Uint8Array>;

  aeadImport(suite: number, key32: Uint8Array, usage: KeyUsage): Promise<KeyHandle>;
  aeadSeal(
    handle: KeyHandle,
    nonce12: Uint8Array,
    aad: Uint8Array,
    plaintext: Uint8Array,
  ): Promise<Uint8Array>;

  mkemEncap(
    pks: readonly Uint8Array[],
    ctxCborBytes: Uint8Array,
    rhoId: Uint8Array,
  ): Promise<MkemEncapResult>;

  edGenerate(usage: KeyUsage): Promise<{ sk: KeyHandle; pub: Uint8Array }>;
  edSign(sk: KeyHandle, msg: Uint8Array): Promise<Uint8Array>;
  edVerify(pub: Uint8Array, msg: Uint8Array, sig: Uint8Array): Promise<boolean>;

  drop(handle: KeyHandle): Promise<void>;
}

/** Abstract signing capability for the Worker's ingest certificate keypair. */
export interface IngestSigner {
  readonly pub: Uint8Array;
  sign(msg: Uint8Array): Promise<Uint8Array>;
}
