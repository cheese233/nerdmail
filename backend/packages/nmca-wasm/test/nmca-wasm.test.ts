import { describe, expect, it } from "vitest";
import { encodeCbor, hexEncode, sealNmc3, utf8Encode } from "@nerdmail/nmproto";
import { createDevSealNmCrypto } from "../src/index.ts";

describe("@nerdmail/nmca-wasm dev seal provider", () => {
  it("implements seal-only ABI with usage checks and mKEM validation", async () => {
    const rhoId = new Uint8Array(8).fill(1);
    const rhos = new Map([[hexEncode(rhoId), new Uint8Array(32).fill(2)]]);
    const crypto = createDevSealNmCrypto(rhos);

    expect(crypto.info().profile).toBe("seal");
    expect(hexEncode(await crypto.sha256(utf8Encode("abc")))).toBe(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );

    const { sk, pub } = await crypto.edGenerate("ingest");
    const sig = await crypto.edSign(sk, utf8Encode("hello"));
    expect(await crypto.edVerify(pub, utf8Encode("hello"), sig)).toBe(true);
    expect(await crypto.edVerify(pub, utf8Encode("tampered"), sig)).toBe(false);

    // Rejects invalid mKEM pk prefix (must be 0xFF01)
    await expect(
      crypto.mkemEncap([new Uint8Array(1186)], encodeCbor([1]), rhoId),
    ).rejects.toThrow("ERR_INPUT");

    const validPk = new Uint8Array(1186);
    validPk[0] = 0xff;
    validPk[1] = 0x01;
    const encap = await crypto.mkemEncap([validPk], encodeCbor(["nm/v3/mkem", new Uint8Array(16), 0, 100]), rhoId);
    expect(encap.shares.size).toBe(1);

    // Rejects usage violation
    await expect(crypto.aeadImport(0x0001, new Uint8Array(32), "ingest")).rejects.toThrow("ERR_USAGE");

    const sealed = await sealNmc3(crypto, {
      ctx: "mail/meta",
      objId: new Uint8Array(16).fill(9),
      sCreated: 1000,
      origin: { kind: "ingest", signer: new Uint8Array(16).fill(8) },
      plaintext: utf8Encode('{"subject":"hi"}'),
      recipients: [],
      sign: (msg) => crypto.edSign(sk, msg),
    });
    expect(sealed.bytes.length).toBeGreaterThan(100);
  });
});
