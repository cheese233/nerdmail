import { describe, expect, it } from "vitest";
import {
  appendNmc3Recipients,
  buildAuditPath,
  certHash,
  certId,
  certSigInput,
  checkpointHash,
  checkpointSigInput,
  decodeCbor,
  decodeCheckpoint,
  decodeEvidence,
  decodeLogEntry,
  decodeRequestAuth,
  encodeCbor,
  encodeCert,
  encodeCheckpoint,
  encodeEvidence,
  encodeGrant,
  encodeLogEntry,
  encodeRequestAuth,
  evidenceLeaf,
  grantHash,
  hexDecode,
  hexEncode,
  leafHash,
  logEntryHash,
  logSigInput,
  mth,
  padmeFrame,
  paddedFrameLen,
  parseNmc3Envelope,
  requestSigInput,
  sealNmc3,
  utf8Encode,
  verifyInclusion,
  verifyRequestAuth,
  verifySubCert,
  windowLeafHash,
  type Grant,
  type LogEntryType,
  type NmCrypto,
  type SubCert,
} from "../src/index.ts";

function ab(u8: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(u8.length);
  copy.set(u8);
  return copy;
}

function makeWebCryptoTestProvider(): NmCrypto {
  const handles = new Map<number, { kind: string; key: CryptoKey }>();
  let nextId = 1;
  const subtle = globalThis.crypto.subtle;

  return {
    info: () => ({
      impl: "dev-seal",
      abi: 3,
      profile: "seal",
      ops: new Set(["random", "sha256", "hmac", "hkdf_extract", "hkdf_expand", "aead_seal", "mkem_encap", "ed_generate", "ed_sign", "ed_verify"]),
    }),
    async random(n) {
      return globalThis.crypto.getRandomValues(new Uint8Array(n));
    },
    async sha256(data) {
      return new Uint8Array(await subtle.digest("SHA-256", ab(data)));
    },
    async hmacImport(key) {
      const ck = await subtle.importKey("raw", ab(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
      const id = nextId++;
      handles.set(id, { kind: "hmac", key: ck });
      return id;
    },
    async hmac(key, data) {
      const ck =
        typeof key === "number"
          ? handles.get(key)!.key
          : await subtle.importKey("raw", ab(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
      return new Uint8Array(await subtle.sign("HMAC", ck, ab(data)));
    },
    async hkdfExtract(salt, ikm) {
      const actualSalt = salt.length === 0 ? new Uint8Array(32) : salt;
      const ck = await subtle.importKey("raw", ab(actualSalt), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
      return new Uint8Array(await subtle.sign("HMAC", ck, ab(ikm)));
    },
    async hkdfExpand(prk, info, len) {
      const ck = await subtle.importKey("raw", ab(prk), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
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
    async aeadImport(_suite, key32) {
      const ck = await subtle.importKey("raw", ab(key32), { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
      const id = nextId++;
      handles.set(id, { kind: "aead", key: ck });
      return id;
    },
    async aeadSeal(handle, nonce12, aad, plaintext) {
      const ck = handles.get(handle)!.key;
      const ct = await subtle.encrypt(
        { name: "AES-GCM", iv: ab(nonce12), additionalData: ab(aad), tagLength: 128 },
        ck,
        ab(plaintext),
      );
      return new Uint8Array(ct);
    },
    async mkemEncap(pks, ctxCborBytes, rhoId) {
      const shares = new Map<string, Uint8Array>();
      const to: Array<{ kid: Uint8Array; c2: Uint8Array }> = [];
      for (let i = 0; i < pks.length; i++) {
        const kid = new Uint8Array(await subtle.digest("SHA-256", ab(pks[i]!))).subarray(0, 16);
        const ss = globalThis.crypto.getRandomValues(new Uint8Array(32));
        shares.set(hexEncode(kid), ss);
        to.push({ kid, c2: new Uint8Array(128).fill(i + 1) });
      }
      const headerBytes = encodeCbor({
        kem: 0xff01,
        rho_id: rhoId,
        ctx: decodeCbor(ctxCborBytes),
        c1: new Uint8Array(960),
        epk: new Uint8Array(32),
        to,
      });
      const grpId = new Uint8Array(await subtle.digest("SHA-256", ab(headerBytes))).subarray(0, 16);
      return { headerBytes, grpId, shares };
    },
    async edGenerate() {
      const kp = (await subtle.generateKey("Ed25519", false, ["sign", "verify"])) as CryptoKeyPair;
      const spki = new Uint8Array(await subtle.exportKey("spki", kp.publicKey));
      const id = nextId++;
      handles.set(id, { kind: "ed_sk", key: kp.privateKey });
      return { sk: id, pub: spki.slice(-32) };
    },
    async edSign(sk, msg) {
      const ck = handles.get(sk)!.key;
      return new Uint8Array(await subtle.sign("Ed25519", ck, ab(msg)));
    },
    async edVerify(pub, msg, sig) {
      const prefix = hexDecode("302a300506032b6570032100");
      const spki = new Uint8Array(prefix.length + pub.length);
      spki.set(prefix, 0);
      spki.set(pub, prefix.length);
      const ck = await subtle.importKey("spki", spki, "Ed25519", false, ["verify"]);
      return subtle.verify("Ed25519", ck, ab(sig), ab(msg));
    },
    async drop(handle) {
      handles.delete(handle);
    },
  };
}

function h32(i: number): Uint8Array {
  const out = new Uint8Array(32);
  for (let j = 0; j < 32; j++) out[j] = (i * 29 + j) & 0xff;
  return out;
}

function h16(i: number): Uint8Array {
  const out = new Uint8Array(16);
  for (let j = 0; j < 16; j++) out[j] = (i * 31 + j) & 0xff;
  return out;
}

describe("@nerdmail/nmproto golden vectors (INGEST.md §8)", () => {
  const crypto = makeWebCryptoTestProvider();

  it("matches golden evidence CBOR, raw_hash, and leaf", async () => {
    const raw = utf8Encode("Subject: hello\r\n\r\nbody\r\n");
    const rawHash = await crypto.sha256(raw);
    const cborBytes = encodeCbor(["chain", 1]);
    const ev = {
      v: 3 as const,
      obj_id: h16(3),
      raw_hash: rawHash,
      env: {
        mail_from: "alice@example.com",
        rcpt_to: ["bob@example.org"],
        client_ip: "192.0.2.7",
        helo: "mx.example.com",
      },
      s_recv: 15_608_123,
      anchor: { slot: 15_608_000, root: h32(7) },
      dns: [
        {
          qname: "sel1._domainkey.example.com",
          rrtype: "TXT" as const,
          rrset: ["v=DKIM1; k=ed25519; p=AAAA"],
          ttl: 300,
          resolvers: ["doh-a", "doh-b"],
          dnssec: cborBytes,
          status: "collected" as const,
        },
      ],
      spf: { result: "pass", asserted: true },
      arc: ["i=1; a=rsa-sha256; d=example.com; s=sel1"],
    };

    const encoded = encodeEvidence(ev);
    expect(encoded.length).toBe(462);
    expect(hexEncode(await crypto.sha256(encoded))).toBe(
      "c307131fb12038f373f2e1d38d5b0380b35cd793155ae323844a950664e362ab",
    );
    expect(hexEncode(ev.raw_hash)).toBe(
      "49ccf1cff08fab376ae95bd83f5314aca6c4aded01defd83e4d3424a4db50e25",
    );
    const leaf = await evidenceLeaf(crypto, {
      objId: ev.obj_id,
      ctx: "mail/ev",
      digest: h32(9),
      sCreated: 15_608_100,
    });
    expect(hexEncode(leaf)).toBe(
      "47513d9e2d84c25bfc237adcd2981f5ecca693916c012492d014ab34f5a0fbd3",
    );

    const decoded = decodeEvidence(encoded);
    expect(encodeEvidence(decoded)).toEqual(encoded);
  });

  it("matches golden checkpoint cp1", async () => {
    const leaf0 = await crypto.sha256(utf8Encode("ingest-leaf-0"));
    const leaf1 = await crypto.sha256(utf8Encode("ingest-leaf-1"));
    const leaf2 = await crypto.sha256(utf8Encode("ingest-leaf-2"));

    const cp0 = {
      ingest_cert: h16(5),
      n: 0,
      prev: new Uint8Array(32),
      s_from: 0,
      s_to: 64,
      root: await mth(crypto, [leaf0, leaf1]),
      anchor: null,
    };
    const cp0Hash = await checkpointHash(crypto, encodeCheckpoint(cp0));
    const cp1 = {
      ingest_cert: h16(5),
      n: 1,
      prev: cp0Hash,
      s_from: 128,
      s_to: 192,
      root: await mth(crypto, [leaf2]),
      anchor: null,
    };

    const cbor = encodeCheckpoint(cp1);
    expect(cbor.length).toBe(135);
    expect(hexEncode(await crypto.sha256(cbor))).toBe(
      "d966e5d6cb13bbf9725d789415e7d4e80465a825bdbe3e8a568189b46b4d3ba6",
    );
    expect(hexEncode(await checkpointHash(crypto, cbor))).toBe(
      "2accb74a205c4113fabf00ad12198260152d89b6880c64154f5bcb14ea6b36fc",
    );
    expect(hexEncode(await crypto.sha256(checkpointSigInput(cbor)))).toBe(
      "0af876e18f3cd70fcf187bf0dd2c1e247789287bbe0381f9ba7f7c003128c844",
    );
    expect(decodeCheckpoint(cbor).n).toBe(1);
  });

  it("matches golden request auth CBOR and sig_input", async () => {
    const nonce = new Uint8Array(16);
    for (let j = 0; j < 16; j++) nonce[j] = (j * 7 + 1) & 0xff;
    const bodyHash = await crypto.sha256(utf8Encode('{"ids":[]}'));
    const auth = {
      cert: h16(2),
      method: "POST",
      path: "/api/o/mail/abc/rcpt",
      body_hash: bodyHash,
      s: 15_608_000,
      nonce,
    };
    const cbor = encodeRequestAuth(auth);
    expect(cbor.length).toBe(135);
    expect(hexEncode(await crypto.sha256(cbor))).toBe(
      "c9561e423c69ae9edfc3c1f1fdae4c51d3b46cd6b056b677a473def2e9d88c9d",
    );
    expect(hexEncode(await crypto.sha256(requestSigInput(cbor)))).toBe(
      "c5b1981e2de7ca5b1f4f9c8cb01c8ed2f549e534829afe5e12b30bb02750be5a",
    );
    expect(decodeRequestAuth(cbor).method).toBe("POST");
  });

  it("matches golden 6-entry log chain hashes", async () => {
    const etypes: LogEntryType[] = [
      "cert_add",
      "cert_retire",
      "grant_add",
      "vault_add",
      "ingest_cp",
      "countersign",
    ];
    let prev: Uint8Array = new Uint8Array(32);
    let firstCbor: Uint8Array | null = null;
    for (let i = 0; i < 6; i++) {
      const body = encodeCbor({ op: `op-${i}` });
      const entry = { prev, s: 1000 + i, type: etypes[i]!, body };
      const cbor = encodeLogEntry(entry);
      if (i === 0) firstCbor = cbor;
      prev = await logEntryHash(crypto, cbor);
    }

    expect(firstCbor!.length).toBe(74);
    expect(hexEncode(await crypto.sha256(firstCbor!))).toBe(
      "5f4d2bb0d6cc40da3dbcbc77a1af143a0207be763ccbad5417b5c19c87f824ed",
    );
    expect(hexEncode(await logEntryHash(crypto, firstCbor!))).toBe(
      "670872d6e082e5b846256b54a4e3175eb6f9fc788e208df3de6ddd1f7fb42d7e",
    );
    expect(hexEncode(await crypto.sha256(logSigInput(firstCbor!)))).toBe(
      "3267dd83ebd79f05f0bcb5f8f311ac397dec60006d5113cd0ac783e5bc91e11a",
    );
    expect(hexEncode(prev)).toBe(
      "f0082ed708ff75b122bf35a4a72232f7891b2e4c9d36575abbc20bc87f707901",
    );
    expect(decodeLogEntry(firstCbor!).type).toBe("cert_add");
  });
});

describe("@nerdmail/nmproto CBOR, Padme, Merkle, NMC3, and Certs", () => {
  const crypto = makeWebCryptoTestProvider();

  it("rejects non-canonical CBOR map order and trailing bytes", () => {
    // Key "bb" (0x62 0x62 0x62) before key "a" (0x61 0x61) violates canonical byte sort
    const nonCanonical = new Uint8Array([0xa2, 0x62, 0x62, 0x62, 0x01, 0x61, 0x61, 0x02]);
    expect(() => decodeCbor(nonCanonical)).toThrow();
    const valid = encodeCbor({ a: 2, bb: 1 });
    const trailing = new Uint8Array(valid.length + 1);
    trailing.set(valid, 0);
    expect(() => decodeCbor(trailing)).toThrow();
  });

  it("pads Padmé frames deterministically", () => {
    expect(paddedFrameLen(0)).toBe(4);
    expect(paddedFrameLen(1)).toBe(5);
    const frame = padmeFrame(utf8Encode("hello"));
    expect(frame.subarray(0, 4)).toEqual(new Uint8Array([0, 0, 0, 5]));
    expect(frame.length).toBe(paddedFrameLen(5));
  });

  it("builds and verifies RFC 6962 window Merkle proofs", async () => {
    const pks = Array.from({ length: 5 }, (_, i) => new Uint8Array(1186).fill(i + 1));
    const leaves = await Promise.all(pks.map((pk, idx) => windowLeafHash(crypto, 100 + idx, pk)));
    const root = await mth(crypto, leaves);
    for (let i = 0; i < leaves.length; i++) {
      const path = await buildAuditPath(crypto, i, leaves);
      expect(
        await verifyInclusion(crypto, {
          leaf: leaves[i]!,
          index: i,
          size: leaves.length,
          root,
          path,
        }),
      ).toBe(true);
      expect(
        await verifyInclusion(crypto, {
          leaf: await leafHash(crypto, new Uint8Array([99])),
          index: i,
          size: leaves.length,
          root,
          path,
        }),
      ).toBe(false);
    }
  });

  it("seals NMC3 containers and appends recipients without modifying header/payload/trailer", async () => {
    const { sk, pub } = await crypto.edGenerate("ingest");
    const pk1 = new Uint8Array(1186).fill(1);
    const rhoId = new Uint8Array(8).fill(7);
    const encap = await crypto.mkemEncap([pk1], encodeCbor(["nm/v3/mkem", h16(1), 0, 15_608_000]), rhoId);
    const targets = Array.from(encap.shares.entries()).map(([kidHex, ss]) => ({
      kid: hexDecode(kidHex),
      ss,
    }));

    const sealed = await sealNmc3(crypto, {
      ctx: "mail/body",
      objId: h16(1),
      sCreated: 1794125915,
      origin: { kind: "ingest", signer: h16(9) },
      plaintext: utf8Encode("hello world"),
      recipients: [{ kind: "mkem", grpId: encap.grpId, targets }],
      sign: (msg) => crypto.edSign(sk, msg),
    });

    const parsed = parseNmc3Envelope(sealed.bytes);
    expect(parsed.header.ctx).toBe("mail/body");
    expect(parsed.recipients.length).toBe(1);
    expect(await crypto.edVerify(pub, encodeCbor(["nm/v3/sig/nmc", parsed.digest]), parsed.sig)).toBe(true);

    const updated = appendNmc3Recipients(sealed.bytes, [
      { t: 1, kid: h16(4), nonce: new Uint8Array(12).fill(2), ct: new Uint8Array(48).fill(3) },
    ]);
    const reparsed = parseNmc3Envelope(updated);
    expect(reparsed.recipients.length).toBe(2);
    expect(reparsed.headerBytes).toEqual(parsed.headerBytes);
    expect(reparsed.payloadBytes).toEqual(parsed.payloadBytes);
    expect(reparsed.trailerBytes).toEqual(parsed.trailerBytes);
  });

  it("verifies device -> ingest and device -> agent certificate chains (R1-R11) and request auth", async () => {
    const ik = await crypto.edGenerate("cert");
    const dev = await crypto.edGenerate("cert");
    const agent = await crypto.edGenerate("req");
    const ingest = await crypto.edGenerate("ingest");

    const anchorSlot = 15_607_808; // aligned to 2^11 = 2048? 7621*2048 = 15607808
    const devCert: SubCert = {
      v: 3,
      role: "device",
      parent: ik.pub,
      grant: null,
      holder: { sig_pub: dev.pub, kem_pub: new Uint8Array(1186).fill(1) },
      k: 11,
      w_first: 7621,
      w_last: 7630,
      anchor: { slot: anchorSlot, root: h32(1) },
      perms: {
        read: { inbound: true, body: true },
        vault: true,
        search: true,
        send: true,
        state_write: true,
        draft: true,
        ingest: true,
        dns: true,
        admin: true,
        delegate: 2,
      },
      pk_root: h32(2),
    };
    const devBytes = encodeCert(devCert);
    const devSig = await crypto.edSign(ik.sk, certSigInput(devBytes));
    expect(
      await verifySubCert(crypto, {
        cert: devCert,
        certBytes: devBytes,
        signature: devSig,
        ikPub: ik.pub,
        firstSeenSlot: anchorSlot + 10,
      }),
    ).toEqual({ ok: true });

    const devId = await certId(crypto, devBytes);
    const ingestCert: SubCert = {
      v: 3,
      role: "ingest",
      parent: devId,
      grant: null,
      holder: { sig_pub: ingest.pub, kem_pub: new Uint8Array(1186).fill(2) },
      k: 11,
      w_first: 7621,
      w_last: 7622,
      anchor: { slot: anchorSlot, root: h32(1) },
      perms: {
        read: { inbound: false, body: false },
        vault: false,
        search: false,
        send: false,
        state_write: false,
        draft: false,
        ingest: true,
        dns: false,
        admin: false,
        delegate: 0,
      },
      pk_root: null,
    };
    const ingestBytes = encodeCert(ingestCert);
    const ingestSig = await crypto.edSign(dev.sk, certSigInput(ingestBytes));
    expect(
      await verifySubCert(crypto, {
        cert: ingestCert,
        certBytes: ingestBytes,
        signature: ingestSig,
        ikPub: ik.pub,
        parent: { cert: devCert, certBytes: devBytes },
        firstSeenSlot: anchorSlot + 20,
      }),
    ).toEqual({ ok: true });

    const grant: Grant = {
      v: 3,
      issuer: devId,
      agent: { sig_pub: agent.pub, kem_pub: new Uint8Array(1186).fill(3) },
      not_after: 15_609_984,
      perms: {
        read: { meta: true, body: true, history: false },
        search: false,
        draft: true,
        send: "none",
        rate: { refresh_per_hour: 10, objects_per_hour: 100 },
      },
      delivery: "push",
      refresh: { approve: "auto", max_idle: 100 },
    };
    const grantBytes = encodeGrant(grant);
    const gHash = await grantHash(crypto, grantBytes);
    const agentCert: SubCert = {
      v: 3,
      role: "agent",
      parent: devId,
      grant: gHash,
      holder: grant.agent,
      k: 6,
      w_first: 243872,
      w_last: 243873,
      anchor: { slot: 243872 * 64, root: h32(3) },
      perms: {
        read: { inbound: true, body: true },
        vault: false,
        search: false,
        send: false,
        state_write: false,
        draft: true,
        ingest: false,
        dns: false,
        admin: false,
        delegate: 0,
      },
      pk_root: h32(4),
    };
    const agentBytes = encodeCert(agentCert);
    const agentSig = await crypto.edSign(dev.sk, certSigInput(agentBytes));
    expect(
      await verifySubCert(crypto, {
        cert: agentCert,
        certBytes: agentBytes,
        signature: agentSig,
        ikPub: ik.pub,
        parent: { cert: devCert, certBytes: devBytes },
        grant: { grant, grantBytes },
        firstSeenSlot: 243872 * 64 + 5,
      }),
    ).toEqual({ ok: true });

    // Request auth + replay protection
    const body = utf8Encode("hello");
    const authBytes = encodeRequestAuth({
      cert: devId,
      method: "PUT",
      path: "/api/o/draft/1",
      body_hash: await crypto.sha256(body),
      s: 15_608_000,
      nonce: h16(8),
    });
    const reqSig = await crypto.edSign(dev.sk, requestSigInput(authBytes));
    const seen = new Set<string>();
    const verifyArgs = {
      authBytes,
      signature: reqSig,
      workerSlot: 15_608_005,
      body,
      resolveSignerPub: async (id: Uint8Array) => (hexEncode(id) === hexEncode(devId) ? dev.pub : null),
      checkAndRecordNonce: async (_cid: Uint8Array, nonce: Uint8Array) => {
        const k = hexEncode(nonce);
        if (seen.has(k)) return false;
        seen.add(k);
        return true;
      },
    };
    expect((await verifyRequestAuth(crypto, verifyArgs)).ok).toBe(true);
    expect(await verifyRequestAuth(crypto, verifyArgs)).toEqual({ ok: false, error: "replayed" });

    void (await certHash(crypto, devBytes));
  });
});
