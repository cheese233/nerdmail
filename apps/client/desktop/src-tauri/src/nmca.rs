//! NMCA v3 native Rust crypto ABI (`nmrust`):
//! - Standard symmetric/hash/HMAC/HKDF/Ed25519 + legacy DKIM/DNSSEC via native `rustls` (`aws-lc-rs`).
//! - Multi-recipient PQ KEM (`nmkem`) & Ethereum Beacon Light Client (`nmlc`) via Wasmtime AOT (`.cwasm`, no JIT).

use aws_lc_rs::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    agreement::{agree, PrivateKey as AgreementPrivateKey, UnparsedPublicKey, X25519},
    digest, hkdf, hmac,
    rand::{SecureRandom, SystemRandom},
    signature::{self, Ed25519KeyPair, KeyPair},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ciborium::Value;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use wasmtime::{Engine, Linker, Module, Store};
use wasmtime_wasi::pipe::{MemoryInputPipe, MemoryOutputPipe};
use wasmtime_wasi::preview1::{self, WasiP1Ctx};
use wasmtime_wasi::WasiCtxBuilder;

#[derive(Debug, Clone)]
pub struct NmCryptoInfo {
    pub provider: &'static str,
    pub aot_nmkem_loaded: bool,
    pub aot_nmlc_loaded: bool,
}

/// NMCA v3 primitive ABI surface backed by `rustls::crypto::aws_lc_rs`.
pub trait NmCryptoAbi: Send + Sync {
    fn info(&self) -> NmCryptoInfo;
    fn random(&self, len: usize) -> Result<Vec<u8>, String>;
    fn sha256(&self, data: &[u8]) -> [u8; 32];
    fn hmac_sha256(&self, key: &[u8], data: &[u8]) -> [u8; 32];
    fn hkdf_sha256(&self, salt: &[u8], ikm: &[u8], info: &[u8], out_len: usize) -> Result<Vec<u8>, String>;
    fn aead_seal(&self, key32: &[u8; 32], nonce12: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String>;
    fn aead_open(&self, key32: &[u8; 32], nonce12: &[u8; 12], aad: &[u8], ciphertext_and_tag: &[u8]) -> Result<Vec<u8>, String>;
    fn ed_sign(&self, msg: &[u8]) -> Result<Vec<u8>, String>;
    fn ed_verify(&self, pub32: &[u8], msg: &[u8], sig64: &[u8]) -> bool;
    fn device_pub_bytes(&self) -> Vec<u8>;
    fn device_cert_id(&self) -> [u8; 16];
}

pub struct RustlsAwsLcCrypto {
    rng: SystemRandom,
    device_ed: Ed25519KeyPair,
    device_x25519_seed: [u8; 32],
    device_x25519_pub: [u8; 32],
    device_cert_id: RwLock<[u8; 16]>,
    wasm_engine: Option<Engine>,
    aot_nmkem: Option<Module>,
    aot_nmlc: Option<Module>,
}

impl RustlsAwsLcCrypto {
    pub fn new() -> Result<Self, String> {
        let (me, _, _) = Self::with_persisted_keys(None, None, None)?;
        Ok(me)
    }

    pub fn with_persisted_keys(
        ed_pkcs8: Option<&[u8]>,
        x25519_seed: Option<[u8; 32]>,
        cert_id: Option<[u8; 16]>,
    ) -> Result<(Self, Vec<u8>, [u8; 32]), String> {
        // Ensure rustls uses the native aws-lc-rs CryptoProvider process-wide
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let rng = SystemRandom::new();
        let pkcs8_bytes = match ed_pkcs8 {
            Some(b) => b.to_vec(),
            None => Ed25519KeyPair::generate_pkcs8(&rng)
                .map_err(|_| "failed to generate Ed25519 device keypair".to_string())?
                .as_ref()
                .to_vec(),
        };
        let device_ed = Ed25519KeyPair::from_pkcs8(&pkcs8_bytes)
            .map_err(|_| "failed to parse Ed25519 PKCS8".to_string())?;

        let mut x_seed = [0u8; 32];
        match x25519_seed {
            Some(s) => x_seed = s,
            None => rng
                .fill(&mut x_seed)
                .map_err(|_| "failed to generate X25519 seed".to_string())?,
        }
        let x_priv = AgreementPrivateKey::from_private_key(&X25519, &x_seed)
            .map_err(|_| "failed to construct X25519 private key".to_string())?;
        let x_pub_raw = x_priv
            .compute_public_key()
            .map_err(|_| "failed to compute X25519 public key".to_string())?;
        let mut device_x25519_pub = [0u8; 32];
        device_x25519_pub.copy_from_slice(x_pub_raw.as_ref());

        let device_cert_id = match cert_id {
            Some(id) => id,
            None => {
                let pub_hash = digest::digest(&digest::SHA256, device_ed.public_key().as_ref());
                let mut id = [0u8; 16];
                id.copy_from_slice(&pub_hash.as_ref()[..16]);
                id
            }
        };

        let (wasm_engine, aot_nmkem, aot_nmlc) = Self::init_aot_modules();

        Ok((
            Self {
                rng,
                device_ed,
                device_x25519_seed: x_seed,
                device_x25519_pub,
                device_cert_id: RwLock::new(device_cert_id),
                wasm_engine,
                aot_nmkem,
                aot_nmlc,
            },
            pkcs8_bytes,
            x_seed,
        ))
    }

    pub fn device_kem_pub_bytes(&self) -> [u8; 32] {
        self.device_x25519_pub
    }

    pub fn set_device_cert_id(&self, id: [u8; 16]) {
        if let Ok(mut g) = self.device_cert_id.write() {
            *g = id;
        }
    }

    pub fn x25519_ecdh(&self, peer_pub32: &[u8]) -> Result<Vec<u8>, String> {
        let priv_key = AgreementPrivateKey::from_private_key(&X25519, &self.device_x25519_seed)
            .map_err(|_| "x25519 private key error".to_string())?;
        let peer = UnparsedPublicKey::new(&X25519, peer_pub32);
        agree(&priv_key, peer, "x25519 ecdh failed", |shared| Ok(shared.to_vec()))
            .map_err(|e| e.to_string())
    }

    /// Extract mKEM group IDs (hex) from an NMC3 envelope so the caller can fetch `/api/o/mkem/<grp>`.
    pub fn extract_nmc3_mkem_groups(wire: &[u8]) -> Result<Vec<String>, String> {
        if wire.len() < 115 || &wire[0..4] != b"NMC3" {
            return Err("invalid NMC3 envelope".into());
        }
        let hdr_len = u16::from_be_bytes([wire[4], wire[5]]) as usize;
        let rcp_off = 6 + hdr_len;
        if rcp_off + 4 > wire.len() {
            return Err("truncated NMC3 header".into());
        }
        let rcp_len = u32::from_be_bytes([
            wire[rcp_off],
            wire[rcp_off + 1],
            wire[rcp_off + 2],
            wire[rcp_off + 3],
        ]) as usize;
        let rcp_start = rcp_off + 4;
        if rcp_start + rcp_len > wire.len() {
            return Err("truncated NMC3 recipients".into());
        }
        let val: Value = ciborium::from_reader(&wire[rcp_start..rcp_start + rcp_len])
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        if let Value::Array(arr) = val {
            for entry in arr {
                if let Value::Map(m) = entry {
                    let mut is_mkem = false;
                    let mut grp_bytes = None;
                    for (k, v) in m {
                        if let Value::Text(ks) = k {
                            if ks == "t" {
                                if let Value::Integer(n) = v {
                                    if i128::from(n) == 2 {
                                        is_mkem = true;
                                    }
                                }
                            } else if ks == "grp" {
                                if let Value::Bytes(b) = v {
                                    grp_bytes = Some(b);
                                }
                            }
                        }
                    }
                    if is_mkem {
                        if let Some(g) = grp_bytes {
                            out.push(hex::encode(g));
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    /// Open an NMC3 container using the device's X25519 key (dev-mkem compatible) and fetched `mkem/<grp>` headers.
    pub fn open_nmc3_with_mkem(
        &self,
        wire: &[u8],
        mkem_headers: &HashMap<String, Vec<u8>>,
    ) -> Result<Vec<u8>, String> {
        if wire.len() < 115 || &wire[0..4] != b"NMC3" {
            return Err("invalid NMC3 envelope".into());
        }
        let hdr_len = u16::from_be_bytes([wire[4], wire[5]]) as usize;
        let header_bytes = &wire[6..6 + hdr_len];
        let rcp_off = 6 + hdr_len;
        let rcp_len = u32::from_be_bytes([
            wire[rcp_off],
            wire[rcp_off + 1],
            wire[rcp_off + 2],
            wire[rcp_off + 3],
        ]) as usize;
        let rcp_bytes = &wire[rcp_off + 4..rcp_off + 4 + rcp_len];
        let trailer_len_pos = wire.len() - 103 - 2;
        let payload_bytes = &wire[rcp_off + 4 + rcp_len..trailer_len_pos];

        let h_val: Value = ciborium::from_reader(header_bytes).map_err(|e| e.to_string())?;
        let mut suite: u64 = 1;
        let mut ctx = String::new();
        let mut chunk: usize = 65536;
        let mut obj_id = Vec::new();
        let mut salt = Vec::new();
        if let Value::Map(entries) = h_val {
            for (k, v) in entries {
                if let Value::Integer(ki) = k {
                    match i128::from(ki) {
                        2 => if let Value::Integer(n) = v { suite = i128::from(n) as u64; },
                        3 => if let Value::Text(s) = v { ctx = s; },
                        4 => if let Value::Integer(n) = v { chunk = i128::from(n) as usize; },
                        5 => if let Value::Bytes(b) = v { obj_id = b; },
                        6 => if let Value::Bytes(b) = v { salt = b; },
                        _ => {}
                    }
                }
            }
        }
        let aad = self.sha256(header_bytes);

        let rcp_val: Value = ciborium::from_reader(rcp_bytes).map_err(|e| e.to_string())?;
        let mut dek: Option<Vec<u8>> = None;

        if let Value::Array(entries) = rcp_val {
            for entry in entries {
                let Value::Map(m) = entry else { continue };
                let mut is_mkem = false;
                let mut grp = Vec::new();
                let mut w_list: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
                for (k, v) in m {
                    if let Value::Text(ks) = k {
                        match ks.as_str() {
                            "t" => if let Value::Integer(n) = v { is_mkem = i128::from(n) == 2; },
                            "grp" => if let Value::Bytes(b) = v { grp = b; },
                            "w" => if let Value::Array(arr) = v {
                                for item in arr {
                                    if let Value::Map(im) = item {
                                        let mut kid = Vec::new();
                                        let mut ct = Vec::new();
                                        for (ik, iv) in im {
                                            if let Value::Text(iks) = ik {
                                                if iks == "kid" {
                                                    if let Value::Bytes(b) = iv { kid = b; }
                                                } else if iks == "ct" {
                                                    if let Value::Bytes(b) = iv { ct = b; }
                                                }
                                            }
                                        }
                                        w_list.push((kid, ct));
                                    }
                                }
                            },
                            _ => {}
                        }
                    }
                }
                if !is_mkem {
                    continue;
                }
                let grp_hex = hex::encode(&grp);
                let Some(mkem_raw) = mkem_headers.get(&grp_hex) else { continue };
                let mkem_val: Value = ciborium::from_reader(mkem_raw.as_slice()).map_err(|e| e.to_string())?;
                let mut rho_id = Vec::new();
                let mut epk = Vec::new();
                if let Value::Map(mm) = mkem_val {
                    for (k, v) in mm {
                        if let Value::Text(ks) = k {
                            if ks == "rho_id" {
                                if let Value::Bytes(b) = v { rho_id = b; }
                            } else if ks == "epk" {
                                if let Value::Bytes(b) = v { epk = b; }
                            }
                        }
                    }
                }
                if epk.len() != 32 {
                    continue;
                }
                let Ok(ecdh) = self.x25519_ecdh(&epk) else { continue };

                for (kid, ct) in w_list {
                    let mut dev_info = Vec::new();
                    let _ = ciborium::into_writer(
                        &Value::Array(vec![
                            Value::Text("nm/v3/dev-mkem".into()),
                            Value::Bytes(kid.clone()),
                        ]),
                        &mut dev_info,
                    );
                    let Ok(ss) = self.hkdf_sha256(&rho_id, &ecdh, &dev_info, 32) else { continue };
                    let mut wrap_info = Vec::new();
                    let _ = ciborium::into_writer(
                        &Value::Array(vec![
                            Value::Text("nm/v3/mkem/wrap".into()),
                            Value::Bytes(grp.clone()),
                            Value::Text(ctx.clone()),
                            Value::Bytes(obj_id.clone()),
                        ]),
                        &mut wrap_info,
                    );
                    let Ok(wrap_key) = self.hkdf_sha256(&[], &ss, &wrap_info, 32) else { continue };
                    let Ok(wk32): Result<[u8; 32], _> = wrap_key.try_into() else { continue };
                    if let Ok(pt) = self.aead_open(&wk32, &[0u8; 12], &aad, &ct) {
                        dek = Some(pt);
                        break;
                    }
                }
                if dek.is_some() {
                    break;
                }
            }
        }

        let dek = dek.ok_or_else(|| "unable to unwrap NMC3 DEK with device key".to_string())?;
        let mut enc_info = Vec::new();
        ciborium::into_writer(
            &Value::Array(vec![
                Value::Text("nm/v3/nmc/enc".into()),
                Value::Integer(suite.into()),
                Value::Text(ctx.clone()),
                Value::Bytes(obj_id.clone()),
            ]),
            &mut enc_info,
        )
        .map_err(|e| e.to_string())?;
        let mut np_info = Vec::new();
        ciborium::into_writer(
            &Value::Array(vec![
                Value::Text("nm/v3/nmc/nonce".into()),
                Value::Integer(suite.into()),
                Value::Text(ctx),
                Value::Bytes(obj_id),
            ]),
            &mut np_info,
        )
        .map_err(|e| e.to_string())?;

        let k_enc_vec = self.hkdf_sha256(&salt, &dek, &enc_info, 32)?;
        let k_enc: [u8; 32] = k_enc_vec.try_into().map_err(|_| "k_enc len".to_string())?;
        let np = self.hkdf_sha256(&salt, &dek, &np_info, 7)?;

        let stride = chunk + 16;
        let nchunks = payload_bytes.len().div_ceil(stride).max(1);
        let mut framed = Vec::new();
        for i in 0..nchunks {
            let start = i * stride;
            let end = (start + stride).min(payload_bytes.len());
            let mut nonce = [0u8; 12];
            nonce[..7].copy_from_slice(&np[..7]);
            nonce[7..11].copy_from_slice(&(i as u32).to_be_bytes());
            nonce[11] = if i == nchunks - 1 { 0x01 } else { 0x00 };
            let pt = self.aead_open(&k_enc, &nonce, &aad, &payload_bytes[start..end])?;
            framed.extend_from_slice(&pt);
        }
        if framed.len() < 4 {
            return Err("truncated PADME frame".into());
        }
        let plain_len = u32::from_be_bytes([framed[0], framed[1], framed[2], framed[3]]) as usize;
        if 4 + plain_len > framed.len() {
            return Err("invalid PADME length".into());
        }
        Ok(framed[4..4 + plain_len].to_vec())
    }

    fn init_aot_modules() -> (Option<Engine>, Option<Module>, Option<Module>) {
        let mut cfg = wasmtime::Config::new();
        cfg.wasm_gc(true);
        cfg.wasm_function_references(true);
        cfg.wasm_simd(true);
        cfg.wasm_tail_call(true);
        let Ok(engine) = Engine::new(&cfg) else {
            return (None, None, None);
        };

        #[cfg(has_aot_nmkem)]
        let nmkem = {
            let bytes = include_bytes!(concat!(env!("OUT_DIR"), "/nmkem.cwasm"));
            unsafe { Module::deserialize(&engine, bytes).ok() }
        };
        #[cfg(not(has_aot_nmkem))]
        let nmkem: Option<Module> = None;

        #[cfg(has_aot_nmlc)]
        let nmlc = {
            let bytes = include_bytes!(concat!(env!("OUT_DIR"), "/nmlc.cwasm"));
            unsafe { Module::deserialize(&engine, bytes).ok() }
        };
        #[cfg(not(has_aot_nmlc))]
        let nmlc: Option<Module> = None;

        (Some(engine), nmkem, nmlc)
    }

    /// Execute a CBOR `invoke -` command against a precompiled AOT WASI module (`core/docs/WASI.md` §2).
    fn invoke_wasi_cbor(
        engine: &Engine,
        module: &Module,
        artifact_name: &str,
        op: &str,
        args: &[&[u8]],
    ) -> Result<Vec<u8>, String> {
        let req_map = Value::Map(vec![
            (Value::Text("op".into()), Value::Text(op.into())),
            (
                Value::Text("args".into()),
                Value::Array(args.iter().map(|a| Value::Bytes(a.to_vec())).collect()),
            ),
        ]);
        let mut req_cbor = Vec::new();
        ciborium::into_writer(&req_map, &mut req_cbor).map_err(|e| e.to_string())?;
        let stdin_hex = hex::encode(&req_cbor);

        let stdout_pipe = MemoryOutputPipe::new(1024 * 1024);
        let wasi_ctx = WasiCtxBuilder::new()
            .args(&[artifact_name, "invoke", "-"])
            .stdin(MemoryInputPipe::new(stdin_hex))
            .stdout(stdout_pipe.clone())
            .build_p1();

        let mut linker: Linker<WasiP1Ctx> = Linker::new(engine);
        preview1::add_to_linker_sync(&mut linker, |ctx| ctx).map_err(|e| e.to_string())?;

        let mut store = Store::new(engine, wasi_ctx);
        let instance = linker
            .instantiate(&mut store, module)
            .map_err(|e| e.to_string())?;
        let start = instance
            .get_typed_func::<(), ()>(&mut store, "_start")
            .map_err(|e| e.to_string())?;
        start.call(&mut store, ()).map_err(|e| e.to_string())?;

        let out_hex = String::from_utf8(stdout_pipe.contents().to_vec())
            .map_err(|e| e.to_string())?;
        let resp_bytes = hex::decode(out_hex.trim()).map_err(|e| e.to_string())?;
        let resp_val: Value =
            ciborium::from_reader(resp_bytes.as_slice()).map_err(|e| e.to_string())?;
        if let Value::Map(entries) = resp_val {
            let mut ok = false;
            let mut out = None;
            let mut err = None;
            for (k, v) in entries {
                if let Value::Text(ks) = k {
                    match ks.as_str() {
                        "ok" => {
                            if let Value::Bool(b) = v {
                                ok = b;
                            }
                        }
                        "out" => {
                            if let Value::Bytes(b) = v {
                                out = Some(b);
                            }
                        }
                        "err" => {
                            if let Value::Text(e) = v {
                                err = Some(e);
                            }
                        }
                        _ => {}
                    }
                }
            }
            if ok {
                return out.ok_or_else(|| "missing `out` in WASI CBOR response".to_string());
            }
            return Err(err.unwrap_or_else(|| "WASI invoke failed".to_string()));
        }
        Err("malformed WASI CBOR response".to_string())
    }

    pub fn invoke_nmkem(&self, op: &str, args: &[&[u8]]) -> Result<Vec<u8>, String> {
        let engine = self
            .wasm_engine
            .as_ref()
            .ok_or_else(|| "wasmtime engine unavailable".to_string())?;
        let module = self
            .aot_nmkem
            .as_ref()
            .ok_or_else(|| "nmkem.cwasm not precompiled (run `just core wasi` first)".to_string())?;
        Self::invoke_wasi_cbor(engine, module, "nmkem.wasm", op, args)
    }

    pub fn invoke_nmlc(&self, op: &str, args: &[&[u8]]) -> Result<Vec<u8>, String> {
        let engine = self
            .wasm_engine
            .as_ref()
            .ok_or_else(|| "wasmtime engine unavailable".to_string())?;
        let module = self
            .aot_nmlc
            .as_ref()
            .ok_or_else(|| "nmlc.cwasm not precompiled (run `just core wasi` first)".to_string())?;
        Self::invoke_wasi_cbor(engine, module, "nmlc.wasm", op, args)
    }

    /// Produce `X-NM-Auth` and `X-NM-Sig` headers matching `packages/nmproto/src/request.ts` (§14.2).
    pub fn sign_request_headers(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        slot: u64,
    ) -> Result<(String, String), String> {
        let body_hash = self.sha256(body);
        let nonce = self.random(16)?;

        let cert_id = *self.device_cert_id.read().unwrap();
        // Deterministic CBOR map sorted by key length then lexicographical order (RFC 8949 §4.2)
        let auth_map = Value::Map(vec![
            (Value::Text("s".into()), Value::Integer(slot.into())),
            (Value::Text("cert".into()), Value::Bytes(cert_id.to_vec())),
            (Value::Text("path".into()), Value::Text(path.into())),
            (Value::Text("nonce".into()), Value::Bytes(nonce)),
            (Value::Text("method".into()), Value::Text(method.to_uppercase())),
            (Value::Text("body_hash".into()), Value::Bytes(body_hash.to_vec())),
        ]);
        let mut auth_cbor = Vec::new();
        ciborium::into_writer(&auth_map, &mut auth_cbor).map_err(|e| e.to_string())?;

        // Domain-separated sig input: CBOR(["nm/v3/sig/req", Bytes(auth_cbor)])
        let sig_input_val = Value::Array(vec![
            Value::Text("nm/v3/sig/req".into()),
            Value::Bytes(auth_cbor.clone()),
        ]);
        let mut sig_input = Vec::new();
        ciborium::into_writer(&sig_input_val, &mut sig_input).map_err(|e| e.to_string())?;

        let sig = self.ed_sign(&sig_input)?;
        Ok((
            URL_SAFE_NO_PAD.encode(&auth_cbor),
            URL_SAFE_NO_PAD.encode(&sig),
        ))
    }
}

struct ArbitraryLen(usize);
impl hkdf::KeyType for ArbitraryLen {
    fn len(&self) -> usize {
        self.0
    }
}

impl NmCryptoAbi for RustlsAwsLcCrypto {
    fn info(&self) -> NmCryptoInfo {
        NmCryptoInfo {
            provider: "nmrust-rustls-awslc+wasmtime-aot",
            aot_nmkem_loaded: self.aot_nmkem.is_some(),
            aot_nmlc_loaded: self.aot_nmlc.is_some(),
        }
    }

    fn random(&self, len: usize) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; len];
        self.rng
            .fill(&mut buf)
            .map_err(|_| "aws-lc-rs RNG failure".to_string())?;
        Ok(buf)
    }

    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        let d = digest::digest(&digest::SHA256, data);
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        out
    }

    fn hmac_sha256(&self, key: &[u8], data: &[u8]) -> [u8; 32] {
        let k = hmac::Key::new(hmac::HMAC_SHA256, key);
        let tag = hmac::sign(&k, data);
        let mut out = [0u8; 32];
        out.copy_from_slice(tag.as_ref());
        out
    }

    fn hkdf_sha256(&self, salt: &[u8], ikm: &[u8], info: &[u8], out_len: usize) -> Result<Vec<u8>, String> {
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, salt);
        let prk = salt.extract(ikm);
        let info_slices = [info];
        let okm = prk
            .expand(&info_slices, ArbitraryLen(out_len))
            .map_err(|_| "HKDF expand failed".to_string())?;
        let mut out = vec![0u8; out_len];
        okm.fill(&mut out).map_err(|_| "HKDF fill failed".to_string())?;
        Ok(out)
    }

    fn aead_seal(&self, key32: &[u8; 32], nonce12: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let unbound = UnboundKey::new(&AES_256_GCM, key32).map_err(|_| "invalid AES-256 key".to_string())?;
        let key = LessSafeKey::new(unbound);
        let mut in_out = plaintext.to_vec();
        key.seal_in_place_append_tag(Nonce::assume_unique_for_key(*nonce12), Aad::from(aad), &mut in_out)
            .map_err(|_| "AES-GCM seal failed".to_string())?;
        Ok(in_out)
    }

    fn aead_open(&self, key32: &[u8; 32], nonce12: &[u8; 12], aad: &[u8], ciphertext_and_tag: &[u8]) -> Result<Vec<u8>, String> {
        let unbound = UnboundKey::new(&AES_256_GCM, key32).map_err(|_| "invalid AES-256 key".to_string())?;
        let key = LessSafeKey::new(unbound);
        let mut in_out = ciphertext_and_tag.to_vec();
        let plain = key
            .open_in_place(Nonce::assume_unique_for_key(*nonce12), Aad::from(aad), &mut in_out)
            .map_err(|_| "ERR_AUTH".to_string())?;
        Ok(plain.to_vec())
    }

    fn ed_sign(&self, msg: &[u8]) -> Result<Vec<u8>, String> {
        Ok(self.device_ed.sign(msg).as_ref().to_vec())
    }

    fn ed_verify(&self, pub32: &[u8], msg: &[u8], sig64: &[u8]) -> bool {
        let peer = signature::UnparsedPublicKey::new(&signature::ED25519, pub32);
        peer.verify(msg, sig64).is_ok()
    }

    fn device_pub_bytes(&self) -> Vec<u8> {
        self.device_ed.public_key().as_ref().to_vec()
    }

    fn device_cert_id(&self) -> [u8; 16] {
        *self.device_cert_id.read().unwrap()
    }
}

pub type SharedCrypto = Arc<RustlsAwsLcCrypto>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aead_and_ed25519_roundtrip_via_rustls_awslc() {
        let crypto = RustlsAwsLcCrypto::new().unwrap();
        let key = [7u8; 32];
        let nonce = [3u8; 12];
        let ct = crypto.aead_seal(&key, &nonce, b"aad", b"hello nerdmail").unwrap();
        let pt = crypto.aead_open(&key, &nonce, b"aad", &ct).unwrap();
        assert_eq!(pt, b"hello nerdmail");

        let sig = crypto.ed_sign(b"nm/v3/test").unwrap();
        assert!(crypto.ed_verify(&crypto.device_pub_bytes(), b"nm/v3/test", &sig));
    }
}
