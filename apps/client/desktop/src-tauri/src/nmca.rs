//! NMCA v3 native Rust crypto ABI (`nmrust`):
//! - Standard symmetric/hash/HMAC/HKDF/Ed25519 + legacy DKIM/DNSSEC via native `rustls` (`aws-lc-rs`).
//! - Multi-recipient PQ KEM (`nmkem`) & Ethereum Beacon Light Client (`nmlc`) via Wasmtime AOT (`.cwasm`, no JIT).

use aws_lc_rs::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    digest, hkdf, hmac,
    rand::{SecureRandom, SystemRandom},
    signature::{self, Ed25519KeyPair, KeyPair},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ciborium::Value;
use std::sync::Arc;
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
    device_cert_id: [u8; 16],
    wasm_engine: Option<Engine>,
    aot_nmkem: Option<Module>,
    aot_nmlc: Option<Module>,
}

impl RustlsAwsLcCrypto {
    pub fn new() -> Result<Self, String> {
        // Ensure rustls uses the native aws-lc-rs CryptoProvider process-wide
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| "failed to generate Ed25519 device keypair".to_string())?;
        let device_ed = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|_| "failed to parse generated Ed25519 PKCS8".to_string())?;
        let pub_hash = digest::digest(&digest::SHA256, device_ed.public_key().as_ref());
        let mut device_cert_id = [0u8; 16];
        device_cert_id.copy_from_slice(&pub_hash.as_ref()[..16]);

        let (wasm_engine, aot_nmkem, aot_nmlc) = Self::init_aot_modules();

        Ok(Self {
            rng,
            device_ed,
            device_cert_id,
            wasm_engine,
            aot_nmkem,
            aot_nmlc,
        })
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

        // Deterministic CBOR map sorted by key length then lexicographical order (RFC 8949 §4.2)
        let auth_map = Value::Map(vec![
            (Value::Text("s".into()), Value::Integer(slot.into())),
            (Value::Text("cert".into()), Value::Bytes(self.device_cert_id.to_vec())),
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
        self.device_cert_id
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
