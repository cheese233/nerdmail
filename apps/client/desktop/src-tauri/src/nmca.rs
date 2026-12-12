//! NMCA v3 native Rust crypto ABI (`nmrust`):
//! - Standard symmetric/hash/HMAC/HKDF/Ed25519 + legacy DKIM/DNSSEC via native `rustls` (`aws-lc-rs`).
//! - Multi-recipient PQ KEM (`nmkem`) & Ethereum Beacon Light Client (`nmlc`) via Wasmtime AOT (`.cwasm`, no JIT).

use aws_lc_rs::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, CHACHA20_POLY1305},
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

#[derive(Debug, Clone, Default)]
pub struct Nmc3VerifyOpts<'a> {
    pub expected_ctx: Option<&'a str>,
    pub expected_obj_id: Option<&'a [u8]>,
    pub allowed_suites: Option<&'a [u64]>,
    pub signer_pub: Option<&'a [u8]>,
    pub signer_role: Option<&'a str>,
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn padme_frame(plaintext: &[u8]) -> Vec<u8> {
    let n = 4 + plaintext.len();
    let target = if n <= 1 {
        n
    } else {
        let mut e = 0u32;
        let mut p = 2usize;
        while p <= n {
            e += 1;
            p <<= 1;
        }
        let mut s = 0u32;
        let mut pe = 2u32;
        while pe <= e {
            s += 1;
            pe <<= 1;
        }
        s += 1;
        let size = 1usize << e.saturating_sub(s);
        let mask = size - 1;
        ((n + mask) / size) * size
    };
    let mut out = vec![0u8; target];
    out[0..4].copy_from_slice(&(plaintext.len() as u32).to_be_bytes());
    out[4..4 + plaintext.len()].copy_from_slice(plaintext);
    out
}

pub struct RustlsAwsLcCrypto {
    rng: SystemRandom,
    device_ed: Ed25519KeyPair,
    device_x25519_seed: [u8; 32],
    device_x25519_pub: [u8; 32],
    device_cert_id: RwLock<[u8; 16]>,
    state_vault_secret: RwLock<Option<[u8; 32]>>,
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
                state_vault_secret: RwLock::new(None),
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

    pub fn set_state_vault_secret(&self, secret: [u8; 32]) {
        if let Ok(mut g) = self.state_vault_secret.write() {
            *g = Some(secret);
        }
    }

    pub fn has_state_vault_secret(&self) -> bool {
        self.state_vault_secret.read().ok().and_then(|g| *g).is_some()
    }

    fn derive_state_vault_key(&self) -> Result<([u8; 32], [u8; 16]), String> {
        let secret = self
            .state_vault_secret
            .read()
            .ok()
            .and_then(|g| *g)
            .ok_or_else(|| "state vault secret not initialized".to_string())?;
        let mut info = Vec::new();
        ciborium::into_writer(
            &Value::Array(vec![Value::Text("nm/v3/state-vault".into())]),
            &mut info,
        )
        .map_err(|e| e.to_string())?;
        let vk_vec = self.hkdf_sha256(&[], &secret, &info, 32)?;
        let vk: [u8; 32] = vk_vec.try_into().map_err(|_| "vault key len".to_string())?;
        let mut kid_in = Vec::new();
        ciborium::into_writer(
            &Value::Array(vec![
                Value::Text("nm/v3/h/kid".into()),
                Value::Array(vec![
                    Value::Text("state-vault".into()),
                    Value::Bytes(vk.to_vec()),
                ]),
            ]),
            &mut kid_in,
        )
        .map_err(|e| e.to_string())?;
        let kid_hash = self.sha256(&kid_in);
        let mut kid = [0u8; 16];
        kid.copy_from_slice(&kid_hash[..16]);
        Ok((vk, kid))
    }

    fn aead_open_suite(
        &self,
        suite: u64,
        key32: &[u8; 32],
        nonce12: &[u8; 12],
        aad: &[u8],
        ct: &[u8],
    ) -> Result<Vec<u8>, String> {
        let alg = match suite {
            0x0001 => &AES_256_GCM,
            0x0002 => &CHACHA20_POLY1305,
            _ => return Err(format!("unsupported suite 0x{suite:04x}")),
        };
        let unbound = UnboundKey::new(alg, key32).map_err(|_| "invalid aead key".to_string())?;
        let key = LessSafeKey::new(unbound);
        let nonce = Nonce::assume_unique_for_key(*nonce12);
        let mut buf = ct.to_vec();
        let pt = key
            .open_in_place(nonce, Aad::from(aad), &mut buf)
            .map_err(|_| "ERR_AUTH".to_string())?;
        Ok(pt.to_vec())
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

    /// Seal a payload into NMC3 using the device's secret state vault key (§14.3, §8.1).
    pub fn seal_nmc3_with_vault(
        &self,
        ctx: &str,
        plaintext: &[u8],
        s_created: u64,
    ) -> Result<Vec<u8>, String> {
        let (vault_key, vault_kid) = self.derive_state_vault_key()?;
        let suite: u64 = 1;
        let chunk: usize = 65536;
        let obj_id = self.random(16)?;
        let dek = self.random(32)?;
        let salt = self.random(32)?;

        let mut enc_info = Vec::new();
        ciborium::into_writer(
            &Value::Array(vec![
                Value::Text("nm/v3/nmc/enc".into()),
                Value::Integer(suite.into()),
                Value::Text(ctx.into()),
                Value::Bytes(obj_id.clone()),
            ]),
            &mut enc_info,
        )
        .map_err(|e| e.to_string())?;
        let mut commit_info = Vec::new();
        ciborium::into_writer(
            &Value::Array(vec![
                Value::Text("nm/v3/nmc/commit".into()),
                Value::Integer(suite.into()),
                Value::Text(ctx.into()),
                Value::Bytes(obj_id.clone()),
            ]),
            &mut commit_info,
        )
        .map_err(|e| e.to_string())?;
        let mut np_info = Vec::new();
        ciborium::into_writer(
            &Value::Array(vec![
                Value::Text("nm/v3/nmc/nonce".into()),
                Value::Integer(suite.into()),
                Value::Text(ctx.into()),
                Value::Bytes(obj_id.clone()),
            ]),
            &mut np_info,
        )
        .map_err(|e| e.to_string())?;

        let k_enc: [u8; 32] = self
            .hkdf_sha256(&salt, &dek, &enc_info, 32)?
            .try_into()
            .map_err(|_| "k_enc len".to_string())?;
        let k_commit = self.hkdf_sha256(&salt, &dek, &commit_info, 32)?;
        let np = self.hkdf_sha256(&salt, &dek, &np_info, 7)?;

        let origin_val = Value::Map(vec![
            (Value::Text("kind".into()), Value::Text("cert".into())),
            (
                Value::Text("signer".into()),
                Value::Bytes(self.device_cert_id().to_vec()),
            ),
        ]);
        let mut header_no_commit = Vec::new();
        ciborium::into_writer(
            &Value::Map(vec![
                (Value::Integer(1.into()), Value::Integer(3.into())),
                (Value::Integer(2.into()), Value::Integer(suite.into())),
                (Value::Integer(3.into()), Value::Text(ctx.into())),
                (Value::Integer(4.into()), Value::Integer((chunk as u64).into())),
                (Value::Integer(5.into()), Value::Bytes(obj_id.clone())),
                (Value::Integer(6.into()), Value::Bytes(salt.clone())),
                (Value::Integer(8.into()), origin_val.clone()),
                (Value::Integer(9.into()), Value::Text("padme".into())),
                (Value::Integer(10.into()), Value::Integer(s_created.into())),
            ]),
            &mut header_no_commit,
        )
        .map_err(|e| e.to_string())?;
        let commit = self.hmac_sha256(&k_commit, &header_no_commit);

        let mut header_bytes = Vec::new();
        ciborium::into_writer(
            &Value::Map(vec![
                (Value::Integer(1.into()), Value::Integer(3.into())),
                (Value::Integer(2.into()), Value::Integer(suite.into())),
                (Value::Integer(3.into()), Value::Text(ctx.into())),
                (Value::Integer(4.into()), Value::Integer((chunk as u64).into())),
                (Value::Integer(5.into()), Value::Bytes(obj_id.clone())),
                (Value::Integer(6.into()), Value::Bytes(salt)),
                (Value::Integer(7.into()), Value::Bytes(commit.to_vec())),
                (Value::Integer(8.into()), origin_val),
                (Value::Integer(9.into()), Value::Text("padme".into())),
                (Value::Integer(10.into()), Value::Integer(s_created.into())),
            ]),
            &mut header_bytes,
        )
        .map_err(|e| e.to_string())?;
        let aad = self.sha256(&header_bytes);

        let mut wrap_info = Vec::new();
        ciborium::into_writer(
            &Value::Array(vec![
                Value::Text("nm/v3/vault/wrap".into()),
                Value::Bytes(obj_id),
            ]),
            &mut wrap_info,
        )
        .map_err(|e| e.to_string())?;
        let kvw: [u8; 32] = self
            .hkdf_sha256(&[], &vault_key, &wrap_info, 32)?
            .try_into()
            .map_err(|_| "kvw len".to_string())?;
        let wrap_nonce_vec = self.random(12)?;
        let wrap_nonce: [u8; 12] = wrap_nonce_vec
            .clone()
            .try_into()
            .map_err(|_| "nonce len".to_string())?;
        let wrapped_ct = self.aead_seal(&kvw, &wrap_nonce, &aad, &dek)?;
        let mut rcp_bytes = Vec::new();
        ciborium::into_writer(
            &Value::Array(vec![Value::Map(vec![
                (Value::Text("t".into()), Value::Integer(1.into())),
                (Value::Text("ct".into()), Value::Bytes(wrapped_ct)),
                (Value::Text("kid".into()), Value::Bytes(vault_kid.to_vec())),
                (Value::Text("nonce".into()), Value::Bytes(wrap_nonce_vec)),
            ])]),
            &mut rcp_bytes,
        )
        .map_err(|e| e.to_string())?;

        let framed = padme_frame(plaintext);
        let nchunks = framed.len().div_ceil(chunk).max(1);
        let mut payload = Vec::new();
        let mut tag_values = vec![Value::Bytes(aad.to_vec())];
        for i in 0..nchunks {
            let start = i * chunk;
            let end = (start + chunk).min(framed.len());
            let mut nonce = [0u8; 12];
            nonce[..7].copy_from_slice(&np[..7]);
            nonce[7..11].copy_from_slice(&(i as u32).to_be_bytes());
            nonce[11] = if i == nchunks - 1 { 0x01 } else { 0x00 };
            let ct = self.aead_seal(&k_enc, &nonce, &aad, &framed[start..end])?;
            tag_values.push(Value::Bytes(ct[ct.len() - 16..].to_vec()));
            payload.extend_from_slice(&ct);
        }

        let mut digest_in = Vec::new();
        ciborium::into_writer(
            &Value::Array(vec![
                Value::Text("nm/v3/h/payload".into()),
                Value::Array(tag_values),
            ]),
            &mut digest_in,
        )
        .map_err(|e| e.to_string())?;
        let digest = self.sha256(&digest_in);
        let mut sig_in = Vec::new();
        ciborium::into_writer(
            &Value::Array(vec![
                Value::Text("nm/v3/sig/nmc".into()),
                Value::Bytes(digest.to_vec()),
            ]),
            &mut sig_in,
        )
        .map_err(|e| e.to_string())?;
        let sig = self.ed_sign(&sig_in)?;
        let mut trailer_bytes = Vec::new();
        ciborium::into_writer(
            &Value::Map(vec![
                (Value::Integer(1.into()), Value::Bytes(digest.to_vec())),
                (Value::Integer(2.into()), Value::Bytes(sig)),
            ]),
            &mut trailer_bytes,
        )
        .map_err(|e| e.to_string())?;

        let mut wire = Vec::with_capacity(
            4 + 2 + header_bytes.len() + 4 + rcp_bytes.len() + payload.len() + 2 + trailer_bytes.len(),
        );
        wire.extend_from_slice(b"NMC3");
        wire.extend_from_slice(&(header_bytes.len() as u16).to_be_bytes());
        wire.extend_from_slice(&header_bytes);
        wire.extend_from_slice(&(rcp_bytes.len() as u32).to_be_bytes());
        wire.extend_from_slice(&rcp_bytes);
        wire.extend_from_slice(&payload);
        wire.extend_from_slice(&(trailer_bytes.len() as u16).to_be_bytes());
        wire.extend_from_slice(&trailer_bytes);
        Ok(wire)
    }

    /// Open a vault-sealed NMC3 container with full §8.3 6-step verification.
    pub fn open_nmc3_with_vault(
        &self,
        wire: &[u8],
        opts: &Nmc3VerifyOpts<'_>,
    ) -> Result<Vec<u8>, String> {
        let (vault_key, _) = self.derive_state_vault_key()?;
        self.verify_and_open_nmc3(
            wire,
            opts,
            |obj_id, _ctx, aad, rcp_entries| {
                let mut wrap_info = Vec::new();
                ciborium::into_writer(
                    &Value::Array(vec![
                        Value::Text("nm/v3/vault/wrap".into()),
                        Value::Bytes(obj_id.to_vec()),
                    ]),
                    &mut wrap_info,
                )
                .map_err(|e| e.to_string())?;
                let kvw: [u8; 32] = self
                    .hkdf_sha256(&[], &vault_key, &wrap_info, 32)?
                    .try_into()
                    .map_err(|_| "kvw len".to_string())?;
                for entry in rcp_entries {
                    let Value::Map(m) = entry else { continue };
                    let mut is_sym = false;
                    let mut nonce_vec = Vec::new();
                    let mut ct = Vec::new();
                    for (k, v) in m {
                        if let Value::Text(ks) = k {
                            match ks.as_str() {
                                "t" => if let Value::Integer(n) = v { is_sym = i128::from(*n) == 1; },
                                "nonce" => if let Value::Bytes(b) = v { nonce_vec = b.clone(); },
                                "ct" => if let Value::Bytes(b) = v { ct = b.clone(); },
                                _ => {}
                            }
                        }
                    }
                    if !is_sym || nonce_vec.len() != 12 {
                        continue;
                    }
                    let Ok(nonce12): Result<[u8; 12], _> = nonce_vec.try_into() else { continue };
                    if let Ok(pt) = self.aead_open(&kvw, &nonce12, aad, &ct) {
                        return Ok(Some(pt));
                    }
                }
                Ok(None)
            },
        )
    }

    /// Open an NMC3 container using the device's X25519 key (dev-mkem compatible) and fetched `mkem/<grp>` headers,
    /// enforcing all 6 steps of §8.3.
    pub fn open_nmc3_with_mkem(
        &self,
        wire: &[u8],
        mkem_headers: &HashMap<String, Vec<u8>>,
    ) -> Result<Vec<u8>, String> {
        self.open_nmc3_with_mkem_verified(wire, mkem_headers, &Nmc3VerifyOpts::default())
    }

    pub fn open_nmc3_with_mkem_verified(
        &self,
        wire: &[u8],
        mkem_headers: &HashMap<String, Vec<u8>>,
        opts: &Nmc3VerifyOpts<'_>,
    ) -> Result<Vec<u8>, String> {
        self.verify_and_open_nmc3(wire, opts, |obj_id, ctx, aad, rcp_entries| {
            for entry in rcp_entries {
                let Value::Map(m) = entry else { continue };
                let mut is_mkem = false;
                let mut grp = Vec::new();
                let mut w_list: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
                for (k, v) in m {
                    if let Value::Text(ks) = k {
                        match ks.as_str() {
                            "t" => if let Value::Integer(n) = v { is_mkem = i128::from(*n) == 2; },
                            "grp" => if let Value::Bytes(b) = v { grp = b.clone(); },
                            "w" => if let Value::Array(arr) = v {
                                for item in arr {
                                    if let Value::Map(im) = item {
                                        let mut kid = Vec::new();
                                        let mut ct = Vec::new();
                                        for (ik, iv) in im {
                                            if let Value::Text(iks) = ik {
                                                if iks == "kid" {
                                                    if let Value::Bytes(b) = iv { kid = b.clone(); }
                                                } else if iks == "ct" {
                                                    if let Value::Bytes(b) = iv { ct = b.clone(); }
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
                            Value::Text(ctx.to_string()),
                            Value::Bytes(obj_id.to_vec()),
                        ]),
                        &mut wrap_info,
                    );
                    let Ok(wrap_key) = self.hkdf_sha256(&[], &ss, &wrap_info, 32) else { continue };
                    let Ok(wk32): Result<[u8; 32], _> = wrap_key.try_into() else { continue };
                    if let Ok(pt) = self.aead_open(&wk32, &[0u8; 12], aad, &ct) {
                        return Ok(Some(pt));
                    }
                }
            }
            Ok(None)
        })
    }

    /// Shared §8.3 6-step NMC3 verification & decryption pipeline.
    fn verify_and_open_nmc3<F>(
        &self,
        wire: &[u8],
        opts: &Nmc3VerifyOpts<'_>,
        unwrap_dek: F,
    ) -> Result<Vec<u8>, String>
    where
        F: Fn(&[u8], &str, &[u8; 32], &[Value]) -> Result<Option<Vec<u8>>, String>,
    {
        if wire.len() < 115 || &wire[0..4] != b"NMC3" {
            return Err("invalid NMC3 envelope".into());
        }
        let hdr_len = u16::from_be_bytes([wire[4], wire[5]]) as usize;
        let rcp_off = 6 + hdr_len;
        if rcp_off + 4 > wire.len() {
            return Err("truncated NMC3 header".into());
        }
        let header_bytes = &wire[6..rcp_off];
        let rcp_len = u32::from_be_bytes([
            wire[rcp_off],
            wire[rcp_off + 1],
            wire[rcp_off + 2],
            wire[rcp_off + 3],
        ]) as usize;
        let rcp_start = rcp_off + 4;
        let trailer_len_pos = wire.len().saturating_sub(103 + 2);
        if rcp_start + rcp_len > trailer_len_pos {
            return Err("truncated NMC3 payload/trailer".into());
        }
        let rcp_bytes = &wire[rcp_start..rcp_start + rcp_len];
        let payload_bytes = &wire[rcp_start + rcp_len..trailer_len_pos];
        let trl_len = u16::from_be_bytes([wire[trailer_len_pos], wire[trailer_len_pos + 1]]) as usize;
        let trl_end = trailer_len_pos + 2 + trl_len;
        if trl_end > wire.len() {
            return Err("truncated NMC3 trailer".into());
        }
        let trailer_bytes = &wire[trailer_len_pos + 2..trl_end];

        let h_val: Value = ciborium::from_reader(header_bytes).map_err(|e| e.to_string())?;
        let mut version: u64 = 0;
        let mut suite: u64 = 0;
        let mut ctx = String::new();
        let mut chunk: usize = 65536;
        let mut obj_id = Vec::new();
        let mut salt = Vec::new();
        let mut header_commit = Vec::new();
        let mut origin_kind = String::new();
        let mut origin_signer = Vec::new();
        let mut header_no_commit_entries: Vec<(Value, Value)> = Vec::new();

        if let Value::Map(entries) = h_val {
            for (k, v) in entries {
                if let Value::Integer(ki) = k {
                    let key_num = i128::from(ki);
                    if key_num != 7 {
                        header_no_commit_entries.push((k.clone(), v.clone()));
                    }
                    match key_num {
                        1 => if let Value::Integer(n) = v { version = i128::from(n) as u64; },
                        2 => if let Value::Integer(n) = v { suite = i128::from(n) as u64; },
                        3 => if let Value::Text(s) = v { ctx = s; },
                        4 => if let Value::Integer(n) = v { chunk = i128::from(n) as usize; },
                        5 => if let Value::Bytes(b) = v { obj_id = b; },
                        6 => if let Value::Bytes(b) = v { salt = b; },
                        7 => if let Value::Bytes(b) = v { header_commit = b; },
                        8 => if let Value::Map(om) = v {
                            for (ok, ov) in om {
                                if let Value::Text(oks) = ok {
                                    if oks == "kind" {
                                        if let Value::Text(s) = ov { origin_kind = s; }
                                    } else if oks == "signer" {
                                        if let Value::Bytes(b) = ov { origin_signer = b; }
                                    }
                                }
                            }
                        },
                        _ => {}
                    }
                }
            }
        }
        if version != 3 {
            return Err(format!("unsupported NMC3 version: {version}"));
        }
        if obj_id.len() != 16 || salt.len() != 32 || header_commit.len() != 32 {
            return Err("invalid NMC3 header fields".into());
        }

        // §8.3 Step 1: Verify ctx and obj_id match caller expectations
        if let Some(exp_ctx) = opts.expected_ctx {
            if ctx != exp_ctx {
                return Err(format!("NMC3 ctx mismatch: expected {exp_ctx}, got {ctx}"));
            }
        }
        if let Some(exp_id) = opts.expected_obj_id {
            if !ct_eq(&obj_id, exp_id) {
                return Err("NMC3 obj_id mismatch".into());
            }
        }

        // §8.3 Step 2: Verify suite is in allowed whitelist
        let allowed = opts.allowed_suites.unwrap_or(&[0x0001, 0x0002]);
        if !allowed.contains(&suite) {
            return Err(format!("NMC3 suite 0x{suite:04x} not in whitelist"));
        }

        let aad = self.sha256(header_bytes);
        let rcp_val: Value = ciborium::from_reader(rcp_bytes).map_err(|e| e.to_string())?;
        let rcp_entries = match rcp_val {
            Value::Array(arr) => arr,
            _ => return Err("invalid NMC3 recipients array".into()),
        };

        // §8.3 Step 3: Try all matching recipient entries to unwrap DEK
        let dek = unwrap_dek(&obj_id, &ctx, &aad, &rcp_entries)?
            .ok_or_else(|| "unable to unwrap NMC3 DEK with device key".to_string())?;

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
        let mut commit_info = Vec::new();
        ciborium::into_writer(
            &Value::Array(vec![
                Value::Text("nm/v3/nmc/commit".into()),
                Value::Integer(suite.into()),
                Value::Text(ctx.clone()),
                Value::Bytes(obj_id.clone()),
            ]),
            &mut commit_info,
        )
        .map_err(|e| e.to_string())?;
        let mut np_info = Vec::new();
        ciborium::into_writer(
            &Value::Array(vec![
                Value::Text("nm/v3/nmc/nonce".into()),
                Value::Integer(suite.into()),
                Value::Text(ctx.clone()),
                Value::Bytes(obj_id),
            ]),
            &mut np_info,
        )
        .map_err(|e| e.to_string())?;

        let k_enc: [u8; 32] = self
            .hkdf_sha256(&salt, &dek, &enc_info, 32)?
            .try_into()
            .map_err(|_| "k_enc len".to_string())?;
        let k_commit = self.hkdf_sha256(&salt, &dek, &commit_info, 32)?;
        let np = self.hkdf_sha256(&salt, &dek, &np_info, 7)?;

        // §8.3 Step 4: Constant-time commit check HMAC(k_commit, CBOR(header \ {7}))
        let mut header_no_commit_bytes = Vec::new();
        ciborium::into_writer(&Value::Map(header_no_commit_entries), &mut header_no_commit_bytes)
            .map_err(|e| e.to_string())?;
        let expected_commit = self.hmac_sha256(&k_commit, &header_no_commit_bytes);
        if !ct_eq(&expected_commit, &header_commit) {
            return Err("NMC3 commit verification failed".into());
        }

        // §8.3 Step 5: Chunk decrypt + collect tags
        let stride = chunk + 16;
        let nchunks = payload_bytes.len().div_ceil(stride).max(1);
        let mut framed = Vec::new();
        let mut tag_values = vec![Value::Bytes(aad.to_vec())];
        for i in 0..nchunks {
            let start = i * stride;
            let end = (start + stride).min(payload_bytes.len());
            let ct_chunk = &payload_bytes[start..end];
            if ct_chunk.len() < 16 {
                return Err("truncated NMC3 chunk".into());
            }
            let mut nonce = [0u8; 12];
            nonce[..7].copy_from_slice(&np[..7]);
            nonce[7..11].copy_from_slice(&(i as u32).to_be_bytes());
            nonce[11] = if i == nchunks - 1 { 0x01 } else { 0x00 };
            let pt = self.aead_open_suite(suite, &k_enc, &nonce, &aad, ct_chunk)?;
            tag_values.push(Value::Bytes(ct_chunk[ct_chunk.len() - 16..].to_vec()));
            framed.extend_from_slice(&pt);
        }

        // §8.3 Step 6: Recompute payload digest & verify trailer signature + agent ctx restriction
        let trl_val: Value = ciborium::from_reader(trailer_bytes).map_err(|e| e.to_string())?;
        let mut trl_digest = Vec::new();
        let mut trl_sig = Vec::new();
        if let Value::Map(tm) = trl_val {
            for (k, v) in tm {
                if let Value::Integer(ki) = k {
                    match i128::from(ki) {
                        1 => if let Value::Bytes(b) = v { trl_digest = b; },
                        2 => if let Value::Bytes(b) = v { trl_sig = b; },
                        _ => {}
                    }
                }
            }
        }
        if trl_digest.len() != 32 || trl_sig.len() != 64 {
            return Err("invalid NMC3 trailer".into());
        }
        let mut digest_in = Vec::new();
        ciborium::into_writer(
            &Value::Array(vec![
                Value::Text("nm/v3/h/payload".into()),
                Value::Array(tag_values),
            ]),
            &mut digest_in,
        )
        .map_err(|e| e.to_string())?;
        let computed_digest = self.sha256(&digest_in);
        if !ct_eq(&computed_digest, &trl_digest) {
            return Err("NMC3 payload digest mismatch".into());
        }

        if opts.signer_role == Some("agent")
            && ctx != "draft"
            && !ctx.starts_with("draft/")
            && !ctx.starts_with("relay/")
        {
            return Err(format!("NMC3 agent signer forbidden for ctx={ctx}"));
        }

        let own_pub = self.device_pub_bytes();
        let verify_pub: Option<&[u8]> = if let Some(p) = opts.signer_pub {
            Some(p)
        } else if origin_kind == "cert" && ct_eq(&origin_signer, &self.device_cert_id()) {
            Some(&own_pub)
        } else {
            None
        };
        if let Some(spub) = verify_pub {
            let mut sig_in = Vec::new();
            ciborium::into_writer(
                &Value::Array(vec![
                    Value::Text("nm/v3/sig/nmc".into()),
                    Value::Bytes(computed_digest.to_vec()),
                ]),
                &mut sig_in,
            )
            .map_err(|e| e.to_string())?;
            if !self.ed_verify(spub, &sig_in, &trl_sig) {
                return Err("NMC3 trailer signature verification failed".into());
            }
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

    #[test]
    fn nmc3_vault_roundtrip_and_six_step_verification() {
        let crypto = RustlsAwsLcCrypto::new().unwrap();
        crypto.set_state_vault_secret([0x42u8; 32]);
        let wire = crypto
            .seal_nmc3_with_vault("state/op", b"hello state sync", 15_608_500)
            .unwrap();
        let opened = crypto
            .open_nmc3_with_vault(
                &wire,
                &Nmc3VerifyOpts {
                    expected_ctx: Some("state/op"),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(opened, b"hello state sync");

        // Step 1: ctx mismatch rejected
        assert!(crypto
            .open_nmc3_with_vault(
                &wire,
                &Nmc3VerifyOpts {
                    expected_ctx: Some("mail/body"),
                    ..Default::default()
                },
            )
            .is_err());

        // Step 2: suite whitelist enforced
        assert!(crypto
            .open_nmc3_with_vault(
                &wire,
                &Nmc3VerifyOpts {
                    allowed_suites: Some(&[0x0002]),
                    ..Default::default()
                },
            )
            .is_err());

        // Step 6: tampered trailer signature rejected
        let mut tampered = wire.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert!(crypto
            .open_nmc3_with_vault(
                &tampered,
                &Nmc3VerifyOpts {
                    expected_ctx: Some("state/op"),
                    ..Default::default()
                },
            )
            .is_err());
    }
}
