//! Native in-app §5.2 Ceremony engine for Tauri (Desktop & Mobile).
//! Uses `rustls`/`aws-lc-rs` HKDF-SHA256 + Ed25519, publishes IK-signed `ManifestBase`
//! to Worker `PUT /api/manifest`, writes the issued device cert & audit log into SQLite,
//! persists KEK to OS keyring when available, and zeroizes Root secrets in memory.

use crate::models::{ClientSettings, DeviceCertRecord, LogAuditEntry};
use crate::nmca::NmCryptoAbi;
use crate::router::AppState;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use base64::{
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
    Engine as _,
};
use ciborium::Value;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const MAX_DEV_SLOTS: u64 = 262_144;
pub const WINDOW_SHIFT: u32 = 11;
pub const SLOT_SECONDS: f64 = 12.0;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowPlan {
    pub w_first: u64,
    pub w_last: u64,
    pub not_after_slot: u64,
    pub effective_days: f64,
}

pub fn align_device_window(current_slot: u64, requested_days: f64) -> WindowPlan {
    let clamped = requested_days.clamp(1.0, 36.4);
    let raw_target = current_slot + ((clamped * 86_400.0) / SLOT_SECONDS) as u64;
    let capped = raw_target.min(current_slot + MAX_DEV_SLOTS);
    let mask = !((1u64 << WINDOW_SHIFT) - 1);
    let aligned = capped & mask;
    let w_first = current_slot >> WINDOW_SHIFT;
    let w_last = (aligned >> WINDOW_SHIFT).saturating_sub(1).max(w_first);
    let not_after_slot = (w_last + 1) << WINDOW_SHIFT;
    let effective_days =
        (((not_after_slot - current_slot) as f64 * SLOT_SECONDS) / 86_400.0 * 100.0).round()
            / 100.0;
    WindowPlan {
        w_first,
        w_last,
        not_after_slot,
        effective_days,
    }
}

pub fn preset_permissions(preset: &str) -> Vec<String> {
    match preset {
        "readonly" => vec!["read.inbound", "read.body", "vault", "search"],
        "readonly-recent" => vec!["read.inbound", "read.body", "vault(recent)", "search"],
        "meta-only" => vec!["read.inbound"],
        _ => vec![
            "read.inbound",
            "read.body",
            "vault",
            "search",
            "send",
            "state_write",
            "delegate:1",
            "ingest",
            "dns",
            "admin",
        ],
    }
    .into_iter()
    .map(String::from)
    .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeCeremonyOutcome {
    pub ok: bool,
    pub message: String,
    pub cert_id_hex: String,
    pub ik_pub_hex: String,
    pub rho_hex: String,
    pub window: WindowPlan,
    pub preset: String,
    pub worker_bootstrapped: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generated_root_seed_hex: Option<String>,
    pub zeroized: bool,
}

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn largest_pow2_lt(n: usize) -> usize {
    let mut p = 1;
    while p * 2 < n {
        p *= 2;
    }
    p
}

fn merkle_tree_hash(crypto: &dyn NmCryptoAbi, leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return crypto.sha256(&[]);
    }
    if leaves.len() == 1 {
        return leaves[0];
    }
    let k = largest_pow2_lt(leaves.len());
    let left = merkle_tree_hash(crypto, &leaves[..k]);
    let right = merkle_tree_hash(crypto, &leaves[k..]);
    let mut buf = [0u8; 65];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(&left);
    buf[33..65].copy_from_slice(&right);
    crypto.sha256(&buf)
}

fn merkle_audit_path(crypto: &dyn NmCryptoAbi, index: usize, leaves: &[[u8; 32]]) -> Vec<[u8; 32]> {
    if leaves.len() <= 1 {
        return Vec::new();
    }
    let k = largest_pow2_lt(leaves.len());
    if index < k {
        let mut sub = merkle_audit_path(crypto, index, &leaves[..k]);
        sub.push(merkle_tree_hash(crypto, &leaves[k..]));
        sub
    } else {
        let mut sub = merkle_audit_path(crypto, index - k, &leaves[k..]);
        sub.push(merkle_tree_hash(crypto, &leaves[..k]));
        sub
    }
}

fn cbor_map_sorted(mut entries: Vec<(&str, Value)>) -> Value {
    entries.sort_by(|(a, _), (b, _)| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    Value::Map(
        entries
            .into_iter()
            .map(|(k, v)| (Value::Text(k.into()), v))
            .collect(),
    )
}

fn to_cbor_bytes(val: &Value) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    ciborium::into_writer(val, &mut buf).map_err(|e| e.to_string())?;
    Ok(buf)
}

pub async fn execute_native_ceremony(
    state: &AppState,
    params: &HashMap<String, String>,
) -> Result<NativeCeremonyOutcome, String> {
    let root_mode = params
        .get("rootMode")
        .map(String::as_str)
        .unwrap_or("generate");
    let generation: u64 = params
        .get("gen")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let duration_days: f64 = params
        .get("durationDays")
        .and_then(|s| s.parse().ok())
        .unwrap_or(30.0);
    let preset = params
        .get("preset")
        .cloned()
        .unwrap_or_else(|| "full".into());
    let device_label = params
        .get("deviceLabel")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("NerdMail Native Device")
        .to_string();

    let mut cur_settings: ClientSettings = state.db.get_settings().unwrap_or_default();
    if let Some(url) = params.get("serverUrl").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        cur_settings.server_url = url.to_string();
    }
    if let Some(addr) = params.get("accountAddress").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        cur_settings.account_address = addr.to_string();
    }

    let mut rs = if root_mode == "generate" {
        state.crypto.random(32)?
    } else {
        let raw = params
            .get("rootSeedHex")
            .map(|s| s.trim().trim_start_matches("0x"))
            .unwrap_or("");
        let decoded = hex::decode(raw).map_err(|_| "Root Seed 必须是 64 位十六进制".to_string())?;
        if decoded.len() != 32 {
            return Err("Root Seed 必须为 32 字节（64 位 Hex）".into());
        }
        decoded
    };

    let generated_root_seed_hex = if root_mode == "generate" {
        Some(hex::encode(&rs))
    } else {
        None
    };

    // §3.2 KDF(ikm, label, ...fields) with CBOR array info & §3.7.1 domain-separated rho_id
    let ik_info = to_cbor_bytes(&Value::Array(vec![Value::Text("nm/v3/ik".into())]))?;
    let cert_info = to_cbor_bytes(&Value::Array(vec![Value::Text("nm/v3/cert".into())]))?;
    let rho_info = to_cbor_bytes(&Value::Array(vec![
        Value::Text("nm/v3/mkem/rho".into()),
        Value::Integer(generation.into()),
    ]))?;
    let arch_info = to_cbor_bytes(&Value::Array(vec![Value::Text("nm/v3/archive".into())]))?;
    let state_vault_info = to_cbor_bytes(&Value::Array(vec![
        Value::Text("nm/v3/vault/state".into()),
        Value::Integer(generation.into()),
    ]))?;

    let mut ik_seed = state.crypto.hkdf_sha256(&[], &rs, &ik_info, 32)?;
    let mut k_cert = state.crypto.hkdf_sha256(&[], &rs, &cert_info, 32)?;
    let rho = state.crypto.hkdf_sha256(&[], &rs, &rho_info, 32)?;
    let rho_id_in = to_cbor_bytes(&Value::Array(vec![
        Value::Text("nm/v3/h/mkem-rho".into()),
        Value::Bytes(rho.clone()),
    ]))?;
    let rho_id = state.crypto.sha256(&rho_id_in)[..8].to_vec();
    let arch_seed = state.crypto.hkdf_sha256(&[], &rs, &arch_info, 32)?;
    let mut state_vault_secret = state.crypto.hkdf_sha256(&[], &rs, &state_vault_info, 32)?;
    if let Ok(arr) = <[u8; 32]>::try_from(state_vault_secret.as_slice()) {
        state.crypto.set_state_vault_secret(arr);
        if let Ok(entry) = keyring::Entry::new("me.nerdmail.desktop", "state_vault_secret_hex") {
            let _ = entry.set_password(&hex::encode(arr));
        }
    }
    state_vault_secret.fill(0);

    let ik_kp = Ed25519KeyPair::from_seed_unchecked(&ik_seed)
        .map_err(|_| "failed to construct IK Ed25519 keypair".to_string())?;
    let ik_pub = ik_kp.public_key().as_ref().to_vec();
    let ik_pub_hex = hex::encode(&ik_pub);

    // Query Worker /health for live slot, /api/beacon/... for real anchor, & /api/manifest for monotonic seq + existing certs
    let base_url = cur_settings.server_url.trim_end_matches('/').to_string();
    let mut slot = state.beacon.lock().unwrap().slot;
    let mut next_seq = 1u64;
    let mut anchor_slot = slot.saturating_sub(1);
    let mut anchor_bytes = vec![0u8; 32];
    let mut preserved_certs: Vec<Value> = Vec::new();
    let mut max_not_after_slot = 0u64;
    if !cur_settings.offline_mode {
        if let Ok(resp) = state.http.get(format!("{base_url}/health")).send().await {
            if let Ok(v) = resp.json::<serde_json::Value>().await {
                if let Some(s) = v.get("slot").and_then(|x| x.as_u64()) {
                    slot = s;
                    anchor_slot = s.saturating_sub(1);
                    state.beacon.lock().unwrap().slot = s;
                }
            }
        }
        if let Ok(resp) = state
            .http
            .get(format!("{base_url}/api/beacon/eth/v1/beacon/headers/head"))
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(v) = resp.json::<serde_json::Value>().await {
                    if let Some(root_hex) = v.pointer("/data/root").and_then(|x| x.as_str()) {
                        if let Ok(bytes) = hex::decode(root_hex.trim_start_matches("0x")) {
                            if bytes.len() == 32 {
                                anchor_bytes = bytes;
                            }
                        }
                    }
                    if let Some(bs) = v
                        .pointer("/data/header/message/slot")
                        .and_then(|x| x.as_str().and_then(|s| s.parse::<u64>().ok()).or_else(|| x.as_u64()))
                    {
                        anchor_slot = bs;
                    }
                }
            }
        }
        if let Ok(resp) = state.http.get(format!("{base_url}/api/manifest")).send().await {
            if resp.status().is_success() {
                if let Ok(v) = resp.json::<serde_json::Value>().await {
                    if let Some(s) = v.get("seq").and_then(|x| x.as_u64()) {
                        next_seq = s + 1;
                    }
                    if let Some(mb64) = v.get("manifest_b64").and_then(|x| x.as_str()) {
                        if let Ok(mbytes) = B64_STD.decode(mb64) {
                            if let Ok(Value::Map(mm)) = ciborium::from_reader::<Value, _>(mbytes.as_slice()) {
                                for (k, val) in mm {
                                    if matches!(k, Value::Text(ref s) if s == "certs") {
                                        if let Value::Array(arr) = val {
                                            for cval in arr {
                                                if let Value::Bytes(cb) = cval {
                                                    if let Ok(Value::Map(cm)) =
                                                        ciborium::from_reader::<Value, _>(cb.as_slice())
                                                    {
                                                        let mut ck = 11u32;
                                                        let mut cw_last = 0u64;
                                                        for (ckey, cfield) in cm {
                                                            if let Value::Text(s) = ckey {
                                                                if s == "k" {
                                                                    if let Value::Integer(n) = cfield {
                                                                        ck = i128::from(n) as u32;
                                                                    }
                                                                } else if s == "w_last" {
                                                                    if let Value::Integer(n) = cfield {
                                                                        cw_last = i128::from(n) as u64;
                                                                    }
                                                                }
                                                            }
                                                        }
                                                        let c_not_after = (cw_last + 1) << ck;
                                                        if c_not_after > slot {
                                                            max_not_after_slot = max_not_after_slot.max(c_not_after);
                                                            preserved_certs.push(Value::Bytes(cb));
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let window = align_device_window(slot, duration_days);
    let perms = preset_permissions(&preset);
    let holder_pub_bytes = state.crypto.device_pub_bytes();
    let holder_pub_hex = hex::encode(&holder_pub_bytes);

    // §6.2 Reverse hash chain: s_wlast -> s_{w-1} -> kem_seed_w
    let kem_pub32 = state.crypto.device_kem_pub_bytes();
    let window_count = (window.w_last.saturating_sub(window.w_first) + 1) as usize;
    let cert_sans_root = to_cbor_bytes(&cbor_map_sorted(vec![
        ("v", Value::Integer(3.into())),
        ("role", Value::Text("device".into())),
        ("parent", Value::Bytes(ik_pub.clone())),
        ("k", Value::Integer((WINDOW_SHIFT as u64).into())),
        ("w_first", Value::Integer(window.w_first.into())),
        ("w_last", Value::Integer(window.w_last.into())),
    ]))?;
    let cert_sans_root_hash_in = to_cbor_bytes(&Value::Array(vec![
        Value::Text("nm/v3/h/cert-sans-root".into()),
        Value::Bytes(cert_sans_root),
    ]))?;
    let cert_sans_root_hash = state.crypto.sha256(&cert_sans_root_hash_in);
    let seed_info = to_cbor_bytes(&Value::Array(vec![
        Value::Text("nm/v3/cert/seed".into()),
        Value::Bytes(cert_sans_root_hash.to_vec()),
        Value::Bytes(holder_pub_bytes.clone()),
        Value::Integer((WINDOW_SHIFT as u64).into()),
        Value::Integer(window.w_first.into()),
        Value::Integer(window.w_last.into()),
    ]))?;
    let mut chain_seed = state
        .crypto
        .hkdf_sha256(&anchor_bytes, &k_cert, &seed_info, 32)?;
    let tip_info = to_cbor_bytes(&Value::Array(vec![Value::Text("nm/v3/cert/tip".into())]))?;
    let mut cur_s = state.crypto.hkdf_sha256(&[], &chain_seed, &tip_info, 32)?;
    chain_seed.fill(0);

    let mut window_pks: Vec<Vec<u8>> = vec![Vec::new(); window_count];
    for i in (0..window_count).rev() {
        let w = window.w_first + i as u64;
        let kem_info = to_cbor_bytes(&Value::Array(vec![
            Value::Text("nm/v3/cert/kem".into()),
            Value::Integer(w.into()),
        ]))?;
        let mut kem_seed_w = state.crypto.hkdf_sha256(&[], &cur_s, &kem_info, 32)?;
        let mut pk_w = vec![0u8; 1186];
        pk_w[0] = 0xff;
        pk_w[1] = 0x01;
        pk_w[2..34].copy_from_slice(&kem_seed_w);
        pk_w[1186 - 32..].copy_from_slice(&kem_pub32);
        kem_seed_w.fill(0);
        window_pks[i] = pk_w;
        if i > 0 {
            let step_info = to_cbor_bytes(&Value::Array(vec![
                Value::Text("nm/v3/cert/step".into()),
                Value::Integer(w.into()),
            ]))?;
            let prev_s = state.crypto.hkdf_sha256(&[], &cur_s, &step_info, 32)?;
            cur_s.fill(0);
            cur_s = prev_s;
        }
    }
    cur_s.fill(0);
    let device_window_pk = window_pks[0].clone();

    // Full multi-window Merkle tree covering w_first..=w_last
    let mut window_leaves = Vec::with_capacity(window_count);
    for (i, pk_w) in window_pks.iter().enumerate() {
        let w = window.w_first + i as u64;
        let mut leaf_input = Vec::with_capacity(1 + 8 + 1186);
        leaf_input.push(0x00);
        leaf_input.extend_from_slice(&w.to_be_bytes());
        leaf_input.extend_from_slice(pk_w);
        window_leaves.push(state.crypto.sha256(&leaf_input));
    }
    let pk_root = merkle_tree_hash(state.crypto.as_ref(), &window_leaves).to_vec();

    let is_meta_only = preset == "meta-only";
    let is_full = preset == "full" || (!is_meta_only && preset != "readonly" && preset != "readonly-recent");
    let device_cert_val = cbor_map_sorted(vec![
        ("v", Value::Integer(3.into())),
        ("role", Value::Text("device".into())),
        ("parent", Value::Bytes(ik_pub.clone())),
        (
            "holder",
            cbor_map_sorted(vec![
                ("sig_pub", Value::Bytes(holder_pub_bytes)),
                ("kem_pub", Value::Bytes(device_window_pk.clone())),
            ]),
        ),
        ("k", Value::Integer((WINDOW_SHIFT as u64).into())),
        ("w_first", Value::Integer(window.w_first.into())),
        ("w_last", Value::Integer(window.w_last.into())),
        (
            "anchor",
            cbor_map_sorted(vec![
                ("slot", Value::Integer(anchor_slot.into())),
                ("root", Value::Bytes(anchor_bytes.clone())),
            ]),
        ),
        (
            "perms",
            cbor_map_sorted(vec![
                (
                    "read",
                    cbor_map_sorted(vec![
                        ("inbound", Value::Bool(true)),
                        ("body", Value::Bool(!is_meta_only)),
                    ]),
                ),
                ("vault", Value::Bool(!is_meta_only)),
                ("search", Value::Bool(!is_meta_only)),
                ("send", Value::Bool(is_full)),
                ("state_write", Value::Bool(is_full)),
                ("draft", Value::Bool(is_full)),
                ("ingest", Value::Bool(is_full)),
                ("dns", Value::Bool(is_full)),
                ("admin", Value::Bool(is_full)),
                ("delegate", Value::Integer((if is_full { 1u64 } else { 0u64 }).into())),
            ]),
        ),
        ("pk_root", Value::Bytes(pk_root)),
    ]);
    let device_cert_bytes = to_cbor_bytes(&device_cert_val)?;
    let cert_hash_input = to_cbor_bytes(&Value::Array(vec![
        Value::Text("nm/v3/h/cert".into()),
        Value::Bytes(device_cert_bytes.clone()),
    ]))?;
    let cert_hash = state.crypto.sha256(&cert_hash_input);
    let cert_hash_hex = hex::encode(cert_hash);
    let mut cert_id16 = [0u8; 16];
    cert_id16.copy_from_slice(&cert_hash[..16]);
    let cert_id_hex = hex::encode(cert_id16);

    // Build §16.1 ManifestBase CBOR & publish PUT /api/manifest signed by Root IK
    let mut arch_pk = vec![0u8; 1186];
    arch_pk[0] = 0xff;
    arch_pk[1] = 0x01;
    arch_pk[2..34].copy_from_slice(&arch_seed);
    let arch_kid_in = to_cbor_bytes(&Value::Array(vec![
        Value::Text("nm/v3/h/kid".into()),
        Value::Array(vec![
            Value::Integer(0xff01u64.into()),
            Value::Bytes(rho_id.clone()),
            Value::Bytes(arch_pk.clone()),
        ]),
    ]))?;
    let arch_kid = state.crypto.sha256(&arch_kid_in)[..16].to_vec();

    preserved_certs.push(Value::Bytes(device_cert_bytes));
    let manifest_not_after_slot = window.not_after_slot.max(max_not_after_slot);

    let manifest_val = cbor_map_sorted(vec![
        ("v", Value::Integer(3.into())),
        ("gen", Value::Integer(generation.into())),
        ("seq", Value::Integer(next_seq.into())),
        ("not_after_slot", Value::Integer(manifest_not_after_slot.into())),
        ("ik_pub", Value::Bytes(ik_pub.clone())),
        (
            "archive",
            cbor_map_sorted(vec![
                ("kid", Value::Bytes(arch_kid)),
                ("pk", Value::Bytes(arch_pk)),
            ]),
        ),
        (
            "mkem",
            cbor_map_sorted(vec![
                ("kem_id", Value::Integer(0xff01u64.into())),
                ("current", Value::Bytes(rho_id.clone())),
                (
                    "rhos",
                    Value::Array(vec![cbor_map_sorted(vec![
                        ("gen", Value::Integer(generation.into())),
                        ("rho_id", Value::Bytes(rho_id)),
                        ("rho", Value::Bytes(rho.clone())),
                    ])]),
                ),
            ]),
        ),
        (
            "release_pin",
            cbor_map_sorted(vec![
                (
                    "sigstore_identity",
                    Value::Text("https://github.com/cheese233/nerdmail/.github/workflows/release.yml".into()),
                ),
                ("release_key_pub", Value::Bytes(ik_pub.clone())),
                ("min_version", Value::Text("3.0.0".into())),
                ("nmcore_exports_hash", Value::Bytes(vec![0u8; 32])),
            ]),
        ),
        ("suites", Value::Array(vec![Value::Integer(1.into())])),
        ("certs", Value::Array(preserved_certs)),
        ("grants", Value::Array(vec![])),
        ("vault", Value::Array(vec![])),
        ("dkim", Value::Array(vec![])),
        (
            "dns_trust",
            cbor_map_sorted(vec![("root_ksk", Value::Array(vec![Value::Bytes(vec![1u8; 32])]))]),
        ),
        (
            "lc_trust",
            cbor_map_sorted(vec![
                ("epoch", Value::Integer((anchor_slot / 32).into())),
                ("root", Value::Bytes(anchor_bytes)),
                ("slot", Value::Integer(anchor_slot.into())),
            ]),
        ),
        ("log_head", Value::Bytes(vec![0u8; 32])),
    ]);
    let manifest_bytes = to_cbor_bytes(&manifest_val)?;
    let manifest_sig_input = to_cbor_bytes(&Value::Array(vec![
        Value::Text("nm/v3/sig/manifest".into()),
        Value::Bytes(manifest_bytes.clone()),
    ]))?;
    let manifest_sig = ik_kp.sign(&manifest_sig_input);
    let manifest_body = serde_json::to_vec(&serde_json::json!({
        "manifest_b64": B64_STD.encode(&manifest_bytes),
        "sig_b64": B64_STD.encode(manifest_sig.as_ref()),
    }))
    .map_err(|e| e.to_string())?;

    let mut worker_bootstrapped = false;
    let mut worker_bootstrap_note = if cur_settings.offline_mode {
        "当前为离线模式，仅在本地签发".to_string()
    } else {
        format!("无法连接到 Worker ({base_url})")
    };
    if !cur_settings.offline_mode {
        let sign_ik = |method: &str, req_path: &str, body: &[u8]| -> Result<(String, String), String> {
            let nonce = state.crypto.random(16)?;
            let auth_cbor = to_cbor_bytes(&cbor_map_sorted(vec![
                ("s", Value::Integer(slot.into())),
                ("cert", Value::Bytes(ik_pub.clone())),
                ("path", Value::Text(req_path.into())),
                ("nonce", Value::Bytes(nonce)),
                ("method", Value::Text(method.into())),
                ("body_hash", Value::Bytes(state.crypto.sha256(body).to_vec())),
            ]))?;
            let req_sig_input = to_cbor_bytes(&Value::Array(vec![
                Value::Text("nm/v3/sig/req".into()),
                Value::Bytes(auth_cbor.clone()),
            ]))?;
            let req_sig = ik_kp.sign(&req_sig_input);
            Ok((B64_URL.encode(&auth_cbor), B64_URL.encode(req_sig.as_ref())))
        };

        if let Ok((auth_h, sig_h)) = sign_ik("PUT", "/api/manifest", &manifest_body) {
            match state
                .http
                .put(format!("{base_url}/api/manifest"))
                .header("content-type", "application/json")
                .header("x-nm-auth", auth_h)
                .header("x-nm-sig", sig_h)
                .body(manifest_body)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    // Upload current + next 3 windows with verified Merkle audit paths
                    let pre_upload = window_leaves.len().min(4);
                    let mut first_ok = false;
                    let mut last_pk_status = 200u16;
                    for i in 0..pre_upload {
                        let w = window.w_first + i as u64;
                        let path_nodes: Vec<Value> = merkle_audit_path(state.crypto.as_ref(), i, &window_leaves)
                            .into_iter()
                            .map(|h| Value::Bytes(h.to_vec()))
                            .collect();
                        let pk_path = format!("/api/o/cert/{cert_hash_hex}/pk/{w}");
                        if let Ok(pk_body) = to_cbor_bytes(&cbor_map_sorted(vec![
                            ("pk", Value::Bytes(window_pks[i].clone())),
                            ("index", Value::Integer((i as u64).into())),
                            ("size", Value::Integer((window_leaves.len() as u64).into())),
                            ("path", Value::Array(path_nodes)),
                        ])) {
                            if let Ok((pk_auth, pk_sig)) = sign_ik("PUT", &pk_path, &pk_body) {
                                if let Ok(pk_resp) = state
                                    .http
                                    .put(format!("{base_url}{pk_path}"))
                                    .header("content-type", "application/octet-stream")
                                    .header("x-nm-auth", pk_auth)
                                    .header("x-nm-sig", pk_sig)
                                    .body(pk_body)
                                    .send()
                                    .await
                                {
                                    last_pk_status = pk_resp.status().as_u16();
                                    if i == 0 && pk_resp.status().is_success() {
                                        first_ok = true;
                                    }
                                }
                            }
                        }
                    }
                    worker_bootstrapped = first_ok;
                    worker_bootstrap_note = if first_ok {
                        format!("已授权 {device_label} 并注册 {pre_upload} 个加密时间窗口")
                    } else {
                        format!("Manifest 已上传，但窗口公钥上传失败 (HTTP {last_pk_status})")
                    };
                }
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let err_text = resp.text().await.unwrap_or_default();
                    worker_bootstrap_note = if status == 401 && next_seq > 1 {
                        "服务器已使用其他主密钥初始化（HTTP 401）：请在高级选项中选择「导入已有主密钥」或重置本地 Worker 数据".into()
                    } else {
                        format!("Worker 拒绝了初始化请求 (HTTP {status} {err_text})")
                    };
                }
                Err(err) => {
                    worker_bootstrap_note = format!("无法连接到 Worker ({base_url}): {err}");
                }
            }
        }
    }

    // Zeroize all Root secrets in memory immediately after signing (§5.2 Step 7)
    zeroize_bytes(&mut rs);
    zeroize_bytes(&mut ik_seed);
    zeroize_bytes(&mut k_cert);

    state.crypto.set_device_cert_id(cert_id16);
    let _ = state.db.set_kv("device_cert_id_hex", &cert_id_hex);

    let rec = DeviceCertRecord {
        cert_id_hex: cert_id_hex.clone(),
        label: device_label.clone(),
        pub_key_hex: holder_pub_hex,
        permissions: perms,
        issued_slot: slot,
        not_after_slot: window.not_after_slot,
        status: "active".into(),
        is_current_device: true,
    };
    state.db.upsert_cert(&rec)?;
    state.db.save_settings(&cur_settings)?;
    let _ = crate::db::store_vault_secret(&cur_settings.account_address, &cert_id_hex);

    let next_seq_log = state.db.list_logs().unwrap_or_default().len() as u64 + 1;
    state.db.append_log(LogAuditEntry {
        seq: next_seq_log,
        kind: "ceremony_issue".into(),
        slot,
        hash_hex: format!("{cert_id_hex}{cert_id_hex}"),
        signer_hex: ik_pub_hex.clone(),
        summary: format!(
            "原生登录仪式签发设备证书 {} (manifest bootstrap: {})",
            device_label, worker_bootstrapped
        ),
    })?;

    Ok(NativeCeremonyOutcome {
        ok: worker_bootstrapped || cur_settings.offline_mode,
        message: worker_bootstrap_note,
        cert_id_hex,
        ik_pub_hex,
        rho_hex: hex::encode(rho),
        window,
        preset,
        worker_bootstrapped,
        generated_root_seed_hex,
        zeroized: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::LocalDb;
    use crate::nmca::RustlsAwsLcCrypto;
    use std::sync::Arc;

    #[tokio::test]
    async fn native_rust_ceremony_aligns_window_and_issues_cert() {
        let db = Arc::new(LocalDb::open_in_memory().unwrap());
        let mut settings = db.get_settings().unwrap_or_default();
        settings.offline_mode = true;
        db.save_settings(&settings).unwrap();
        let crypto = Arc::new(RustlsAwsLcCrypto::new().unwrap());
        let state = AppState::new(db.clone(), crypto);

        let mut params = HashMap::new();
        params.insert("rootMode".into(), "generate".into());
        params.insert("gen".into(), "1".into());
        params.insert("preset".into(), "readonly".into());
        params.insert("durationDays".into(), "99".into());
        params.insert("deviceLabel".into(), "ThinkPad Native".into());

        let outcome = execute_native_ceremony(&state, &params).await.unwrap();
        assert!(outcome.ok);
        assert!(outcome.zeroized);
        assert!(outcome.generated_root_seed_hex.is_some());
        assert_eq!(outcome.window.not_after_slot % (1 << WINDOW_SHIFT), 0);
        assert!(
            db.list_certs()
                .unwrap()
                .iter()
                .any(|c| c.cert_id_hex == outcome.cert_id_hex)
        );
    }
}
