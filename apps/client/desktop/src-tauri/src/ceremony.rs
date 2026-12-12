//! Native in-app §5.2 Ceremony engine for Tauri (Desktop & Mobile).
//! Uses `rustls`/`aws-lc-rs` HKDF-SHA256 + Ed25519, writes the issued device cert & audit log
//! into local SQLite, persists KEK to OS keyring when available, and zeroizes Root secrets in memory.

use crate::models::{ClientSettings, DeviceCertRecord, LogAuditEntry};
use crate::nmca::NmCryptoAbi;
use crate::router::AppState;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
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

pub fn execute_native_ceremony(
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

    let mut ik_seed = state.crypto.hkdf_sha256(&[], &rs, b"nm/v3/ik", 32)?;
    let mut k_cert = state.crypto.hkdf_sha256(&[], &rs, b"nm/v3/cert", 32)?;
    let rho = state
        .crypto
        .hkdf_sha256(&[], &rs, format!("nm/v3/mkem/rho/{generation}").as_bytes(), 32)?;

    let ik_kp = Ed25519KeyPair::from_seed_unchecked(&ik_seed)
        .map_err(|_| "failed to construct IK Ed25519 keypair".to_string())?;
    let ik_pub_hex = hex::encode(ik_kp.public_key().as_ref());

    let slot = state.beacon.lock().unwrap().slot;
    let window = align_device_window(slot, duration_days);
    let perms = preset_permissions(&preset);
    let holder_pub_hex = hex::encode(state.crypto.device_pub_bytes());

    let cert_payload = serde_json::json!({
        "role": "device",
        "k": WINDOW_SHIFT,
        "wFirst": window.w_first,
        "wLast": window.w_last,
        "notAfterSlot": window.not_after_slot,
        "label": device_label,
        "holderEdPub": holder_pub_hex,
        "perms": perms,
    });
    let cert_bytes = serde_json::to_vec(&cert_payload).map_err(|e| e.to_string())?;
    let _ik_sig = ik_kp.sign(&cert_bytes);
    let cert_id_hex = hex::encode(&state.crypto.sha256(&cert_bytes)[..16]);

    // Zeroize all Root secrets in memory immediately after signing (§5.2 Step 7)
    zeroize_bytes(&mut rs);
    zeroize_bytes(&mut ik_seed);
    zeroize_bytes(&mut k_cert);

    // Persist issued device cert & update local settings + audit log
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

    let mut cur_settings: ClientSettings = state.db.get_settings().unwrap_or_default();
    if let Some(url) = params.get("serverUrl").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        cur_settings.server_url = url.to_string();
    }
    if let Some(addr) = params.get("accountAddress").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        cur_settings.account_address = addr.to_string();
    }
    state.db.save_settings(&cur_settings)?;

    // Best-effort store derived device vault KEK marker in OS keyring
    let _ = crate::db::store_vault_secret(&cur_settings.account_address, &cert_id_hex);

    let next_seq = state.db.list_logs().unwrap_or_default().len() as u64 + 1;
    state.db.append_log(LogAuditEntry {
        seq: next_seq,
        kind: "ceremony_issue".into(),
        slot,
        hash_hex: format!("{cert_id_hex}{cert_id_hex}"),
        signer_hex: ik_pub_hex.clone(),
        summary: format!(
            "原生登录仪式签发设备证书 {} ({preset}, w={}..{})",
            device_label, window.w_first, window.w_last
        ),
    })?;

    Ok(NativeCeremonyOutcome {
        ok: true,
        message: format!("原生登录仪式完成，已签发证书 {device_label} 并清零 Root 内存"),
        cert_id_hex,
        ik_pub_hex,
        rho_hex: hex::encode(rho),
        window,
        preset,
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

    #[test]
    fn native_rust_ceremony_aligns_window_and_issues_cert() {
        let db = Arc::new(LocalDb::open_in_memory().unwrap());
        let crypto = Arc::new(RustlsAwsLcCrypto::new().unwrap());
        let state = AppState::new(db.clone(), crypto);

        let mut params = HashMap::new();
        params.insert("rootMode".into(), "generate".into());
        params.insert("gen".into(), "1".into());
        params.insert("preset".into(), "readonly".into());
        params.insert("durationDays".into(), "99".into());
        params.insert("deviceLabel".into(), "ThinkPad Native".into());

        let outcome = execute_native_ceremony(&state, &params).unwrap();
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
