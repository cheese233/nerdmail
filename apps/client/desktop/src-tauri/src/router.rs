//! In-process Hono-style `axum::Router` serving `/local/*` over Tauri's single `local_fetch` IPC command.
//! Zero TCP port opened; 100% unit-testable via `tower::ServiceExt::oneshot`.

use crate::db::LocalDb;
use crate::mail::{build_outbound_mime, sanitize_html};
use crate::models::{
    ActionFeedbackResponse, AuditResponse, BeaconStatus, BootstrapResponse, CertListResponse,
    ClientSettings, ConnectionStatus, CryptoStatus, DeviceCertRecord, LogAuditEntry, MailDetail,
    MailListResponse, MailVerification, ManifestAuditSummary, OutboxEntry, OutboxListResponse,
};
use crate::nmca::{NmCryptoAbi, SharedCrypto};
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD as B64_STD, Engine as _};
use chrono::Utc;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<LocalDb>,
    pub crypto: SharedCrypto,
    pub http: reqwest::Client,
    pub beacon: Arc<Mutex<BeaconStatus>>,
    pub connection: Arc<Mutex<ConnectionStatus>>,
}

impl AppState {
    pub fn new(db: Arc<LocalDb>, crypto: SharedCrypto) -> Self {
        let info = crypto.info();
        let beacon = BeaconStatus {
            slot: 15608491,
            finalized_root_hex: String::new(),
            drift_slots: 0,
            synced: info.aot_nmlc_loaded,
            wasm_mode: if info.aot_nmlc_loaded {
                "nmlc-aot".into()
            } else {
                "rest-unverified".into()
            },
            updated_at: Utc::now().to_rfc3339(),
        };
        let connection = ConnectionStatus {
            state: "reconnecting".into(),
            detail: "连接中...".into(),
        };
        Self {
            db,
            crypto,
            http: reqwest::Client::new(),
            beacon: Arc::new(Mutex::new(beacon)),
            connection: Arc::new(Mutex::new(connection)),
        }
    }

    fn crypto_status(&self) -> CryptoStatus {
        let info = self.crypto.info();
        CryptoStatus {
            abi: 3,
            provider: info.provider.into(),
            pq_kem: if info.aot_nmkem_loaded {
                "mMLKEM768-X25519".into()
            } else {
                "dev-x25519 (nmkem.wasm pending)".into()
            },
            aead: "AES-256-GCM".into(),
            light_client: if info.aot_nmlc_loaded {
                "nmlc-bls12-381".into()
            } else {
                "rest-proxy (nmlc.wasm pending)".into()
            },
        }
    }
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/local/bootstrap", get(get_bootstrap))
        .route("/local/unlock", post(post_unlock))
        .route("/local/lock", post(post_lock))
        .route("/local/folders", get(get_folders))
        .route("/local/mail", get(get_mail_list))
        .route("/local/mail/{id}", get(get_mail_detail).delete(delete_mail))
        .route("/local/mail/{id}/star", post(toggle_star))
        .route("/local/compose", post(post_compose))
        .route("/local/outbox", get(get_outbox))
        .route("/local/outbox/flush", post(flush_outbox))
        .route("/local/certs", get(get_certs).post(issue_cert))
        .route("/local/certs/{id}/revoke", post(revoke_cert))
        .route("/local/ceremony", get(get_ceremony_view))
        .route("/local/ceremony/issue", post(post_ceremony_issue))
        .route("/local/audit", get(get_audit))
        .route("/local/sync", post(post_sync))
        .route("/local/settings", get(get_settings).post(post_settings))
        .with_state(state)
}

fn hx_trigger(value: &'static str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("hx-trigger"),
        HeaderValue::from_static(value),
    );
    headers
}

fn parse_form_or_json(headers: &HeaderMap, body: &[u8]) -> HashMap<String, String> {
    let ct = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if ct.contains("application/json") {
        if let Ok(serde_json::Value::Object(map)) = serde_json::from_slice(body) {
            return map
                .into_iter()
                .filter_map(|(k, v)| match v {
                    serde_json::Value::String(s) => Some((k, s)),
                    serde_json::Value::Bool(b) => Some((k, b.to_string())),
                    serde_json::Value::Number(n) => Some((k, n.to_string())),
                    _ => None,
                })
                .collect();
        }
    }
    serde_urlencoded::from_bytes::<Vec<(String, String)>>(body)
        .unwrap_or_default()
        .into_iter()
        .collect()
}

fn split_addrs(raw: &str) -> Vec<String> {
    raw.split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

fn resolve_effective_settings(mut settings: ClientSettings) -> ClientSettings {
    let effective = if settings.use_system_accent {
        crate::theme::detect_system_accent_color()
            .unwrap_or_else(|| crate::theme::normalize_hex_color(&settings.accent_color))
    } else {
        crate::theme::normalize_hex_color(&settings.accent_color)
    };
    settings.effective_accent_color = effective;
    settings
}

#[derive(Deserialize)]
struct BootstrapQuery {
    #[serde(rename = "replyTo")]
    reply_to: Option<String>,
}

async fn get_bootstrap(
    State(state): State<AppState>,
    Query(query): Query<BootstrapQuery>,
) -> impl IntoResponse {
    let settings = resolve_effective_settings(state.db.get_settings().unwrap_or_default());
    let folders = state.db.folder_summaries().unwrap_or_default();
    let outbox_pending = state
        .db
        .list_outbox()
        .unwrap_or_default()
        .into_iter()
        .filter(|(e, _)| e.status != "sent")
        .count();
    let beacon = state.beacon.lock().unwrap().clone();
    let connection = if settings.offline_mode {
        ConnectionStatus {
            state: "offline".into(),
            detail: "离线模式".into(),
        }
    } else {
        state.connection.lock().unwrap().clone()
    };
    let mut val = serde_json::to_value(BootstrapResponse {
        backend: "tauri".into(),
        unlocked: state.db.is_unlocked(),
        needs_setup: false,
        settings,
        folders,
        beacon,
        crypto: state.crypto_status(),
        outbox_pending,
        connection,
    })
    .unwrap();
    if let Some(reply_id) = query.reply_to {
        if let Ok(Some(orig)) = state.db.get_mail(&reply_id) {
            let subj = if orig.subject.to_lowercase().starts_with("re:") {
                orig.subject.clone()
            } else {
                format!("Re: {}", orig.subject)
            };
            val["composeDefaults"] = serde_json::json!({
                "to": orig.from_address,
                "subject": subj,
                "body": format!("\n\n--- 原邮件 ({}) ---\n{}", orig.from_name, orig.text_plain),
            });
        }
    }
    Json(val)
}

async fn post_unlock(State(state): State<AppState>) -> impl IntoResponse {
    let _ = state.db.set_unlocked(true);
    (
        hx_trigger("nm:refresh"),
        Json(ActionFeedbackResponse {
            ok: true,
            message: "本地密钥库已解锁".into(),
            severity: "success".into(),
            id: None,
        }),
    )
}

async fn post_lock(State(state): State<AppState>) -> impl IntoResponse {
    let _ = state.db.set_unlocked(false);
    (
        hx_trigger("nm:refresh"),
        Json(ActionFeedbackResponse {
            ok: true,
            message: "本地密钥库已锁定".into(),
            severity: "info".into(),
            id: None,
        }),
    )
}

async fn get_folders(State(state): State<AppState>) -> impl IntoResponse {
    let folders = state.db.folder_summaries().unwrap_or_default();
    Json(serde_json::json!({ "folders": folders }))
}

#[derive(Deserialize)]
struct MailListQuery {
    folder: Option<String>,
    q: Option<String>,
}

async fn get_mail_list(
    State(state): State<AppState>,
    Query(query): Query<MailListQuery>,
) -> impl IntoResponse {
    let folder = match query.folder.as_deref() {
        Some(f @ ("inbox" | "sent" | "drafts" | "scheduled" | "outbox" | "archive" | "trash")) => {
            f.to_string()
        }
        _ => "inbox".to_string(),
    };
    let folder_label = match folder.as_str() {
        "sent" => "已发送",
        "drafts" => "草稿箱",
        "scheduled" => "定时发送",
        "outbox" => "离线队列",
        "archive" => "归档",
        "trash" => "回收站",
        _ => "收件箱",
    }
    .to_string();
    let q = query.q.unwrap_or_default();
    let items = state.db.list_mails(&folder, &q).unwrap_or_default();
    Json(MailListResponse {
        folder,
        folder_label,
        query: q,
        total: items.len(),
        items,
    })
}

async fn get_mail_detail(State(state): State<AppState>, Path(id): Path<String>) -> impl IntoResponse {
    let settings = resolve_effective_settings(state.db.get_settings().unwrap_or_default());
    match state.db.get_mail(&id) {
        Ok(Some(mut mail)) => {
            let mut headers = HeaderMap::new();
            if mail.unread {
                mail.unread = false;
                let _ = state.db.upsert_mail(&mail);
                headers = hx_trigger("nm:refresh");
            }
            mail.frame_css = Some(crate::theme::build_mail_frame_css(
                &settings.theme,
                &settings.effective_accent_color,
            ));
            (StatusCode::OK, headers, Json(serde_json::to_value(mail).unwrap())).into_response()
        }
        _ => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "not_found", "message": "邮件不存在" })),
        )
            .into_response(),
    }
}

async fn toggle_star(State(state): State<AppState>, Path(id): Path<String>) -> impl IntoResponse {
    let Ok(Some(mut mail)) = state.db.get_mail(&id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(ActionFeedbackResponse {
                ok: false,
                message: "邮件不存在".into(),
                severity: "error".into(),
                id: None,
            }),
        )
            .into_response();
    };
    mail.starred = !mail.starred;
    let msg = if mail.starred { "已加星标" } else { "已取消星标" };
    let _ = state.db.upsert_mail(&mail);
    let state_clone = state.clone();
    let id_clone = id.clone();
    let starred_val = mail.starred;
    tokio::spawn(async move {
        push_state_op(&state_clone, &id_clone, None, Some(starred_val), None, false).await;
    });
    (
        StatusCode::OK,
        hx_trigger("nm:refresh"),
        Json(ActionFeedbackResponse {
            ok: true,
            message: msg.into(),
            severity: "info".into(),
            id: Some(id),
        }),
    )
        .into_response()
}

async fn delete_mail(State(state): State<AppState>, Path(id): Path<String>) -> impl IntoResponse {
    let Ok(Some(mut mail)) = state.db.get_mail(&id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(ActionFeedbackResponse {
                ok: false,
                message: "邮件不存在".into(),
                severity: "error".into(),
                id: None,
            }),
        )
            .into_response();
    };
    let (msg, permanently_deleted, next_folder) = if mail.folder == "trash" {
        let _ = state.db.delete_mail(&id);
        let mut deleted: Vec<String> = state
            .db
            .get_kv("deleted_mail_ids")
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        if !deleted.iter().any(|x| x == &id) {
            deleted.push(id.clone());
            if let Ok(json) = serde_json::to_string(&deleted) {
                let _ = state.db.set_kv("deleted_mail_ids", &json);
            }
        }
        ("已永久删除", true, None)
    } else {
        mail.folder = "trash".into();
        let _ = state.db.upsert_mail(&mail);
        ("已移入回收站", false, Some("trash".to_string()))
    };
    let state_clone = state.clone();
    let id_clone = id.clone();
    tokio::spawn(async move {
        push_state_op(&state_clone, &id_clone, next_folder.as_deref(), None, None, permanently_deleted).await;
    });
    (
        StatusCode::OK,
        hx_trigger("nm:refresh, nm:mail-deleted"),
        Json(ActionFeedbackResponse {
            ok: true,
            message: msg.into(),
            severity: "info".into(),
            id: Some(id),
        }),
    )
        .into_response()
}

async fn try_deliver_remote(
    state: &AppState,
    entry: &OutboxEntry,
    raw_mime: &str,
    settings: &ClientSettings,
) -> Result<(), String> {
    if settings.offline_mode {
        return Err("当前处于离线模式，已保留在本地队列".into());
    }
    let slot = state.beacon.lock().unwrap().slot;
    let path = format!("/api/o/out/{}", entry.id);
    let mut payload = serde_json::json!({
        "envelope": {
            "mail_from": settings.account_address,
            "rcpt_to": entry.to,
        },
        "signed_mime": B64_STD.encode(raw_mime.as_bytes()),
    });
    if let Some(hold_iso) = &entry.hold_until_iso {
        if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(hold_iso) {
            payload["hold_until"] = serde_json::json!(dt.timestamp());
        }
    }
    let body_bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let (auth_h, sig_h) = state
        .crypto
        .sign_request_headers("PUT", &path, &body_bytes, slot)?;
    let url = format!("{}{}", settings.server_url.trim_end_matches('/'), path);
    let resp = state
        .http
        .put(&url)
        .header("content-type", "application/json")
        .header("x-nm-auth", auth_h)
        .header("x-nm-sig", sig_h)
        .body(body_bytes)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("Worker 返回 HTTP {}", resp.status().as_u16()));
    }
    Ok(())
}

async fn post_compose(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    let params = parse_form_or_json(&headers, &body);
    let settings = state.db.get_settings().unwrap_or_default();
    let to = split_addrs(params.get("to").map(String::as_str).unwrap_or(""));
    let cc = split_addrs(params.get("cc").map(String::as_str).unwrap_or(""));
    let subject = params
        .get("subject")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("(无主题)")
        .to_string();
    let text = params.get("body").cloned().unwrap_or_default();
    let mode = params.get("mode").map(String::as_str).unwrap_or("send");
    let hold_until = params
        .get("holdUntil")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if to.is_empty() && mode != "draft" {
        return (
            StatusCode::BAD_REQUEST,
            Json(ActionFeedbackResponse {
                ok: false,
                message: "请填写至少一个收件人".into(),
                severity: "warning".into(),
                id: None,
            }),
        )
            .into_response();
    }

    let id = format!("nm-{}", uuid::Uuid::new_v4().simple());
    let now_iso = Utc::now().to_rfc3339();
    let raw_mime = build_outbound_mime(
        &settings.display_name,
        &settings.account_address,
        if to.is_empty() {
            std::slice::from_ref(&settings.account_address)
        } else {
            &to
        },
        &cc,
        &subject,
        &text,
    )
    .unwrap_or_default();

    let folder = match mode {
        "draft" => "drafts",
        "schedule" => "scheduled",
        _ => "sent",
    }
    .to_string();
    let slot = state.beacon.lock().unwrap().slot;
    let mail = MailDetail {
        id: id.clone(),
        thread_id: format!("thread-{id}"),
        folder,
        from_name: settings.display_name.clone(),
        from_address: settings.account_address.clone(),
        to: to.clone(),
        cc,
        subject: subject.clone(),
        snippet: text.chars().take(120).collect(),
        date_iso: now_iso.clone(),
        date_short: "刚刚".into(),
        unread: false,
        starred: false,
        has_attachments: false,
        encrypted_nmc3: true,
        dkim_status: "verified".into(),
        hold_until_iso: hold_until.clone(),
        html_safe: sanitize_html(&format!("<p>{}</p>", text.replace('\n', "<br/>"))),
        text_plain: text,
        frame_css: None,
        attachments: vec![],
        verification: MailVerification {
            nmc3_valid: true,
            dkim_status: "verified".into(),
            dkim_domain: settings
                .account_address
                .split('@')
                .nth(1)
                .unwrap_or("nerdmail.local")
                .into(),
            dkim_selector: "nm2026q4".into(),
            beacon_slot: slot,
            cert_id_hex: hex::encode(state.crypto.device_cert_id()),
            summary: "Tauri Rust 本地已构造 MIME 并签名".into(),
        },
    };
    let _ = state.db.upsert_mail(&mail);

    let (msg, severity) = if mode == "draft" {
        ("已保存草稿到本地 SQLite".to_string(), "success".to_string())
    } else {
        let mut entry = OutboxEntry {
            id: id.clone(),
            to,
            subject,
            created_at_iso: now_iso,
            hold_until_iso: hold_until.clone(),
            status: if mode == "schedule" {
                "scheduled".into()
            } else {
                "queued".into()
            },
            attempts: 1,
            last_error: None,
        };
        match try_deliver_remote(&state, &entry, &raw_mime, &settings).await {
            Ok(()) => {
                entry.status = if mode == "schedule" {
                    "scheduled".into()
                } else {
                    "sent".into()
                };
                let _ = state.db.upsert_outbox(&entry, &raw_mime);
                (
                    if mode == "schedule" {
                        "已提交定时发送任务".into()
                    } else {
                        "邮件已签名并发送".into()
                    },
                    "success".into(),
                )
            }
            Err(err) => {
                entry.last_error = Some(err.clone());
                let _ = state.db.upsert_outbox(&entry, &raw_mime);
                (format!("已加入离线发件队列（{err}）"), "warning".into())
            }
        }
    };

    (
        StatusCode::OK,
        hx_trigger("nm:refresh"),
        Json(ActionFeedbackResponse {
            ok: true,
            message: msg,
            severity,
            id: Some(id),
        }),
    )
        .into_response()
}

async fn get_outbox(State(state): State<AppState>) -> impl IntoResponse {
    let items: Vec<OutboxEntry> = state
        .db
        .list_outbox()
        .unwrap_or_default()
        .into_iter()
        .map(|(e, _)| e)
        .collect();
    let pending_count = items.iter().filter(|e| e.status != "sent").count();
    Json(OutboxListResponse {
        items,
        pending_count,
    })
}

async fn flush_outbox(State(state): State<AppState>) -> impl IntoResponse {
    let settings = state.db.get_settings().unwrap_or_default();
    let entries = state.db.list_outbox().unwrap_or_default();
    let mut total = 0usize;
    let mut sent = 0usize;
    for (mut entry, raw_mime) in entries {
        if entry.status == "queued" || entry.status == "failed" {
            total += 1;
            entry.attempts += 1;
            match try_deliver_remote(&state, &entry, &raw_mime, &settings).await {
                Ok(()) => {
                    entry.status = "sent".into();
                    entry.last_error = None;
                    sent += 1;
                }
                Err(e) => {
                    entry.status = "failed".into();
                    entry.last_error = Some(e);
                }
            }
            let _ = state.db.upsert_outbox(&entry, &raw_mime);
        }
    }
    (
        hx_trigger("nm:refresh"),
        Json(ActionFeedbackResponse {
            ok: true,
            message: if total == 0 {
                "队列为空".into()
            } else {
                format!("已重试 {total} 封，成功 {sent} 封")
            },
            severity: if sent == total { "success" } else { "warning" }.into(),
            id: None,
        }),
    )
}

async fn get_certs(State(state): State<AppState>) -> impl IntoResponse {
    let items = state.db.list_certs().unwrap_or_default();
    Json(CertListResponse {
        root_ik_pub_hex: hex::encode(state.crypto.device_pub_bytes()),
        items,
    })
}

async fn issue_cert(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    let params = parse_form_or_json(&headers, &body);
    let label = params
        .get("label")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("New Device")
        .to_string();
    let permissions = split_addrs(
        params
            .get("permissions")
            .map(String::as_str)
            .unwrap_or("read,write,send"),
    );
    let rand_bytes = state.crypto.random(16).unwrap_or_else(|_| vec![0u8; 16]);
    let cert_id_hex = hex::encode(rand_bytes);
    let slot = state.beacon.lock().unwrap().slot;
    let rec = DeviceCertRecord {
        cert_id_hex: cert_id_hex.clone(),
        label: label.clone(),
        pub_key_hex: hex::encode(state.crypto.device_pub_bytes()),
        permissions,
        issued_slot: slot,
        not_after_slot: slot + 600_000,
        status: "active".into(),
        is_current_device: false,
    };
    let _ = state.db.upsert_cert(&rec);
    let next_seq = state.db.list_logs().unwrap_or_default().len() as u64 + 1;
    let _ = state.db.append_log(LogAuditEntry {
        seq: next_seq,
        kind: "cert_add".into(),
        slot,
        hash_hex: format!("{cert_id_hex}{cert_id_hex}"),
        signer_hex: "root_ik_ed25519".into(),
        summary: format!("签发设备证书 {label}"),
    });
    (
        hx_trigger("nm:refresh"),
        Json(ActionFeedbackResponse {
            ok: true,
            message: format!("已签发设备证书：{label}"),
            severity: "success".into(),
            id: Some(cert_id_hex),
        }),
    )
}

async fn revoke_cert(State(state): State<AppState>, Path(id): Path<String>) -> impl IntoResponse {
    let certs = state.db.list_certs().unwrap_or_default();
    let Some(mut cert) = certs.into_iter().find(|c| c.cert_id_hex == id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(ActionFeedbackResponse {
                ok: false,
                message: "证书不存在".into(),
                severity: "error".into(),
                id: None,
            }),
        )
            .into_response();
    };
    cert.status = "revoked".into();
    let label = cert.label.clone();
    let _ = state.db.upsert_cert(&cert);
    let slot = state.beacon.lock().unwrap().slot;
    let next_seq = state.db.list_logs().unwrap_or_default().len() as u64 + 1;
    let _ = state.db.append_log(LogAuditEntry {
        seq: next_seq,
        kind: "cert_revoke".into(),
        slot,
        hash_hex: format!("{id}{id}").chars().take(64).collect(),
        signer_hex: "root_ik_ed25519".into(),
        summary: format!("吊销设备证书 {label}"),
    });
    (
        StatusCode::OK,
        hx_trigger("nm:refresh"),
        Json(ActionFeedbackResponse {
            ok: true,
            message: format!("已吊销证书：{label}"),
            severity: "warning".into(),
            id: Some(id),
        }),
    )
        .into_response()
}

async fn get_ceremony_view(State(state): State<AppState>) -> impl IntoResponse {
    let settings = resolve_effective_settings(state.db.get_settings().unwrap_or_default());
    let slot = state.beacon.lock().unwrap().slot;
    let default_window = crate::ceremony::align_device_window(slot, 30.0);
    Json(serde_json::json!({
        "mode": "native",
        "slot": slot,
        "defaultWindow": default_window,
        "devicePubHex": hex::encode(state.crypto.device_pub_bytes()),
        "serverUrl": settings.server_url,
        "accountAddress": settings.account_address,
    }))
}

async fn post_ceremony_issue(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    let params = parse_form_or_json(&headers, &body);
    match crate::ceremony::execute_native_ceremony(&state, &params).await {
        Ok(outcome) => (
            StatusCode::OK,
            hx_trigger("nm:refresh"),
            Json(serde_json::to_value(outcome).unwrap()),
        )
            .into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "message": err })),
        )
            .into_response(),
    }
}

async fn get_audit(State(state): State<AppState>) -> impl IntoResponse {
    let settings = state.db.get_settings().unwrap_or_default();
    let logs = state.db.list_logs().unwrap_or_default();
    let beacon = state.beacon.lock().unwrap().clone();
    let head = logs
        .first()
        .map(|l| l.hash_hex.clone())
        .unwrap_or_else(|| "0".repeat(64));
    Json(AuditResponse {
        beacon,
        crypto: state.crypto_status(),
        manifest: ManifestAuditSummary {
            generation: 1,
            seq: logs.len() as u64,
            ik_pub_hex: hex::encode(state.crypto.device_pub_bytes()),
            head_hash_hex: head,
            domains: vec![settings
                .account_address
                .split('@')
                .nth(1)
                .unwrap_or("nerdmail.local")
                .into()],
        },
        log_entries: logs,
    })
}

async fn signed_remote_get(
    state: &AppState,
    base_url: &str,
    path: &str,
    slot: u64,
) -> Option<reqwest::Response> {
    let (auth_h, sig_h) = state.crypto.sign_request_headers("GET", path, &[], slot).ok()?;
    state
        .http
        .get(format!("{base_url}{path}"))
        .header("x-nm-auth", auth_h)
        .header("x-nm-sig", sig_h)
        .send()
        .await
        .ok()
}

pub async fn sync_remote_inbox(state: &AppState, settings: &ClientSettings) -> bool {
    if settings.offline_mode {
        return false;
    }
    let base_url = settings.server_url.trim_end_matches('/');
    let slot = state.beacon.lock().unwrap().slot;
    let Some(list_resp) = signed_remote_get(state, base_url, "/api/list/mail%2Fmeta", slot).await else {
        return false;
    };
    if !list_resp.status().is_success() {
        return false;
    }
    let Ok(list_json) = list_resp.json::<serde_json::Value>().await else {
        return false;
    };
    let Some(items) = list_json.get("items").and_then(|v| v.as_array()) else {
        return false;
    };

    let deleted_ids: std::collections::HashSet<String> = state
        .db
        .get_kv("deleted_mail_ids")
        .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
        .unwrap_or_default()
        .into_iter()
        .collect();
    let mut mkem_cache: HashMap<String, Vec<u8>> = HashMap::new();
    let mut added = false;

    for item in items {
        let Some(mail_id) = item.get("id").and_then(|v| v.as_str()) else { continue };
        if deleted_ids.contains(mail_id) {
            continue;
        }
        if matches!(state.db.get_mail(mail_id), Ok(Some(_))) {
            continue;
        }
        let s_created = item.get("s_created").and_then(|v| v.as_u64()).unwrap_or(slot);

        let body_path = format!("/api/o/mail/{mail_id}/body");
        let Some(body_resp) = signed_remote_get(state, base_url, &body_path, slot).await else {
            continue;
        };
        if !body_resp.status().is_success() {
            continue;
        }
        let Ok(body_wire) = body_resp.bytes().await else { continue };

        if let Ok(grps) = crate::nmca::RustlsAwsLcCrypto::extract_nmc3_mkem_groups(&body_wire) {
            for grp in grps {
                if !mkem_cache.contains_key(&grp) {
                    let mkem_path = format!("/api/o/mkem/{grp}");
                    if let Some(mr) = signed_remote_get(state, base_url, &mkem_path, slot).await {
                        if mr.status().is_success() {
                            if let Ok(mb) = mr.bytes().await {
                                mkem_cache.insert(grp, mb.to_vec());
                            }
                        }
                    }
                }
            }
        }

        let Ok(body_plain) = state.crypto.open_nmc3_with_mkem_verified(
            &body_wire,
            &mkem_cache,
            &crate::nmca::Nmc3VerifyOpts {
                expected_ctx: Some("mail/body"),
                ..Default::default()
            },
        ) else {
            continue;
        };
        let Some(parsed) = crate::mail::parse_raw_mime(&body_plain) else {
            continue;
        };
        let now_iso = chrono::Utc::now().to_rfc3339();
        let snippet: String = parsed.text_plain.chars().take(140).collect();
        let html_safe = if parsed.html_safe.is_empty() {
            crate::mail::sanitize_html(&format!("<p>{}</p>", parsed.text_plain.replace('\n', "<br/>")))
        } else {
            parsed.html_safe
        };
        let mail = MailDetail {
            id: mail_id.to_string(),
            thread_id: format!("thread-{mail_id}"),
            folder: "inbox".into(),
            from_name: parsed.from_name,
            from_address: parsed.from_address.clone(),
            to: vec![settings.account_address.clone()],
            cc: vec![],
            subject: parsed.subject,
            snippet,
            date_iso: now_iso,
            date_short: "刚刚".into(),
            unread: true,
            starred: false,
            has_attachments: false,
            encrypted_nmc3: true,
            dkim_status: "unverified".into(),
            hold_until_iso: None,
            html_safe,
            text_plain: parsed.text_plain,
            frame_css: None,
            attachments: vec![],
            verification: MailVerification {
                nmc3_valid: true,
                dkim_status: "unverified".into(),
                dkim_domain: String::new(),
                dkim_selector: String::new(),
                beacon_slot: s_created,
                cert_id_hex: hex::encode(state.crypto.device_cert_id()),
                summary: "已解密，尚未验证 DKIM 签名".into(),
            },
        };
        if state.db.upsert_mail(&mail).is_ok() {
            added = true;
        }
    }
    let state_changed = pull_remote_state(state, settings).await;
    added || state_changed
}

/// §14.3 Push an encrypted `state/{cert}/{seq}` operation sealed with the secret state vault key.
async fn push_state_op(
    state: &AppState,
    mail_id: &str,
    folder: Option<&str>,
    starred: Option<bool>,
    unread: Option<bool>,
    deleted: bool,
) {
    if !state.crypto.has_state_vault_secret() {
        return;
    }
    let settings = state.db.get_settings().unwrap_or_default();
    if settings.offline_mode || settings.server_url.trim().is_empty() {
        return;
    }
    let seq: u64 = state
        .db
        .get_kv("state_seq")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
        + 1;
    let _ = state.db.set_kv("state_seq", &seq.to_string());
    let slot = state.beacon.lock().unwrap().slot;
    let ts = chrono::Utc::now().timestamp_millis() as u64;

    let mut entries = vec![
        (ciborium::Value::Text("ts".into()), ciborium::Value::Integer(ts.into())),
        (ciborium::Value::Text("mail_id".into()), ciborium::Value::Text(mail_id.into())),
    ];
    if let Some(f) = folder {
        entries.push((ciborium::Value::Text("folder".into()), ciborium::Value::Text(f.into())));
    }
    if let Some(st) = starred {
        entries.push((ciborium::Value::Text("starred".into()), ciborium::Value::Bool(st)));
    }
    if let Some(u) = unread {
        entries.push((ciborium::Value::Text("unread".into()), ciborium::Value::Bool(u)));
    }
    if deleted {
        entries.push((ciborium::Value::Text("deleted".into()), ciborium::Value::Bool(true)));
    }
    let mut plain = Vec::new();
    if ciborium::into_writer(&ciborium::Value::Map(entries), &mut plain).is_err() {
        return;
    }
    let Ok(sealed) = state.crypto.seal_nmc3_with_vault("state/op", &plain, slot) else {
        return;
    };
    let cert_hex = hex::encode(state.crypto.device_cert_id());
    let req_path = format!("/api/o/state/{cert_hex}/{seq}");
    let Ok((auth_hdr, sig_hdr)) = state.crypto.sign_request_headers("PUT", &req_path, &sealed, slot) else {
        return;
    };
    let base_url = settings.server_url.trim_end_matches('/');
    let _ = state
        .http
        .put(format!("{base_url}{req_path}"))
        .header("Content-Type", "application/octet-stream")
        .header("X-NM-Auth", auth_hdr)
        .header("X-NM-Sig", sig_hdr)
        .body(sealed)
        .send()
        .await;
}

/// §14.3 Pull and merge remote encrypted `state/{cert}/{seq}` operations using LWW timestamps.
async fn pull_remote_state(state: &AppState, settings: &ClientSettings) -> bool {
    if !state.crypto.has_state_vault_secret() || settings.offline_mode {
        return false;
    }
    let base_url = settings.server_url.trim_end_matches('/');
    let slot = state.beacon.lock().unwrap().slot;
    let Some(resp) = signed_remote_get(state, base_url, "/api/list/state", slot).await else {
        return false;
    };
    if !resp.status().is_success() {
        return false;
    }
    let Ok(list_json) = resp.json::<serde_json::Value>().await else {
        return false;
    };
    let Some(items) = list_json.get("items").and_then(|v| v.as_array()) else {
        return false;
    };
    let mut applied: std::collections::HashSet<String> = state
        .db
        .get_kv("applied_state_keys")
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let mut lww: std::collections::HashMap<String, u64> = state
        .db
        .get_kv("state_lww_ts")
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let mut changed = false;

    for item in items {
        let Some(key) = item.get("key").and_then(|v| v.as_str()) else { continue };
        if applied.contains(key) {
            continue;
        }
        let Some(obj_resp) = signed_remote_get(state, base_url, &format!("/api/o/{key}"), slot).await else {
            continue;
        };
        if !obj_resp.status().is_success() {
            continue;
        }
        let Ok(wire) = obj_resp.bytes().await else { continue };
        let Ok(plain) = state.crypto.open_nmc3_with_vault(
            &wire,
            &crate::nmca::Nmc3VerifyOpts {
                expected_ctx: Some("state/op"),
                ..Default::default()
            },
        ) else {
            continue;
        };
        let Ok(ciborium::Value::Map(m)) = ciborium::from_reader::<ciborium::Value, _>(plain.as_slice()) else {
            applied.insert(key.to_string());
            continue;
        };
        let mut mail_id = String::new();
        let mut ts = 0u64;
        let mut folder: Option<String> = None;
        let mut starred: Option<bool> = None;
        let mut unread: Option<bool> = None;
        let mut deleted = false;
        for (k, v) in m {
            if let ciborium::Value::Text(ks) = k {
                match ks.as_str() {
                    "mail_id" => if let ciborium::Value::Text(s) = v { mail_id = s; },
                    "ts" => if let ciborium::Value::Integer(n) = v { ts = i128::from(n) as u64; },
                    "folder" => if let ciborium::Value::Text(s) = v { folder = Some(s); },
                    "starred" => if let ciborium::Value::Bool(b) = v { starred = Some(b); },
                    "unread" => if let ciborium::Value::Bool(b) = v { unread = Some(b); },
                    "deleted" => if let ciborium::Value::Bool(b) = v { deleted = b; },
                    _ => {}
                }
            }
        }
        if !mail_id.is_empty() && ts >= *lww.get(&mail_id).unwrap_or(&0) {
            lww.insert(mail_id.clone(), ts);
            if deleted {
                let _ = state.db.delete_mail(&mail_id);
                changed = true;
            } else if let Ok(Some(mut existing)) = state.db.get_mail(&mail_id) {
                if let Some(f) = folder { existing.folder = f; }
                if let Some(st) = starred { existing.starred = st; }
                if let Some(u) = unread { existing.unread = u; }
                let _ = state.db.upsert_mail(&existing);
                changed = true;
            }
        }
        applied.insert(key.to_string());
    }
    if let Ok(json) = serde_json::to_string(&applied) {
        let _ = state.db.set_kv("applied_state_keys", &json);
    }
    if let Ok(json) = serde_json::to_string(&lww) {
        let _ = state.db.set_kv("state_lww_ts", &json);
    }
    changed
}

pub async fn run_silent_sync(state: &AppState) -> bool {
    let settings = state.db.get_settings().unwrap_or_default();
    let prev_conn = state.connection.lock().unwrap().clone();
    if settings.offline_mode {
        let next = ConnectionStatus {
            state: "offline".into(),
            detail: "离线模式".into(),
        };
        *state.connection.lock().unwrap() = next.clone();
        return next != prev_conn;
    }
    let mut changed = false;
    let url = format!("{}/health", settings.server_url.trim_end_matches('/'));
    match state.http.get(&url).send().await {
        Ok(resp) if resp.status().is_success() => {
            *state.connection.lock().unwrap() = ConnectionStatus {
                state: "online".into(),
                detail: String::new(),
            };
            if let Ok(v) = resp.json::<serde_json::Value>().await {
                if let Some(slot) = v.get("slot").and_then(|s| s.as_u64()) {
                    let mut b = state.beacon.lock().unwrap();
                    if slot != b.slot {
                        b.slot = slot;
                        changed = true;
                    }
                }
            }
            // Pull new encrypted inbound mails from Worker and decrypt locally
            if sync_remote_inbox(state, &settings).await {
                changed = true;
            }
            // Silently flush queued offline outbox items when reachable
            for (mut entry, raw_mime) in state.db.list_outbox().unwrap_or_default() {
                if entry.status == "queued" || entry.status == "failed" {
                    entry.attempts += 1;
                    if try_deliver_remote(state, &entry, &raw_mime, &settings)
                        .await
                        .is_ok()
                    {
                        entry.status = "sent".into();
                        entry.last_error = None;
                        let _ = state.db.upsert_outbox(&entry, &raw_mime);
                        changed = true;
                    }
                }
            }
        }
        Ok(resp) => {
            *state.connection.lock().unwrap() = ConnectionStatus {
                state: "offline".into(),
                detail: format!("未连接 ({})", resp.status().as_u16()),
            };
        }
        Err(_) => {
            *state.connection.lock().unwrap() = ConnectionStatus {
                state: "offline".into(),
                detail: "未连接".into(),
            };
        }
    }
    changed || *state.connection.lock().unwrap() != prev_conn
}

async fn post_sync(State(state): State<AppState>) -> impl IntoResponse {
    let changed = run_silent_sync(&state).await;
    let headers = if changed {
        hx_trigger("nm:refresh")
    } else {
        HeaderMap::new()
    };
    (
        headers,
        Json(ActionFeedbackResponse {
            ok: true,
            message: "auto-sync".into(),
            severity: "info".into(),
            id: None,
        }),
    )
}

async fn get_settings(State(state): State<AppState>) -> impl IntoResponse {
    let settings = resolve_effective_settings(state.db.get_settings().unwrap_or_default());
    Json(settings)
}

async fn post_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    let cur = state.db.get_settings().unwrap_or_default();
    let params = parse_form_or_json(&headers, &body);
    let use_system_accent = params.get("useSystemAccent").map(String::as_str) == Some("true");
    let raw_accent = params
        .get("accentColor")
        .cloned()
        .unwrap_or(cur.accent_color);
    let effective_accent_color = if use_system_accent {
        crate::theme::detect_system_accent_color()
            .unwrap_or_else(|| crate::theme::normalize_hex_color(&raw_accent))
    } else {
        crate::theme::normalize_hex_color(&raw_accent)
    };
    let next = ClientSettings {
        theme: params.get("theme").cloned().unwrap_or(cur.theme),
        accent_color: raw_accent,
        use_system_accent,
        effective_accent_color,
        server_url: params.get("serverUrl").cloned().unwrap_or(cur.server_url),
        account_address: params
            .get("accountAddress")
            .cloned()
            .unwrap_or(cur.account_address),
        display_name: params
            .get("displayName")
            .cloned()
            .unwrap_or(cur.display_name),
        sync_interval_sec: params
            .get("syncIntervalSec")
            .and_then(|s| s.parse().ok())
            .unwrap_or(cur.sync_interval_sec),
        shortcuts_enabled: params.get("shortcutsEnabled").map(String::as_str) == Some("true"),
        offline_mode: params.get("offlineMode").map(String::as_str) == Some("true"),
    };
    let _ = state.db.save_settings(&next);
    (
        hx_trigger("nm:settings-changed, nm:refresh"),
        Json(ActionFeedbackResponse {
            ok: true,
            message: "设置已保存".into(),
            severity: "success".into(),
            id: None,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nmca::RustlsAwsLcCrypto;
    use axum::body::Body;
    use http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[tokio::test]
    async fn in_process_axum_router_handles_bootstrap_fts_and_certs() {
        let db = Arc::new(LocalDb::open_in_memory().unwrap());
        let crypto = Arc::new(RustlsAwsLcCrypto::new().unwrap());
        let router = build_router(AppState::new(db, crypto));

        let resp = router
            .clone()
            .oneshot(Request::builder().uri("/local/bootstrap").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let boot: BootstrapResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(boot.backend, "tauri");
        assert!(!boot.folders.is_empty());

        let search_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/local/mail?q=Beacon")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(search_resp.status(), StatusCode::OK);
        let search_bytes = search_resp.into_body().collect().await.unwrap().to_bytes();
        let list: MailListResponse = serde_json::from_slice(&search_bytes).unwrap();
        assert!(list.total >= 1);

        let cert_resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/local/certs")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from("label=Laptop&permissions=read,send"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cert_resp.status(), StatusCode::OK);
        assert_eq!(cert_resp.headers().get("hx-trigger").unwrap(), "nm:refresh");
    }
}
