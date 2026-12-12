//! Background WebSocket (`/ws`) realtime subscriber for `apps/worker`'s `RealtimeHubDO`.
//! Connects using `tokio-tungstenite` over `rustls`, updates local Beacon/Log state on push frames,
//! and emits `nm:realtime` to the Tauri webview so htmx refreshes live.

use crate::models::{ConnectionStatus, LogAuditEntry};
use crate::router::AppState;
use futures_util::StreamExt;
use serde::Deserialize;
use std::time::Duration;
use tauri::{AppHandle, Emitter};
use tokio_tungstenite::connect_async;

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum RealtimeEvent {
    Object {
        ns: String,
        id: String,
        #[serde(rename = "sCreated")]
        s_created: u64,
    },
    Log {
        seq: u64,
        #[serde(rename = "headHex")]
        head_hex: String,
    },
}

fn to_ws_url(server_url: &str) -> String {
    let trimmed = server_url.trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix("https://") {
        format!("wss://{rest}/ws")
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        format!("ws://{rest}/ws")
    } else {
        format!("ws://{trimmed}/ws")
    }
}

pub fn spawn_realtime_worker(app: AppHandle, state: AppState) {
    // 1. Quiet periodic background sync + offline outbox auto-flush
    let sync_app = app.clone();
    let sync_state = state.clone();
    tauri::async_runtime::spawn(async move {
        loop {
            if crate::router::run_silent_sync(&sync_state).await {
                let _ = sync_app.emit("nm:realtime", serde_json::json!({ "type": "sync" }));
            }
            let interval = sync_state
                .db
                .get_settings()
                .map(|s| s.sync_interval_sec.clamp(10, 300))
                .unwrap_or(30);
            tokio::time::sleep(Duration::from_secs(interval)).await;
        }
    });

    // 2. Persistent /ws subscriber with exponential backoff
    tauri::async_runtime::spawn(async move {
        let mut backoff_secs = 2u64;
        loop {
            let settings = state.db.get_settings().unwrap_or_default();
            if settings.offline_mode {
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
            let ws_url = to_ws_url(&settings.server_url);
            match connect_async(&ws_url).await {
                Ok((mut ws_stream, _)) => {
                    backoff_secs = 2;
                    set_connection(&app, &state, "online", "");
                    if crate::router::run_silent_sync(&state).await {
                        let _ = app.emit("nm:realtime", serde_json::json!({ "type": "sync" }));
                    }
                    while let Some(msg) = ws_stream.next().await {
                        let Ok(frame) = msg else { break };
                        if !frame.is_text() {
                            continue;
                        }
                        let Ok(text) = frame.to_text() else { continue };
                        if let Ok(evt) = serde_json::from_str::<RealtimeEvent>(text) {
                            handle_event(&app, &state, evt);
                        }
                    }
                    set_connection(&app, &state, "offline", "未连接");
                }
                Err(_) => {
                    set_connection(&app, &state, "offline", "未连接");
                    tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                    backoff_secs = (backoff_secs * 2).min(30);
                }
            }
        }
    });
}

fn set_connection(app: &AppHandle, state: &AppState, conn_state: &str, detail: &str) {
    let next = ConnectionStatus {
        state: conn_state.into(),
        detail: detail.into(),
    };
    let mut guard = state.connection.lock().unwrap();
    if *guard != next {
        *guard = next;
        drop(guard);
        let _ = app.emit("nm:realtime", serde_json::json!({ "type": "status" }));
    }
}

fn handle_event(app: &AppHandle, state: &AppState, evt: RealtimeEvent) {
    match evt {
        RealtimeEvent::Object { ns, id, s_created } => {
            if let Ok(mut b) = state.beacon.lock() {
                if s_created > b.slot {
                    b.slot = s_created;
                }
            }
            if ns == "mail/meta" || ns == "mail/body" {
                let app_clone = app.clone();
                let state_clone = state.clone();
                tauri::async_runtime::spawn(async move {
                    let settings = state_clone.db.get_settings().unwrap_or_default();
                    if crate::router::sync_remote_inbox(&state_clone, &settings).await {
                        let _ = app_clone.emit("nm:realtime", serde_json::json!({ "type": "sync" }));
                    }
                });
            }
            let _ = app.emit(
                "nm:realtime",
                serde_json::json!({ "type": "object", "ns": ns, "id": id, "slot": s_created }),
            );
        }
        RealtimeEvent::Log { seq, head_hex } => {
            let slot = state.beacon.lock().map(|b| b.slot).unwrap_or(0);
            let _ = state.db.append_log(LogAuditEntry {
                seq,
                kind: "remote_log".into(),
                slot,
                hash_hex: head_hex.clone(),
                signer_hex: "remote_worker".into(),
                summary: format!("收到远端签名日志推送 seq=#{seq}"),
            });
            let _ = app.emit(
                "nm:realtime",
                serde_json::json!({ "type": "log", "seq": seq, "headHex": head_hex }),
            );
        }
    }
}
