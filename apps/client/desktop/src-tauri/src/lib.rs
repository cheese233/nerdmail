pub mod ceremony;
pub mod db;
pub mod mail;
pub mod models;
pub mod nmca;
pub mod realtime;
pub mod router;
pub mod theme;

use axum::{body::Body, Router};
use http::{Method, Request};
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tauri::Manager;
use tower::ServiceExt;

#[derive(Debug, Deserialize)]
pub struct LocalFetchRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

#[derive(Debug, Serialize)]
pub struct LocalFetchResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// The single Tauri IPC command bridging htmx 4 `ctx.fetch` directly into our in-process `axum::Router`.
#[tauri::command]
async fn local_fetch(
    router: tauri::State<'_, Router>,
    req: LocalFetchRequest,
) -> Result<LocalFetchResponse, String> {
    let method = req
        .method
        .parse::<Method>()
        .map_err(|e| format!("invalid method: {e}"))?;
    let mut builder = Request::builder().method(method).uri(req.path);
    for (k, v) in req.headers {
        builder = builder.header(k, v);
    }
    let http_req = builder
        .body(Body::from(req.body.unwrap_or_default()))
        .map_err(|e| e.to_string())?;

    let Ok(resp) = router.inner().clone().oneshot(http_req).await;

    let status = resp.status().as_u16();
    let headers = resp
        .headers()
        .iter()
        .filter_map(|(k, v)| v.to_str().ok().map(|vs| (k.as_str().to_string(), vs.to_string())))
        .collect();
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes()
        .to_vec();

    Ok(LocalFetchResponse {
        status,
        headers,
        body,
    })
}

fn keyring_get(key: &str) -> Option<String> {
    keyring::Entry::new("me.nerdmail.desktop", key)
        .ok()
        .and_then(|e| e.get_password().ok())
}

fn keyring_set(key: &str, value: &str) -> bool {
    keyring::Entry::new("me.nerdmail.desktop", key)
        .ok()
        .and_then(|e| e.set_password(value).ok())
        .is_some()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .setup(move |app| {
            let db_path = app
                .path()
                .app_data_dir()
                .map(|dir| dir.join("nerdmail.db"))
                .ok();
            let db = match db_path {
                Some(p) => Arc::new(db::LocalDb::open_file(&p).expect("failed to open SQLite DB")),
                None => Arc::new(db::LocalDb::open_in_memory().expect("failed to open memory DB")),
            };

            // §3.5 / §17 Load private keys from OS keyring (never plaintext SQLite when keyring is available)
            let saved_ed = keyring_get("device_ed_pkcs8_hex")
                .or_else(|| db.get_kv("device_ed_pkcs8_hex"))
                .and_then(|h| hex::decode(h).ok());
            let saved_x: Option<[u8; 32]> = keyring_get("device_x25519_hex")
                .or_else(|| db.get_kv("device_x25519_hex"))
                .and_then(|h| hex::decode(h).ok())
                .and_then(|v| v.try_into().ok());
            let saved_cert_id: Option<[u8; 16]> = db
                .get_kv("device_cert_id_hex")
                .and_then(|h| hex::decode(h).ok())
                .and_then(|v| v.try_into().ok());

            let (crypto_inner, ed_pkcs8, x_seed) = nmca::RustlsAwsLcCrypto::with_persisted_keys(
                saved_ed.as_deref(),
                saved_x,
                saved_cert_id,
            )
            .expect("failed to init rustls NMCA crypto");
            if saved_ed.is_none() || keyring_get("device_ed_pkcs8_hex").is_none() {
                let hex_val = hex::encode(&ed_pkcs8);
                if !keyring_set("device_ed_pkcs8_hex", &hex_val) {
                    let _ = db.set_kv("device_ed_pkcs8_hex", &hex_val);
                }
            }
            if saved_x.is_none() || keyring_get("device_x25519_hex").is_none() {
                let hex_val = hex::encode(x_seed);
                if !keyring_set("device_x25519_hex", &hex_val) {
                    let _ = db.set_kv("device_x25519_hex", &hex_val);
                }
            }
            if let Some(vault_secret_hex) = keyring_get("state_vault_secret_hex") {
                if let Ok(bytes) = hex::decode(vault_secret_hex) {
                    if let Ok(arr) = <[u8; 32]>::try_from(bytes) {
                        crypto_inner.set_state_vault_secret(arr);
                    }
                }
            }
            let crypto = Arc::new(crypto_inner);

            let state = router::AppState::new(db, crypto);
            realtime::spawn_realtime_worker(app.handle().clone(), state.clone());
            let axum_router = router::build_router(state);
            app.manage(axum_router);

            // Create main window with initialization_script so htmx 4 `ctx.fetch` bridge runs before page scripts
            let builder = tauri::WebviewWindowBuilder::new(app, "main", tauri::WebviewUrl::default())
                .initialization_script(include_str!("bridge.js"));
            #[cfg(desktop)]
            let builder = builder
                .title("NerdMail")
                .inner_size(1280.0, 840.0)
                .min_inner_size(800.0, 600.0);
            builder.build()?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![local_fetch])
        .run(tauri::generate_context!())
        .expect("error while running NerdMail Tauri application");
}
