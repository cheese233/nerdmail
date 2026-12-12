use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BeaconStatus {
    pub slot: u64,
    pub finalized_root_hex: String,
    pub drift_slots: i64,
    pub synced: bool,
    pub wasm_mode: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CryptoStatus {
    pub abi: u8,
    pub provider: String,
    pub pq_kem: String,
    pub aead: String,
    pub light_client: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientSettings {
    pub theme: String,
    pub accent_color: String,
    #[serde(default = "default_true")]
    pub use_system_accent: bool,
    #[serde(default = "default_accent")]
    pub effective_accent_color: String,
    pub server_url: String,
    pub account_address: String,
    pub display_name: String,
    pub sync_interval_sec: u64,
    pub shortcuts_enabled: bool,
    pub offline_mode: bool,
}

fn default_true() -> bool {
    true
}

fn default_accent() -> String {
    "#4f46e5".into()
}

impl Default for ClientSettings {
    fn default() -> Self {
        let sys_accent = crate::theme::detect_system_accent_color()
            .unwrap_or_else(|| "#4f46e5".into());
        Self {
            theme: "auto".into(),
            accent_color: sys_accent.clone(),
            use_system_accent: true,
            effective_accent_color: sys_accent,
            server_url: "http://localhost:5173".into(),
            account_address: "alice@nerdmail.local".into(),
            display_name: "Alice (NerdMail Desktop)".into(),
            sync_interval_sec: 30,
            shortcuts_enabled: true,
            offline_mode: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderSummary {
    pub id: String,
    pub label: String,
    pub icon: String,
    pub unread: usize,
    pub total: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MailAttachment {
    pub id: String,
    pub filename: String,
    pub content_type: String,
    pub size_bytes: usize,
    pub size_human: String,
    pub download_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MailVerification {
    pub nmc3_valid: bool,
    pub dkim_status: String,
    pub dkim_domain: String,
    pub dkim_selector: String,
    pub beacon_slot: u64,
    pub cert_id_hex: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MailDetail {
    pub id: String,
    pub thread_id: String,
    pub folder: String,
    pub from_name: String,
    pub from_address: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub subject: String,
    pub snippet: String,
    pub date_iso: String,
    pub date_short: String,
    pub unread: bool,
    pub starred: bool,
    pub has_attachments: bool,
    pub encrypted_nmc3: bool,
    pub dkim_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hold_until_iso: Option<String>,
    pub html_safe: String,
    pub text_plain: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame_css: Option<String>,
    pub attachments: Vec<MailAttachment>,
    pub verification: MailVerification,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MailListResponse {
    pub folder: String,
    pub folder_label: String,
    pub query: String,
    pub total: usize,
    pub items: Vec<MailDetail>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboxEntry {
    pub id: String,
    pub to: Vec<String>,
    pub subject: String,
    pub created_at_iso: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hold_until_iso: Option<String>,
    pub status: String,
    pub attempts: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboxListResponse {
    pub items: Vec<OutboxEntry>,
    pub pending_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceCertRecord {
    pub cert_id_hex: String,
    pub label: String,
    pub pub_key_hex: String,
    pub permissions: Vec<String>,
    pub issued_slot: u64,
    pub not_after_slot: u64,
    pub status: String,
    pub is_current_device: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertListResponse {
    pub root_ik_pub_hex: String,
    pub items: Vec<DeviceCertRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestAuditSummary {
    #[serde(rename = "gen")]
    pub generation: u64,
    pub seq: u64,
    pub ik_pub_hex: String,
    pub head_hash_hex: String,
    pub domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogAuditEntry {
    pub seq: u64,
    pub kind: String,
    pub slot: u64,
    pub hash_hex: String,
    pub signer_hex: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditResponse {
    pub beacon: BeaconStatus,
    pub crypto: CryptoStatus,
    pub manifest: ManifestAuditSummary,
    pub log_entries: Vec<LogAuditEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionStatus {
    pub state: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapResponse {
    pub backend: String,
    pub unlocked: bool,
    pub needs_setup: bool,
    pub settings: ClientSettings,
    pub folders: Vec<FolderSummary>,
    pub beacon: BeaconStatus,
    pub crypto: CryptoStatus,
    pub outbox_pending: usize,
    pub connection: ConnectionStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionFeedbackResponse {
    pub ok: bool,
    pub message: String,
    pub severity: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

pub fn format_bytes_human(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}
