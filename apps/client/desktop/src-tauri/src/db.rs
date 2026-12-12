//! Local SQLite + FTS5 store (`rusqlite`) with optional OS Keychain secret integration (`keyring`).

use crate::models::{
    format_bytes_human, ClientSettings, DeviceCertRecord, FolderSummary, LogAuditEntry,
    MailAttachment, MailDetail, MailVerification, OutboxEntry,
};
use rusqlite::{params, Connection};
use std::path::Path;
use std::sync::Mutex;

const FOLDERS: &[(&str, &str, &str)] = &[
    ("inbox", "收件箱", "inbox"),
    ("sent", "已发送", "send"),
    ("drafts", "草稿箱", "drafts"),
    ("scheduled", "定时发送", "schedule_send"),
    ("outbox", "离线队列", "outbox"),
    ("archive", "归档", "archive"),
    ("trash", "回收站", "delete"),
];

pub struct LocalDb {
    conn: Mutex<Connection>,
}

impl LocalDb {
    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory().map_err(|e| e.to_string())?;
        let db = Self {
            conn: Mutex::new(conn),
        };
        db.init_schema()?;
        db.seed_if_empty()?;
        Ok(db)
    }

    pub fn open_file(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let conn = Connection::open(path).map_err(|e| e.to_string())?;
        let db = Self {
            conn: Mutex::new(conn),
        };
        db.init_schema()?;
        db.seed_if_empty()?;
        Ok(db)
    }

    fn init_schema(&self) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS kv (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS mails (
                id TEXT PRIMARY KEY,
                folder TEXT NOT NULL,
                date_iso TEXT NOT NULL,
                unread INTEGER NOT NULL,
                starred INTEGER NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE VIRTUAL TABLE IF NOT EXISTS mails_fts USING fts5(
                id UNINDEXED,
                subject,
                from_name,
                from_address,
                text_plain
            );
            CREATE TABLE IF NOT EXISTS outbox (
                id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                raw_mime TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS certs (
                cert_id_hex TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_logs (
                seq INTEGER PRIMARY KEY,
                payload_json TEXT NOT NULL
            );
            "#,
        )
        .map_err(|e| e.to_string())
    }

    fn seed_if_empty(&self) -> Result<(), String> {
        let count: i64 = {
            let conn = self.conn.lock().unwrap();
            conn.query_row("SELECT COUNT(*) FROM mails", [], |r| r.get(0))
                .map_err(|e| e.to_string())?
        };
        if count > 0 {
            return Ok(());
        }

        self.save_settings(&ClientSettings::default())?;
        self.set_unlocked(true)?;

        let welcome = MailDetail {
            id: "nm-welcome-001".into(),
            thread_id: "thread-welcome".into(),
            folder: "inbox".into(),
            from_name: "NerdMail Security Team".into(),
            from_address: "security@nerdmail.local".into(),
            to: vec!["alice@nerdmail.local".into()],
            cc: vec![],
            subject: "欢迎使用 NerdMail v3 Desktop — Tauri + Axum + rustls AOT".into(),
            snippet: "本邮件由本地 Tauri Rust 进程内 Axum 路由提供，并由 SQLite FTS5 建立全文索引。".into(),
            date_iso: "2026-12-11T13:30:00Z".into(),
            date_short: "今天 21:30".into(),
            unread: true,
            starred: true,
            has_attachments: true,
            encrypted_nmc3: true,
            dkim_status: "verified".into(),
            hold_until_iso: None,
            html_safe: "<p>欢迎使用 <strong>NerdMail v3 Desktop</strong>！</p><p>当前运行在 <strong>Tauri v2 进程内 Axum 路由</strong>（零开放端口），由原生 <code>rustls (aws-lc-rs)</code> 对接 NMCA v3 ABI，<code>wasmtime</code> AOT 加载 <code>.cwasm</code>，本地数据由 <code>rusqlite</code> FTS5 检索。</p>".into(),
            text_plain: "欢迎使用 NerdMail v3 Desktop！当前运行在 Tauri v2 进程内 Axum 路由 + rustls + Wasmtime AOT + SQLite FTS5。".into(),
            frame_css: None,
            attachments: vec![MailAttachment {
                id: "att-1".into(),
                filename: "nmca-v3-desktop-audit.txt".into(),
                content_type: "text/plain".into(),
                size_bytes: 2048,
                size_human: format_bytes_human(2048),
                download_url: "/local/mail/nm-welcome-001".into(),
            }],
            verification: MailVerification {
                nmc3_valid: true,
                dkim_status: "verified".into(),
                dkim_domain: "nerdmail.local".into(),
                dkim_selector: "nm2026q4".into(),
                beacon_slot: 15608491,
                cert_id_hex: "11223344556677889900aabbccddeeff".into(),
                summary: "NMC3 AEAD 与 DKIM Ed25519 验签通过".into(),
            },
        };
        let beacon_mail = MailDetail {
            id: "nm-beacon-002".into(),
            thread_id: "thread-beacon".into(),
            folder: "inbox".into(),
            from_name: "Ethereum Beacon Watcher".into(),
            from_address: "beacon@nerdmail.local".into(),
            to: vec!["alice@nerdmail.local".into()],
            cc: vec![],
            subject: "设备证书 R8 锚点校验报告 — Slot #15608491".into(),
            snippet: "同步委员会 512/512 超多数通过，Wasmtime AOT 轻客户端运行正常。".into(),
            date_iso: "2026-12-11T10:15:00Z".into(),
            date_short: "今天 18:15".into(),
            unread: true,
            starred: false,
            has_attachments: false,
            encrypted_nmc3: true,
            dkim_status: "verified".into(),
            hold_until_iso: None,
            html_safe: "<p>Electra 轻客户端校验通过，零漂移。</p>".into(),
            text_plain: "Electra 轻客户端校验通过，零漂移。".into(),
            frame_css: None,
            attachments: vec![],
            verification: MailVerification {
                nmc3_valid: true,
                dkim_status: "verified".into(),
                dkim_domain: "nerdmail.local".into(),
                dkim_selector: "nm2026q4".into(),
                beacon_slot: 15608491,
                cert_id_hex: "11223344556677889900aabbccddeeff".into(),
                summary: "Beacon 锚点与签名链一致".into(),
            },
        };
        self.upsert_mail(&welcome)?;
        self.upsert_mail(&beacon_mail)?;

        self.upsert_cert(&DeviceCertRecord {
            cert_id_hex: "11223344556677889900aabbccddeeff".into(),
            label: "Tauri Desktop (Current)".into(),
            pub_key_hex: "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a".into(),
            permissions: vec!["read".into(), "write".into(), "send".into(), "dkim".into(), "cert".into()],
            issued_slot: 15590000,
            not_after_slot: 16200000,
            status: "active".into(),
            is_current_device: true,
        })?;
        self.append_log(LogAuditEntry {
            seq: 1,
            kind: "manifest_init".into(),
            slot: 15590000,
            hash_hex: "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8".into(),
            signer_hex: "root_ik_ed25519".into(),
            summary: "初始化 IK 签名 Manifest 基线 (gen=1, seq=1)".into(),
        })?;
        Ok(())
    }

    pub fn get_settings(&self) -> Result<ClientSettings, String> {
        let conn = self.conn.lock().unwrap();
        let res: Result<String, _> =
            conn.query_row("SELECT value_json FROM kv WHERE key = 'settings'", [], |r| r.get(0));
        match res {
            Ok(s) => serde_json::from_str(&s).map_err(|e| e.to_string()),
            Err(_) => Ok(ClientSettings::default()),
        }
    }

    pub fn save_settings(&self, settings: &ClientSettings) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        let json = serde_json::to_string(settings).map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO kv (key, value_json) VALUES ('settings', ?1)",
            params![json],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_kv(&self, key: &str) -> Option<String> {
        let conn = self.conn.lock().unwrap();
        conn.query_row("SELECT value_json FROM kv WHERE key = ?1", params![key], |r| {
            r.get::<_, String>(0)
        })
        .ok()
    }

    pub fn set_kv(&self, key: &str, val: &str) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO kv (key, value_json) VALUES (?1, ?2)",
            params![key, val],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn is_unlocked(&self) -> bool {
        let conn = self.conn.lock().unwrap();
        conn.query_row("SELECT value_json FROM kv WHERE key = 'unlocked'", [], |r| {
            r.get::<_, String>(0)
        })
        .ok()
        .and_then(|s| serde_json::from_str::<bool>(&s).ok())
        .unwrap_or(true)
    }

    pub fn set_unlocked(&self, val: bool) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO kv (key, value_json) VALUES ('unlocked', ?1)",
            params![if val { "true" } else { "false" }],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn upsert_mail(&self, mail: &MailDetail) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        let json = serde_json::to_string(mail).map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO mails (id, folder, date_iso, unread, starred, payload_json) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![mail.id, mail.folder, mail.date_iso, mail.unread as i32, mail.starred as i32, json],
        )
        .map_err(|e| e.to_string())?;
        conn.execute("DELETE FROM mails_fts WHERE id = ?1", params![mail.id])
            .map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT INTO mails_fts (id, subject, from_name, from_address, text_plain) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![mail.id, mail.subject, mail.from_name, mail.from_address, mail.text_plain],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_mail(&self, id: &str) -> Result<Option<MailDetail>, String> {
        let conn = self.conn.lock().unwrap();
        let res: Result<String, _> =
            conn.query_row("SELECT payload_json FROM mails WHERE id = ?1", params![id], |r| r.get(0));
        match res {
            Ok(s) => Ok(Some(serde_json::from_str(&s).map_err(|e| e.to_string())?)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn delete_mail(&self, id: &str) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM mails WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        conn.execute("DELETE FROM mails_fts WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_mails(&self, folder: &str, query: &str) -> Result<Vec<MailDetail>, String> {
        let conn = self.conn.lock().unwrap();
        let trimmed = query.trim();
        let mut out = Vec::new();
        if !trimmed.is_empty() {
            // Safe FTS5 query quoting
            let fts_term = format!("\"{}\"", trimmed.replace('"', ""));
            let mut stmt = conn
                .prepare(
                    "SELECT m.payload_json FROM mails m JOIN mails_fts f ON m.id = f.id WHERE mails_fts MATCH ?1 ORDER BY m.date_iso DESC LIMIT 100",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![fts_term], |r| r.get::<_, String>(0))
                .map_err(|e| e.to_string())?;
            for row in rows.flatten() {
                if let Ok(m) = serde_json::from_str::<MailDetail>(&row) {
                    out.push(m);
                }
            }
        } else {
            let mut stmt = conn
                .prepare("SELECT payload_json FROM mails WHERE folder = ?1 ORDER BY date_iso DESC LIMIT 200")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![folder], |r| r.get::<_, String>(0))
                .map_err(|e| e.to_string())?;
            for row in rows.flatten() {
                if let Ok(m) = serde_json::from_str::<MailDetail>(&row) {
                    out.push(m);
                }
            }
        }
        Ok(out)
    }

    pub fn folder_summaries(&self) -> Result<Vec<FolderSummary>, String> {
        let conn = self.conn.lock().unwrap();
        let outbox_pending: usize = conn
            .query_row(
                "SELECT COUNT(*) FROM outbox WHERE status IN ('queued', 'scheduled', 'failed')",
                [],
                |r| r.get::<_, usize>(0),
            )
            .unwrap_or(0);

        let mut list = Vec::new();
        for (id, label, icon) in FOLDERS {
            if *id == "outbox" {
                list.push(FolderSummary {
                    id: (*id).into(),
                    label: (*label).into(),
                    icon: (*icon).into(),
                    unread: outbox_pending,
                    total: outbox_pending,
                });
            } else {
                let total: usize = conn
                    .query_row("SELECT COUNT(*) FROM mails WHERE folder = ?1", params![id], |r| {
                        r.get::<_, usize>(0)
                    })
                    .unwrap_or(0);
                let unread: usize = conn
                    .query_row(
                        "SELECT COUNT(*) FROM mails WHERE folder = ?1 AND unread = 1",
                        params![id],
                        |r| r.get::<_, usize>(0),
                    )
                    .unwrap_or(0);
                list.push(FolderSummary {
                    id: (*id).into(),
                    label: (*label).into(),
                    icon: (*icon).into(),
                    unread,
                    total,
                });
            }
        }
        Ok(list)
    }

    pub fn upsert_outbox(&self, entry: &OutboxEntry, raw_mime: &str) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        let json = serde_json::to_string(entry).map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO outbox (id, status, raw_mime, payload_json) VALUES (?1, ?2, ?3, ?4)",
            params![entry.id, entry.status, raw_mime, json],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_outbox(&self) -> Result<Vec<(OutboxEntry, String)>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT payload_json, raw_mime FROM outbox")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for pair in rows.flatten() {
            if let Ok(entry) = serde_json::from_str::<OutboxEntry>(&pair.0) {
                out.push((entry, pair.1));
            }
        }
        Ok(out)
    }

    pub fn upsert_cert(&self, cert: &DeviceCertRecord) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        let json = serde_json::to_string(cert).map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO certs (cert_id_hex, status, payload_json) VALUES (?1, ?2, ?3)",
            params![cert.cert_id_hex, cert.status, json],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_certs(&self) -> Result<Vec<DeviceCertRecord>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT payload_json FROM certs")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        Ok(rows
            .flatten()
            .filter_map(|s| serde_json::from_str(&s).ok())
            .collect())
    }

    pub fn append_log(&self, entry: LogAuditEntry) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        let json = serde_json::to_string(&entry).map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO audit_logs (seq, payload_json) VALUES (?1, ?2)",
            params![entry.seq, json],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_logs(&self) -> Result<Vec<LogAuditEntry>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT payload_json FROM audit_logs ORDER BY seq DESC")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        Ok(rows
            .flatten()
            .filter_map(|s| serde_json::from_str(&s).ok())
            .collect())
    }
}

/// Helper to store vault KEK in the OS Keychain / Keystore across desktop & mobile (`keyring` crate).
pub fn store_vault_secret(account: &str, secret_hex: &str) -> Result<(), String> {
    let entry = keyring::Entry::new("me.nerdmail.desktop", account).map_err(|e| e.to_string())?;
    entry.set_password(secret_hex).map_err(|e| e.to_string())
}
