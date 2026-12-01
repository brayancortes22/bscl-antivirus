use bscl_core::types::Verdict;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub watcher_enabled: bool,
    pub process_guard_enabled: bool,
    pub hash_intel_enabled: bool,
    pub auto_start_enabled: bool,
    pub rules_feed_url: String,
    pub watched_folders: Vec<String>,
}

impl Default for AppSettings {
    fn default() -> Self {
        let mut folders = Vec::new();
        if let Some(dl) = dirs::download_dir() {
            folders.push(dl.display().to_string());
        }
        if let Some(desk) = dirs::desktop_dir() {
            folders.push(desk.display().to_string());
        }
        if let Some(docs) = dirs::document_dir() {
            folders.push(docs.display().to_string());
        }
        Self {
            watcher_enabled: true,
            process_guard_enabled: true,
            hash_intel_enabled: true,
            auto_start_enabled: false,
            rules_feed_url: String::new(),
            watched_folders: folders,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub id: String,
    pub original_path: String,
    pub file_name: String,
    pub sha256: String,
    pub vault_file: String,
    pub reason: String,
    pub quarantined_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanHistoryItem {
    pub id: i64,
    pub file_name: String,
    pub target_path: String,
    pub sha256: String,
    pub verdict: Verdict,
    pub risk_score: u32,
    pub summary_human: String,
    pub scanned_at: String,
}

pub const SCHEMA_SQL: &str = "
    CREATE TABLE IF NOT EXISTS scan_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        file_name TEXT NOT NULL,
        target_path TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        verdict TEXT NOT NULL,
        risk_score INTEGER NOT NULL,
        summary_human TEXT NOT NULL,
        scanned_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS quarantine (
        id TEXT PRIMARY KEY,
        original_path TEXT NOT NULL,
        file_name TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        vault_file TEXT NOT NULL,
        reason TEXT NOT NULL,
        quarantined_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS exclusions (
        sha256 TEXT PRIMARY KEY,
        note TEXT NOT NULL,
        added_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
";
