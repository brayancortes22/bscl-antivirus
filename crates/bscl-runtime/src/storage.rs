use bscl_core::protocol::{AppSettings, QuarantineRecord, ScanHistoryItem};
use bscl_core::types::{ScanReport, Verdict};
use rusqlite::{params, Connection};
use std::path::Path;
use std::sync::Mutex;

const SCHEMA_SQL: &str = "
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

pub struct Storage {
    conn: Mutex<Connection>,
    system_mode: bool,
}

impl Storage {
    pub fn open(db_path: &Path) -> Result<Self, String> {
        Self::open_with_mode(db_path, false)
    }

    pub fn open_with_mode(db_path: &Path, system_mode: bool) -> Result<Self, String> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("Error creando carpeta DB: {e}"))?;
        }
        let conn = Connection::open(db_path).map_err(|e| format!("Error abriendo SQLite: {e}"))?;
        conn.execute_batch(SCHEMA_SQL)
            .map_err(|e| format!("Error inicializando esquema SQLite: {e}"))?;
        Ok(Self { conn: Mutex::new(conn), system_mode })
    }

    pub fn record_scan(&self, report: &ScanReport) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock error".to_string())?;
        let verdict_str = serde_json::to_string(&report.verdict).unwrap_or_else(|_| "\"clean\"".into());
        let now = chrono::Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO scan_history (file_name, target_path, sha256, verdict, risk_score, summary_human, scanned_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                report.file_name,
                report.target_path,
                report.sha256,
                verdict_str.trim_matches('"'),
                report.risk_score,
                report.summary_human,
                now
            ],
        )
        .map_err(|e| format!("Error guardando historial: {e}"))?;
        Ok(())
    }

    pub fn recent_history(&self, limit: usize) -> Result<Vec<ScanHistoryItem>, String> {
        let conn = self.conn.lock().map_err(|_| "DB lock error".to_string())?;
        let mut stmt = conn
            .prepare("SELECT id, file_name, target_path, sha256, verdict, risk_score, summary_human, scanned_at FROM scan_history ORDER BY id DESC LIMIT ?1")
            .map_err(|e| format!("Error preparando historial: {e}"))?;
        let rows = stmt
            .query_map(params![limit as i64], |row| {
                let v_str: String = row.get(4)?;
                let verdict = serde_json::from_str(&format!("\"{v_str}\"")).unwrap_or(Verdict::Clean);
                Ok(ScanHistoryItem {
                    id: row.get(0)?,
                    file_name: row.get(1)?,
                    target_path: row.get(2)?,
                    sha256: row.get(3)?,
                    verdict,
                    risk_score: row.get(5)?,
                    summary_human: row.get(6)?,
                    scanned_at: row.get(7)?,
                })
            })
            .map_err(|e| format!("Error leyendo historial: {e}"))?;
        Ok(rows.filter_map(Result::ok).collect())
    }

    pub fn is_excluded(&self, sha256: &str) -> bool {
        let Ok(conn) = self.conn.lock() else { return false };
        conn.query_row("SELECT 1 FROM exclusions WHERE sha256 = ?1", params![sha256], |_| Ok(()))
            .is_ok()
    }

    pub fn add_exclusion(&self, sha256: &str, note: &str) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock error".to_string())?;
        let now = chrono::Utc::now().to_rfc3339();
        conn.execute(
            "INSERT OR REPLACE INTO exclusions (sha256, note, added_at) VALUES (?1, ?2, ?3)",
            params![sha256, note, now],
        )
        .map_err(|e| format!("Error añadiendo exclusión: {e}"))?;
        Ok(())
    }

    pub fn insert_quarantine(&self, rec: &QuarantineRecord) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock error".to_string())?;
        conn.execute(
            "INSERT INTO quarantine (id, original_path, file_name, sha256, vault_file, reason, quarantined_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![rec.id, rec.original_path, rec.file_name, rec.sha256, rec.vault_file, rec.reason, rec.quarantined_at],
        )
        .map_err(|e| format!("Error registrando cuarentena: {e}"))?;
        Ok(())
    }

    pub fn list_quarantine(&self) -> Result<Vec<QuarantineRecord>, String> {
        let conn = self.conn.lock().map_err(|_| "DB lock error".to_string())?;
        let mut stmt = conn
            .prepare("SELECT id, original_path, file_name, sha256, vault_file, reason, quarantined_at FROM quarantine ORDER BY quarantined_at DESC")
            .map_err(|e| format!("Error listando cuarentena: {e}"))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(QuarantineRecord {
                    id: row.get(0)?,
                    original_path: row.get(1)?,
                    file_name: row.get(2)?,
                    sha256: row.get(3)?,
                    vault_file: row.get(4)?,
                    reason: row.get(5)?,
                    quarantined_at: row.get(6)?,
                })
            })
            .map_err(|e| format!("Error leyendo cuarentena: {e}"))?;
        Ok(rows.filter_map(Result::ok).collect())
    }

    pub fn remove_quarantine(&self, id: &str) -> Result<Option<QuarantineRecord>, String> {
        let list = self.list_quarantine()?;
        let found = list.into_iter().find(|r| r.id == id);
        if found.is_some() {
            let conn = self.conn.lock().map_err(|_| "DB lock error".to_string())?;
            conn.execute("DELETE FROM quarantine WHERE id = ?1", params![id])
                .map_err(|e| format!("Error eliminando de cuarentena: {e}"))?;
        }
        Ok(found)
    }

    pub fn load_settings(&self) -> AppSettings {
        let fallback = || AppSettings {
            watched_folders: crate::default_watched_folders(self.system_mode),
            ..AppSettings::default()
        };
        let Ok(conn) = self.conn.lock() else { return fallback() };
        let res: Result<String, _> = conn.query_row("SELECT value FROM settings WHERE key = 'app_settings'", [], |r| r.get(0));
        match res.ok().and_then(|json| serde_json::from_str::<AppSettings>(&json).ok()) {
            Some(mut s) => {
                if s.watched_folders.is_empty() {
                    s.watched_folders = crate::default_watched_folders(self.system_mode);
                }
                s
            }
            None => fallback(),
        }
    }

    pub fn save_settings(&self, settings: &AppSettings) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock error".to_string())?;
        let json = serde_json::to_string(settings).map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES ('app_settings', ?1)",
            params![json],
        )
        .map_err(|e| format!("Error guardando configuración: {e}"))?;
        Ok(())
    }
}
