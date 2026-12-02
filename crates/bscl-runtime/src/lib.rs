pub mod engine_host;
pub mod process_helpers;
pub mod process_monitor;
pub mod quarantine;
pub mod quick_scan;
pub mod rules_updater;
pub mod storage;
pub mod threat_intel;
pub mod watcher;
pub mod watcher_helpers;
pub mod worker_client;

use bscl_core::protocol::{ProcessAlert, WatcherActivityEvent, WatcherThreatEvent};
use std::path::PathBuf;

/// Event sink decouples scanning/monitoring engines from Tauri UI vs Windows Service pipe server.
pub trait RuntimeSink: Send + Sync {
    fn emit_activity(&self, event: WatcherActivityEvent);
    fn emit_threat(&self, event: WatcherThreatEvent);
    fn emit_process(&self, alert: ProcessAlert);
}

pub fn resolve_data_dir(system_mode: bool) -> PathBuf {
    if system_mode {
        let base = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        return base.join("BSCLAntivirus");
    }
    dirs::data_local_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("BSCLAntivirus")
}

pub fn default_watched_folders(system_mode: bool) -> Vec<String> {
    let mut folders = Vec::new();
    if system_mode {
        let users_root = PathBuf::from(r"C:\Users");
        if let Ok(entries) = std::fs::read_dir(&users_root) {
            for entry in entries.flatten() {
                let home = entry.path();
                let name = home.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_lowercase();
                if !home.is_dir() || matches!(name.as_str(), "public" | "default" | "default user" | "all users") {
                    continue;
                }
                for sub in ["Downloads", "Desktop", "Documents"] {
                    let candidate = home.join(sub);
                    if candidate.is_dir() {
                        folders.push(candidate.display().to_string());
                    }
                }
            }
        }
        return folders;
    }

    for p in [dirs::download_dir(), dirs::desktop_dir(), dirs::document_dir()].into_iter().flatten() {
        folders.push(p.display().to_string());
    }
    folders
}
