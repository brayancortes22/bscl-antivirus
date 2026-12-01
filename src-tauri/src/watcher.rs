use crate::quarantine::QuarantineVault;
use crate::storage::Storage;
use crate::worker_client::scan_isolated;
use bscl_core::types::Verdict;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};
use tauri_plugin_notification::NotificationExt;

#[derive(Debug, Clone, Serialize)]
pub struct WatcherThreatEvent {
    pub report: bscl_core::types::ScanReport,
    pub quarantined: bool,
    pub quarantine_id: Option<String>,
}

const RESCAN_COOLDOWN_SECS: u64 = 5;
const NOTIFY_COOLDOWN_SECS: u64 = 600;

/// Starts an automatic recursive folder watcher over Downloads, Desktop, Documents, and user paths.
pub fn start_folder_watcher(
    app: AppHandle,
    storage: Arc<Storage>,
    vault: Arc<QuarantineVault>,
    rules_dir: PathBuf,
) {
    std::thread::spawn(move || {
        let (tx, rx) = std::sync::mpsc::channel::<notify::Result<Event>>();
        let Ok(mut watcher) = RecommendedWatcher::new(tx, notify::Config::default()) else {
            return;
        };

        for folder in &storage.load_settings().watched_folders {
            let path = PathBuf::from(folder);
            if path.is_dir() {
                let _ = watcher.watch(&path, RecursiveMode::Recursive);
            }
        }

        let mut recent_paths: HashMap<PathBuf, Instant> = HashMap::new();
        let mut notified_hashes: HashMap<String, Instant> = HashMap::new();
        let data_dir = Storage::data_dir();
        let self_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(PathBuf::from));

        while let Ok(res) = rx.recv() {
            if !storage.load_settings().watcher_enabled {
                continue;
            }
            let Ok(event) = res else { continue };
            if !matches!(event.kind, EventKind::Create(_) | EventKind::Modify(_)) {
                continue;
            }
            for path in event.paths {
                let in_self_dir = self_dir.as_ref().is_some_and(|d| path.starts_with(d));
                if !path.is_file()
                    || path.starts_with(&data_dir)
                    || in_self_dir
                    || is_temporary_download(&path)
                    || is_ignored_dev_path(&path)
                {
                    continue;
                }
                if let Some(last) = recent_paths.get(&path) {
                    if last.elapsed() < Duration::from_secs(RESCAN_COOLDOWN_SECS) {
                        continue;
                    }
                }
                recent_paths.insert(path.clone(), Instant::now());
                if recent_paths.len() > 2000 {
                    recent_paths.clear();
                }

                std::thread::sleep(Duration::from_millis(350));
                process_detected_file(&app, &storage, &vault, &rules_dir, &path, &mut notified_hashes);
            }
        }
    });
}

fn process_detected_file(
    app: &AppHandle,
    storage: &Storage,
    vault: &QuarantineVault,
    rules_dir: &Path,
    path: &Path,
    notified_hashes: &mut HashMap<String, Instant>,
) {
    let Ok(report) = scan_isolated(path, rules_dir) else {
        return;
    };
    if storage.is_excluded(&report.sha256) || report.verdict == Verdict::Clean {
        return;
    }

    if let Some(last) = notified_hashes.get(&report.sha256) {
        if last.elapsed() < Duration::from_secs(NOTIFY_COOLDOWN_SECS) {
            return;
        }
    }
    notified_hashes.insert(report.sha256.clone(), Instant::now());
    if notified_hashes.len() > 1000 {
        notified_hashes.clear();
    }

    let _ = storage.record_scan(&report);

    if report.has_confirmed_malware_signal() {
        let q_res = vault.isolate_file(storage, path, &report.summary_human);
        let body = format!(
            "{} — Acción previa: aislado en Cuarentena Cifrada AES-256 (reversible si confías en él).",
            report.summary_human
        );
        let _ = app
            .notification()
            .builder()
            .title("BSCL Antivirus — Amenaza Confirmada Aislada")
            .body(&body)
            .show();
        let _ = app.emit(
            "bscl://threat-alert",
            WatcherThreatEvent {
                report,
                quarantined: q_res.is_ok(),
                quarantine_id: q_res.ok().map(|q| q.id),
            },
        );
    } else {
        let body = format!(
            "{} — Acción tomada: Ninguna todavía (esperando tu decisión en BSCL).",
            report.summary_human
        );
        let _ = app
            .notification()
            .builder()
            .title("BSCL Antivirus — Revisión Requerida (Sin Aislar)")
            .body(&body)
            .show();
        let _ = app.emit(
            "bscl://threat-alert",
            WatcherThreatEvent {
                report,
                quarantined: false,
                quarantine_id: None,
            },
        );
    }
}

fn is_temporary_download(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_lowercase())
        .unwrap_or_default();
    matches!(ext.as_str(), "crdownload" | "part" | "tmp" | "download" | "bsclq")
}

fn is_ignored_dev_path(path: &Path) -> bool {
    path.components().any(|c| {
        let s = c.as_os_str().to_string_lossy();
        matches!(s.as_ref(), ".git" | "node_modules" | "target" | ".venv" | "__pycache__")
    })
}
