use crate::quarantine::QuarantineVault;
use crate::storage::Storage;
use crate::watcher_helpers::{
    allow_with_cooldown, collect_recent_boot_files, is_high_interest_user_file, is_ignored_dev_path,
    is_temporary_download, sync_watched_folders, wait_for_file_ready, WatcherActivityEvent,
};
use crate::worker_client::scan_isolated;
use bscl_core::types::Verdict;
use notify::{Event, EventKind, RecommendedWatcher, Watcher};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::mpsc::RecvTimeoutError;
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

const RESCAN_COOLDOWN_SECS: u64 = 4;
const NOTIFY_COOLDOWN_SECS: u64 = 600;
const RECORD_COOLDOWN_SECS: u64 = 30;

/// Starts an automatic recursive folder watcher with live scan UI telemetry and dynamic folder reload.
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

        let mut active_folders: HashSet<PathBuf> = HashSet::new();
        let initial_folders = storage.load_settings().watched_folders;
        sync_watched_folders(&mut watcher, &initial_folders, &mut active_folders);

        let mut recent_paths: HashMap<PathBuf, Instant> = HashMap::new();
        let mut notified_hashes: HashMap<String, Instant> = HashMap::new();
        let mut recorded_keys: HashMap<String, Instant> = HashMap::new();
        let data_dir = Storage::data_dir();
        let self_dir = std::env::current_exe().ok().and_then(|p| p.parent().map(PathBuf::from));

        for recent_file in collect_recent_boot_files(&initial_folders, &data_dir, self_dir.as_deref()) {
            if storage.load_settings().watcher_enabled {
                process_detected_file(&app, &storage, &vault, &rules_dir, &recent_file, &mut notified_hashes, &mut recorded_keys, false);
            }
        }

        loop {
            match rx.recv_timeout(Duration::from_secs(3)) {
                Ok(res) => {
                    let settings = storage.load_settings();
                    if !settings.watcher_enabled {
                        continue;
                    }
                    let Ok(event) = res else { continue };
                    let is_create = matches!(event.kind, EventKind::Create(_));
                    if !matches!(event.kind, EventKind::Create(_) | EventKind::Modify(_)) {
                        continue;
                    }
                    for path in event.paths {
                        let in_self = self_dir.as_ref().is_some_and(|d| path.starts_with(d));
                        if !path.is_file() || path.starts_with(&data_dir) || in_self || is_temporary_download(&path) || is_ignored_dev_path(&path) {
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
                        if wait_for_file_ready(&path) {
                            process_detected_file(&app, &storage, &vault, &rules_dir, &path, &mut notified_hashes, &mut recorded_keys, is_create);
                        }
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    let latest_folders = storage.load_settings().watched_folders;
                    sync_watched_folders(&mut watcher, &latest_folders, &mut active_folders);
                }
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn process_detected_file(
    app: &AppHandle,
    storage: &Storage,
    vault: &QuarantineVault,
    rules_dir: &Path,
    path: &Path,
    notified_hashes: &mut HashMap<String, Instant>,
    recorded_keys: &mut HashMap<String, Instant>,
    is_create_event: bool,
) {
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("archivo").to_string();
    let target_str = path.display().to_string();

    let _ = app.emit(
        "bscl://watcher-activity",
        WatcherActivityEvent {
            status: "scanning".to_string(),
            file_name: file_name.clone(),
            target_path: target_str.clone(),
            risk_score: None,
            summary_human: format!("Analizando archivo nuevo: {file_name}..."),
        },
    );

    let Ok(report) = scan_isolated(path, rules_dir) else {
        return;
    };
    if storage.is_excluded(&report.sha256) {
        return;
    }

    let record_key = format!("{}:{}", report.sha256, report.target_path);
    if allow_with_cooldown(recorded_keys, &record_key, RECORD_COOLDOWN_SECS) {
        let _ = storage.record_scan(&report);
    }

    let status_label = match report.verdict {
        Verdict::Clean => "clean",
        Verdict::Suspicious => "suspicious",
        Verdict::Critical => "critical",
    };
    let _ = app.emit(
        "bscl://watcher-activity",
        WatcherActivityEvent {
            status: status_label.to_string(),
            file_name: report.file_name.clone(),
            target_path: report.target_path.clone(),
            risk_score: Some(report.risk_score),
            summary_human: report.summary_human.clone(),
        },
    );

    if report.verdict == Verdict::Clean {
        if is_create_event
            && is_high_interest_user_file(path)
            && allow_with_cooldown(notified_hashes, &format!("clean:{}", report.sha256), NOTIFY_COOLDOWN_SECS)
        {
            let body = format!("'{}' fue analizado en tiempo real y es seguro (0% riesgo).", report.file_name);
            let _ = app.notification().builder().title("BSCL Antivirus — Archivo Analizado: Seguro").body(&body).show();
        }
        return;
    }

    if !allow_with_cooldown(notified_hashes, &report.sha256, NOTIFY_COOLDOWN_SECS) {
        return;
    }

    if report.has_confirmed_malware_signal() {
        let q_res = vault.isolate_file(storage, path, &report.summary_human);
        let body = format!("{} — Acción previa: aislado en Cuarentena Cifrada AES-256 (reversible).", report.summary_human);
        let _ = app.notification().builder().title("BSCL Antivirus — Amenaza Confirmada Aislada").body(&body).show();
        let _ = app.emit(
            "bscl://threat-alert",
            WatcherThreatEvent {
                report,
                quarantined: q_res.is_ok(),
                quarantine_id: q_res.ok().map(|q| q.id),
            },
        );
    } else {
        let body = format!("{} — Acción tomada: Ninguna todavía (esperando tu decisión en BSCL).", report.summary_human);
        let _ = app.notification().builder().title("BSCL Antivirus — Revisión Requerida (Sin Aislar)").body(&body).show();
        let _ = app.emit(
            "bscl://threat-alert",
            WatcherThreatEvent { report, quarantined: false, quarantine_id: None },
        );
    }
}
