use crate::quarantine::QuarantineVault;
use crate::storage::Storage;
use crate::watcher_helpers::{
    allow_with_cooldown, collect_recent_boot_files, is_ignored_dev_path, is_temporary_download,
    sync_watched_folders, wait_for_file_ready,
};
use crate::worker_client::{is_executable_or_script, scan_isolated, scan_with_dual_engine};
use crate::RuntimeSink;
use bscl_core::protocol::{WatcherActivityEvent, WatcherThreatEvent};
use bscl_core::types::Verdict;
use notify::{Event, EventKind, RecommendedWatcher, Watcher};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::Arc;
use std::time::{Duration, Instant};

const RESCAN_COOLDOWN_SECS: u64 = 4;
const RECORD_COOLDOWN_SECS: u64 = 30;

/// Starts a cooperative recursive folder watcher emitting activity/threat events to `RuntimeSink`.
pub fn start_folder_watcher(
    sink: Arc<dyn RuntimeSink>,
    storage: Arc<Storage>,
    vault: Arc<QuarantineVault>,
    rules_dir: PathBuf,
    data_dir: PathBuf,
    stop: Arc<AtomicBool>,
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
        let mut recorded_keys: HashMap<String, Instant> = HashMap::new();
        let self_dir = std::env::current_exe().ok().and_then(|p| p.parent().map(PathBuf::from));

        for recent_file in collect_recent_boot_files(&initial_folders, &data_dir, self_dir.as_deref()) {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            if storage.load_settings().watcher_enabled {
                process_detected_file(&*sink, &storage, &vault, &rules_dir, &recent_file, &mut recorded_keys);
            }
        }

        while !stop.load(Ordering::Relaxed) {
            match rx.recv_timeout(Duration::from_secs(2)) {
                Ok(res) => {
                    if !storage.load_settings().watcher_enabled {
                        continue;
                    }
                    let Ok(event) = res else { continue };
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
                            process_detected_file(&*sink, &storage, &vault, &rules_dir, &path, &mut recorded_keys);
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

fn process_detected_file(
    sink: &dyn RuntimeSink,
    storage: &Storage,
    vault: &QuarantineVault,
    rules_dir: &Path,
    path: &Path,
    recorded_keys: &mut HashMap<String, Instant>,
) {
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("archivo").to_string();
    let target_str = path.display().to_string();

    sink.emit_activity(WatcherActivityEvent {
        status: "scanning".to_string(),
        file_name: file_name.clone(),
        target_path: target_str.clone(),
        risk_score: None,
        summary_human: format!("Analizando archivo nuevo: {file_name}..."),
    });

    let scan_res = if is_executable_or_script(path) {
        scan_with_dual_engine(path, rules_dir, false)
    } else {
        scan_isolated(path, rules_dir)
    };

    let report = match scan_res {
        Ok(r) => r,
        Err(err) => {
            if err.contains("Access is denied") || err.contains("os error 5") || !path.exists() {
                sink.emit_activity(WatcherActivityEvent {
                    status: "critical".to_string(),
                    file_name: file_name.clone(),
                    target_path: target_str,
                    risk_score: Some(85),
                    summary_human: format!("'{file_name}' fue bloqueado o retirado por Windows Defender en tiempo real."),
                });
            }
            return;
        }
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
    sink.emit_activity(WatcherActivityEvent {
        status: status_label.to_string(),
        file_name: report.file_name.clone(),
        target_path: report.target_path.clone(),
        risk_score: Some(report.risk_score),
        summary_human: report.summary_human.clone(),
    });

    if report.verdict == Verdict::Clean {
        return;
    }

    if report.has_confirmed_malware_signal() {
        let q_res = vault.isolate_file(storage, path, &report.summary_human);
        sink.emit_threat(WatcherThreatEvent {
            report,
            quarantined: q_res.is_ok(),
            quarantine_id: q_res.ok().map(|q| q.id),
        });
    } else {
        sink.emit_threat(WatcherThreatEvent {
            report,
            quarantined: false,
            quarantine_id: None,
        });
    }
}
