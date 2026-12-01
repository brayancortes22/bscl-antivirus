use crate::quarantine::QuarantineVault;
use crate::storage::Storage;
use crate::worker_client::scan_isolated;
use bscl_core::types::{ScanReport, Verdict};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct QuickScanSummary {
    pub scanned_files: usize,
    pub clean_count: usize,
    pub suspicious_reports: Vec<ScanReport>,
    pub quarantined_count: usize,
    pub duration_ms: u64,
}

const MAX_QUICK_SCAN_FILES: usize = 350;
const MAX_FILES_PER_FOLDER: usize = 120;

/// Sweeps configured watched folders and Windows Startup folders automatically.
pub fn run_quick_sweep(storage: &Storage, vault: &QuarantineVault, rules_dir: &Path) -> QuickScanSummary {
    let start = std::time::Instant::now();
    let mut folders: Vec<PathBuf> = storage
        .load_settings()
        .watched_folders
        .into_iter()
        .map(PathBuf::from)
        .collect();

    if let Some(roaming) = dirs::data_dir() {
        folders.push(roaming.join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
    }

    let mut targets = Vec::new();
    for dir in folders {
        let folder_cap = (targets.len() + MAX_FILES_PER_FOLDER).min(MAX_QUICK_SCAN_FILES);
        collect_files_bounded(&dir, 0, 2, folder_cap, &mut targets);
        if targets.len() >= MAX_QUICK_SCAN_FILES {
            break;
        }
    }

    let mut clean_count = 0usize;
    let mut quarantined_count = 0usize;
    let mut suspicious_reports = Vec::new();
    let mut scanned_files = 0usize;

    for file in targets.into_iter().take(MAX_QUICK_SCAN_FILES) {
        let Ok(report) = scan_isolated(&file, rules_dir) else {
            continue;
        };
        scanned_files += 1;
        if storage.is_excluded(&report.sha256) || report.verdict == Verdict::Clean {
            clean_count += 1;
            continue;
        }
        let _ = storage.record_scan(&report);
        if report.has_confirmed_malware_signal()
            && vault.isolate_file(storage, &file, &report.summary_human).is_ok()
        {
            quarantined_count += 1;
        } else {
            suspicious_reports.push(report);
        }
    }

    QuickScanSummary {
        scanned_files,
        clean_count,
        suspicious_reports,
        quarantined_count,
        duration_ms: start.elapsed().as_millis() as u64,
    }
}

fn collect_files_bounded(dir: &Path, depth: usize, max_depth: usize, cap: usize, out: &mut Vec<PathBuf>) {
    if depth > max_depth || !dir.is_dir() || out.len() >= cap {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() {
            out.push(path);
        } else if path.is_dir() && depth < max_depth && !is_ignored_dev_dir(&path) {
            collect_files_bounded(&path, depth + 1, max_depth, cap, out);
        }
        if out.len() >= cap {
            break;
        }
    }
}

fn is_ignored_dev_dir(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    matches!(name, ".git" | "node_modules" | "target" | ".venv" | "__pycache__")
}
