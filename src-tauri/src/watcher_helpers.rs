use notify::{RecommendedWatcher, RecursiveMode, Watcher};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

#[derive(Debug, Clone, Serialize)]
pub struct WatcherActivityEvent {
    pub status: String,
    pub file_name: String,
    pub target_path: String,
    pub risk_score: Option<u32>,
    pub summary_human: String,
}

pub fn sync_watched_folders(
    watcher: &mut RecommendedWatcher,
    configured: &[String],
    active: &mut HashSet<PathBuf>,
) {
    let desired: HashSet<PathBuf> = configured
        .iter()
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .collect();

    for removed in active.difference(&desired).cloned().collect::<Vec<_>>() {
        let _ = watcher.unwatch(&removed);
        active.remove(&removed);
    }
    for added in desired.difference(active).cloned().collect::<Vec<_>>() {
        if watcher.watch(&added, RecursiveMode::Recursive).is_ok() {
            active.insert(added);
        }
    }
}

/// Waits briefly until a newly generated PDF/download finishes writing and stabilizes in size.
pub fn wait_for_file_ready(path: &Path) -> bool {
    let mut prev_len: Option<u64> = None;
    for _ in 0..5 {
        if let Ok(meta) = fs::metadata(path) {
            let len = meta.len();
            if len > 0 && File::open(path).is_ok() {
                if prev_len == Some(len) {
                    return true;
                }
                prev_len = Some(len);
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    fs::metadata(path).map(|m| m.len() > 0).unwrap_or(false)
}

pub fn collect_recent_boot_files(folders: &[String], data_dir: &Path, self_dir: Option<&Path>) -> Vec<PathBuf> {
    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(300))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let mut recent = Vec::new();
    for folder in folders {
        let dir = PathBuf::from(folder);
        let Ok(entries) = fs::read_dir(dir) else { continue };
        for entry in entries.flatten() {
            let p = entry.path();
            let in_self = self_dir.is_some_and(|d| p.starts_with(d));
            if !p.is_file() || p.starts_with(data_dir) || in_self || is_temporary_download(&p) || is_ignored_dev_path(&p) {
                continue;
            }
            if is_high_interest_user_file(&p) {
                if let Ok(meta) = entry.metadata() {
                    if meta.modified().map(|m| m >= cutoff).unwrap_or(false) {
                        recent.push(p);
                    }
                }
            }
            if recent.len() >= 8 {
                return recent;
            }
        }
    }
    recent
}

pub fn is_high_interest_user_file(path: &Path) -> bool {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or_default().to_lowercase();
    matches!(
        ext.as_str(),
        "pdf" | "exe" | "msi" | "dll" | "zip" | "asar" | "ps1" | "bat" | "cmd" | "vbs" | "js" | "apk"
    )
}

pub fn is_temporary_download(path: &Path) -> bool {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or_default().to_lowercase();
    matches!(ext.as_str(), "crdownload" | "part" | "tmp" | "download" | "bsclq")
}

pub fn is_ignored_dev_path(path: &Path) -> bool {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or_default().to_lowercase();
    if matches!(ext.as_str(), "yar" | "yara") {
        return true;
    }
    path.components().any(|c| {
        let s = c.as_os_str().to_string_lossy();
        matches!(s.as_ref(), ".git" | "node_modules" | "target" | ".venv" | "__pycache__")
    })
}

pub fn allow_with_cooldown(cache: &mut HashMap<String, Instant>, key: &str, secs: u64) -> bool {
    if let Some(last) = cache.get(key) {
        if last.elapsed() < Duration::from_secs(secs) {
            return false;
        }
    }
    cache.insert(key.to_string(), Instant::now());
    if cache.len() > 1000 {
        cache.clear();
    }
    true
}
