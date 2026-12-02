use crate::process_helpers::kill_process_by_pid;
use crate::process_monitor::start_process_monitor;
use crate::quarantine::QuarantineVault;
use crate::quick_scan::run_quick_sweep;
use crate::rules_updater::{seed_default_rules, sync_rules_from_manifest};
use crate::storage::Storage;
use crate::threat_intel::lookup_sha256;
use crate::watcher::start_folder_watcher;
use crate::worker_client::scan_with_dual_engine;
use crate::RuntimeSink;
use bscl_core::defender::query_defender_status;
use bscl_core::protocol::{
    AppSettings, DaemonStatus, FullScanOutcome, QuarantineRecord, QuickScanSummary, RulesUpdateResult,
    ScanHistoryItem,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Instant;

/// Shared core runtime orchestrating SQLite, AES vault, watcher, process monitor, and Defender cooperation.
pub struct EngineHost {
    pub data_dir: PathBuf,
    pub rules_dir: PathBuf,
    pub storage: Arc<Storage>,
    pub vault: Arc<QuarantineVault>,
    pub system_mode: bool,
    started_at: Instant,
}

impl EngineHost {
    pub fn open(data_dir: PathBuf, bundled_rules: &Path, system_mode: bool) -> Result<Self, String> {
        let storage = Arc::new(Storage::open_with_mode(&data_dir.join("bscl.db"), system_mode)?);
        let vault = Arc::new(QuarantineVault::new(&data_dir)?);
        let rules_dir = data_dir.join("rules");
        seed_default_rules(bundled_rules, &rules_dir);
        Ok(Self {
            data_dir,
            rules_dir,
            storage,
            vault,
            system_mode,
            started_at: Instant::now(),
        })
    }

    pub fn start_monitors(&self, sink: Arc<dyn RuntimeSink>, stop: Arc<AtomicBool>) {
        start_folder_watcher(
            Arc::clone(&sink),
            Arc::clone(&self.storage),
            Arc::clone(&self.vault),
            self.rules_dir.clone(),
            self.data_dir.clone(),
            Arc::clone(&stop),
        );
        start_process_monitor(
            sink,
            Arc::clone(&self.storage),
            Arc::clone(&self.vault),
            self.rules_dir.clone(),
            stop,
        );
    }

    pub fn daemon_status(&self) -> DaemonStatus {
        DaemonStatus {
            service_connected: self.system_mode,
            running_as_system: self.system_mode,
            service_pid: std::process::id(),
            uptime_secs: self.started_at.elapsed().as_secs(),
            defender: query_defender_status(),
        }
    }

    pub async fn scan_path(&self, path: &str) -> Result<FullScanOutcome, String> {
        let target = PathBuf::from(path);
        if !target.exists() {
            return Err("La ruta seleccionada no existe".to_string());
        }
        let rules_dir = self.rules_dir.clone();
        let target_clone = target.clone();
        let report = tokio::task::spawn_blocking(move || scan_with_dual_engine(&target_clone, &rules_dir, true))
            .await
            .map_err(|e| format!("Error interno de tarea de escaneo: {e}"))??;

        let excluded = self.storage.is_excluded(&report.sha256);
        let settings = self.storage.load_settings();
        let intel = lookup_sha256(&report.sha256, settings.hash_intel_enabled).await;
        let _ = self.storage.record_scan(&report);

        let mut auto_quarantined_id = None;
        if !excluded && (intel.known_malicious || report.has_confirmed_malware_signal()) {
            if let Ok(rec) = self.vault.isolate_file(&self.storage, &target, &report.summary_human) {
                auto_quarantined_id = Some(rec.id);
            }
        }
        Ok(FullScanOutcome { report, intel, excluded, auto_quarantined_id })
    }

    pub async fn run_quick_scan(&self) -> Result<QuickScanSummary, String> {
        let storage = Arc::clone(&self.storage);
        let vault = Arc::clone(&self.vault);
        let rules_dir = self.rules_dir.clone();
        tokio::task::spawn_blocking(move || run_quick_sweep(&storage, &vault, &rules_dir))
            .await
            .map_err(|e| format!("Error ejecutando escaneo rápido: {e}"))
    }

    pub fn get_settings(&self) -> AppSettings {
        self.storage.load_settings()
    }

    pub fn update_settings(&self, settings: &AppSettings) -> Result<(), String> {
        self.storage.save_settings(settings)
    }

    pub fn get_history(&self, limit: usize) -> Result<Vec<ScanHistoryItem>, String> {
        self.storage.recent_history(limit)
    }

    pub fn get_quarantine_list(&self) -> Result<Vec<QuarantineRecord>, String> {
        self.storage.list_quarantine()
    }

    pub fn quarantine_file(&self, path: &str, reason: &str) -> Result<QuarantineRecord, String> {
        self.vault.isolate_file(&self.storage, &PathBuf::from(path), reason)
    }

    pub fn restore_quarantine(&self, id: &str, exclude_hash: bool) -> Result<String, String> {
        self.vault.restore_file(&self.storage, id, exclude_hash)
    }

    pub fn purge_quarantine(&self, id: &str) -> Result<(), String> {
        self.vault.purge_file(&self.storage, id)
    }

    pub fn exclude_sha256(&self, sha256: &str, note: &str) -> Result<(), String> {
        self.storage.add_exclusion(sha256, note)
    }

    pub fn stop_process(&self, pid: u32) -> Result<(), String> {
        kill_process_by_pid(pid)
    }

    pub async fn update_yara_rules(&self) -> Result<RulesUpdateResult, String> {
        let feed_url = self.storage.load_settings().rules_feed_url;
        sync_rules_from_manifest(&feed_url, &self.rules_dir).await
    }
}
