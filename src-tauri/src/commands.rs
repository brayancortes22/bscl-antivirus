use crate::autostart::apply_windows_autostart;
use crate::process_monitor::kill_process_by_pid;
use crate::quarantine::QuarantineVault;
use crate::quick_scan::{run_quick_sweep, QuickScanSummary};
use crate::rules_updater::{sync_rules_from_manifest, RulesUpdateResult};
use crate::storage::Storage;
use crate::storage_models::{AppSettings, QuarantineRecord, ScanHistoryItem};
use crate::threat_intel::{lookup_sha256, HashIntelResult};
use crate::worker_client::scan_isolated;
use bscl_core::types::ScanReport;
use serde::Serialize;
use std::path::PathBuf;
use std::sync::Arc;
use tauri::State;

pub struct AppState {
    pub storage: Arc<Storage>,
    pub vault: Arc<QuarantineVault>,
    pub rules_dir: PathBuf,
}

#[derive(Serialize)]
pub struct FullScanOutcome {
    pub report: ScanReport,
    pub intel: HashIntelResult,
    pub excluded: bool,
    pub auto_quarantined_id: Option<String>,
}

#[tauri::command]
pub async fn scan_path(state: State<'_, AppState>, path: String) -> Result<FullScanOutcome, String> {
    let target = PathBuf::from(&path);
    if !target.exists() {
        return Err("La ruta seleccionada no existe".to_string());
    }

    let rules_dir = state.rules_dir.clone();
    let report = tokio::task::spawn_blocking(move || scan_isolated(&target, &rules_dir))
        .await
        .map_err(|e| format!("Error interno de tarea de escaneo: {e}"))??;

    let excluded = state.storage.is_excluded(&report.sha256);
    let settings = state.storage.load_settings();
    let intel = lookup_sha256(&report.sha256, settings.hash_intel_enabled).await;
    let _ = state.storage.record_scan(&report);

    let mut auto_quarantined_id = None;
    if !excluded && (intel.known_malicious || report.has_confirmed_malware_signal()) {
        if let Ok(rec) = state
            .vault
            .isolate_file(&state.storage, &PathBuf::from(&path), &report.summary_human)
        {
            auto_quarantined_id = Some(rec.id);
        }
    }

    Ok(FullScanOutcome {
        report,
        intel,
        excluded,
        auto_quarantined_id,
    })
}

#[tauri::command]
pub async fn run_quick_scan(state: State<'_, AppState>) -> Result<QuickScanSummary, String> {
    let storage = Arc::clone(&state.storage);
    let vault = Arc::clone(&state.vault);
    let rules_dir = state.rules_dir.clone();
    tokio::task::spawn_blocking(move || run_quick_sweep(&storage, &vault, &rules_dir))
        .await
        .map_err(|e| format!("Error ejecutando escaneo rápido: {e}"))
}

#[tauri::command]
pub fn quarantine_file(state: State<'_, AppState>, path: String, reason: String) -> Result<QuarantineRecord, String> {
    state.vault.isolate_file(&state.storage, &PathBuf::from(path), &reason)
}

#[tauri::command]
pub fn restore_quarantine(state: State<'_, AppState>, id: String, exclude_hash: bool) -> Result<String, String> {
    state.vault.restore_file(&state.storage, &id, exclude_hash)
}

#[tauri::command]
pub fn purge_quarantine(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state.vault.purge_file(&state.storage, &id)
}

#[tauri::command]
pub fn exclude_sha256(state: State<'_, AppState>, sha256: String, note: String) -> Result<(), String> {
    state.storage.add_exclusion(&sha256, &note)
}

#[tauri::command]
pub fn get_quarantine_list(state: State<'_, AppState>) -> Result<Vec<QuarantineRecord>, String> {
    state.storage.list_quarantine()
}

#[tauri::command]
pub fn get_scan_history(state: State<'_, AppState>, limit: Option<usize>) -> Result<Vec<ScanHistoryItem>, String> {
    state.storage.recent_history(limit.unwrap_or(50))
}

#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> AppSettings {
    state.storage.load_settings()
}

#[tauri::command]
pub fn update_settings(state: State<'_, AppState>, settings: AppSettings) -> Result<(), String> {
    let _ = apply_windows_autostart(settings.auto_start_enabled);
    state.storage.save_settings(&settings)
}

#[tauri::command]
pub fn stop_suspicious_process(pid: u32) -> Result<(), String> {
    kill_process_by_pid(pid)
}

#[tauri::command]
pub async fn update_yara_rules(state: State<'_, AppState>) -> Result<RulesUpdateResult, String> {
    let feed_url = state.storage.load_settings().rules_feed_url;
    sync_rules_from_manifest(&feed_url, &state.rules_dir).await
}
