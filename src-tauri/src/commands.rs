use crate::autostart::apply_windows_autostart;
use crate::service_client::send_pipe_request;
use bscl_core::protocol::{
    AppSettings, DaemonStatus, FullScanOutcome, PipeRequest, PipeResponse, QuarantineRecord,
    QuickScanSummary, RulesUpdateResult, ScanHistoryItem,
};
use bscl_runtime::engine_host::EngineHost;
use std::sync::Arc;
use tauri::State;

pub struct AppState {
    pub local_host: Arc<EngineHost>,
}

async fn call_service(req: PipeRequest) -> Result<PipeResponse, String> {
    tokio::task::spawn_blocking(move || send_pipe_request(&req))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn get_daemon_status(state: State<'_, AppState>) -> Result<DaemonStatus, String> {
    if let Ok(PipeResponse::Status(st)) = call_service(PipeRequest::GetStatus).await {
        return Ok(st);
    }
    Ok(state.local_host.daemon_status())
}

#[tauri::command]
pub async fn scan_path(state: State<'_, AppState>, path: String) -> Result<FullScanOutcome, String> {
    match call_service(PipeRequest::ScanPath { path: path.clone() }).await {
        Ok(PipeResponse::ScanOutcome(out)) => Ok(out),
        Ok(PipeResponse::Error { message }) => Err(message),
        _ => state.local_host.scan_path(&path).await,
    }
}

#[tauri::command]
pub async fn run_quick_scan(state: State<'_, AppState>) -> Result<QuickScanSummary, String> {
    match call_service(PipeRequest::RunQuickScan).await {
        Ok(PipeResponse::QuickScan(sum)) => Ok(sum),
        Ok(PipeResponse::Error { message }) => Err(message),
        _ => state.local_host.run_quick_scan().await,
    }
}

#[tauri::command]
pub async fn quarantine_file(state: State<'_, AppState>, path: String, reason: String) -> Result<QuarantineRecord, String> {
    match call_service(PipeRequest::QuarantineFile { path: path.clone(), reason: reason.clone() }).await {
        Ok(PipeResponse::QuarantineRec(rec)) => Ok(rec),
        Ok(PipeResponse::Error { message }) => Err(message),
        _ => state.local_host.quarantine_file(&path, &reason),
    }
}

#[tauri::command]
pub async fn restore_quarantine(state: State<'_, AppState>, id: String, exclude_hash: bool) -> Result<String, String> {
    match call_service(PipeRequest::RestoreQuarantine { id: id.clone(), exclude_hash }).await {
        Ok(PipeResponse::RestoredPath(restored)) => Ok(restored),
        Ok(PipeResponse::Error { message }) => Err(message),
        _ => state.local_host.restore_quarantine(&id, exclude_hash),
    }
}

#[tauri::command]
pub async fn purge_quarantine(state: State<'_, AppState>, id: String) -> Result<(), String> {
    match call_service(PipeRequest::PurgeQuarantine { id: id.clone() }).await {
        Ok(PipeResponse::Unit) => Ok(()),
        Ok(PipeResponse::Error { message }) => Err(message),
        _ => state.local_host.purge_quarantine(&id),
    }
}

#[tauri::command]
pub async fn exclude_sha256(state: State<'_, AppState>, sha256: String, note: String) -> Result<(), String> {
    match call_service(PipeRequest::ExcludeSha256 { sha256: sha256.clone(), note: note.clone() }).await {
        Ok(PipeResponse::Unit) => Ok(()),
        Ok(PipeResponse::Error { message }) => Err(message),
        _ => state.local_host.exclude_sha256(&sha256, &note),
    }
}

#[tauri::command]
pub async fn get_quarantine_list(state: State<'_, AppState>) -> Result<Vec<QuarantineRecord>, String> {
    match call_service(PipeRequest::GetQuarantineList).await {
        Ok(PipeResponse::QuarantineList(list)) => Ok(list),
        Ok(PipeResponse::Error { message }) => Err(message),
        _ => state.local_host.get_quarantine_list(),
    }
}

#[tauri::command]
pub async fn get_scan_history(state: State<'_, AppState>, limit: Option<usize>) -> Result<Vec<ScanHistoryItem>, String> {
    let lim = limit.unwrap_or(50);
    match call_service(PipeRequest::GetHistory { limit: lim }).await {
        Ok(PipeResponse::History(list)) => Ok(list),
        Ok(PipeResponse::Error { message }) => Err(message),
        _ => state.local_host.get_history(lim),
    }
}

#[tauri::command]
pub async fn get_settings(state: State<'_, AppState>) -> Result<AppSettings, String> {
    if let Ok(PipeResponse::Settings(cfg)) = call_service(PipeRequest::GetSettings).await {
        return Ok(cfg);
    }
    Ok(state.local_host.get_settings())
}

#[tauri::command]
pub async fn update_settings(state: State<'_, AppState>, settings: AppSettings) -> Result<(), String> {
    let _ = apply_windows_autostart(settings.auto_start_enabled);
    match call_service(PipeRequest::UpdateSettings(settings.clone())).await {
        Ok(PipeResponse::Unit) => Ok(()),
        Ok(PipeResponse::Error { message }) => Err(message),
        _ => state.local_host.update_settings(&settings),
    }
}

#[tauri::command]
pub async fn stop_suspicious_process(state: State<'_, AppState>, pid: u32) -> Result<(), String> {
    match call_service(PipeRequest::StopProcess { pid }).await {
        Ok(PipeResponse::Unit) => Ok(()),
        Ok(PipeResponse::Error { message }) => Err(message),
        _ => state.local_host.stop_process(pid),
    }
}

#[tauri::command]
pub async fn update_yara_rules(state: State<'_, AppState>) -> Result<RulesUpdateResult, String> {
    match call_service(PipeRequest::UpdateRules).await {
        Ok(PipeResponse::RulesUpdated(res)) => Ok(res),
        Ok(PipeResponse::Error { message }) => Err(message),
        _ => state.local_host.update_yara_rules().await,
    }
}
