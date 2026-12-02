use crate::defender::DefenderStatus;
use crate::types::{ScanReport, Verdict};
use serde::{Deserialize, Serialize};

pub const PIPE_NAME_WINDOWS: &str = r"\\.\pipe\BSCLAntivirusSvc";
pub const SERVICE_NAME_WINDOWS: &str = "BSCLAntivirusService";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub watcher_enabled: bool,
    pub process_guard_enabled: bool,
    pub hash_intel_enabled: bool,
    pub auto_start_enabled: bool,
    pub rules_feed_url: String,
    pub watched_folders: Vec<String>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            watcher_enabled: true,
            process_guard_enabled: true,
            hash_intel_enabled: true,
            auto_start_enabled: false,
            rules_feed_url: String::new(),
            watched_folders: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub id: String,
    pub original_path: String,
    pub file_name: String,
    pub sha256: String,
    pub vault_file: String,
    pub reason: String,
    pub quarantined_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanHistoryItem {
    pub id: i64,
    pub file_name: String,
    pub target_path: String,
    pub sha256: String,
    pub verdict: Verdict,
    pub risk_score: u32,
    pub summary_human: String,
    pub scanned_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashIntelResult {
    pub checked: bool,
    pub known_malicious: bool,
    pub family: Option<String>,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullScanOutcome {
    pub report: ScanReport,
    pub intel: HashIntelResult,
    pub excluded: bool,
    pub auto_quarantined_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessAlert {
    pub pid: u32,
    pub process_name: String,
    pub parent_name: String,
    pub command_line: String,
    pub risk_score: u32,
    pub summary_human: String,
    pub detected_at: String,
    pub auto_stopped: bool,
    pub pre_action_detail: String,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuickScanSummary {
    pub scanned_files: usize,
    pub clean_count: usize,
    pub suspicious_reports: Vec<ScanReport>,
    pub quarantined_count: usize,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulesUpdateResult {
    pub updated: bool,
    pub version: String,
    pub rules_count: usize,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatcherActivityEvent {
    pub status: String,
    pub file_name: String,
    pub target_path: String,
    pub risk_score: Option<u32>,
    pub summary_human: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatcherThreatEvent {
    pub report: ScanReport,
    pub quarantined: bool,
    pub quarantine_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub service_connected: bool,
    pub running_as_system: bool,
    pub service_pid: u32,
    pub uptime_secs: u64,
    pub defender: DefenderStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "payload", rename_all = "snake_case")]
pub enum PipeEventPayload {
    WatcherActivity(WatcherActivityEvent),
    ThreatAlert(WatcherThreatEvent),
    ProcessAlert(ProcessAlert),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipeEventItem {
    pub seq: u64,
    pub event: PipeEventPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", content = "args", rename_all = "snake_case")]
pub enum PipeRequest {
    GetStatus,
    GetSettings,
    UpdateSettings(AppSettings),
    ScanPath { path: String },
    RunQuickScan,
    GetHistory { limit: usize },
    GetQuarantineList,
    QuarantineFile { path: String, reason: String },
    RestoreQuarantine { id: String, exclude_hash: bool },
    PurgeQuarantine { id: String },
    ExcludeSha256 { sha256: String, note: String },
    StopProcess { pid: u32 },
    UpdateRules,
    PollEvents { since_seq: u64 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "ok", rename_all = "snake_case")]
pub enum PipeResponse {
    Status(DaemonStatus),
    Settings(AppSettings),
    Unit,
    ScanOutcome(FullScanOutcome),
    QuickScan(QuickScanSummary),
    History(Vec<ScanHistoryItem>),
    QuarantineList(Vec<QuarantineRecord>),
    QuarantineRec(QuarantineRecord),
    RestoredPath(String),
    RulesUpdated(RulesUpdateResult),
    Events { latest_seq: u64, items: Vec<PipeEventItem> },
    Error { message: String },
}
