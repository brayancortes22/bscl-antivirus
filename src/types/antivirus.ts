export type Verdict = "clean" | "suspicious" | "critical";

export type FileKind =
  | "pdf"
  | "pe_executable"
  | "script"
  | "zip_archive"
  | "asar_archive"
  | "elf"
  | "unknown";

export type ActionRecommendation = "allow" | "prompt_user" | "quarantine_reversible";

export interface ThreatFinding {
  id: string;
  category: string;
  severity_points: number;
  title_human: string;
  explanation_human: string;
  technical_evidence: string;
}

export interface ScanReport {
  target_path: string;
  file_name: string;
  size_bytes: number;
  sha256: string;
  entropy: number;
  detected_kind: FileKind;
  verdict: Verdict;
  risk_score: number;
  recommended_action: ActionRecommendation;
  summary_human: string;
  findings: ThreatFinding[];
  yara_matches: string[];
  scanned_inner_items: number;
  is_signed_trusted?: boolean;
  duration_ms: number;
}

export interface HashIntelResult {
  checked: boolean;
  known_malicious: boolean;
  family: string | null;
  source: string;
}

export interface FullScanOutcome {
  report: ScanReport;
  intel: HashIntelResult;
  excluded: boolean;
  auto_quarantined_id: string | null;
}

export interface QuarantineRecord {
  id: string;
  original_path: string;
  file_name: string;
  sha256: string;
  vault_file: string;
  reason: string;
  quarantined_at: string;
}

export interface ScanHistoryItem {
  id: number;
  file_name: string;
  target_path: string;
  sha256: string;
  verdict: Verdict;
  risk_score: number;
  summary_human: string;
  scanned_at: string;
}

export interface ProcessAlert {
  pid: number;
  process_name: string;
  parent_name: string;
  command_line: string;
  risk_score: number;
  summary_human: string;
  detected_at: string;
  auto_stopped: boolean;
  pre_action_detail?: string;
  sha256?: string | null;
}

export interface QuickScanSummary {
  scanned_files: number;
  clean_count: number;
  suspicious_reports: ScanReport[];
  quarantined_count: number;
  duration_ms: number;
}

export interface RulesUpdateResult {
  updated: boolean;
  version: string;
  rules_count: number;
  message: string;
}

export interface AppSettings {
  watcher_enabled: boolean;
  process_guard_enabled: boolean;
  hash_intel_enabled: boolean;
  auto_start_enabled: boolean;
  rules_feed_url: string;
  watched_folders: string[];
}

export interface WatcherActivityEvent {
  status: "scanning" | "clean" | "suspicious" | "critical";
  file_name: string;
  target_path: string;
  risk_score: number | null;
  summary_human: string;
}

export interface DefenderStatus {
  available: boolean;
  service_running: boolean;
  realtime_enabled: boolean;
  signature_version: string | null;
  summary_human: string;
}

export interface DaemonStatus {
  service_connected: boolean;
  running_as_system: boolean;
  service_pid: number;
  uptime_secs: number;
  defender: DefenderStatus;
}

export type NavSection = "shield" | "scanner" | "processes" | "quarantine" | "settings";
