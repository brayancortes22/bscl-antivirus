use serde::{Deserialize, Serialize};

/// Real file format identified by magic bytes rather than trusting filename extensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    Pdf,
    PeExecutable,
    Script,
    ZipArchive,
    AsarArchive,
    Elf,
    Unknown,
}

/// Overall verdict derived from combined static, YARA, and structural risk scoring.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Clean,
    Suspicious,
    Critical,
}

/// High-level threat taxonomy so UI and logs group detections clearly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatCategory {
    MaliciousPdf,
    InfostealerScript,
    ObfuscatedPayload,
    PackedExecutable,
    SuspiciousImport,
    KnownSignature,
    DeceptiveExtension,
    ArchiveBomb,
}

/// Recommended user or automatic response mapped from verdict severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionRecommendation {
    Allow,
    PromptUser,
    QuarantineReversible,
}

/// Individual finding with both plain-language explanation and technical proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreatFinding {
    pub id: String,
    pub category: ThreatCategory,
    pub severity_points: u32,
    pub title_human: String,
    pub explanation_human: String,
    pub technical_evidence: String,
}

/// Configurable engine limits and thresholds (never hardcoded inside analyzers).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanConfig {
    pub max_file_size_bytes: u64,
    pub max_archive_depth: usize,
    pub max_archive_entries: usize,
    pub max_archive_uncompressed_bytes: u64,
    pub high_entropy_threshold: f64,
    pub suspicious_score_threshold: u32,
    pub critical_score_threshold: u32,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_file_size_bytes: 128 * 1024 * 1024,
            max_archive_depth: 3,
            max_archive_entries: 256,
            max_archive_uncompressed_bytes: 64 * 1024 * 1024,
            high_entropy_threshold: 7.2,
            suspicious_score_threshold: 30,
            critical_score_threshold: 70,
        }
    }
}

/// Final structured report emitted by `bscl-core` / `bscl-worker` for each target.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub target_path: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub entropy: f64,
    pub detected_kind: FileKind,
    pub verdict: Verdict,
    pub risk_score: u32,
    pub recommended_action: ActionRecommendation,
    pub summary_human: String,
    pub findings: Vec<ThreatFinding>,
    pub yara_matches: Vec<String>,
    pub scanned_inner_items: usize,
    pub is_signed_trusted: bool,
    pub duration_ms: u64,
}

impl ScanReport {
    /// Returns true only when high-confidence malware evidence (not generic PE heuristics) matched.
    pub fn has_confirmed_malware_signal(&self) -> bool {
        if self.verdict != Verdict::Critical {
            return false;
        }
        self.findings.iter().any(|f| {
            matches!(
                f.category,
                ThreatCategory::KnownSignature
                    | ThreatCategory::InfostealerScript
                    | ThreatCategory::MaliciousPdf
                    | ThreatCategory::DeceptiveExtension
                    | ThreatCategory::ArchiveBomb
            )
        })
    }
}
