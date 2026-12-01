use crate::types::{ActionRecommendation, ScanConfig, ThreatFinding, Verdict};
use std::collections::HashSet;

/// Computes capped risk score, verdict, user recommendation, and plain-language summary.
pub fn evaluate_findings(
    file_name: &str,
    findings: &[ThreatFinding],
    config: &ScanConfig,
) -> (u32, Verdict, ActionRecommendation, String) {
    let mut seen_ids = HashSet::new();
    let raw_sum: u32 = findings
        .iter()
        .filter(|f| seen_ids.insert(f.id.as_str()))
        .map(|f| f.severity_points)
        .sum();
    let score = raw_sum.min(100);

    if score >= config.critical_score_threshold {
        let top = findings
            .iter()
            .max_by_key(|f| f.severity_points)
            .map(|f| f.title_human.as_str())
            .unwrap_or("Amenaza crítica detectada");
        let summary = format!(
            "Peligro crítico en '{file_name}': {top}. Se recomienda aislarlo en cuarentena cifrada."
        );
        return (score, Verdict::Critical, ActionRecommendation::QuarantineReversible, summary);
    }

    if score >= config.suspicious_score_threshold {
        let reasons: Vec<&str> = findings
            .iter()
            .take(2)
            .map(|f| f.title_human.as_str())
            .collect();
        let summary = format!(
            "Comportamiento sospechoso en '{file_name}': {}. Revisa qué hace antes de permitirlo.",
            reasons.join("; ")
        );
        return (score, Verdict::Suspicious, ActionRecommendation::PromptUser, summary);
    }

    let summary = if findings.is_empty() {
        format!("'{file_name}' está limpio: no se encontraron scripts ocultos, exploits PDF ni firmas de malware.")
    } else {
        format!(
            "'{file_name}' tiene riesgo bajo ({score}/100) con avisos informativos menores; sin señales activas de malware."
        )
    };

    (score, Verdict::Clean, ActionRecommendation::Allow, summary)
}
