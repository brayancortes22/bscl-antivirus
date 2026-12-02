pub mod analyzers;
pub mod defender;
pub mod hash;
pub mod magic;
pub mod protocol;
pub mod scoring;
pub mod types;
pub mod yara_engine;

use crate::analyzers::{archive, authenticode, pdf, pe, script};
use crate::hash::{sha256_bytes, sha256_file, shannon_entropy};
use crate::magic::{detect_file_kind, inspect_filename_deception};
use crate::scoring::evaluate_findings;
use crate::types::{FileKind, ScanConfig, ScanReport, ThreatFinding};
use crate::yara_engine::YaraEngine;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::Instant;

/// Scans a single target file safely within `config.max_file_size_bytes` and returns an explainable report.
pub fn scan_file(
    path: &Path,
    yara: &YaraEngine,
    config: &ScanConfig,
) -> Result<ScanReport, String> {
    let start = Instant::now();
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("No se pudo leer metadata de '{}': {e}", path.display()))?;
    let size_bytes = meta.len();

    if size_bytes > config.max_file_size_bytes {
        if path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("exe")) {
            if let Some((asar_findings, inner)) = scan_sibling_electron_asar(path, config) {
                return build_oversized_electron_report(path, size_bytes, start, asar_findings, inner, config);
            }
        }
        return Err(format!(
            "El archivo supera el límite configurable de análisis ({} bytes > {} bytes)",
            size_bytes, config.max_file_size_bytes
        ));
    }

    let mut file = File::open(path)
        .map_err(|e| format!("No se pudo abrir '{}': {e}", path.display()))?;
    let mut bytes = Vec::with_capacity(size_bytes as usize);
    file.read_to_end(&mut bytes)
        .map_err(|e| format!("Error leyendo '{}': {e}", path.display()))?;

    let sha256 = sha256_bytes(&bytes);
    let entropy = shannon_entropy(&bytes);
    let header_slice = &bytes[..bytes.len().min(4096)];
    let detected_kind = detect_file_kind(header_slice, path);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown")
        .to_string();

    let mut findings: Vec<ThreatFinding> = inspect_filename_deception(path, detected_kind);
    let (mut yara_matches, yara_findings) = yara.scan_bytes(&bytes);
    findings.extend(yara_findings);

    let mut scanned_inner_items = 0usize;
    let mut is_signed_trusted = false;
    match detected_kind {
        FileKind::Pdf => findings.extend(pdf::analyze_pdf(&bytes)),
        FileKind::PeExecutable => {
            is_signed_trusted = authenticode::has_valid_windows_signature(path);
            if is_signed_trusted {
                yara_matches.retain(|m| m != "BSCL_Suspicious_Defense_Tampering" && m != "BSCL_Obfuscated_Powershell_Dropper");
                findings.retain(|f| f.id != "yara.BSCL_Suspicious_Defense_Tampering" && f.id != "yara.BSCL_Obfuscated_Powershell_Dropper");
            }
            findings.extend(pe::analyze_pe(&bytes, config, is_signed_trusted));
            if let Some((asar_findings, inner)) = scan_sibling_electron_asar(path, config) {
                scanned_inner_items += inner;
                findings.extend(asar_findings);
            }
        }
        FileKind::Script => {
            let text = String::from_utf8_lossy(&bytes);
            findings.extend(script::analyze_script_text(&text, &file_name));
        }
        FileKind::ZipArchive => {
            let (zip_findings, inner) = if is_packaged_zip_container(path) {
                archive::analyze_zip_bytes_with_limits(
                    &bytes,
                    config,
                    0,
                    config.max_archive_entries.max(4096),
                    config.max_archive_uncompressed_bytes.max(256 * 1024 * 1024),
                )
            } else {
                archive::analyze_zip_bytes(&bytes, config, 0)
            };
            scanned_inner_items = inner;
            findings.extend(zip_findings);
        }
        FileKind::AsarArchive => {
            let (asar_findings, inner) = archive::analyze_asar_bytes(&bytes, config);
            scanned_inner_items = inner;
            findings.extend(asar_findings);
        }
        FileKind::Elf | FileKind::Unknown => {}
    }

    let (risk_score, verdict, recommended_action, summary_human) =
        evaluate_findings(&file_name, &findings, config);

    Ok(ScanReport {
        target_path: path.display().to_string(),
        file_name,
        size_bytes,
        sha256,
        entropy,
        detected_kind,
        verdict,
        risk_score,
        recommended_action,
        summary_human,
        findings,
        yara_matches,
        scanned_inner_items,
        is_signed_trusted,
        duration_ms: start.elapsed().as_millis() as u64,
    })
}

/// Automatically inspects sibling `resources/app.asar` when scanning Electron-based executables.
fn scan_sibling_electron_asar(
    exe_path: &Path,
    config: &ScanConfig,
) -> Option<(Vec<ThreatFinding>, usize)> {
    let dir = exe_path.parent()?;
    let candidates = [
        dir.join("resources").join("app.asar"),
        dir.parent()?.join("resources").join("app.asar"),
    ];
    for asar in candidates {
        if asar.is_file() {
            if let Ok(meta) = std::fs::metadata(&asar) {
                if meta.len() <= config.max_file_size_bytes {
                    if let Ok(bytes) = std::fs::read(&asar) {
                        return Some(archive::analyze_asar_bytes(&bytes, config));
                    }
                }
            }
        }
    }
    None
}

fn is_packaged_zip_container(path: &Path) -> bool {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or_default().to_lowercase();
    matches!(ext.as_str(), "apk" | "aab" | "jar" | "docx" | "xlsx" | "pptx" | "odt" | "epub")
}

fn build_oversized_electron_report(
    path: &Path,
    size_bytes: u64,
    start: Instant,
    findings: Vec<ThreatFinding>,
    scanned_inner_items: usize,
    config: &ScanConfig,
) -> Result<ScanReport, String> {
    let sha256 = sha256_file(path).map_err(|e| format!("Error leyendo '{}': {e}", path.display()))?;
    let is_signed_trusted = authenticode::has_valid_windows_signature(path);
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("unknown").to_string();
    let (risk_score, verdict, recommended_action, summary_human) =
        evaluate_findings(&file_name, &findings, config);

    Ok(ScanReport {
        target_path: path.display().to_string(),
        file_name,
        size_bytes,
        sha256,
        entropy: 0.0,
        detected_kind: FileKind::PeExecutable,
        verdict,
        risk_score,
        recommended_action,
        summary_human,
        findings,
        yara_matches: Vec::new(),
        scanned_inner_items,
        is_signed_trusted,
        duration_ms: start.elapsed().as_millis() as u64,
    })
}
