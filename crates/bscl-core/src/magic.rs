use crate::types::{FileKind, ThreatCategory, ThreatFinding};
use std::path::Path;

const SCRIPT_EXTENSIONS: &[&str] = &[
    "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "hta", "py", "sh",
];

const DOCUMENT_EXTENSIONS: &[&str] = &["pdf", "doc", "docx", "xls", "xlsx", "txt", "mp3", "wav"];
const EXECUTABLE_EXTENSIONS: &[&str] = &["exe", "dll", "scr", "com", "msi", "pif"];

/// Detects actual file type from magic bytes and header markers instead of trusting extension.
pub fn detect_file_kind(header: &[u8], path: &Path) -> FileKind {
    if header.starts_with(b"%PDF-") {
        return FileKind::Pdf;
    }
    if header.starts_with(b"MZ") && has_pe_signature(header) {
        return FileKind::PeExecutable;
    }
    if header.starts_with(b"\x7fELF") {
        return FileKind::Elf;
    }
    if is_electron_asar(header, path) {
        return FileKind::AsarArchive;
    }
    if header.starts_with(b"PK\x03\x04") || header.starts_with(b"PK\x05\x06") {
        return FileKind::ZipArchive;
    }
    if has_extension(path, SCRIPT_EXTENSIONS) || looks_like_text_script(header) {
        return FileKind::Script;
    }
    FileKind::Unknown
}

/// Checks for deceptive spoofing: Unicode RTLO characters, double extensions, or format mismatch.
pub fn inspect_filename_deception(path: &Path, actual: FileKind) -> Vec<ThreatFinding> {
    let mut findings = Vec::new();
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();

    if file_name.contains('\u{202E}') || file_name.contains('\u{202D}') {
        findings.push(ThreatFinding {
            id: "deception.rtlo".to_string(),
            category: ThreatCategory::DeceptiveExtension,
            severity_points: 75,
            title_human: "Nombre de archivo manipulado con caracteres ocultos (RTLO)".to_string(),
            explanation_human: "Usa un carácter invisible para invertir las letras del nombre y hacer pasar un ejecutable como si fuera un documento o audio.".to_string(),
            technical_evidence: format!("Detectado carácter Unicode bidireccional oculto en '{}'", file_name),
        });
    }

    if let Some(ext) = path.extension().and_then(|e| e.to_str()).map(|s| s.to_lowercase()) {
        if actual == FileKind::PeExecutable && DOCUMENT_EXTENSIONS.contains(&ext.as_str()) {
            findings.push(ThreatFinding {
                id: "deception.pe_disguised".to_string(),
                category: ThreatCategory::DeceptiveExtension,
                severity_points: 85,
                title_human: format!("Programa ejecutable camuflado como archivo .{ext}"),
                explanation_human: format!("Aunque termina en .{ext}, su estructura interna es un programa ejecutable de Windows (.exe/.dll). Técnica clásica de troyanos."),
                technical_evidence: format!("Magic bytes MZ/PE bajo extensión '.{ext}'"),
            });
        }

        if has_double_decoy_extension(file_name, &ext) {
            findings.push(ThreatFinding {
                id: "deception.double_ext".to_string(),
                category: ThreatCategory::DeceptiveExtension,
                severity_points: 60,
                title_human: "Doble extensión engañosa detectada".to_string(),
                explanation_human: "El nombre simula ser un documento o archivo multimedia antes de la extensión ejecutable real para engañar al usuario.".to_string(),
                technical_evidence: format!("Nombre sospechoso '{}'", file_name),
            });
        }
    }

    findings
}

fn has_pe_signature(bytes: &[u8]) -> bool {
    if bytes.len() < 0x40 {
        return true; // Short header slice still starts with MZ; PE analyzer confirms full offset.
    }
    let offset = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    if offset + 4 <= bytes.len() {
        return &bytes[offset..offset + 4] == b"PE\0\0";
    }
    true
}

fn is_electron_asar(header: &[u8], path: &Path) -> bool {
    if !has_extension(path, &["asar"]) || header.len() < 16 {
        return false;
    }
    let pickle_size = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    let json_size = u32::from_le_bytes([header[12], header[13], header[14], header[15]]);
    pickle_size == 4 && json_size > 2
}

fn has_extension(path: &Path, list: &[&str]) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|ext| list.contains(&ext.to_lowercase().as_str()))
        .unwrap_or(false)
}

fn looks_like_text_script(header: &[u8]) -> bool {
    let preview = std::str::from_utf8(&header[..header.len().min(256)]).unwrap_or("");
    let lower = preview.to_lowercase();
    lower.starts_with("#!")
        || lower.contains("powershell")
        || lower.contains("@echo off")
        || lower.contains("wscript.shell")
}

fn has_double_decoy_extension(name: &str, final_ext: &str) -> bool {
    if !EXECUTABLE_EXTENSIONS.contains(&final_ext) && !SCRIPT_EXTENSIONS.contains(&final_ext) {
        return false;
    }
    let parts: Vec<&str> = name.split('.').collect();
    if parts.len() < 3 {
        return false;
    }
    let prev = parts[parts.len() - 2].to_lowercase();
    DOCUMENT_EXTENSIONS.contains(&prev.as_str())
}
