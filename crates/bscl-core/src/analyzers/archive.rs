use crate::analyzers::script::analyze_script_text;
use crate::types::{ScanConfig, ThreatCategory, ThreatFinding};
use serde_json::Value;
use std::io::{Cursor, Read};
use zip::ZipArchive;

const INSPECTABLE_EXTS: &[&str] = &[
    ".js", ".mjs", ".cjs", ".ts", ".ps1", ".bat", ".cmd", ".vbs", ".py", ".sh", ".json",
];
const MAX_SINGLE_ENTRY_BYTES: usize = 2 * 1024 * 1024;

/// Safely inspects `.zip` archives with strict Zip-Bomb and Path-Traversal defenses.
pub fn analyze_zip_bytes(
    bytes: &[u8],
    config: &ScanConfig,
    depth: usize,
) -> (Vec<ThreatFinding>, usize) {
    analyze_zip_bytes_with_limits(bytes, config, depth, config.max_archive_entries, config.max_archive_uncompressed_bytes)
}

/// Variant allowing calibrated higher entry/size limits for structured containers like `.apk`, `.jar`, or `.docx`.
pub fn analyze_zip_bytes_with_limits(
    bytes: &[u8],
    config: &ScanConfig,
    depth: usize,
    entry_limit: usize,
    uncompressed_limit: u64,
) -> (Vec<ThreatFinding>, usize) {
    if depth >= config.max_archive_depth {
        return (vec![bomb_finding("Profundidad máxima de archivos comprimidos alcanzada")], 0);
    }

    let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) else {
        return (Vec::new(), 0);
    };

    if archive.len() > entry_limit {
        return (
            vec![bomb_finding(&format!(
                "Demasiadas entradas internas ({} > {})",
                archive.len(),
                entry_limit
            ))],
            0,
        );
    }

    let mut findings = Vec::new();
    let mut total_uncompressed: u64 = 0;
    let mut scanned = 0usize;

    for idx in 0..archive.len() {
        let Ok(entry) = archive.by_index(idx) else {
            continue;
        };
        let name = entry.name().to_string();

        if has_path_traversal(&name) {
            findings.push(ThreatFinding {
                id: "archive.path_traversal".to_string(),
                category: ThreatCategory::ArchiveBomb,
                severity_points: 75,
                title_human: "Intento de escritura fuera de carpeta (Path Traversal)".to_string(),
                explanation_human: "El archivo comprimido contiene rutas maliciosas con '../' o rutas absolutas para sobrescribir archivos del sistema al extraerse.".to_string(),
                technical_evidence: format!("Entrada peligrosa en ZIP: '{name}'"),
            });
            continue;
        }

        if entry.is_dir() {
            continue;
        }

        let declared = entry.size();
        total_uncompressed = total_uncompressed.saturating_add(declared);
        if total_uncompressed > uncompressed_limit {
            findings.push(bomb_finding("Tamaño descomprimido excede el límite seguro (posible Zip Bomb)"));
            break;
        }

        scanned += 1;
        if is_inspectable_script_path(&name) {
            let mut limited = entry.take(MAX_SINGLE_ENTRY_BYTES as u64);
            let mut buf = Vec::new();
            if limited.read_to_end(&mut buf).is_ok() {
                let text = String::from_utf8_lossy(&buf);
                findings.extend(analyze_script_text(&text, &format!("zip:{name}")));
            }
        }
    }

    (findings, scanned)
}

/// Parses Electron `app.asar` binary archives without extracting to disk, exposing hidden JS payloads.
pub fn analyze_asar_bytes(bytes: &[u8], config: &ScanConfig) -> (Vec<ThreatFinding>, usize) {
    if bytes.len() < 16 {
        return (Vec::new(), 0);
    }
    let header_json_len = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
    let header_end = 16usize.saturating_add(header_json_len);
    let data_offset = 8usize.saturating_add(u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize);

    if header_end > bytes.len() || data_offset > bytes.len() {
        return (Vec::new(), 0);
    }

    let Ok(root) = serde_json::from_slice::<Value>(&bytes[16..header_end]) else {
        return (Vec::new(), 0);
    };

    let mut files = Vec::new();
    collect_asar_files(&root, "", &mut files);

    // Electron ASAR bundles are uncompressed; real desktop apps often contain 1,000+ JS modules.
    let asar_entry_limit = config.max_archive_entries.max(16_384);
    if files.len() > asar_entry_limit {
        return (vec![bomb_finding("Paquete ASAR excede el límite máximo seguro de archivos internos")], 0);
    }

    let mut findings = Vec::new();
    let mut scanned = 0usize;

    for (path, offset, size) in files {
        if has_path_traversal(&path) {
            findings.push(ThreatFinding {
                id: "asar.path_traversal".to_string(),
                category: ThreatCategory::ArchiveBomb,
                severity_points: 75,
                title_human: "Ruta maliciosa dentro de paquete Electron ASAR".to_string(),
                explanation_human: "El paquete interno intenta escapar de su directorio al cargarse.".to_string(),
                technical_evidence: format!("Entrada ASAR peligrosa: '{path}'"),
            });
            continue;
        }
        scanned += 1;
        if !is_inspectable_script_path(&path) || size > MAX_SINGLE_ENTRY_BYTES {
            continue;
        }
        let abs_start = data_offset.saturating_add(offset);
        let abs_end = abs_start.saturating_add(size);
        if abs_end <= bytes.len() {
            let text = String::from_utf8_lossy(&bytes[abs_start..abs_end]);
            findings.extend(analyze_script_text(&text, &format!("asar:{path}")));
        }
    }

    (findings, scanned)
}

fn collect_asar_files(node: &Value, prefix: &str, out: &mut Vec<(String, usize, usize)>) {
    let Some(files_map) = node.get("files").and_then(|v| v.as_object()) else {
        return;
    };
    for (name, val) in files_map {
        let full = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
        if val.get("files").is_some() {
            collect_asar_files(val, &full, out);
        } else if let (Some(offset_str), Some(size)) = (
            val.get("offset").and_then(|v| v.as_str()),
            val.get("size").and_then(|v| v.as_u64()),
        ) {
            if let Ok(offset) = offset_str.parse::<usize>() {
                out.push((full, offset, size as usize));
            }
        }
    }
}

fn is_inspectable_script_path(path: &str) -> bool {
    let lower = path.to_lowercase();
    INSPECTABLE_EXTS.iter().any(|ext| lower.ends_with(ext))
}

fn has_path_traversal(entry: &str) -> bool {
    entry.starts_with('/')
        || entry.starts_with('\\')
        || entry.contains("..")
        || (entry.len() >= 2 && entry.as_bytes()[1] == b':')
}

fn bomb_finding(detail: &str) -> ThreatFinding {
    ThreatFinding {
        id: "archive.bomb_limit".to_string(),
        category: ThreatCategory::ArchiveBomb,
        severity_points: 65,
        title_human: "Archivo comprimido anómalo (posible Zip Bomb)".to_string(),
        explanation_human: "Intenta expandirse de forma desproporcionada para saturar la memoria o el disco del analizador.".to_string(),
        technical_evidence: detail.to_string(),
    }
}
