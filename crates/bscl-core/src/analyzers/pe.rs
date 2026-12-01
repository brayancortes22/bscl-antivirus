use crate::hash::shannon_entropy;
use crate::types::{ScanConfig, ThreatCategory, ThreatFinding};
use goblin::pe::PE;

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;

const REMOTE_EXEC_APIS: &[&str] = &[
    "CreateRemoteThread",
    "NtCreateThreadEx",
    "QueueUserAPC",
    "SetThreadContext",
];

const HOOK_APIS: &[&str] = &["SetWindowsHookExA", "SetWindowsHookExW"];

const DROPPER_NET_APIS: &[&str] = &[
    "URLDownloadToFileA",
    "URLDownloadToFileW",
    "WinHttpOpen",
    "WinHttpSendRequest",
    "InternetOpenA",
    "InternetOpenW",
];

const EXEC_APIS: &[&str] = &[
    "ShellExecuteA",
    "ShellExecuteW",
    "WinExec",
    "CreateProcessA",
    "CreateProcessW",
];

/// Parses Windows PE headers/sections/IAT using `goblin`; suppresses heuristic noise when Authenticode trust is verified.
pub fn analyze_pe(
    bytes: &[u8],
    config: &ScanConfig,
    is_signed_trusted: bool,
) -> Vec<ThreatFinding> {
    let mut findings = Vec::new();
    let Ok(pe) = PE::parse(bytes) else {
        findings.push(ThreatFinding {
            id: "pe.corrupt_header".to_string(),
            category: ThreatCategory::PackedExecutable,
            severity_points: 25,
            title_human: "Cabecera de programa Windows alterada".to_string(),
            explanation_human: "El archivo empieza como ejecutable pero su cabecera PE está dañada o manipulada.".to_string(),
            technical_evidence: "goblin::pe::PE::parse no pudo validar la estructura PE completa".to_string(),
        });
        return findings;
    };

    if is_signed_trusted {
        return findings;
    }

    check_executable_sections_entropy(bytes, &pe, config.high_entropy_threshold.max(7.45), &mut findings);
    check_imports(&pe, &mut findings);
    check_authenticode_presence(&pe, &mut findings);
    check_bundler_markers(bytes, &mut findings);
    findings
}

fn check_executable_sections_entropy(
    bytes: &[u8],
    pe: &PE<'_>,
    threshold: f64,
    findings: &mut Vec<ThreatFinding>,
) {
    let mut high_sections = Vec::new();
    for section in &pe.sections {
        if (section.characteristics & IMAGE_SCN_MEM_EXECUTE) == 0 {
            continue;
        }
        let start = section.pointer_to_raw_data as usize;
        let size = section.size_of_raw_data as usize;
        if start < bytes.len() && size > 1024 {
            let end = start.saturating_add(size).min(bytes.len());
            let ent = shannon_entropy(&bytes[start..end]);
            if ent >= threshold {
                let name = String::from_utf8_lossy(&section.name)
                    .trim_end_matches('\0')
                    .to_string();
                high_sections.push(format!("{name} ({ent:.2})"));
            }
        }
    }

    if !high_sections.is_empty() {
        findings.push(ThreatFinding {
            id: "pe.high_entropy".to_string(),
            category: ThreatCategory::PackedExecutable,
            severity_points: 12,
            title_human: "Código ejecutable empaquetado o comprimido".to_string(),
            explanation_human: "Su sección de código presenta entropía alta; es habitual en instaladores comprimidos y compilados modernos, y requiere atención solo si se combina con otras señales.".to_string(),
            technical_evidence: format!("Secciones ejecutables con entropía >= {threshold}: {}", high_sections.join(", ")),
        });
    }
}

fn check_imports(pe: &PE<'_>, findings: &mut Vec<ThreatFinding>) {
    let imported: Vec<&str> = pe.imports.iter().map(|imp| imp.name.as_ref()).collect();

    let remote_hits = collect_matches(&imported, REMOTE_EXEC_APIS);
    if imported.contains(&"WriteProcessMemory") && !remote_hits.is_empty() {
        findings.push(ThreatFinding {
            id: "pe.process_injection".to_string(),
            category: ThreatCategory::SuspiciousImport,
            severity_points: 40,
            title_human: "Capacidad para inyectar código en otros programas".to_string(),
            explanation_human: "Combina escritura de memoria remota y creación de hilos en otro proceso activo, comportamiento que debes revisar antes de permitir.".to_string(),
            technical_evidence: format!("IAT combina WriteProcessMemory + [{}]", remote_hits.join(", ")),
        });
    }

    if imported.contains(&"CryptUnprotectData") {
        findings.push(ThreatFinding {
            id: "pe.credential_decrypt".to_string(),
            category: ThreatCategory::SuspiciousImport,
            severity_points: 10,
            title_human: "Importa descifrado de credenciales DPAPI".to_string(),
            explanation_human: "Declara CryptUnprotectData, usada por navegadores y gestores legítimos o por infostealers para leer secretos locales.".to_string(),
            technical_evidence: "IAT contiene CryptUnprotectData".to_string(),
        });
    }

    let hook_hits = collect_matches(&imported, HOOK_APIS);
    if !hook_hits.is_empty() && imported.contains(&"GetAsyncKeyState") {
        findings.push(ThreatFinding {
            id: "pe.keyboard_hook".to_string(),
            category: ThreatCategory::SuspiciousImport,
            severity_points: 30,
            title_human: "Puede interceptar pulsaciones globales de teclado".to_string(),
            explanation_human: "Combina ganchos globales de ventana con lectura directa de teclado; frecuente en overlays o keyloggers.".to_string(),
            technical_evidence: format!("IAT combina [{}] + GetAsyncKeyState", hook_hits.join(", ")),
        });
    }

    let net_hits = collect_matches(&imported, DROPPER_NET_APIS);
    let exec_hits = collect_matches(&imported, EXEC_APIS);
    if !net_hits.is_empty() && !exec_hits.is_empty() {
        findings.push(ThreatFinding {
            id: "pe.net_and_exec".to_string(),
            category: ThreatCategory::SuspiciousImport,
            severity_points: 5,
            title_human: "Puede descargar archivos y ejecutar comandos".to_string(),
            explanation_human: "Combina APIs de red con lanzamiento de procesos externos (común en instaladores y herramientas CLI).".to_string(),
            technical_evidence: format!("Red: [{}] + Ejecución: [{}]", net_hits.join(", "), exec_hits.join(", ")),
        });
    }
}

fn check_authenticode_presence(pe: &PE<'_>, findings: &mut Vec<ThreatFinding>) {
    let has_cert = pe
        .header
        .optional_header
        .as_ref()
        .and_then(|opt| opt.data_directories.get_certificate_table().copied())
        .map(|entry| entry.size > 0)
        .unwrap_or(false);

    if !has_cert {
        findings.push(ThreatFinding {
            id: "pe.unsigned".to_string(),
            category: ThreatCategory::SuspiciousImport,
            severity_points: 5,
            title_human: "Programa sin firma digital verificada por Windows".to_string(),
            explanation_human: "No cuenta con certificado Authenticode ni catálogo confiable; normal en compilaciones propias u open-source.".to_string(),
            technical_evidence: "DataDirectory[CertificateTable].size == 0".to_string(),
        });
    }
}

fn check_bundler_markers(bytes: &[u8], findings: &mut Vec<ThreatFinding>) {
    if bytes.windows(8).any(|w| w == b"MEI\x0c\x0b\x0a\x0b\x0e") {
        findings.push(ThreatFinding {
            id: "pe.pyinstaller_bundle".to_string(),
            category: ThreatCategory::PackedExecutable,
            severity_points: 10,
            title_human: "Empaquetado con PyInstaller (contiene scripts Python internos)".to_string(),
            explanation_human: "Es un ejecutable generado a partir de código Python empaquetado; muy usado tanto en apps reales como en scripts empaquetados.".to_string(),
            technical_evidence: "Cookie PyInstaller MEI detectada en binario".to_string(),
        });
    }
}

fn collect_matches<'a>(imported: &[&'a str], watchlist: &[&str]) -> Vec<&'a str> {
    imported
        .iter()
        .copied()
        .filter(|name| watchlist.contains(name))
        .collect()
}
