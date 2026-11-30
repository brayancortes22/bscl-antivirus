use crate::hash::shannon_entropy;
use crate::types::{ScanConfig, ThreatCategory, ThreatFinding};
use goblin::pe::PE;

const INJECTION_APIS: &[&str] = &[
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "NtCreateThreadEx",
    "QueueUserAPC",
    "SetThreadContext",
];

const STEALER_HOOK_APIS: &[&str] = &[
    "CryptUnprotectData",
    "SetWindowsHookExA",
    "SetWindowsHookExW",
    "GetAsyncKeyState",
    "GetForegroundWindow",
];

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

/// Parses Windows PE headers/sections/IAT using `goblin` without executing any code.
pub fn analyze_pe(bytes: &[u8], config: &ScanConfig) -> Vec<ThreatFinding> {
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

    check_sections_entropy(bytes, &pe, config.high_entropy_threshold, &mut findings);
    check_imports(&pe, &mut findings);
    check_authenticode_presence(&pe, &mut findings);
    check_bundler_markers(bytes, &mut findings);
    findings
}

fn check_sections_entropy(
    bytes: &[u8],
    pe: &PE<'_>,
    threshold: f64,
    findings: &mut Vec<ThreatFinding>,
) {
    let mut high_sections = Vec::new();
    for section in &pe.sections {
        let start = section.pointer_to_raw_data as usize;
        let size = section.size_of_raw_data as usize;
        if start < bytes.len() && size > 512 {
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
            severity_points: 30,
            title_human: "Programa empaquetado o cifrado internamente".to_string(),
            explanation_human: "Tiene secciones con altísima densidad de datos cifrados/comprimidos, técnica frecuente para ocultar código malicioso a antivirus básicos.".to_string(),
            technical_evidence: format!("Secciones con entropía >= {threshold}: {}", high_sections.join(", ")),
        });
    }
}

fn check_imports(pe: &PE<'_>, findings: &mut Vec<ThreatFinding>) {
    let imported: Vec<&str> = pe.imports.iter().map(|imp| imp.name.as_ref()).collect();

    let inj_hits: Vec<&str> = collect_matches(&imported, INJECTION_APIS);
    if inj_hits.len() >= 2 {
        findings.push(ThreatFinding {
            id: "pe.process_injection".to_string(),
            category: ThreatCategory::SuspiciousImport,
            severity_points: 55,
            title_human: "Capacidad para inyectar código en otros programas".to_string(),
            explanation_human: "Declara funciones de Windows diseñadas para escribir memoria dentro de otro proceso activo, comportamiento típico de troyanos.".to_string(),
            technical_evidence: format!("IAT contiene APIs de inyección: {}", inj_hits.join(", ")),
        });
    }

    let steal_hits = collect_matches(&imported, STEALER_HOOK_APIS);
    if !steal_hits.is_empty() {
        findings.push(ThreatFinding {
            id: "pe.credential_or_hook".to_string(),
            category: ThreatCategory::SuspiciousImport,
            severity_points: 40,
            title_human: "Acceso a descifrado de credenciales o captura de teclado".to_string(),
            explanation_human: "Importa funciones de Windows que pueden descifrar secretos guardados (DPAPI) o capturar pulsaciones de teclado.".to_string(),
            technical_evidence: format!("IAT contiene APIs sensibles: {}", steal_hits.join(", ")),
        });
    }

    let net_hits = collect_matches(&imported, DROPPER_NET_APIS);
    let exec_hits = collect_matches(&imported, EXEC_APIS);
    if !net_hits.is_empty() && !exec_hits.is_empty() {
        findings.push(ThreatFinding {
            id: "pe.net_and_exec".to_string(),
            category: ThreatCategory::SuspiciousImport,
            severity_points: 25,
            title_human: "Puede descargar archivos y ejecutar comandos del sistema".to_string(),
            explanation_human: "Combina APIs de red con lanzamiento de procesos externos; verifica si realmente esperas que esta herramienta descargue software.".to_string(),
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
            severity_points: 15,
            title_human: "Programa sin firma digital de autor verificada".to_string(),
            explanation_human: "No incluye certificado digital Authenticode que identifique al desarrollador responsable.".to_string(),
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
            explanation_human: "Es un ejecutable generado a partir de código Python empaquetado; muy usado tanto en apps reales como en troyanos rápidos.".to_string(),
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
