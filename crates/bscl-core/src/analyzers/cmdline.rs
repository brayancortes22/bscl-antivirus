use crate::analyzers::script::analyze_script_text;
use crate::types::{ThreatCategory, ThreatFinding};
use once_cell::sync::Lazy;
use regex::Regex;

static ENC_ARG_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)(?:^|\s)-(?:e|en|enc|encodedcommand)\s+([A-Za-z0-9+/=]{8,})").unwrap());
static HIDDEN_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)(?:^|\s)-(?:w|windowstyle)\s+hidden(?:\s|$)").unwrap());
static EXEC_CRADLE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)((webclient[^\n]{0,80}download(string|file)|invoke-expression|\biex\b|frombase64string|certutil(\.exe)?\s+-urlcache[^\n]{0,80}https?://))").unwrap()
});
static PIPE_IEX_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(invoke-restmethod|\birm\b|invoke-webrequest|\biwr\b|curl)[^\n]{0,140}\|\s*(invoke-expression|\biex\b)").unwrap()
});
static DEFENDER_TAMPER_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(add-mppreference\s+-exclusion|set-mppreference[^\n]{0,80}disablerealtimemonitoring\s+\$?true)").unwrap()
});

/// Evaluates live terminal/shell command lines with multi-signal correlation to avoid false positives on normal dev commands.
pub fn analyze_process_cmdline(cmdline: &str, process_name: &str, parent_name: &str) -> Vec<ThreatFinding> {
    let mut findings = Vec::new();
    let mut combined_text = cmdline.to_string();

    if let Some(decoded) = extract_decoded_powershell_command(cmdline) {
        combined_text.push('\n');
        combined_text.push_str(&decoded);
    }

    let is_hidden = HIDDEN_RE.is_match(&combined_text);
    let has_cradle = EXEC_CRADLE_RE.is_match(&combined_text);

    if is_hidden && (has_cradle || PIPE_IEX_RE.is_match(&combined_text)) {
        findings.push(ThreatFinding {
            id: "cmdline.hidden_dropper".to_string(),
            category: ThreatCategory::InfostealerScript,
            severity_points: 80,
            title_human: format!("Ejecución oculta con descarga o decodificación ({process_name})"),
            explanation_human: format!("El proceso '{parent_name}' lanzó una consola oculta (-WindowStyle Hidden) combinada con ejecución remota o payload codificado."),
            technical_evidence: format!("Hidden + cradle en {process_name}: {}", truncate(cmdline, 110)),
        });
    } else if PIPE_IEX_RE.is_match(&combined_text) {
        findings.push(ThreatFinding {
            id: "cmdline.remote_pipe_exec".to_string(),
            category: ThreatCategory::ObfuscatedPayload,
            severity_points: 35,
            title_human: format!("Descarga y ejecución directa de script remoto ({process_name})"),
            explanation_human: "Descarga un script desde internet y lo ejecuta directamente en memoria; verifica el origen antes de permitirlo.".to_string(),
            technical_evidence: format!("Pipe remoto hacia IEX en {process_name}"),
        });
    }

    if DEFENDER_TAMPER_RE.is_match(&combined_text) {
        findings.push(ThreatFinding {
            id: "cmdline.defender_tamper".to_string(),
            category: ThreatCategory::InfostealerScript,
            severity_points: 65,
            title_human: format!("Intenta desactivar protecciones o añadir exclusiones en Defender ({process_name})"),
            explanation_human: "Ejecuta comandos explícitos para excluir carpetas o deshabilitar monitoreo en tiempo real.".to_string(),
            technical_evidence: format!("Cmdlet de evasión en {process_name}"),
        });
    }

    for finding in analyze_script_text(&combined_text, process_name) {
        let is_actionable_shell_hit = matches!(
            finding.id.as_str(),
            "script.browser_wallet_theft"
                | "script.webhook_exfiltration"
                | "script.credential_exfil_correlation"
                | "script.python_b64_exec"
        ) || finding.category == ThreatCategory::KnownSignature;
        if is_actionable_shell_hit && !findings.iter().any(|existing| existing.id == finding.id) {
            findings.push(finding);
        }
    }

    findings
}

/// Extracts UTF-16LE Base64 payload from PowerShell `-EncodedCommand` when valid UTF-16 is present.
pub fn extract_decoded_powershell_command(cmdline: &str) -> Option<String> {
    let caps = ENC_ARG_RE.captures(cmdline)?;
    let b64 = caps.get(1)?.as_str();
    let bytes = decode_base64_standard(b64)?;
    if bytes.len() < 4 || bytes.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16(&units).ok()
}

fn decode_base64_standard(input: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) || clean.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.as_chunks::<4>().0 {
        let mut vals = [0u8; 4];
        let mut pad = 0;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                vals[i] = 0;
                pad += 1;
            } else {
                vals[i] = b64_val(b)?;
            }
        }
        let n = ((vals[0] as u32) << 18) | ((vals[1] as u32) << 12) | ((vals[2] as u32) << 6) | (vals[3] as u32);
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if pad < 1 {
            out.push((n & 0xFF) as u8);
        }
    }
    Some(out)
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn truncate(s: &str, max: usize) -> String {
    let head: String = s.chars().take(max).collect();
    if s.chars().count() > max { format!("{head}...") } else { head }
}
