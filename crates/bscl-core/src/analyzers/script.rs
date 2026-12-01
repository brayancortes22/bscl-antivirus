use crate::types::{ThreatCategory, ThreatFinding};
use once_cell::sync::Lazy;
use regex::Regex;

struct ScriptRule {
    id: &'static str,
    category: ThreatCategory,
    points: u32,
    title: &'static str,
    explanation: &'static str,
    pattern: &'static str,
}

const SCRIPT_RULES: &[ScriptRule] = &[
    ScriptRule {
        id: "script.powershell_hidden_b64",
        category: ThreatCategory::ObfuscatedPayload,
        points: 50,
        title: "Ejecuta PowerShell oculto combinado con código ofuscado o descarga",
        explanation: "Combina PowerShell en modo oculto (-WindowStyle Hidden) o Base64 con ejecución dinámica (Invoke-Expression / descarga).",
        pattern: r"(?i)((-w(indowstyle)?\s+hidden[^\n]{0,120}(-(enc|encodedcommand)\s+[A-Za-z0-9+/=]{6,}|frombase64string|invoke-expression|\biex\b|invoke-webrequest|invoke-restmethod|downloadstring))|(-(enc|encodedcommand)\s+[A-Za-z0-9+/=]{6,}[^\n]{0,120}-w(indowstyle)?\s+hidden)|(frombase64string[^\n]{0,120}(invoke-expression|\biex\b)))",
    },
    ScriptRule {
        id: "script.browser_wallet_theft",
        category: ThreatCategory::InfostealerScript,
        points: 65,
        title: "Intenta acceder a rutas de contraseñas, cookies o billeteras digitales",
        explanation: "Contiene rutas explícitas de credenciales de Chrome/Edge/Brave/Firefox, tokens de Discord/Telegram o archivos de cripto-billeteras.",
        pattern: r"(?i)((chrome|edge|brave|opera|google|microsoft|user\s+data)[\\/][^\n]{0,80}(login\s+data|local\s+state)|cryptunprotectdata|discord[\\/]local\s+storage|\\tdata\\|metamask|exodus|electrum|wallet\.dat)",
    },
    ScriptRule {
        id: "script.webhook_exfiltration",
        category: ThreatCategory::InfostealerScript,
        points: 55,
        title: "Intenta enviar datos hacia webhooks o bots externos",
        explanation: "Incluye direcciones de webhooks de Discord o API de Telegram Bot usadas frecuentemente para exfiltrar datos robados.",
        pattern: r"(?i)(discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|certutil(\.exe)?\s+-urlcache)",
    },
    ScriptRule {
        id: "script.defense_evasion_persistence",
        category: ThreatCategory::InfostealerScript,
        points: 55,
        title: "Intenta desactivar el antivirus o persistir al encender el PC",
        explanation: "Contiene comandos para añadir exclusiones en Windows Defender o registrarse en el arranque automático del sistema.",
        pattern: r"(?i)(add-mppreference|set-mppreference.*disablerealtimemonitoring|currentversion\\\\run|schtasks\s+/create)",
    },
    ScriptRule {
        id: "script.python_b64_exec",
        category: ThreatCategory::ObfuscatedPayload,
        points: 45,
        title: "Ejecución dinámica de payload Python codificado en Base64",
        explanation: "Decodifica una cadena Base64 para ejecutar código Python oculto mediante exec().",
        pattern: r"(?i)exec\(base64\.b64decode",
    },
    ScriptRule {
        id: "script.dynamic_eval_obfuscation",
        category: ThreatCategory::ObfuscatedPayload,
        points: 5,
        title: "Uso de eval dinámico o decodificación Base64 en JavaScript",
        explanation: "Usa funciones dinámicas como atob(), String.fromCharCode o new Function() (común en librerías web compiladas).",
        pattern: r"(?i)(string\.fromcharcode|atob\(|new\s+function\()",
    },
];

static COMPILED_RULES: Lazy<Vec<(&'static ScriptRule, Regex)>> = Lazy::new(|| {
    SCRIPT_RULES
        .iter()
        .filter_map(|rule| Regex::new(rule.pattern).ok().map(|re| (rule, re)))
        .collect()
});

static EXFIL_CRED_TERM_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)(login\s+data|local\s+state|cookies\.sqlite|passwords?)").unwrap());

/// Inspects scripts or extracted text blobs for infostealer, obfuscation, and persistence patterns.
pub fn analyze_script_text(text: &str, source_label: &str) -> Vec<ThreatFinding> {
    let mut findings = Vec::new();

    for (rule, regex) in COMPILED_RULES.iter() {
        if let Some(matched) = regex.find(text) {
            findings.push(ThreatFinding {
                id: rule.id.to_string(),
                category: rule.category,
                severity_points: rule.points,
                title_human: format!("{} ({source_label})", rule.title),
                explanation_human: rule.explanation.to_string(),
                technical_evidence: format!(
                    "Coincidencia '{}' en '{}'",
                    truncate_snippet(matched.as_str(), 90),
                    source_label
                ),
            });
        }
    }

    let has_webhook = findings.iter().any(|f| f.id == "script.webhook_exfiltration");
    let has_storage_hit = findings.iter().any(|f| f.id == "script.browser_wallet_theft");
    if has_webhook && !has_storage_hit && EXFIL_CRED_TERM_RE.is_match(text) {
        findings.push(ThreatFinding {
            id: "script.credential_exfil_correlation".to_string(),
            category: ThreatCategory::InfostealerScript,
            severity_points: 45,
            title_human: format!("Correlación de robo de credenciales hacia webhook ({source_label})"),
            explanation_human: "Combina referencias a credenciales/sesiones con envío hacia un webhook o bot externo.".to_string(),
            technical_evidence: format!("Webhook + credencial/almacén en '{source_label}'"),
        });
    }

    findings
}

/// Scans arbitrary binary bytes by interpreting lossy UTF-8 segments (useful for embedded blobs).
pub fn analyze_embedded_text_bytes(bytes: &[u8], source_label: &str) -> Vec<ThreatFinding> {
    let text = String::from_utf8_lossy(bytes);
    analyze_script_text(&text, source_label)
}

fn truncate_snippet(value: &str, max_len: usize) -> String {
    let clean: String = value.chars().take(max_len).collect();
    if value.chars().count() > max_len {
        format!("{clean}...")
    } else {
        clean
    }
}
