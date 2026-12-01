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
        title: "Ejecuta PowerShell oculto o comandos codificados",
        explanation: "Intenta lanzar scripts de PowerShell en segundo plano sin ventana visible o decodificar instrucciones ocultas en Base64.",
        pattern: r"(?i)(-(enc|encodedcommand)\s+[A-Za-z0-9+/=]{6,}|frombase64string|invoke-expression|\biex\b|\s-w(indowstyle)?\s+hidden)",
    },
    ScriptRule {
        id: "script.browser_wallet_theft",
        category: ThreatCategory::InfostealerScript,
        points: 65,
        title: "Intenta acceder a contraseñas, cookies o billeteras digitales",
        explanation: "Contiene referencias directas a carpetas de contraseñas de Chrome/Edge/Firefox, tokens de Discord/Telegram o archivos de cripto-billeteras.",
        pattern: r"(?i)(login\s+data|local\s+state|user\s+data\\\\default|cryptunprotectdata|discord\\\\local\s+storage|\\tdata\\|metamask|exodus|electrum|wallet\.dat)",
    },
    ScriptRule {
        id: "script.webhook_exfiltration",
        category: ThreatCategory::InfostealerScript,
        points: 50,
        title: "Intenta enviar datos hacia webhooks o bots externos",
        explanation: "Incluye direcciones de webhooks de Discord, API de Telegram Bot o comandos de transferencia silenciosa para sacar información del equipo.",
        pattern: r"(?i)(discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|invoke-restmethod|invoke-webrequest|certutil(\.exe)?\s+-urlcache)",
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
        id: "script.dynamic_eval_obfuscation",
        category: ThreatCategory::ObfuscatedPayload,
        points: 25,
        title: "Ofuscación dinámica de texto en script",
        explanation: "Reconstruye cadenas de código en tiempo de ejecución mediante Base64, códigos de caracteres o eval() para ocultar su propósito.",
        pattern: r"(?i)(string\.fromcharcode|atob\(|exec\(base64\.b64decode|new\s+function\()",
    },
];

static COMPILED_RULES: Lazy<Vec<(&'static ScriptRule, Regex)>> = Lazy::new(|| {
    SCRIPT_RULES
        .iter()
        .filter_map(|rule| Regex::new(rule.pattern).ok().map(|re| (rule, re)))
        .collect()
});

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
