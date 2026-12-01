use crate::types::{ThreatCategory, ThreatFinding};
use std::fs;
use std::path::Path;
use yara_x::{Compiler, Rules, Scanner};

/// Compiled YARA-X ruleset ready for fast thread-safe sharing across scans.
pub struct YaraEngine {
    rules: Rules,
}

impl YaraEngine {
    /// Compiles all `.yar` / `.yara` rule files inside a directory, or falls back to embedded rules.
    pub fn from_dir(rules_dir: &Path) -> Result<Self, String> {
        let mut compiler = Compiler::new();
        let mut loaded = 0usize;

        if rules_dir.is_dir() {
            if let Ok(entries) = fs::read_dir(rules_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let is_yar = path
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.eq_ignore_ascii_case("yar") || e.eq_ignore_ascii_case("yara"))
                        .unwrap_or(false);
                    if is_yar {
                        let source = fs::read_to_string(&path)
                            .map_err(|err| format!("Error leyendo regla {}: {err}", path.display()))?;
                        compiler
                            .add_source(source.as_str())
                            .map_err(|err| format!("Error compilando {}: {err}", path.display()))?;
                        loaded += 1;
                    }
                }
            }
        }

        if loaded == 0 {
            compiler
                .add_source(DEFAULT_EMBEDDED_RULES)
                .map_err(|err| format!("Error compilando reglas integradas: {err}"))?;
        }

        Ok(Self {
            rules: compiler.build(),
        })
    }

    /// Scans an in-memory buffer and returns matched rule identifiers and findings.
    pub fn scan_bytes(&self, data: &[u8]) -> (Vec<String>, Vec<ThreatFinding>) {
        let mut scanner = Scanner::new(&self.rules);
        let Ok(results) = scanner.scan(data) else {
            return (Vec::new(), Vec::new());
        };

        let mut rule_names = Vec::new();
        let mut findings = Vec::new();

        for rule in results.matching_rules() {
            let id = rule.identifier().to_string();
            rule_names.push(id.clone());
            findings.push(ThreatFinding {
                id: format!("yara.{id}"),
                category: ThreatCategory::KnownSignature,
                severity_points: 75,
                title_human: format!("Coincidencia de firma de amenaza ({id})"),
                explanation_human: "El contenido coincide con una regla YARA conocida asociada a scripts maliciosos, robo de información o patrones de prueba antivirus.".to_string(),
                technical_evidence: format!("Regla YARA-X activada: {id}"),
            });
        }

        (rule_names, findings)
    }
}

const DEFAULT_EMBEDDED_RULES: &str = r#"
rule BSCL_EICAR_Test_File {
    meta:
        description = "Standard harmless antivirus test signature (EICAR)"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}
"#;
