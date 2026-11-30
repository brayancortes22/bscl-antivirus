use crate::types::{ThreatCategory, ThreatFinding};
use lopdf::Document;

struct PdfIndicator {
    token: &'static [u8],
    id: &'static str,
    points: u32,
    title: &'static str,
    explanation: &'static str,
}

const PDF_INDICATORS: &[PdfIndicator] = &[
    PdfIndicator {
        token: b"/Launch",
        id: "pdf.launch_action",
        points: 65,
        title: "El PDF intenta ejecutar un programa externo",
        explanation: "Contiene la directiva /Launch, usada por documentos maliciosos para abrir comandos del sistema o ejecutables al interactuar con el archivo.",
    },
    PdfIndicator {
        token: b"/JavaScript",
        id: "pdf.javascript",
        points: 35,
        title: "Contiene JavaScript embebido en el documento",
        explanation: "Incluye scripts internos (/JavaScript). Aunque algunos formularios legítimos lo usan, es el vector principal para explotar visores PDF o lanzar descargas.",
    },
    PdfIndicator {
        token: b"/JS",
        id: "pdf.js_short",
        points: 30,
        title: "Contiene bloque /JS abreviado",
        explanation: "Declara código ejecutable abreviado dentro de objetos del PDF.",
    },
    PdfIndicator {
        token: b"/OpenAction",
        id: "pdf.open_action",
        points: 30,
        title: "Ejecuta una acción automática apenas se abre",
        explanation: "Define /OpenAction, lo que dispara scripts o enlaces automáticamente sin esperar clic del usuario.",
    },
    PdfIndicator {
        token: b"/AA",
        id: "pdf.additional_actions",
        points: 20,
        title: "Define acciones automáticas adicionales (/AA)",
        explanation: "Asocia disparadores automáticos al abrir, cerrar o cambiar de página en el PDF.",
    },
    PdfIndicator {
        token: b"/EmbeddedFile",
        id: "pdf.embedded_file",
        points: 30,
        title: "Transporta otro archivo oculto incrustado",
        explanation: "Contiene un archivo adjunto oculto dentro de su estructura interna (/EmbeddedFile).",
    },
    PdfIndicator {
        token: b"/SubmitForm",
        id: "pdf.submit_form",
        points: 25,
        title: "Puede enviar datos del formulario hacia internet",
        explanation: "Incluye /SubmitForm para remitir información ingresada hacia una URL externa.",
    },
    PdfIndicator {
        token: b"/GoToR",
        id: "pdf.remote_goto",
        points: 25,
        title: "Redirige hacia otro archivo o recurso remoto",
        explanation: "Usa /GoToR para saltar desde este PDF hacia recursos externos o de red SMB.",
    },
];

/// Inspects PDF structure with `lopdf` plus raw token scanning to catch malformed evasion PDFs.
pub fn analyze_pdf(bytes: &[u8]) -> Vec<ThreatFinding> {
    let mut findings = Vec::new();
    let mut seen = Vec::new();

    for rule in PDF_INDICATORS {
        let count = count_subslice(bytes, rule.token);
        if count > 0 {
            seen.push(rule.id);
            findings.push(ThreatFinding {
                id: rule.id.to_string(),
                category: ThreatCategory::MaliciousPdf,
                severity_points: rule.points,
                title_human: rule.title.to_string(),
                explanation_human: rule.explanation.to_string(),
                technical_evidence: format!(
                    "Token '{}' encontrado {} vez/veces en flujo PDF",
                    String::from_utf8_lossy(rule.token),
                    count
                ),
            });
        }
    }

    if let Ok(doc) = Document::load_mem(bytes) {
        let uri_count = count_uri_actions(&doc);
        if uri_count >= 5 {
            findings.push(ThreatFinding {
                id: "pdf.many_uris".to_string(),
                category: ThreatCategory::MaliciousPdf,
                severity_points: 15,
                title_human: "Múltiples enlaces externos dentro del PDF".to_string(),
                explanation_human: "El documento incluye numerosos enlaces salientes (/URI); revisa si proviene de un remitente de confianza.".to_string(),
                technical_evidence: format!("{uri_count} acciones /URI detectadas en catálogo de objetos"),
            });
        }
    } else if !seen.is_empty() {
        findings.push(ThreatFinding {
            id: "pdf.malformed_structure".to_string(),
            category: ThreatCategory::MaliciousPdf,
            severity_points: 25,
            title_human: "Estructura PDF alterada o malformada".to_string(),
            explanation_human: "El PDF no cumple el estándar de estructura limpio mientras incluye etiquetas activas, señal común de evasión de antivirus.".to_string(),
            technical_evidence: "lopdf falló al reconstruir árbol de objetos sobre PDF con etiquetas activas".to_string(),
        });
    }

    findings
}

fn count_uri_actions(doc: &Document) -> usize {
    doc.objects
        .values()
        .filter(|obj| {
            obj.as_dict()
                .map(|dict| dict.has(b"URI"))
                .unwrap_or(false)
        })
        .count()
}

fn count_subslice(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || haystack.len() < needle.len() {
        return 0;
    }
    haystack
        .windows(needle.len())
        .filter(|window| *window == needle)
        .count()
}
