use crate::types::{ThreatCategory, ThreatFinding};
use lopdf::{Document, Object};

struct PdfRuleMeta {
    id: &'static str,
    points: u32,
    title: &'static str,
    explanation: &'static str,
}

const LAUNCH_META: PdfRuleMeta = PdfRuleMeta {
    id: "pdf.launch_action",
    points: 65,
    title: "El PDF intenta ejecutar un programa externo",
    explanation: "Contiene la directiva /Launch, usada por documentos maliciosos para abrir comandos del sistema o ejecutables al interactuar con el archivo.",
};
const JS_META: PdfRuleMeta = PdfRuleMeta {
    id: "pdf.javascript",
    points: 45,
    title: "Contiene JavaScript embebido en el documento",
    explanation: "Incluye scripts internos (/JavaScript o /JS). Algunos formularios avanzados lo usan, pero es el vector principal para explotar visores PDF.",
};
const OPEN_ACTION_META: PdfRuleMeta = PdfRuleMeta {
    id: "pdf.open_action",
    points: 30,
    title: "Ejecuta una acción automática apenas se abre",
    explanation: "Define /OpenAction apuntando a una acción activa (no solo zoom/página), lo que dispara scripts o comandos al abrir el documento.",
};
const AA_META: PdfRuleMeta = PdfRuleMeta {
    id: "pdf.additional_actions",
    points: 20,
    title: "Define acciones automáticas adicionales (/AA)",
    explanation: "Asocia disparadores automáticos al abrir, cerrar o cambiar de página en el PDF.",
};
const EMBEDDED_META: PdfRuleMeta = PdfRuleMeta {
    id: "pdf.embedded_file",
    points: 25,
    title: "Transporta otro archivo oculto incrustado",
    explanation: "Contiene un archivo adjunto dentro de su estructura interna (/EmbeddedFile).",
};
const SUBMIT_META: PdfRuleMeta = PdfRuleMeta {
    id: "pdf.submit_form",
    points: 25,
    title: "Puede enviar datos del formulario hacia internet",
    explanation: "Incluye /SubmitForm para remitir información ingresada hacia una URL externa.",
};
const GOTOR_META: PdfRuleMeta = PdfRuleMeta {
    id: "pdf.remote_goto",
    points: 20,
    title: "Redirige hacia otro archivo o recurso remoto",
    explanation: "Usa /GoToR para saltar desde este PDF hacia recursos externos o compartidos de red.",
};

/// Inspects PDF object dictionaries via `lopdf`, falling back to delimited token scanning only on malformed PDFs.
pub fn analyze_pdf(bytes: &[u8]) -> Vec<ThreatFinding> {
    match Document::load_mem(bytes) {
        Ok(doc) => analyze_parsed_pdf(&doc),
        Err(_) => analyze_malformed_pdf_tokens(bytes),
    }
}

fn analyze_parsed_pdf(doc: &Document) -> Vec<ThreatFinding> {
    let mut counts = [0usize; 7];
    let mut uri_count = 0usize;

    for obj in doc.objects.values() {
        let Ok(dict) = obj.as_dict() else { continue };
        let s_name = dict.get(b"S").ok().and_then(|o| match o {
            Object::Name(n) => Some(n.as_slice()),
            _ => None,
        });
        let type_name = dict.get(b"Type").ok().and_then(|o| match o {
            Object::Name(n) => Some(n.as_slice()),
            _ => None,
        });

        if dict.has(b"Launch") || s_name == Some(b"Launch") {
            counts[0] += 1;
        }
        if dict.has(b"JavaScript") || dict.has(b"JS") || s_name == Some(b"JavaScript") {
            counts[1] += 1;
        }
        if dict_resolves_to_action(doc, dict.get(b"OpenAction").ok()) {
            counts[2] += 1;
        }
        if dict_resolves_to_action(doc, dict.get(b"AA").ok()) {
            counts[3] += 1;
        }
        if dict.has(b"EmbeddedFile") || type_name == Some(b"EmbeddedFile") {
            counts[4] += 1;
        }
        if dict.has(b"SubmitForm") || s_name == Some(b"SubmitForm") {
            counts[5] += 1;
        }
        if s_name == Some(b"GoToR") {
            counts[6] += 1;
        }
        if dict.has(b"URI") {
            uri_count += 1;
        }
    }

    let metas = [
        &LAUNCH_META,
        &JS_META,
        &OPEN_ACTION_META,
        &AA_META,
        &EMBEDDED_META,
        &SUBMIT_META,
        &GOTOR_META,
    ];
    let mut findings = Vec::new();
    for (idx, meta) in metas.iter().enumerate() {
        if counts[idx] > 0 {
            findings.push(make_finding(meta, format!("{} diccionario(s) PDF activos detectados", counts[idx])));
        }
    }

    if uri_count >= 25 {
        findings.push(ThreatFinding {
            id: "pdf.many_uris".to_string(),
            category: ThreatCategory::MaliciousPdf,
            severity_points: 10,
            title_human: "Numerosos enlaces externos dentro del PDF".to_string(),
            explanation_human: "El documento incluye gran cantidad de enlaces salientes (/URI); aviso meramente informativo.".to_string(),
            technical_evidence: format!("{uri_count} acciones /URI detectadas en catálogo de objetos"),
        });
    }
    findings
}

fn dict_resolves_to_action(doc: &Document, val: Option<&Object>) -> bool {
    let resolved = match val {
        Some(Object::Reference(id)) => doc.get_object(*id).ok(),
        Some(other) => Some(other),
        None => None,
    };
    let Some(Object::Dictionary(dict)) = resolved else { return false };
    !matches!(dict.get(b"S"), Ok(Object::Name(n)) if n.as_slice() == b"GoTo")
}

fn analyze_malformed_pdf_tokens(bytes: &[u8]) -> Vec<ThreatFinding> {
    let raw_rules: &[(&[u8], &PdfRuleMeta)] = &[
        (b"/Launch", &LAUNCH_META),
        (b"/JavaScript", &JS_META),
        (b"/JS", &JS_META),
        (b"/AA", &AA_META),
        (b"/EmbeddedFile", &EMBEDDED_META),
        (b"/SubmitForm", &SUBMIT_META),
        (b"/GoToR", &GOTOR_META),
    ];

    let mut findings = Vec::new();
    let mut seen_ids = Vec::new();
    for (tok, meta) in raw_rules {
        let count = count_delimited_token(bytes, tok);
        if count > 0 && !seen_ids.contains(&meta.id) {
            seen_ids.push(meta.id);
            findings.push(make_finding(
                meta,
                format!("Token '{}' delimitado {} vez/veces en PDF malformado", String::from_utf8_lossy(tok), count),
            ));
        }
    }

    let oa_count = count_openaction_non_array(bytes);
    if oa_count > 0 {
        findings.push(make_finding(
            &OPEN_ACTION_META,
            format!("Token '/OpenAction' activo ({oa_count}x) en PDF malformado"),
        ));
    }

    if !findings.is_empty() {
        findings.push(ThreatFinding {
            id: "pdf.malformed_structure".to_string(),
            category: ThreatCategory::MaliciousPdf,
            severity_points: 25,
            title_human: "Estructura PDF alterada o malformada".to_string(),
            explanation_human: "El PDF no cumple el estándar de estructura limpio mientras incluye etiquetas activas.".to_string(),
            technical_evidence: "lopdf falló al reconstruir árbol de objetos sobre PDF con etiquetas activas".to_string(),
        });
    }
    findings
}

fn make_finding(meta: &PdfRuleMeta, evidence: String) -> ThreatFinding {
    ThreatFinding {
        id: meta.id.to_string(),
        category: ThreatCategory::MaliciousPdf,
        severity_points: meta.points,
        title_human: meta.title.to_string(),
        explanation_human: meta.explanation.to_string(),
        technical_evidence: evidence,
    }
}

fn count_delimited_token(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len() + 1)
        .filter(|w| w[..needle.len()] == *needle && is_pdf_delimiter(w[needle.len()]))
        .count()
}

fn count_openaction_non_array(haystack: &[u8]) -> usize {
    let needle = b"/OpenAction";
    haystack
        .windows(needle.len() + 4)
        .filter(|w| {
            if w[..needle.len()] != *needle || !is_pdf_delimiter(w[needle.len()]) {
                return false;
            }
            w[needle.len()..]
                .iter()
                .find(|&&b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
                .is_some_and(|&next| next != b'[')
        })
        .count()
}

fn is_pdf_delimiter(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'(' | b'<' | b'[' | b'/' | b'>' | b']')
}
