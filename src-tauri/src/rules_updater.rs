use bscl_core::hash::sha256_bytes;
use bscl_core::yara_engine::YaraEngine;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Deserialize)]
pub struct RuleArtifact {
    pub name: String,
    pub url: String,
    pub sha256: String,
}

#[derive(Debug, Deserialize)]
pub struct RulesManifest {
    pub version: String,
    pub rules: Vec<RuleArtifact>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RulesUpdateResult {
    pub updated: bool,
    pub version: String,
    pub rules_count: usize,
    pub message: String,
}

/// Copies or syncs bundled `.yar` rules into the writable user rules directory unless remote feed lock exists.
pub fn seed_default_rules(bundled_dir: &Path, active_dir: &Path) {
    let _ = fs::create_dir_all(active_dir);
    if !bundled_dir.is_dir() || active_dir.join(".remote_feed.lock").exists() {
        return;
    }

    if let Ok(entries) = fs::read_dir(bundled_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|x| x.to_str()) == Some("yar") {
                if let Some(name) = p.file_name() {
                    let dst = active_dir.join(name);
                    let needs_sync = match (fs::read(&p), fs::read(&dst)) {
                        (Ok(src_bytes), Ok(dst_bytes)) => sha256_bytes(&src_bytes) != sha256_bytes(&dst_bytes),
                        (Ok(_), Err(_)) => true,
                        _ => false,
                    };
                    if needs_sync {
                        let _ = fs::copy(&p, dst);
                    }
                }
            }
        }
    }
}

/// Downloads, SHA-256 verifies, and YARA-compiles updated rules before atomic swap.
pub async fn sync_rules_from_manifest(
    feed_url: &str,
    active_dir: &Path,
) -> Result<RulesUpdateResult, String> {
    let trimmed = feed_url.trim();
    if trimmed.is_empty() {
        return Ok(RulesUpdateResult {
            updated: false,
            version: "local".to_string(),
            rules_count: count_yar_files(active_dir),
            message: "Usando firmas locales integradas (configura una URL HTTPS de feed para actualizaciones remotas).".to_string(),
        });
    }
    if !trimmed.starts_with("https://") {
        return Err("Por seguridad, el feed de reglas YARA debe usar HTTPS.".to_string());
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
        .map_err(|e| format!("Error iniciando cliente HTTP: {e}"))?;

    let manifest: RulesManifest = client
        .get(trimmed)
        .send()
        .await
        .map_err(|e| format!("Sin conexión al feed de reglas: {e}"))?
        .json()
        .await
        .map_err(|e| format!("Manifiesto de reglas inválido: {e}"))?;

    let staging = active_dir.with_file_name("rules_staging");
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging).map_err(|e| format!("Error creando staging: {e}"))?;

    for item in &manifest.rules {
        if !item.url.starts_with("https://") || !is_safe_rule_name(&item.name) {
            let _ = fs::remove_dir_all(&staging);
            return Err(format!("Regla rechazada por seguridad: {}", item.name));
        }
        let body = client
            .get(&item.url)
            .send()
            .await
            .map_err(|e| format!("Error descargando {}: {e}", item.name))?
            .bytes()
            .await
            .map_err(|e| format!("Error leyendo {}: {e}", item.name))?;

        let actual_hash = sha256_bytes(&body);
        if !actual_hash.eq_ignore_ascii_case(&item.sha256) {
            let _ = fs::remove_dir_all(&staging);
            return Err(format!("Fallo de integridad SHA-256 en {}", item.name));
        }
        fs::write(staging.join(&item.name), &body).map_err(|e| e.to_string())?;
    }

    YaraEngine::from_dir(&staging).map_err(|e| {
        let _ = fs::remove_dir_all(&staging);
        format!("Las reglas descargadas no compilan: {e}")
    })?;

    fs::create_dir_all(active_dir).map_err(|e| e.to_string())?;
    for entry in fs::read_dir(&staging).map_err(|e| e.to_string())?.flatten() {
        if let Some(fname) = entry.path().file_name() {
            fs::copy(entry.path(), active_dir.join(fname)).map_err(|e| e.to_string())?;
        }
    }
    let _ = fs::remove_dir_all(&staging);
    let _ = fs::write(active_dir.join(".remote_feed.lock"), &manifest.version);

    Ok(RulesUpdateResult {
        updated: true,
        version: manifest.version,
        rules_count: manifest.rules.len(),
        message: "Definiciones YARA verificadas por SHA-256 y actualizadas en caliente.".to_string(),
    })
}

fn is_safe_rule_name(name: &str) -> bool {
    !name.contains("..")
        && !name.contains('/')
        && !name.contains('\\')
        && (name.ends_with(".yar") || name.ends_with(".yara"))
}

fn count_yar_files(dir: &Path) -> usize {
    fs::read_dir(dir)
        .map(|it| {
            it.flatten()
                .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("yar"))
                .count()
        })
        .unwrap_or(0)
}
