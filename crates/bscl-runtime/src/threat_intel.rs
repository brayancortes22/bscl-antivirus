use bscl_core::protocol::HashIntelResult;
use std::time::Duration;

/// Checks only the SHA-256 digest (never file contents) against MalwareBazaar with graceful offline fallback.
pub async fn lookup_sha256(sha256: &str, enabled: bool) -> HashIntelResult {
    if !enabled {
        return offline_stub("Consulta remota desactivada por el usuario");
    }

    let Ok(client) = reqwest::Client::builder().timeout(Duration::from_secs(4)).build() else {
        return offline_stub("Cliente HTTP no disponible");
    };

    let res = client
        .post("https://mb-api.abuse.ch/api/v1/")
        .form(&[("query", "get_info"), ("hash", sha256)])
        .send()
        .await;

    let Ok(resp) = res else {
        return offline_stub("Sin conexión a feed de hashes (modo local activo)");
    };

    let Ok(json) = resp.json::<serde_json::Value>().await else {
        return offline_stub("Respuesta ilegible del feed de hashes");
    };

    if json.get("query_status").and_then(|v| v.as_str()) == Some("ok") {
        let family = json
            .get("data")
            .and_then(|d| d.get(0))
            .and_then(|row| row.get("signature"))
            .and_then(|s| s.as_str())
            .map(String::from);
        return HashIntelResult {
            checked: true,
            known_malicious: true,
            family,
            source: "Abuse.ch MalwareBazaar (SHA-256)".to_string(),
        };
    }

    HashIntelResult {
        checked: true,
        known_malicious: false,
        family: None,
        source: "Abuse.ch MalwareBazaar (SHA-256)".to_string(),
    }
}

fn offline_stub(reason: &str) -> HashIntelResult {
    HashIntelResult {
        checked: false,
        known_malicious: false,
        family: None,
        source: reason.to_string(),
    }
}
