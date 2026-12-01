#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use bscl_core::scan_file;
use bscl_core::types::ScanConfig;
use bscl_core::yara_engine::YaraEngine;
use serde::{Deserialize, Serialize};
use std::io::{self, Read};
use std::path::PathBuf;

#[derive(Deserialize)]
struct WorkerRequest {
    target_path: String,
    rules_dir: String,
    config: Option<ScanConfig>,
}

#[derive(Serialize)]
struct WorkerResponse {
    ok: bool,
    report: Option<bscl_core::types::ScanReport>,
    error: Option<String>,
}

/// Isolated single-shot scanner worker. Reads JSON request from stdin and emits JSON report on stdout.
fn main() {
    let mut input = String::new();
    if let Err(err) = io::stdin().read_to_string(&mut input) {
        emit_error(format!("Error leyendo petición en worker aislado: {err}"));
        std::process::exit(1);
    }

    let req: WorkerRequest = match serde_json::from_str(input.trim_start_matches('\u{feff}')) {
        Ok(parsed) => parsed,
        Err(err) => {
            emit_error(format!("Petición JSON inválida para worker: {err}"));
            std::process::exit(1);
        }
    };

    let yara = match YaraEngine::from_dir(&PathBuf::from(&req.rules_dir)) {
        Ok(engine) => engine,
        Err(err) => {
            emit_error(err);
            std::process::exit(1);
        }
    };

    let config = req.config.unwrap_or_default();
    match scan_file(&PathBuf::from(&req.target_path), &yara, &config) {
        Ok(report) => {
            let out = WorkerResponse {
                ok: true,
                report: Some(report),
                error: None,
            };
            println!("{}", serde_json::to_string(&out).unwrap_or_default());
        }
        Err(err) => {
            emit_error(err);
            std::process::exit(2);
        }
    }
}

fn emit_error(msg: String) {
    let out = WorkerResponse {
        ok: false,
        report: None,
        error: Some(msg),
    };
    println!("{}", serde_json::to_string(&out).unwrap_or_default());
}
