use bscl_core::scan_file;
use bscl_core::types::{ScanConfig, ScanReport};
use bscl_core::yara_engine::YaraEngine;
use serde::{Deserialize, Serialize};
use std::io::Write;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

#[derive(Serialize)]
struct WorkerReq<'a> {
    target_path: &'a str,
    rules_dir: &'a str,
}

#[derive(Deserialize)]
struct WorkerResp {
    ok: bool,
    report: Option<ScanReport>,
    error: Option<String>,
}

/// Executes untrusted file parsing inside `bscl-worker` subprocess without opening any console window.
pub fn scan_isolated(target: &Path, rules_dir: &Path) -> Result<ScanReport, String> {
    if let Some(worker_bin) = locate_worker_binary() {
        let payload = serde_json::to_string(&WorkerReq {
            target_path: &target.display().to_string(),
            rules_dir: &rules_dir.display().to_string(),
        })
        .map_err(|e| e.to_string())?;

        let mut cmd = Command::new(worker_bin);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("No se pudo iniciar worker aislado: {e}"))?;

        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(payload.as_bytes());
        }

        let output = child
            .wait_with_output()
            .map_err(|e| format!("Error esperando worker aislado: {e}"))?;
        let text = String::from_utf8_lossy(&output.stdout);
        if let Ok(resp) = serde_json::from_str::<WorkerResp>(&text) {
            if resp.ok {
                if let Some(report) = resp.report {
                    return Ok(report);
                }
            }
            return Err(resp.error.unwrap_or_else(|| "Worker devolvió fallo sin detalle".into()));
        }
    }

    let yara = YaraEngine::from_dir(rules_dir)?;
    scan_file(target, &yara, &ScanConfig::default())
}

fn locate_worker_binary() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let name = if cfg!(windows) { "bscl-worker.exe" } else { "bscl-worker" };
    let candidate = dir.join(name);
    candidate.exists().then_some(candidate)
}
