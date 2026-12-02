use bscl_core::analyzers::authenticode::has_valid_windows_signature;
use bscl_core::defender::{apply_defender_verdict, build_oversized_defender_report, scan_with_defender};
use bscl_core::hash::sha256_file;
use bscl_core::scan_file;
use bscl_core::types::{ScanConfig, ScanReport};
use bscl_core::yara_engine::YaraEngine;
use serde::{Deserialize, Serialize};
use std::io::Write;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);

        let mut child = cmd.spawn().map_err(|e| format!("No se pudo iniciar worker aislado: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(payload.as_bytes());
        }

        let output = child.wait_with_output().map_err(|e| format!("Error esperando worker aislado: {e}"))?;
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

/// Combines isolated BSCL engine analysis with cooperative Windows Defender (`MpCmdRun -DisableRemediation`).
pub fn scan_with_dual_engine(target: &Path, rules_dir: &Path, force_defender: bool) -> Result<ScanReport, String> {
    let cfg = ScanConfig::default();
    let start = Instant::now();
    match scan_isolated(target, rules_dir) {
        Ok(mut report) => {
            let needs_defender = force_defender || (!report.is_signed_trusted && is_executable_or_script(target));
            if needs_defender {
                let def_verdict = scan_with_defender(target);
                apply_defender_verdict(&mut report, def_verdict, &cfg);
            }
            Ok(report)
        }
        Err(err) if err.contains("supera el límite configurable") => {
            let meta = std::fs::metadata(target).map_err(|_| err.clone())?;
            let sha = sha256_file(target).unwrap_or_default();
            let signed = has_valid_windows_signature(target);
            let def_verdict = scan_with_defender(target);
            build_oversized_defender_report(
                target,
                meta.len(),
                sha,
                signed,
                def_verdict,
                start.elapsed().as_millis() as u64,
                &cfg,
            )
            .map_err(|_| err)
        }
        Err(err) => Err(err),
    }
}

pub fn is_executable_or_script(path: &Path) -> bool {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or_default().to_lowercase();
    matches!(ext.as_str(), "exe" | "dll" | "msi" | "scr" | "com" | "bat" | "cmd" | "ps1" | "vbs" | "js")
}

fn locate_worker_binary() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    let name = if cfg!(windows) { "bscl-worker.exe" } else { "bscl-worker" };
    let candidate = dir.join(name);
    if candidate.exists() {
        return Some(candidate);
    }
    let alt = dir.join("binaries").join(if cfg!(windows) { "bscl-worker-x86_64-pc-windows-gnu.exe" } else { "bscl-worker" });
    alt.exists().then_some(alt)
}
