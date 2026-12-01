use crate::storage::Storage;
use bscl_core::types::{ThreatCategory, ThreatFinding, Verdict};
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};
use sysinfo::{Pid, Process, ProcessesToUpdate, System};
use tauri::{AppHandle, Emitter};
use tauri_plugin_notification::NotificationExt;

const ALERT_COOLDOWN_SECS: u64 = 600;

#[derive(Debug, Clone, Serialize)]
pub struct ProcessAlert {
    pub pid: u32,
    pub process_name: String,
    pub parent_name: String,
    pub command_line: String,
    pub risk_score: u32,
    pub summary_human: String,
    pub detected_at: String,
    pub auto_stopped: bool,
    pub pre_action_detail: String,
    pub sha256: Option<String>,
}

pub type ExeCacheEntry = (Option<SystemTime>, String, Verdict);

pub fn is_self_child(proc_info: &Process, self_pid: u32) -> bool {
    proc_info
        .parent()
        .map(|ppid| ppid.as_u32() == self_pid)
        .unwrap_or(false)
}

pub fn should_skip_executable(exe_path: &Path, name_lower: &str, self_dir: Option<&Path>) -> bool {
    if matches!(
        name_lower,
        "bscl-antivirus.exe" | "bscl-worker.exe" | "conhost.exe" | "msedgewebview2.exe"
    ) {
        return true;
    }
    if let Some(dir) = self_dir {
        if exe_path.starts_with(dir) {
            return true;
        }
    }
    let lower = exe_path.display().to_string().to_lowercase();
    lower.starts_with(r"c:\windows\")
        || lower.starts_with(r"c:\program files\windowsapps\")
}

pub fn is_browser_child_worker(sys: &System, proc_info: &Process, exe_path: &Path) -> bool {
    let same_parent_bin = proc_info
        .parent()
        .and_then(|ppid| sys.process(ppid))
        .and_then(|parent| parent.exe())
        .is_some_and(|parent_exe| parent_exe == exe_path);
    if !same_parent_bin {
        return false;
    }
    proc_info.cmd().iter().any(|arg| {
        let s = arg.to_string_lossy();
        s.starts_with("--type=") || s == "-contentproc" || s == "-tab"
    })
}

pub fn should_auto_stop_shell(findings: &[ThreatFinding], score: u32) -> bool {
    score >= 80
        && findings.iter().any(|f| {
            matches!(
                f.category,
                ThreatCategory::InfostealerScript | ThreatCategory::KnownSignature
            )
        })
}

pub fn check_and_record_cooldown(cooldowns: &mut HashMap<String, Instant>, key: &str) -> bool {
    if let Some(last) = cooldowns.get(key) {
        if last.elapsed() < Duration::from_secs(ALERT_COOLDOWN_SECS) {
            return false;
        }
    }
    cooldowns.insert(key.to_string(), Instant::now());
    if cooldowns.len() > 1000 {
        cooldowns.clear();
    }
    true
}

pub fn parent_proc_name(sys: &System, proc_info: &Process) -> String {
    proc_info
        .parent()
        .and_then(|ppid| sys.process(ppid))
        .map(|p| p.name().to_string_lossy().to_string())
        .unwrap_or_else(|| "Sistema / Explorador".to_string())
}

#[allow(clippy::too_many_arguments)]
pub fn notify_process_alert(
    app: &AppHandle,
    pid: u32,
    proc_info: &Process,
    parent_name: &str,
    command_line: &str,
    risk_score: u32,
    summary_human: String,
    auto_stopped: bool,
    pre_action_detail: String,
    sha256: Option<String>,
) {
    let title = if auto_stopped {
        "BSCL Antivirus — Amenaza Detenida (Reversible)"
    } else {
        "BSCL Antivirus — Revisión Requerida (No Detenido)"
    };
    let toast_body = format!("{summary_human} · {pre_action_detail}");
    let _ = app.notification().builder().title(title).body(&toast_body).show();
    let _ = app.emit(
        "bscl://process-alert",
        ProcessAlert {
            pid,
            process_name: proc_info.name().to_string_lossy().to_string(),
            parent_name: parent_name.to_string(),
            command_line: command_line.chars().take(240).collect(),
            risk_score,
            summary_human,
            detected_at: chrono::Utc::now().to_rfc3339(),
            auto_stopped,
            pre_action_detail,
            sha256,
        },
    );
}

pub fn is_cached_or_excluded(
    storage: &Storage,
    exe_cache: &HashMap<PathBuf, ExeCacheEntry>,
    exe_path: &Path,
    modified: Option<SystemTime>,
) -> bool {
    if let Some((cached_mod, sha256, _)) = exe_cache.get(exe_path) {
        if *cached_mod == modified || storage.is_excluded(sha256) {
            return true;
        }
    }
    false
}

pub fn kill_process_by_pid(pid_u32: u32) -> Result<(), String> {
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let Some(proc_info) = sys.process(Pid::from_u32(pid_u32)) else {
        return Err(format!("El proceso PID {pid_u32} ya no está activo."));
    };
    if proc_info.kill() {
        Ok(())
    } else {
        Err(format!(
            "No se pudo detener el proceso PID {pid_u32} (puede requerir permisos elevados)."
        ))
    }
}
