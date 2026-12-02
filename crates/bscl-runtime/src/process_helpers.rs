use crate::storage::Storage;
use bscl_core::types::{ThreatCategory, ThreatFinding, Verdict};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};
use sysinfo::{Pid, Process, ProcessesToUpdate, System};

const ALERT_COOLDOWN_SECS: u64 = 600;

pub type ExeCacheEntry = (Option<SystemTime>, String, Verdict);

pub fn is_self_child(proc_info: &Process, self_pid: u32) -> bool {
    proc_info.parent().map(|ppid| ppid.as_u32() == self_pid).unwrap_or(false)
}

pub fn should_skip_executable(exe_path: &Path, name_lower: &str, self_dir: Option<&Path>) -> bool {
    if matches!(
        name_lower,
        "bscl-antivirus.exe"
            | "bscl-service.exe"
            | "bscl-worker.exe"
            | "mpcmdrun.exe"
            | "msmpeng.exe"
            | "nissrv.exe"
            | "conhost.exe"
            | "msedgewebview2.exe"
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
        || lower.starts_with(r"c:\program files\windows defender\")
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
            matches!(f.category, ThreatCategory::InfostealerScript | ThreatCategory::KnownSignature)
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

/// Terminates a user-initiated suspicious process while protecting core Windows OS and BSCL processes.
pub fn kill_process_by_pid(pid_u32: u32) -> Result<(), String> {
    if pid_u32 <= 4 || pid_u32 == std::process::id() {
        return Err("No se permite detener procesos críticos del sistema o de BSCL.".to_string());
    }
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let Some(proc_info) = sys.process(Pid::from_u32(pid_u32)) else {
        return Err(format!("El proceso PID {pid_u32} ya no está activo."));
    };
    let name_low = proc_info.name().to_string_lossy().to_lowercase();
    if matches!(
        name_low.as_str(),
        "system"
            | "smss.exe"
            | "csrss.exe"
            | "wininit.exe"
            | "winlogon.exe"
            | "services.exe"
            | "lsass.exe"
            | "svchost.exe"
            | "bscl-service.exe"
            | "msmpeng.exe"
    ) {
        return Err(format!("'{name_low}' es un proceso protegido del sistema."));
    }
    if proc_info.kill() {
        Ok(())
    } else {
        Err(format!("No se pudo detener el proceso PID {pid_u32}."))
    }
}
