use crate::quarantine::QuarantineVault;
use crate::storage::Storage;
use crate::worker_client::scan_isolated;
use bscl_core::analyzers::script::analyze_script_text;
use bscl_core::types::Verdict;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use sysinfo::{Pid, Process, ProcessesToUpdate, System};
use tauri::{AppHandle, Emitter};
use tauri_plugin_notification::NotificationExt;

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
}

const WATCHED_SHELLS: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
];

/// Automatically inspects newly launched processes and hidden shell commands in user-space.
pub fn start_process_monitor(
    app: AppHandle,
    storage: Arc<Storage>,
    vault: Arc<QuarantineVault>,
    rules_dir: PathBuf,
) {
    std::thread::spawn(move || {
        let mut sys = System::new();
        let mut seen_pids: HashSet<u32> = HashSet::new();
        let mut exe_cache: HashMap<PathBuf, (Option<SystemTime>, Verdict)> = HashMap::new();
        let self_pid = std::process::id();

        loop {
            std::thread::sleep(Duration::from_secs(2));
            if !storage.load_settings().process_guard_enabled {
                continue;
            }
            sys.refresh_processes(ProcessesToUpdate::All, true);

            for (pid, proc_info) in sys.processes() {
                let pid_u32 = pid.as_u32();
                if pid_u32 == self_pid || !seen_pids.insert(pid_u32) {
                    continue;
                }
                let name_lower = proc_info.name().to_string_lossy().to_lowercase();
                if WATCHED_SHELLS.contains(&name_lower.as_str()) {
                    inspect_shell_cmdline(&app, &sys, pid_u32, proc_info, &name_lower);
                    continue;
                }
                if let Some(exe_path) = proc_info.exe() {
                    if !is_trusted_os_path(exe_path) {
                        inspect_new_process_binary(
                            &app,
                            &storage,
                            &vault,
                            &rules_dir,
                            &sys,
                            &mut exe_cache,
                            pid_u32,
                            proc_info,
                            exe_path,
                        );
                    }
                }
            }
            if seen_pids.len() > 4000 {
                seen_pids.retain(|p| sys.process(Pid::from_u32(*p)).is_some());
            }
        }
    });
}

fn inspect_shell_cmdline(
    app: &AppHandle,
    sys: &System,
    pid_u32: u32,
    proc_info: &Process,
    name: &str,
) {
    let cmd_joined = proc_info
        .cmd()
        .iter()
        .map(|c| c.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ");
    if cmd_joined.trim().is_empty() {
        return;
    }

    let findings = analyze_script_text(&cmd_joined, name);
    let score: u32 = findings.iter().map(|f| f.severity_points).sum();
    if score < 30 {
        return;
    }

    let parent_name = parent_proc_name(sys, proc_info);
    let auto_stopped = if score >= 70 { proc_info.kill() } else { false };
    let reason = findings
        .first()
        .map(|f| f.explanation_human.as_str())
        .unwrap_or("Script sospechoso detectado en ejecución.");
    let summary = format!(
        "El programa '{parent_name}' ejecutó '{name}' (PID {pid_u32}): {reason}"
    );
    notify_and_emit(app, pid_u32, proc_info, &parent_name, &cmd_joined, score.min(100), summary, auto_stopped);
}

#[allow(clippy::too_many_arguments)]
fn inspect_new_process_binary(
    app: &AppHandle,
    storage: &Storage,
    vault: &QuarantineVault,
    rules_dir: &Path,
    sys: &System,
    exe_cache: &mut HashMap<PathBuf, (Option<SystemTime>, Verdict)>,
    pid_u32: u32,
    proc_info: &Process,
    exe_path: &Path,
) {
    let modified = std::fs::metadata(exe_path).ok().and_then(|m| m.modified().ok());
    if let Some((cached_mod, Verdict::Clean)) = exe_cache.get(exe_path) {
        if *cached_mod == modified {
            return;
        }
    }

    let Ok(report) = scan_isolated(exe_path, rules_dir) else { return };
    exe_cache.insert(exe_path.to_path_buf(), (modified, report.verdict));
    if storage.is_excluded(&report.sha256) || report.verdict == Verdict::Clean {
        return;
    }

    let _ = storage.record_scan(&report);
    let auto_stopped = if report.verdict == Verdict::Critical {
        let killed = proc_info.kill();
        let _ = vault.isolate_file(storage, exe_path, &report.summary_human);
        killed
    } else {
        false
    };

    let parent_name = parent_proc_name(sys, proc_info);
    notify_and_emit(
        app,
        pid_u32,
        proc_info,
        &parent_name,
        &exe_path.display().to_string(),
        report.risk_score,
        report.summary_human,
        auto_stopped,
    );
}

#[allow(clippy::too_many_arguments)]
fn notify_and_emit(
    app: &AppHandle,
    pid: u32,
    proc_info: &Process,
    parent_name: &str,
    command_line: &str,
    risk_score: u32,
    summary_human: String,
    auto_stopped: bool,
) {
    let title = if auto_stopped {
        "BSCL Antivirus — Proceso Malicioso Detenido"
    } else {
        "BSCL Antivirus — Proceso Sospechoso"
    };
    let _ = app.notification().builder().title(title).body(&summary_human).show();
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
        },
    );
}

fn parent_proc_name(sys: &System, proc_info: &Process) -> String {
    proc_info
        .parent()
        .and_then(|ppid| sys.process(ppid))
        .map(|p| p.name().to_string_lossy().to_string())
        .unwrap_or_else(|| "Sistema / Explorador".to_string())
}

fn is_trusted_os_path(path: &Path) -> bool {
    let lower = path.display().to_string().to_lowercase();
    lower.starts_with(r"c:\windows\system32\")
        || lower.starts_with(r"c:\windows\syswow64\")
        || lower.starts_with(r"c:\windows\winsxs\")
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
        Err(format!("No se pudo detener el proceso PID {pid_u32} (puede requerir permisos elevados)."))
    }
}
