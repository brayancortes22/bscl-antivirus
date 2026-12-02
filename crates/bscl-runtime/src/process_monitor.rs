use crate::process_helpers::{
    check_and_record_cooldown, is_browser_child_worker, is_cached_or_excluded, is_self_child,
    parent_proc_name, should_auto_stop_shell, should_skip_executable, ExeCacheEntry,
};
use crate::quarantine::QuarantineVault;
use crate::storage::Storage;
use crate::worker_client::scan_isolated;
use crate::RuntimeSink;
use bscl_core::analyzers::cmdline::analyze_process_cmdline;
use bscl_core::protocol::ProcessAlert;
use bscl_core::types::Verdict;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use sysinfo::{Pid, Process, ProcessesToUpdate, System};

const WATCHED_SHELLS: &[&str] = &["powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"];

/// Inspects newly launched user processes and hidden shell commands without scanning boot baseline.
pub fn start_process_monitor(
    sink: Arc<dyn RuntimeSink>,
    storage: Arc<Storage>,
    vault: Arc<QuarantineVault>,
    rules_dir: PathBuf,
    stop: Arc<AtomicBool>,
) {
    std::thread::spawn(move || {
        let mut sys = System::new();
        let self_pid = std::process::id();
        let self_dir = std::env::current_exe().ok().and_then(|p| p.parent().map(PathBuf::from));

        sys.refresh_processes(ProcessesToUpdate::All, true);
        let mut seen_pids: HashSet<u32> = sys.processes().keys().map(|p| p.as_u32()).collect();
        let mut exe_cache: HashMap<PathBuf, ExeCacheEntry> = HashMap::new();
        let mut alert_cooldowns: HashMap<String, Instant> = HashMap::new();

        while !stop.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_secs(2));
            if stop.load(Ordering::Relaxed) || !storage.load_settings().process_guard_enabled {
                continue;
            }
            sys.refresh_processes(ProcessesToUpdate::All, true);

            for (pid, proc_info) in sys.processes() {
                let pid_u32 = pid.as_u32();
                if pid_u32 == self_pid || !seen_pids.insert(pid_u32) || is_self_child(proc_info, self_pid) {
                    continue;
                }

                let name_lower = proc_info.name().to_string_lossy().to_lowercase();
                if WATCHED_SHELLS.contains(&name_lower.as_str()) {
                    inspect_shell_cmdline(&*sink, &sys, &mut alert_cooldowns, pid_u32, proc_info, &name_lower);
                    continue;
                }

                if let Some(exe_path) = proc_info.exe() {
                    if should_skip_executable(exe_path, &name_lower, self_dir.as_deref())
                        || is_browser_child_worker(&sys, proc_info, exe_path)
                    {
                        continue;
                    }
                    inspect_new_process_binary(
                        &*sink,
                        &storage,
                        &vault,
                        &rules_dir,
                        &sys,
                        &mut exe_cache,
                        &mut alert_cooldowns,
                        pid_u32,
                        proc_info,
                        exe_path,
                    );
                }
            }
            if seen_pids.len() > 4000 {
                seen_pids.retain(|p| sys.process(Pid::from_u32(*p)).is_some());
            }
        }
    });
}

fn inspect_shell_cmdline(
    sink: &dyn RuntimeSink,
    sys: &System,
    alert_cooldowns: &mut HashMap<String, Instant>,
    pid_u32: u32,
    proc_info: &Process,
    name: &str,
) {
    let cmd_joined = proc_info.cmd().iter().map(|c| c.to_string_lossy()).collect::<Vec<_>>().join(" ");
    if cmd_joined.trim().is_empty() {
        return;
    }

    let parent_name = parent_proc_name(sys, proc_info);
    let findings = analyze_process_cmdline(&cmd_joined, name, &parent_name);
    let score: u32 = findings.iter().map(|f| f.severity_points).sum();
    if score < 30 {
        return;
    }

    let key = format!("shell:{name}:{}", cmd_joined.chars().take(120).collect::<String>());
    if !check_and_record_cooldown(alert_cooldowns, &key) {
        return;
    }

    let auto_stopped = if should_auto_stop_shell(&findings, score) { proc_info.kill() } else { false };
    let reason = findings.first().map(|f| f.explanation_human.as_str()).unwrap_or("Script sospechoso en ejecución.");
    let summary = format!("El programa '{parent_name}' ejecutó '{name}' (PID {pid_u32}): {reason}");
    let pre_action_detail = if auto_stopped {
        "Detenido automáticamente por script malicioso confirmado antes de ejecutarse."
    } else {
        "No detenido todavía: esperando tu decisión en BSCL (Detener o Ignorar)."
    }
    .to_string();

    sink.emit_process(ProcessAlert {
        pid: pid_u32,
        process_name: proc_info.name().to_string_lossy().to_string(),
        parent_name,
        command_line: cmd_joined.chars().take(240).collect(),
        risk_score: score.min(100),
        summary_human: summary,
        detected_at: chrono::Utc::now().to_rfc3339(),
        auto_stopped,
        pre_action_detail,
        sha256: None,
    });
}

#[allow(clippy::too_many_arguments)]
fn inspect_new_process_binary(
    sink: &dyn RuntimeSink,
    storage: &Storage,
    vault: &QuarantineVault,
    rules_dir: &Path,
    sys: &System,
    exe_cache: &mut HashMap<PathBuf, ExeCacheEntry>,
    alert_cooldowns: &mut HashMap<String, Instant>,
    pid_u32: u32,
    proc_info: &Process,
    exe_path: &Path,
) {
    let modified = std::fs::metadata(exe_path).ok().and_then(|m| m.modified().ok());
    if is_cached_or_excluded(storage, exe_cache, exe_path, modified) {
        return;
    }

    let Ok(report) = scan_isolated(exe_path, rules_dir) else { return };
    exe_cache.insert(exe_path.to_path_buf(), (modified, report.sha256.clone(), report.verdict));
    if storage.is_excluded(&report.sha256) || report.verdict == Verdict::Clean {
        return;
    }
    if !check_and_record_cooldown(alert_cooldowns, &format!("exe:{}", report.sha256)) {
        return;
    }

    let _ = storage.record_scan(&report);
    let auto_stopped = if report.has_confirmed_malware_signal() && !report.is_signed_trusted {
        let killed = proc_info.kill();
        let _ = vault.isolate_file(storage, exe_path, &report.summary_human);
        killed
    } else {
        false
    };

    let parent_name = parent_proc_name(sys, proc_info);
    let pre_action_detail = if auto_stopped {
        "Detenido y aislado en Cuarentena AES-256 por firma maliciosa confirmada (reversible)."
    } else {
        "Programa NO detenido ni aislado: revisa qué hace y decide en BSCL."
    }
    .to_string();

    sink.emit_process(ProcessAlert {
        pid: pid_u32,
        process_name: proc_info.name().to_string_lossy().to_string(),
        parent_name,
        command_line: exe_path.display().to_string(),
        risk_score: report.risk_score,
        summary_human: report.summary_human,
        detected_at: chrono::Utc::now().to_rfc3339(),
        auto_stopped,
        pre_action_detail,
        sha256: Some(report.sha256),
    });
}
