use crate::scoring::evaluate_findings;
use crate::types::{FileKind, ScanConfig, ScanReport, ThreatCategory, ThreatFinding};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const MPCMD_PATH: &str = r"C:\Program Files\Windows Defender\MpCmdRun.exe";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DefenderStatus {
    pub available: bool,
    pub service_running: bool,
    pub realtime_enabled: bool,
    pub signature_version: Option<String>,
    pub summary_human: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefenderScanVerdict {
    Clean,
    ThreatDetected(String),
    BlockedByRealtime,
    Unavailable(String),
}

/// Checks whether Windows Defender service is running and reads its signature version from the Registry.
pub fn query_defender_status() -> DefenderStatus {
    #[cfg(windows)]
    {
        let available = Path::new(MPCMD_PATH).is_file();
        let service_running = win32::is_windefend_running();
        let disabled_pref = win32::read_dword_le(r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring") == Some(1)
            || win32::read_dword_le(r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring") == Some(1);
        let realtime_enabled = service_running && !disabled_pref;
        let signature_version = win32::read_reg_sz(r"SOFTWARE\Microsoft\Windows Defender\Signature Updates", "AVSignatureVersion");
        let summary_human = match (service_running, realtime_enabled, &signature_version) {
            (true, true, Some(ver)) => format!("Windows Defender conectado · Firmas {ver}"),
            (true, true, None) => "Windows Defender activo en tiempo real".to_string(),
            (true, false, _) => "Windows Defender activo (protección en tiempo real desactivada)".to_string(),
            (false, _, _) => "Windows Defender no está en ejecución en este momento".to_string(),
        };
        DefenderStatus { available, service_running, realtime_enabled, signature_version, summary_human }
    }
    #[cfg(not(windows))]
    {
        DefenderStatus {
            available: false,
            service_running: false,
            realtime_enabled: false,
            signature_version: None,
            summary_human: "Windows Defender solo está disponible en Windows".to_string(),
        }
    }
}

/// Invokes `MpCmdRun.exe -Scan -ScanType 3 -DisableRemediation` with no visible console window.
pub fn scan_with_defender(path: &Path) -> DefenderScanVerdict {
    if !cfg!(windows) || !Path::new(MPCMD_PATH).is_file() {
        return DefenderScanVerdict::Unavailable("MpCmdRun.exe no disponible".to_string());
    }
    if !path.exists() {
        return DefenderScanVerdict::BlockedByRealtime;
    }

    let mut cmd = Command::new(MPCMD_PATH);
    cmd.args(["-Scan", "-ScanType", "3", "-File"])
        .arg(path)
        .arg("-DisableRemediation");
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    match cmd.output() {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            parse_mpcmdrun_output(out.status.code().unwrap_or(-1), &format!("{stdout}\n{stderr}"))
        }
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => DefenderScanVerdict::BlockedByRealtime,
        Err(err) => DefenderScanVerdict::Unavailable(format!("Error invocando Defender: {err}")),
    }
}

/// Parses `MpCmdRun.exe` exit status and output text into a clean cooperative verdict.
pub fn parse_mpcmdrun_output(exit_code: i32, output: &str) -> DefenderScanVerdict {
    if exit_code == 0 {
        return DefenderScanVerdict::Clean;
    }
    if exit_code == 2 || output.to_lowercase().contains("found the following threats") || output.to_lowercase().contains("threat ") {
        let threat = output
            .lines()
            .find_map(|line| {
                let trimmed = line.trim();
                trimmed
                    .strip_prefix("Threat")
                    .and_then(|rest| rest.split_once(':'))
                    .map(|(_, val)| val.trim().to_string())
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Amenaza identificada por Microsoft Defender".to_string());
        return DefenderScanVerdict::ThreatDetected(threat);
    }
    let low = output.to_lowercase();
    if low.contains("access is denied") || low.contains("0x80508023") || low.contains("could not open") {
        return DefenderScanVerdict::BlockedByRealtime;
    }
    DefenderScanVerdict::Unavailable(format!("MpCmdRun finalizó con código {exit_code}"))
}

/// Appends a Windows Defender detection into an existing BSCL `ScanReport` and recalculates risk verdict.
pub fn apply_defender_verdict(report: &mut ScanReport, verdict: DefenderScanVerdict, config: &ScanConfig) {
    if let DefenderScanVerdict::ThreatDetected(threat_name) = verdict {
        report.yara_matches.push(format!("Defender:{threat_name}"));
        report.findings.push(ThreatFinding {
            id: "defender.threat_detected".to_string(),
            category: ThreatCategory::KnownSignature,
            severity_points: 90,
            title_human: format!("Detectado por motor Microsoft Defender: {threat_name}"),
            explanation_human: "El análisis cooperativo de Windows Defender identificó una amenaza conocida en este archivo.".to_string(),
            technical_evidence: format!("MpCmdRun.exe -ScanType 3 -> {threat_name}"),
        });
        let (score, new_verdict, action, summary) = evaluate_findings(&report.file_name, &report.findings, config);
        report.risk_score = score;
        report.verdict = new_verdict;
        report.recommended_action = action;
        report.summary_human = summary;
    }
}

/// Builds a dual-engine report for oversized binaries (>128 MB) evaluated via Windows Defender.
pub fn build_oversized_defender_report(
    path: &Path,
    size_bytes: u64,
    sha256: String,
    is_signed_trusted: bool,
    verdict: DefenderScanVerdict,
    duration_ms: u64,
    config: &ScanConfig,
) -> Result<ScanReport, String> {
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("archivo").to_string();
    let mut findings = Vec::new();
    let mut yara_matches = Vec::new();
    match verdict {
        DefenderScanVerdict::Clean => {}
        DefenderScanVerdict::ThreatDetected(threat) => {
            yara_matches.push(format!("Defender:{threat}"));
            findings.push(ThreatFinding {
                id: "defender.threat_detected".to_string(),
                category: ThreatCategory::KnownSignature,
                severity_points: 90,
                title_human: format!("Detectado por motor Microsoft Defender: {threat}"),
                explanation_human: "El análisis cooperativo de Windows Defender identificó una amenaza en este instalador grande.".to_string(),
                technical_evidence: format!("MpCmdRun.exe -> {threat}"),
            });
        }
        DefenderScanVerdict::BlockedByRealtime => {
            findings.push(ThreatFinding {
                id: "defender.realtime_blocked".to_string(),
                category: ThreatCategory::KnownSignature,
                severity_points: 85,
                title_human: "Bloqueado por protección en tiempo real de Windows Defender".to_string(),
                explanation_human: "Windows Defender impidió acceder al archivo porque lo considera malicioso o bloqueado.".to_string(),
                technical_evidence: "Access denied / bloqueado durante lectura Defender".to_string(),
            });
        }
        DefenderScanVerdict::Unavailable(reason) => return Err(reason),
    }

    let (risk_score, report_verdict, recommended_action, summary_human) = evaluate_findings(&file_name, &findings, config);
    Ok(ScanReport {
        target_path: path.display().to_string(),
        file_name,
        size_bytes,
        sha256,
        entropy: 0.0,
        detected_kind: FileKind::PeExecutable,
        verdict: report_verdict,
        risk_score,
        recommended_action,
        summary_human,
        findings,
        yara_matches,
        scanned_inner_items: 0,
        is_signed_trusted,
        duration_ms,
    })
}

#[cfg(windows)]
mod win32 {
    use std::ffi::c_void;
    const HKEY_LOCAL_MACHINE: *mut c_void = 0x8000_0002usize as *mut c_void;
    const KEY_READ: u32 = 0x20019;
    const REG_SZ: u32 = 1;
    const REG_DWORD: u32 = 4;
    const SC_MANAGER_CONNECT: u32 = 0x0001;
    const SERVICE_QUERY_STATUS: u32 = 0x0004;
    const SERVICE_RUNNING: u32 = 4;

    #[repr(C)]
    struct ServiceStatus {
        _service_type: u32,
        current_state: u32,
        _controls: u32,
        _win32_exit: u32,
        _svc_exit: u32,
        _checkpoint: u32,
        _wait_hint: u32,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegOpenKeyExW(hkey: *mut c_void, sub: *const u16, opt: u32, sam: u32, out: *mut *mut c_void) -> i32;
        fn RegQueryValueExW(hkey: *mut c_void, name: *const u16, res: *mut u32, kind: *mut u32, data: *mut u8, len: *mut u32) -> i32;
        fn RegCloseKey(hkey: *mut c_void) -> i32;
        fn OpenSCManagerW(mach: *const u16, db: *const u16, access: u32) -> *mut c_void;
        fn OpenServiceW(scm: *mut c_void, name: *const u16, access: u32) -> *mut c_void;
        fn QueryServiceStatus(svc: *mut c_void, status: *mut ServiceStatus) -> i32;
        fn CloseServiceHandle(h: *mut c_void) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn is_windefend_running() -> bool {
        let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
        if scm.is_null() {
            return false;
        }
        let svc_name = wide("WinDefend");
        let svc = unsafe { OpenServiceW(scm, svc_name.as_ptr(), SERVICE_QUERY_STATUS) };
        let mut running = false;
        if !svc.is_null() {
            let mut st = ServiceStatus { _service_type: 0, current_state: 0, _controls: 0, _win32_exit: 0, _svc_exit: 0, _checkpoint: 0, _wait_hint: 0 };
            if unsafe { QueryServiceStatus(svc, &mut st) } != 0 {
                running = st.current_state == SERVICE_RUNNING;
            }
            unsafe { CloseServiceHandle(svc) };
        }
        unsafe { CloseServiceHandle(scm) };
        running
    }

    pub fn read_reg_sz(subkey: &str, value_name: &str) -> Option<String> {
        let mut hkey: *mut c_void = std::ptr::null_mut();
        if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(subkey).as_ptr(), 0, KEY_READ, &mut hkey) } != 0 {
            return None;
        }
        let mut buf = [0u16; 128];
        let mut bytes_len = (buf.len() * 2) as u32;
        let mut kind = 0u32;
        let rc = unsafe { RegQueryValueExW(hkey, wide(value_name).as_ptr(), std::ptr::null_mut(), &mut kind, buf.as_mut_ptr() as *mut u8, &mut bytes_len) };
        unsafe { RegCloseKey(hkey) };
        if rc != 0 || kind != REG_SZ || bytes_len < 2 {
            return None;
        }
        let words = (bytes_len as usize / 2).min(buf.len());
        let end = buf[..words].iter().position(|&c| c == 0).unwrap_or(words);
        String::from_utf16(&buf[..end]).ok().filter(|s| !s.is_empty())
    }

    pub fn read_dword_le(subkey: &str, value_name: &str) -> Option<u32> {
        let mut hkey: *mut c_void = std::ptr::null_mut();
        if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(subkey).as_ptr(), 0, KEY_READ, &mut hkey) } != 0 {
            return None;
        }
        let mut val = 0u32;
        let mut len = 4u32;
        let mut kind = 0u32;
        let rc = unsafe { RegQueryValueExW(hkey, wide(value_name).as_ptr(), std::ptr::null_mut(), &mut kind, &mut val as *mut u32 as *mut u8, &mut len) };
        unsafe { RegCloseKey(hkey) };
        if rc == 0 && kind == REG_DWORD { Some(val) } else { None }
    }
}
