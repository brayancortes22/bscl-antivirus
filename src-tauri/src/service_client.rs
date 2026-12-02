use bscl_core::protocol::{
    PipeEventPayload, PipeRequest, PipeResponse, WatcherActivityEvent, WatcherThreatEvent,
    ProcessAlert, PIPE_NAME_WINDOWS,
};
use bscl_core::types::Verdict;
use bscl_runtime::worker_client::is_executable_or_script;
use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};
use tauri_plugin_notification::NotificationExt;

const NOTIFY_COOLDOWN_SECS: u64 = 600;

/// Sends a single synchronous IPC request to the local `BSCLAntivirusService` Named Pipe.
pub fn send_pipe_request(req: &PipeRequest) -> Result<PipeResponse, String> {
    #[cfg(windows)]
    {
        win32_pipe::call_pipe(req)
    }
    #[cfg(not(windows))]
    {
        let _ = req;
        Err("Named Pipe disponible solo en Windows".to_string())
    }
}

/// Polls events from the SYSTEM background service into Session 1 UI banners and desktop toasts.
pub fn start_event_bridge(app: AppHandle) {
    std::thread::spawn(move || {
        let mut since_seq = 0u64;
        let mut toast_cooldowns: HashMap<String, Instant> = HashMap::new();
        loop {
            std::thread::sleep(Duration::from_millis(550));
            if let Ok(PipeResponse::Events { latest_seq, items }) = send_pipe_request(&PipeRequest::PollEvents { since_seq }) {
                if latest_seq > since_seq {
                    since_seq = latest_seq;
                }
                for item in items {
                    dispatch_pipe_event(&app, &mut toast_cooldowns, item.event);
                }
            }
        }
    });
}

pub fn dispatch_pipe_event(
    app: &AppHandle,
    cooldowns: &mut HashMap<String, Instant>,
    payload: PipeEventPayload,
) {
    match payload {
        PipeEventPayload::WatcherActivity(ev) => {
            notify_clean_if_high_interest(app, cooldowns, &ev);
            let _ = app.emit("bscl://watcher-activity", ev);
        }
        PipeEventPayload::ThreatAlert(ev) => {
            notify_threat(app, cooldowns, &ev);
            let _ = app.emit("bscl://threat-alert", ev);
        }
        PipeEventPayload::ProcessAlert(alert) => {
            notify_process(app, cooldowns, &alert);
            let _ = app.emit("bscl://process-alert", alert);
        }
    }
}

fn notify_clean_if_high_interest(app: &AppHandle, cooldowns: &mut HashMap<String, Instant>, ev: &WatcherActivityEvent) {
    if ev.status != "clean" {
        return;
    }
    let p = Path::new(&ev.target_path);
    let is_pdf = p.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("pdf"));
    if !(is_pdf || is_executable_or_script(p)) {
        return;
    }
    let key = format!("clean:{}", ev.target_path);
    if allow_cooldown(cooldowns, &key) {
        let body = format!("'{}' fue analizado en tiempo real y es seguro (0% riesgo).", ev.file_name);
        let _ = app.notification().builder().title("BSCL Antivirus — Archivo Analizado: Seguro").body(&body).show();
    }
}

fn notify_threat(app: &AppHandle, cooldowns: &mut HashMap<String, Instant>, ev: &WatcherThreatEvent) {
    if ev.report.verdict == Verdict::Clean || !allow_cooldown(cooldowns, &format!("threat:{}", ev.report.sha256)) {
        return;
    }
    let (title, body) = if ev.quarantined {
        (
            "BSCL Antivirus — Amenaza Confirmada Aislada",
            format!("{} — Acción previa: aislado en Cuarentena Cifrada AES-256 (reversible).", ev.report.summary_human),
        )
    } else {
        (
            "BSCL Antivirus — Revisión Requerida (Sin Aislar)",
            format!("{} — Acción tomada: Ninguna todavía (esperando tu decisión en BSCL).", ev.report.summary_human),
        )
    };
    let _ = app.notification().builder().title(title).body(&body).show();
}

fn notify_process(app: &AppHandle, cooldowns: &mut HashMap<String, Instant>, alert: &ProcessAlert) {
    let key = format!("proc:{}:{}", alert.process_name, alert.sha256.as_deref().unwrap_or(&alert.command_line));
    if !allow_cooldown(cooldowns, &key) {
        return;
    }
    let title = if alert.auto_stopped {
        "BSCL Antivirus — Amenaza Detenida (Reversible)"
    } else {
        "BSCL Antivirus — Revisión Requerida (No Detenido)"
    };
    let body = format!("{} · {}", alert.summary_human, alert.pre_action_detail);
    let _ = app.notification().builder().title(title).body(&body).show();
}

fn allow_cooldown(cache: &mut HashMap<String, Instant>, key: &str) -> bool {
    if let Some(last) = cache.get(key) {
        if last.elapsed() < Duration::from_secs(NOTIFY_COOLDOWN_SECS) {
            return false;
        }
    }
    cache.insert(key.to_string(), Instant::now());
    if cache.len() > 1000 {
        cache.clear();
    }
    true
}

#[cfg(windows)]
mod win32_pipe {
    use super::*;
    use std::ffi::c_void;

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const INVALID_HANDLE: isize = -1;
    const ERROR_PIPE_BUSY: u32 = 231;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(name: *const u16, access: u32, share: u32, sa: *mut c_void, disp: u32, flags: u32, tmpl: *mut c_void) -> *mut c_void;
        fn WaitNamedPipeW(name: *const u16, timeout_ms: u32) -> i32;
        fn ReadFile(pipe: *mut c_void, buf: *mut u8, len: u32, read: *mut u32, ov: *mut c_void) -> i32;
        fn WriteFile(pipe: *mut c_void, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> i32;
        fn CloseHandle(h: *mut c_void) -> i32;
        fn GetLastError() -> u32;
    }

    pub fn call_pipe(req: &PipeRequest) -> Result<PipeResponse, String> {
        let pipe_w: Vec<u16> = PIPE_NAME_WINDOWS.encode_utf16().chain(std::iter::once(0)).collect();
        let mut handle = open_pipe(&pipe_w);
        if ((handle as isize) == INVALID_HANDLE || handle.is_null())
            && unsafe { GetLastError() } == ERROR_PIPE_BUSY
        {
            unsafe { WaitNamedPipeW(pipe_w.as_ptr(), 1500) };
            handle = open_pipe(&pipe_w);
        }
        if (handle as isize) == INVALID_HANDLE || handle.is_null() {
            return Err("Servicio SYSTEM no disponible".to_string());
        }

        let res = perform_io(handle, req);
        unsafe { CloseHandle(handle) };
        res
    }

    fn open_pipe(pipe_w: &[u16]) -> *mut c_void {
        unsafe { CreateFileW(pipe_w.as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, std::ptr::null_mut(), OPEN_EXISTING, 0, std::ptr::null_mut()) }
    }

    fn perform_io(handle: *mut c_void, req: &PipeRequest) -> Result<PipeResponse, String> {
        let mut payload = serde_json::to_string(req).map_err(|e| e.to_string())?;
        payload.push('\n');
        let mut slice = payload.as_bytes();
        while !slice.is_empty() {
            let mut written = 0u32;
            if unsafe { WriteFile(handle, slice.as_ptr(), slice.len() as u32, &mut written, std::ptr::null_mut()) } == 0 || written == 0 {
                return Err("Error enviando comando al servicio".to_string());
            }
            slice = &slice[written as usize..];
        }

        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        loop {
            let mut n_read = 0u32;
            if unsafe { ReadFile(handle, chunk.as_mut_ptr(), chunk.len() as u32, &mut n_read, std::ptr::null_mut()) } == 0 || n_read == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n_read as usize]);
            if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                buf.truncate(pos);
                break;
            }
        }
        let line = String::from_utf8(buf).map_err(|_| "Respuesta inválida de servicio".to_string())?;
        serde_json::from_str::<PipeResponse>(&line).map_err(|e| format!("JSON inválido del servicio: {e}"))
    }
}
