#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod pipe_server;
mod service_host;

use bscl_core::protocol::PIPE_NAME_WINDOWS;
use bscl_runtime::engine_host::EngineHost;
use bscl_runtime::resolve_data_dir;
use pipe_server::run_pipe_server;
use service_host::EventQueueSink;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

fn main() {
    let foreground = std::env::args().any(|a| a == "--foreground");
    if foreground {
        let stop = Arc::new(AtomicBool::new(false));
        run_engine_loop(false, stop);
        return;
    }

    #[cfg(windows)]
    if !win32_svc::start_service_dispatcher() {
        // Allows direct smoke testing outside SCM when not started as a Windows Service.
        let stop = Arc::new(AtomicBool::new(false));
        run_engine_loop(false, stop);
    }

    #[cfg(not(windows))]
    {
        let stop = Arc::new(AtomicBool::new(false));
        run_engine_loop(false, stop);
    }
}

pub(crate) fn run_engine_loop(system_mode: bool, stop: Arc<AtomicBool>) {
    let data_dir = resolve_data_dir(system_mode);
    let bundled_rules = resolve_bundled_rules();
    let Ok(host) = EngineHost::open(data_dir, &bundled_rules, system_mode) else {
        return;
    };
    let host = Arc::new(host);
    let events = Arc::new(EventQueueSink::new());
    let sink: Arc<dyn bscl_runtime::RuntimeSink> = events.clone();

    host.start_monitors(sink, Arc::clone(&stop));

    let Ok(rt) = tokio::runtime::Builder::new_multi_thread().enable_all().build() else {
        return;
    };
    run_pipe_server(host, events, Arc::new(rt), stop);
}

fn resolve_bundled_rules() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for candidate in [
                dir.join("_up_").join("rules"),
                dir.join("rules"),
                dir.join("..").join("..").join("rules"),
            ] {
                if candidate.is_dir() {
                    return candidate;
                }
            }
        }
    }
    PathBuf::from("rules")
}

#[cfg(windows)]
mod win32_svc {
    use super::*;
    use bscl_core::protocol::SERVICE_NAME_WINDOWS;
    use std::ffi::c_void;
    use std::sync::Mutex;

    const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
    const SERVICE_START_PENDING: u32 = 0x0000_0002;
    const SERVICE_STOP_PENDING: u32 = 0x0000_0003;
    const SERVICE_RUNNING: u32 = 0x0000_0004;
    const SERVICE_STOPPED: u32 = 0x0000_0001;
    const SERVICE_ACCEPT_STOP: u32 = 0x0000_0001;
    const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x0000_0004;
    const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
    const SERVICE_CONTROL_INTERROGATE: u32 = 0x0000_0004;
    const SERVICE_CONTROL_SHUTDOWN: u32 = 0x0000_0005;

    #[repr(C)]
    struct ServiceStatus {
        dw_service_type: u32,
        dw_current_state: u32,
        dw_controls_accepted: u32,
        dw_win32_exit_code: u32,
        dw_service_specific_exit_code: u32,
        dw_check_point: u32,
        dw_wait_hint: u32,
    }

    #[repr(C)]
    struct ServiceTableEntryW {
        lp_service_name: *mut u16,
        lp_service_proc: Option<unsafe extern "system" fn(u32, *mut *mut u16)>,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn StartServiceCtrlDispatcherW(table: *const ServiceTableEntryW) -> i32;
        fn RegisterServiceCtrlHandlerExW(
            name: *const u16,
            handler: unsafe extern "system" fn(u32, u32, *mut c_void, *mut c_void) -> u32,
            ctx: *mut c_void,
        ) -> *mut c_void;
        fn SetServiceStatus(handle: *mut c_void, status: *const ServiceStatus) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(name: *const u16, access: u32, share: u32, sa: *mut c_void, disp: u32, flags: u32, tmpl: *mut c_void) -> *mut c_void;
        fn CloseHandle(h: *mut c_void) -> i32;
    }

    struct SvcCtx {
        status_handle: usize,
        stop_flag: Arc<AtomicBool>,
    }

    static CTX: Mutex<Option<SvcCtx>> = Mutex::new(None);

    pub fn start_service_dispatcher() -> bool {
        let mut name: Vec<u16> = SERVICE_NAME_WINDOWS.encode_utf16().chain(std::iter::once(0)).collect();
        let table = [
            ServiceTableEntryW { lp_service_name: name.as_mut_ptr(), lp_service_proc: Some(service_main) },
            ServiceTableEntryW { lp_service_name: std::ptr::null_mut(), lp_service_proc: None },
        ];
        unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) != 0 }
    }

    unsafe extern "system" fn ctrl_handler(control: u32, _ev_type: u32, _ev_data: *mut c_void, _ctx: *mut c_void) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                if let Ok(guard) = CTX.lock() {
                    if let Some(c) = guard.as_ref() {
                        c.stop_flag.store(true, Ordering::SeqCst);
                        report_state(c.status_handle as *mut c_void, SERVICE_STOP_PENDING, 0);
                        wake_pipe_listener();
                    }
                }
                0
            }
            SERVICE_CONTROL_INTERROGATE => 0,
            _ => 120,
        }
    }

    fn wake_pipe_listener() {
        let pipe_w: Vec<u16> = PIPE_NAME_WINDOWS.encode_utf16().chain(std::iter::once(0)).collect();
        let h = unsafe { CreateFileW(pipe_w.as_ptr(), 0x8000_0000 | 0x4000_0000, 0, std::ptr::null_mut(), 3, 0, std::ptr::null_mut()) };
        if (h as isize) != -1 && !h.is_null() {
            unsafe { CloseHandle(h) };
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let name: Vec<u16> = SERVICE_NAME_WINDOWS.encode_utf16().chain(std::iter::once(0)).collect();
        let handle = unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), ctrl_handler, std::ptr::null_mut()) };
        if handle.is_null() {
            return;
        }
        report_state(handle, SERVICE_START_PENDING, 0);
        let stop_flag = Arc::new(AtomicBool::new(false));
        if let Ok(mut guard) = CTX.lock() {
            *guard = Some(SvcCtx { status_handle: handle as usize, stop_flag: Arc::clone(&stop_flag) });
        }
        report_state(handle, SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN);

        run_engine_loop(true, stop_flag);
        report_state(handle, SERVICE_STOPPED, 0);
    }

    fn report_state(handle: *mut c_void, state: u32, accepted: u32) {
        let st = ServiceStatus {
            dw_service_type: SERVICE_WIN32_OWN_PROCESS,
            dw_current_state: state,
            dw_controls_accepted: accepted,
            dw_win32_exit_code: 0,
            dw_service_specific_exit_code: 0,
            dw_check_point: 0,
            dw_wait_hint: if state == SERVICE_RUNNING || state == SERVICE_STOPPED { 0 } else { 3000 },
        };
        unsafe { SetServiceStatus(handle, &st) };
    }
}
