use crate::service_host::{handle_request, EventQueueSink};
use bscl_core::protocol::{PipeRequest, PipeResponse, PIPE_NAME_WINDOWS};
use bscl_runtime::engine_host::EngineHost;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[cfg(windows)]
pub fn run_pipe_server(
    host: Arc<EngineHost>,
    events: Arc<EventQueueSink>,
    rt: Arc<tokio::runtime::Runtime>,
    stop: Arc<AtomicBool>,
) {
    win32::serve(host, events, rt, stop);
}

#[cfg(not(windows))]
pub fn run_pipe_server(
    _host: Arc<EngineHost>,
    _events: Arc<EventQueueSink>,
    _rt: Arc<tokio::runtime::Runtime>,
    stop: Arc<AtomicBool>,
) {
    while !stop.load(Ordering::Relaxed) {
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

#[cfg(windows)]
mod win32 {
    use super::*;
    use std::ffi::c_void;

    const PIPE_ACCESS_DUPLEX: u32 = 0x3;
    const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
    const PIPE_TYPE_BYTE: u32 = 0x0;
    const PIPE_READMODE_BYTE: u32 = 0x0;
    const PIPE_WAIT: u32 = 0x0;
    const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x8;
    const INVALID_HANDLE: isize = -1;
    const ERROR_PIPE_CONNECTED: u32 = 535;
    const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;
    // SYSTEM=All, Built-in Admins=All, Authenticated Local Users=Read+Write (no remote/network/everyone)
    const LOCAL_PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)";

    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        security_descriptor: *mut c_void,
        inherit_handle: i32,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl: *const u16,
            rev: u32,
            sd: *mut *mut c_void,
            size: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateNamedPipeW(
            name: *const u16,
            open_mode: u32,
            pipe_mode: u32,
            max_instances: u32,
            out_buf: u32,
            in_buf: u32,
            timeout: u32,
            sa: *mut SecurityAttributes,
        ) -> *mut c_void;
        fn ConnectNamedPipe(pipe: *mut c_void, overlapped: *mut c_void) -> i32;
        fn DisconnectNamedPipe(pipe: *mut c_void) -> i32;
        fn ReadFile(pipe: *mut c_void, buf: *mut u8, len: u32, read: *mut u32, ov: *mut c_void) -> i32;
        fn WriteFile(pipe: *mut c_void, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> i32;
        fn FlushFileBuffers(pipe: *mut c_void) -> i32;
        fn CloseHandle(h: *mut c_void) -> i32;
        fn LocalFree(ptr: *mut c_void) -> *mut c_void;
        fn GetLastError() -> u32;
    }

    struct HandleAddr(usize);

    pub fn serve(
        host: Arc<EngineHost>,
        events: Arc<EventQueueSink>,
        rt: Arc<tokio::runtime::Runtime>,
        stop: Arc<AtomicBool>,
    ) {
        let pipe_wide: Vec<u16> = PIPE_NAME_WINDOWS.encode_utf16().chain(std::iter::once(0)).collect();
        let sddl_wide: Vec<u16> = LOCAL_PIPE_SDDL.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd: *mut c_void = std::ptr::null_mut();
        let mut is_first = true;

        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl_wide.as_ptr(), 1, &mut sd, std::ptr::null_mut());
        }

        while !stop.load(Ordering::Relaxed) {
            let mut sa = SecurityAttributes {
                length: std::mem::size_of::<SecurityAttributes>() as u32,
                security_descriptor: sd,
                inherit_handle: 0,
            };
            let sa_ptr = if sd.is_null() { std::ptr::null_mut() } else { &mut sa };
            let open_mode = PIPE_ACCESS_DUPLEX | if is_first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
            let pipe = unsafe {
                CreateNamedPipeW(
                    pipe_wide.as_ptr(),
                    open_mode,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    32,
                    65536,
                    65536,
                    0,
                    sa_ptr,
                )
            };
            if (pipe as isize) == INVALID_HANDLE || pipe.is_null() {
                std::thread::sleep(std::time::Duration::from_millis(200));
                continue;
            }
            is_first = false;

            let ok = unsafe { ConnectNamedPipe(pipe, std::ptr::null_mut()) };
            let connected = ok != 0 || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
            if !connected || stop.load(Ordering::Relaxed) {
                unsafe { CloseHandle(pipe) };
                continue;
            }

            let h_addr = HandleAddr(pipe as usize);
            let h_clone = Arc::clone(&host);
            let e_clone = Arc::clone(&events);
            let r_clone = Arc::clone(&rt);
            std::thread::spawn(move || handle_client(h_addr, &h_clone, &e_clone, &r_clone));
        }

        if !sd.is_null() {
            unsafe { LocalFree(sd) };
        }
    }

    fn handle_client(addr: HandleAddr, host: &EngineHost, events: &EventQueueSink, rt: &tokio::runtime::Runtime) {
        let pipe = addr.0 as *mut c_void;
        let response = match read_line_frame(pipe) {
            Ok(line) => match serde_json::from_str::<PipeRequest>(&line) {
                Ok(req) => handle_request(host, events, rt, req),
                Err(e) => PipeResponse::Error { message: format!("Petición IPC inválida: {e}") },
            },
            Err(message) => PipeResponse::Error { message },
        };

        if let Ok(mut json) = serde_json::to_string(&response) {
            json.push('\n');
            let _ = write_all_pipe(pipe, json.as_bytes());
        }
        unsafe {
            FlushFileBuffers(pipe);
            DisconnectNamedPipe(pipe);
            CloseHandle(pipe);
        }
    }

    fn read_line_frame(pipe: *mut c_void) -> Result<String, String> {
        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        loop {
            let mut n_read: u32 = 0;
            let ok = unsafe { ReadFile(pipe, chunk.as_mut_ptr(), chunk.len() as u32, &mut n_read, std::ptr::null_mut()) };
            if ok == 0 || n_read == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n_read as usize]);
            if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                buf.truncate(pos);
                break;
            }
            if buf.len() > MAX_FRAME_BYTES {
                return Err("Mensaje IPC excede límite máximo".to_string());
            }
        }
        String::from_utf8(buf).map_err(|_| "Mensaje IPC no es UTF-8".to_string())
    }

    fn write_all_pipe(pipe: *mut c_void, mut data: &[u8]) -> Result<(), String> {
        while !data.is_empty() {
            let mut written: u32 = 0;
            let ok = unsafe { WriteFile(pipe, data.as_ptr(), data.len() as u32, &mut written, std::ptr::null_mut()) };
            if ok == 0 || written == 0 {
                return Err("Fallo escribiendo respuesta pipe".to_string());
            }
            data = &data[written as usize..];
        }
        Ok(())
    }
}
