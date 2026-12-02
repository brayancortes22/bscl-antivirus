mod autostart;
mod commands;
mod service_client;

use bscl_core::protocol::{PipeEventPayload, PipeRequest, ProcessAlert, WatcherActivityEvent, WatcherThreatEvent};
use bscl_runtime::engine_host::EngineHost;
use bscl_runtime::{resolve_data_dir, RuntimeSink};
use commands::AppState;
use service_client::{dispatch_pipe_event, send_pipe_request, start_event_bridge};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, WindowEvent};

struct TauriFallbackSink {
    app: AppHandle,
    cooldowns: Mutex<HashMap<String, std::time::Instant>>,
}

impl RuntimeSink for TauriFallbackSink {
    fn emit_activity(&self, event: WatcherActivityEvent) {
        if let Ok(mut guard) = self.cooldowns.lock() {
            dispatch_pipe_event(&self.app, &mut guard, PipeEventPayload::WatcherActivity(event));
        }
    }

    fn emit_threat(&self, event: WatcherThreatEvent) {
        if let Ok(mut guard) = self.cooldowns.lock() {
            dispatch_pipe_event(&self.app, &mut guard, PipeEventPayload::ThreatAlert(event));
        }
    }

    fn emit_process(&self, alert: ProcessAlert) {
        if let Ok(mut guard) = self.cooldowns.lock() {
            dispatch_pipe_event(&self.app, &mut guard, PipeEventPayload::ProcessAlert(alert));
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let start_minimized = std::env::args().any(|a| a == "--minimized");

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(move |app| {
            let bundled_rules = resolve_bundled_rules_dir(app);
            let local_host = Arc::new(
                EngineHost::open(resolve_data_dir(false), &bundled_rules, false).expect("init local engine"),
            );
            app.manage(AppState { local_host: Arc::clone(&local_host) });

            if start_minimized {
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.hide();
                }
            }

            if send_pipe_request(&PipeRequest::GetStatus).is_ok() {
                if let Ok(bscl_core::protocol::PipeResponse::Settings(cfg)) = send_pipe_request(&PipeRequest::GetSettings) {
                    if cfg.auto_start_enabled {
                        let _ = autostart::apply_windows_autostart(true);
                    }
                }
                start_event_bridge(app.handle().clone());
            } else {
                let sink = Arc::new(TauriFallbackSink {
                    app: app.handle().clone(),
                    cooldowns: Mutex::new(HashMap::new()),
                });
                local_host.start_monitors(sink, Arc::new(AtomicBool::new(false)));
            }

            setup_tray(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                api.prevent_close();
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_daemon_status,
            commands::scan_path,
            commands::run_quick_scan,
            commands::quarantine_file,
            commands::restore_quarantine,
            commands::purge_quarantine,
            commands::exclude_sha256,
            commands::get_quarantine_list,
            commands::get_scan_history,
            commands::get_settings,
            commands::update_settings,
            commands::stop_suspicious_process,
            commands::update_yara_rules,
        ])
        .run(tauri::generate_context!())
        .expect("error while running BSCL Antivirus");
}

fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app, "tray_show", "Abrir BSCL Antivirus", true, None::<&str>)?;
    let quick_item = MenuItem::with_id(app, "tray_quick_scan", "Escaneo rápido", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "tray_quit", "Salir de la ventana", true, None::<&str>)?;
    let tray_menu = Menu::with_items(app, &[&show_item, &quick_item, &quit_item])?;

    let mut tray_builder = TrayIconBuilder::new()
        .menu(&tray_menu)
        .show_menu_on_left_click(false)
        .tooltip("BSCL Antivirus — Escudo Activo")
        .on_menu_event(|app, event| match event.id.as_ref() {
            "tray_show" => show_main_window(app),
            "tray_quick_scan" => {
                show_main_window(app);
                let _ = app.emit("bscl://tray-quick-scan", ());
            }
            "tray_quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                show_main_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        tray_builder = tray_builder.icon(icon.clone());
    }
    let _tray = tray_builder.build(app)?;
    Ok(())
}

fn resolve_bundled_rules_dir(app: &tauri::App) -> PathBuf {
    if let Ok(res_dir) = app.path().resource_dir() {
        for candidate in [res_dir.join("_up_").join("rules"), res_dir.join("rules"), res_dir.clone()] {
            if candidate.is_dir() {
                return candidate;
            }
        }
    }
    PathBuf::from("rules")
}

fn show_main_window(app: &tauri::AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}
