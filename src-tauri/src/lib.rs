mod autostart;
mod commands;
mod process_helpers;
mod process_monitor;
pub mod quarantine;
mod quick_scan;
pub mod rules_updater;
pub mod storage;
pub mod storage_models;
mod threat_intel;
mod watcher;
mod worker_client;

use commands::AppState;
use quarantine::QuarantineVault;
use std::path::PathBuf;
use std::sync::Arc;
use storage::Storage;
use tauri::tray::TrayIconBuilder;
use tauri::{Manager, WindowEvent};

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let data_dir = Storage::data_dir();
    let storage = Arc::new(Storage::open(&data_dir.join("bscl.db")).expect("open sqlite db"));
    let vault = Arc::new(QuarantineVault::new(&data_dir).expect("init quarantine vault"));
    let active_rules_dir = data_dir.join("rules");

    let start_minimized = std::env::args().any(|a| a == "--minimized");

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(move |app| {
            let bundled_rules = resolve_bundled_rules_dir(app);
            rules_updater::seed_default_rules(&bundled_rules, &active_rules_dir);

            let state = AppState {
                storage: Arc::clone(&storage),
                vault: Arc::clone(&vault),
                rules_dir: active_rules_dir.clone(),
            };
            app.manage(state);

            if start_minimized {
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.hide();
                }
            }

            watcher::start_folder_watcher(
                app.handle().clone(),
                Arc::clone(&storage),
                Arc::clone(&vault),
                active_rules_dir.clone(),
            );
            process_monitor::start_process_monitor(
                app.handle().clone(),
                Arc::clone(&storage),
                Arc::clone(&vault),
                active_rules_dir.clone(),
            );

            let _tray = TrayIconBuilder::new()
                .tooltip("BSCL Antivirus — Protección Automática Activa")
                .on_tray_icon_event(|tray, _| {
                    if let Some(win) = tray.app_handle().get_webview_window("main") {
                        let _ = win.show();
                        let _ = win.set_focus();
                    }
                })
                .build(app)?;

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                api.prevent_close();
            }
        })
        .invoke_handler(tauri::generate_handler![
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

fn resolve_bundled_rules_dir(app: &tauri::App) -> PathBuf {
    if let Ok(res_dir) = app.path().resource_dir() {
        for candidate in [
            res_dir.join("_up_").join("rules"),
            res_dir.join("rules"),
            res_dir.clone(),
        ] {
            if candidate.is_dir() {
                return candidate;
            }
        }
    }
    PathBuf::from("rules")
}
