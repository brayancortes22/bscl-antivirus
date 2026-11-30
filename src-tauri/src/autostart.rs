use std::process::Command;

const RUN_REG_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
const VALUE_NAME: &str = "BSCLAntivirus";

/// Configures user-level Windows startup entry without requiring elevated privileges.
pub fn apply_windows_autostart(enabled: bool) -> Result<(), String> {
    if !cfg!(windows) {
        return Ok(());
    }

    if enabled {
        let exe = std::env::current_exe().map_err(|e| format!("No se ubicó el ejecutable: {e}"))?;
        let cmd_val = format!("\"{}\" --minimized", exe.display());
        let status = Command::new("reg")
            .args(["add", RUN_REG_KEY, "/v", VALUE_NAME, "/t", "REG_SZ", "/d", &cmd_val, "/f"])
            .status()
            .map_err(|e| format!("Error ejecutando reg.exe: {e}"))?;
        if !status.success() {
            return Err("No se pudo registrar el inicio automático en HKCU\\Run".to_string());
        }
    } else {
        let _ = Command::new("reg")
            .args(["delete", RUN_REG_KEY, "/v", VALUE_NAME, "/f"])
            .status();
    }
    Ok(())
}
