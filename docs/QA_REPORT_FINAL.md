# Reporte Final de Calidad y Convergencia — BSCL Antivirus

- **Fecha de verificación:** 2026-11-30
- **Rama Git:** `development`
- **Versión:** `0.1.0`

## 1. Evidencia de Pruebas Automatizadas
| Suite / Comando | Alcance | Resultado |
| :--- | :--- | :--- |
| `cargo test --workspace` (`bscl-core`) | EICAR, PDF `/OpenAction`+`/JS`, PDF limpio (`/OpenAction [zoom]`, fuente `/JSAPJA+`, bytes binarios), ZIP app de música con script infostealer, Electron `app.asar` directo y hermano de `.exe` (incluyendo `.exe` > `max_file_size_bytes`), Electron ASAR > 256 módulos sin falsos acumulados, anti-Path-Traversal, anti-Zip-Bomb | **9 passed; 0 failed** (`0.30s`) |
| `cargo test --workspace` (`bscl-antivirus`) | Bóveda AES-256-GCM (aislar, verificar cifrado, restaurar con SHA-256 exacto y exclusión), rechazo de feed HTTP inseguro, sembrado y sincronización de reglas `.yar` | **3 passed; 0 failed** (`0.07s`) |
| `cargo clippy --workspace --all-targets` | Análisis estático Rust completo | **0 errores / 0 warnings** (`11.88s`) |
| `npm run build` (`tsc && vite build`) | Compilación estricta TypeScript + bundle Vite | **OK** (`2.56s`) |
| `npx tauri build --target x86_64-pc-windows-gnu` | Compilación release + empaquetado NSIS `currentUser` + firma Ed25519 | **OK** (`BSCL Antivirus_0.1.0_x64-setup.exe` `11.64 MiB` + `.sig`) |
| Auditoría real sobre archivos del PC (`bscl-worker.exe`) | Verificación directa sobre binarios y PDFs reales (`Antigravity.exe` 790 módulos ASAR, `bscl music.exe` 250 MB, `Libro-completo-Introduccion-a-la-programacion.pdf`, `Firefox Installer.exe`, `bun.exe`, `node.exe`) | **0 falsos positivos** (`clean` en todos) |
| Prueba en vivo app instalada (`bscl-antivirus.exe --minimized`, 8s) | Instalación silenciosa en `%LOCALAPPDATA%\BSCL Antivirus`, conteo de ventanas cada 2s, verificación SQLite y reglas `.yar` | **`cmd` delta = `0`, `conhost` delta = `0`, `bscl_worker` = `0`, `RULES_SYNCED_IDENTICAL: True`** |

## 2. Verificación Visual en Navegador (Vista Web de Interfaz)
- **Desktop (`1440x900`):** 0 errores de consola, 0 desbordamiento horizontal; navegación fluida entre *Escudo*, *Analizador*, *Procesos*, *Cuarentena* y *Ajustes*.
- **Tablet (`768x900`) y Móvil (`390x844`):** Tras corrección responsiva en `tokens.css` (`minmax(0, 1fr)` + wrapping en formularios), verificado 0 desbordamiento horizontal y adición funcional de carpetas vigiladas en *Ajustes*.
- *Alcance:* La verificación visual en navegador se ejecutó sobre la maqueta responsive inicial antes de los últimos ajustes de insignias/botones en `ThreatDecisionCard` y `ProcessGuardView`; la compilación estricta (`npm run build`), `cargo test --workspace`, `cargo clippy --workspace --all-targets`, el barrido sobre archivos reales del PC y la prueba en vivo de la app instalada sí se ejecutaron después de la última edición de código.

## 3. Fase de Convergencia (Cierre de Brechas)
- [x] C01 [Fix] Ajustado `resolve_bundled_rules_dir` en `src-tauri/src/lib.rs` para incluir `_up_/rules` generado por Tauri v2 al empaquetar `../rules/*.yar`.
- [x] C02 [Fix] Añadido recorte de BOM UTF-8 (`\u{feff}`) en `crates/bscl-worker/src/main.rs` para robustez en pipelines Windows.
- [x] C03 [Fix] Añadido `[profile.release]` (`opt-level = "s"`, `lto = "thin"`, `strip = true`) en `Cargo.toml`, reduciendo el instalador NSIS de `16.96 MiB` a `11.64 MiB`.
- [x] C04 [Feature] Implementado ciclo automático completo: vigilante recursivo, auto-escaneo de procesos nuevos + `app.asar` hermano, notificaciones nativas, escaneo rápido, inicio en Windows (`HKCU\Run`), `tauri-plugin-updater` Ed25519 y `rules_updater.rs`.
- [x] C05 [Fix] Erradicada tormenta de consolas (`cmd`/`conhost`): `windows_subsystem = "windows"` en `bscl-worker`, `CREATE_NO_WINDOW` (`0x08000000`) en `worker_client.rs` y `autostart.rs`, snapshot inicial `seen_pids` antes del bucle y exclusión de binarios propios/sistema en `process_monitor.rs` y `watcher.rs`.
- [x] C06 [Fix] Eliminados falsos positivos sobre apps y PDFs legítimos: verificación nativa Windows Authenticode (`WinVerifyTrust` en `authenticode.rs`), parser estructural PDF con `lopdf` ignorando destinos `/XYZ` y saltos internos `/S /GoTo`, límites reales para `app.asar` no comprimidos + deduplicación de puntajes por regla en `scoring.rs`, y eliminación de regex crudo sobre binarios compilados en `lib.rs`.
- [x] C07 [Feature] Política de consentimiento y notificaciones limpias: deduplicación con cooldown de 10 minutos, mensajes explícitos de acción previa (*"No detenido: esperando tu decisión"* vs *"Detenido y aislado reversible"*), revisión directa de hallazgos sospechosos desde *Escaneo rápido* y botón **Confiar y Excluir** en *Monitor de Procesos*.
- [x] C08 [Feature] Inspección automática de `resources/app.asar` hermano aunque el ejecutable Electron supere `max_file_size_bytes` (128 MB) usando hashing `SHA-256` por streaming.
