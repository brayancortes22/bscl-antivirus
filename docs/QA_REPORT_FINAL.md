# Reporte Final de Calidad y Convergencia — BSCL Antivirus

- **Fecha de verificación:** 2026-12-01
- **Ramas Git:** `development` -> `qa` -> `production`
- **Versión:** `0.1.1`

## 1. Evidencia de Pruebas Automatizadas (v0.1.1)
| Suite / Comando | Alcance | Resultado |
| :--- | :--- | :--- |
| `cargo clippy --workspace --all-targets` | Análisis estático Rust completo | **0 errores / 0 warnings** (`11.12s`) |
| `cargo test --workspace` (`bscl-core`) | EICAR, PDF `/OpenAction`+`/JS`, PDF limpio (`/OpenAction [zoom]`, fuente `/JSAPJA+`, bytes binarios), ZIP infostealer, Electron `app.asar` directo y hermano, Electron ASAR > 256 módulos, Android `.apk` estándar > 256 entradas sin falso Zip-Bomb, anti-Path-Traversal, anti-Zip-Bomb | **10 passed; 0 failed** (`0.35s`) |
| `cargo test --workspace` (`bscl-antivirus`) | Bóveda AES-256-GCM (aislar, verificar cifrado, restaurar con SHA-256 exacto y exclusión), rechazo de feed HTTP inseguro, sembrado y sincronización de reglas `.yar` | **3 passed; 0 failed** (`0.12s`) |
| `npm run build` (`tsc && vite build`) | Compilación estricta TypeScript + bundle Vite | **OK** (`5.97s`, JS `288.71 kB`) |
| `npx tauri build --target x86_64-pc-windows-gnu --bundles nsis` | Compilación release + empaquetado NSIS `currentUser` + firma Ed25519 + sidecar worker release | **OK** (`BSCL Antivirus_0.1.1_x64-setup.exe` `11.79 MiB` + `.sig` `444 bytes`) |
| Auditoría real sobre archivos del PC (`bscl-worker` release) | Verificación directa sobre falsos positivos previos y PDF real: `gh.exe`, `bscl-music-latest.apk`, `valitas villa y lusmila.pdf` | **`gh.exe`: `clean 0/100` (`signed=True`), `.apk`: `clean 25/100`, `valitas...pdf`: `clean 0/100`** |
| Prueba en vivo app instalada (`bscl-antivirus.exe` `0.1.1`, `PID 17232`) | Instalación silenciosa (`/S`, `28,937,728` bytes), generación de `bscl_live_pdf_verify.pdf` en `Downloads` durante ejecución en vivo, verificación de regla sincronizada y conteo `cmd`/`conhost` | **Registrado automáticamente en `scan_history` (`clean`, `risk_score=0`), `cmd_delta=-1`, `conhost_delta=0`, `rule SHA256 equal=True`, `quarantine=0`** |

*(Historial `v0.1.0`: en la verificación previa del 2026-11-30 pasaron `sloplint.mjs` con 0 FAIL/REFLEX/WARN, pruebas de navegador Desktop `1440x900` / Mobile `390x844` con 0 desbordamiento horizontal y auditoría sobre `Antigravity.exe`, `bscl music.exe`, `Firefox Installer.exe`, `bun.exe` y `node.exe`).*

## 2. Verificación Visual en Navegador (UI Rediseñada)
- **Desktop (`1440x900`):** 0 errores de consola, vista **Escudo** con hero card (*"Tu PC está protegido · 3 de 3 capas activas"*), botones *Analizar mi PC ahora* y *Analizar un archivo*, switches `role="switch"` funcionales (`Vigilante de Descargas`, `Escudo de Procesos`, `Huella SHA-256`), cambio a vista **Analizador** independiente con dropzone y ruta colapsable, y **Ajustes** con *Opciones avanzadas* y gestión de carpetas protegidas (`D:\TestFolder` añadir/quitar).
- **Móvil (`390x844`):** Ancho renderizado máximo `375.2px <= 390px` en los 93 elementos inspeccionados, **0 desbordamiento horizontal**.
- *Alcance:* La auditoría visual de navegador se ejecutó sobre la UI rediseñada antes de integrar `public/logo.png` en `Sidebar.tsx` / `index.html`; tras la integración del nuevo logo volvieron a pasar `cargo clippy`, `cargo test --workspace`, `npm run build`, `npx tauri build` y la prueba en vivo de la app instalada.

## 3. Fase de Convergencia (Cierre de Brechas)
- [x] C01 [Fix] Ajustado `resolve_bundled_rules_dir` en `src-tauri/src/lib.rs` para incluir `_up_/rules` generado por Tauri v2 al empaquetar `../rules/*.yar`.
- [x] C02 [Fix] Añadido recorte de BOM UTF-8 (`\u{feff}`) en `crates/bscl-worker/src/main.rs` para robustez en pipelines Windows.
- [x] C03 [Fix] Añadido `[profile.release]` (`opt-level = "s"`, `lto = "thin"`, `strip = true`) en `Cargo.toml`.
- [x] C04 [Feature] Implementado ciclo automático completo: vigilante recursivo, auto-escaneo de procesos nuevos + `app.asar` hermano, notificaciones nativas, escaneo rápido, inicio en Windows (`HKCU\Run`), `tauri-plugin-updater` Ed25519 y `rules_updater.rs`.
- [x] C05 [Fix] Erradicada tormenta de consolas (`cmd`/`conhost`): `windows_subsystem = "windows"` en `bscl-worker`, `CREATE_NO_WINDOW` (`0x08000000`) en `worker_client.rs` y `autostart.rs`, snapshot inicial `seen_pids` y exclusión de binarios propios/sistema.
- [x] C06 [Fix] Eliminados falsos positivos sobre apps y PDFs legítimos: `WinVerifyTrust` en `authenticode.rs`, parser PDF `lopdf` ignorando destinos `/XYZ` y `/S /GoTo`, límites reales para `app.asar` + deduplicación de puntajes en `scoring.rs`.
- [x] C07 [Feature] Política de consentimiento y notificaciones limpias con cooldown de 10 minutos, mensajes explícitos de acción previa, revisión en cola desde *Escaneo rápido* y botón **Confiar y Excluir**.
- [x] C08 [Feature] Inspección automática de `resources/app.asar` hermano aunque el `.exe` Electron supere `max_file_size_bytes` (128 MB).
- [x] C09 [Fix] Corregido CSP en `src-tauri/tauri.conf.json` añadiendo `connect-src 'self' ipc: http://ipc.localhost https://ipc.localhost` para desbloquear todos los comandos `invoke()` y diálogos dentro de Windows WebView2.
- [x] C10 [Fix] Añadido ícono visible y menú contextual (*Abrir BSCL Antivirus*, *Escaneo rápido*, *Salir completamente*) en `TrayIconBuilder` de `src-tauri/src/lib.rs`, más selector nativo de carpetas y Drag & Drop nativo vía `getCurrentWebview().onDragDropEvent(...)`.
- [x] C11 [Feature] Rediseño intuitivo siguiendo referencia visual `bscl_antivirus_intuitive_v3`: separación real entre **Escudo** (hero + switches interactivos + 1 CTA principal) y **Analizador** (`ScannerView.tsx`), opciones técnicas colapsables, confirmación de borrado en Cuarentena y manejo visible de errores/estado en los 3 hooks.
- [x] C12 [Feature] Generación e integración del nuevo logo oficial con Nano Banana (`bscl_logo_master.png` con transparencia en esquinas): regenerada suite multi-resolución Windows en `src-tauri/icons/` (`icon.ico`, `32x32.png`, `128x128.png`, `128x128@2x.png`) + `public/logo.png` para el menú lateral (`Sidebar.tsx`) y favicon (`index.html`).
- [x] C13 [Feature] Telemetría en vivo del vigilante (`watcher.rs`, `watcher_helpers.rs`, `useScanner.ts`, `App.tsx`): evento `bscl://watcher-activity` con banner superior de análisis en curso/completado, registro en `scan_history` de archivos limpios (con cooldown de 30 s), espera de estabilización para archivos recién generados (`wait_for_file_ready`), notificación en `Create` para formatos de alto interés (`pdf`, `exe`, `apk`, etc.), recarga dinámica de `watched_folders` cada 3 s y barrido inicial de archivos creados en los últimos 5 minutos.
- [x] C14 [Fix] Eliminados falsos positivos en `gh.exe` (`BSCL_Obfuscated_Powershell_Dropper` limitado a no-PE en `rules/obfuscated_scripts.yar` y excluido para binarios firmados confiables en `crates/bscl-core/src/lib.rs`) y en `bscl-music-latest.apk` (`is_packaged_zip_container` con límite de `4096` entradas y `256 MB` descomprimidos en `crates/bscl-core/src/analyzers/archive.rs` y `lib.rs`).
- [x] C15 [Fix] Protección anti-autocuarentena de definiciones `.yar`/`.yara` en `src-tauri/src/watcher_helpers.rs` (`is_ignored_dev_path`) y lectura dinámica de versión desde `@tauri-apps/api/app` (`getVersion()`) en `src/services/tauriBridge.ts`.
