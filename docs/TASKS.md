# Tareas Tipadas [P] — BSCL Antivirus

## Fase 0: Prerrequisitos y Git
- [x] T001 [Git] Inicializar repositorio en `bscl-antivirus/` con ramas `development`, `qa`, `production` (activa: `development`).
- [x] T002 [Env] Instalar `Rustup` (`1.100.1`), `WinLibs` (`C:\WinLibs`) y toolchain compilador funcional.

## Fase 1: Spec, Diseño y Checklists
- [x] T003 [P] [Docs] Crear `docs/spec.md` y `docs/ARCHITECTURE.md`.
- [x] T004 [P] [Design] Generar mockup de referencia visual AAA y `DESIGN.md`.
- [x] T005 [P] [Gates] Crear `docs/checklists/{security.md,ux.md,tests.md}`.

## Fase 2: Núcleo Rust (`crates/bscl-core` + `crates/bscl-worker` + `rules/`)
- [x] T006 [Core] Definir workspace Cargo, `Cargo.toml` y DTOs/Enums en `crates/bscl-core/src/types.rs`.
- [x] T007 [P] [Core] Implementar `magic.rs` (magic bytes, doble extensión, RTLO) y `hash.rs` (SHA-256, entropía Shannon).
- [x] T008 [P] [Core] Implementar `analyzers/pdf.rs` (`/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/URI`).
- [x] T009 [P] [Core] Implementar `analyzers/pe.rs` (`goblin`, entropía de secciones, imports peligrosos).
- [x] T010 [P] [Core] Implementar `analyzers/script.rs` (PowerShell Base64, robo cookies/tokens/wallets, webhooks).
- [x] T011 [P] [Core] Implementar `analyzers/archive.rs` (ZIP + Electron `app.asar` + anti-Zip-Bomb y anti-Path-Traversal).
- [x] T012 [P] [Core] Implementar `yara_engine.rs` (`yara-x`) y crear `rules/*.yar`.
- [x] T013 [Core] Implementar `scoring.rs`, auto-inspección de `app.asar` hermano y `crates/bscl-worker/src/main.rs`.

## Fase 3: Demonio y Servicios Tauri (`src-tauri/`)
- [x] T014 [P] [Tauri] Implementar `storage.rs` (`SQLite`) y `quarantine.rs` (`AES-256-GCM` reversible).
- [x] T015 [P] [Tauri] Implementar `watcher.rs` (`notify` recursivo), `process_monitor.rs` (auto-escaneo de procesos) y `quick_scan.rs`.
- [x] T016 [P] [Tauri] Implementar `threat_intel.rs` (lookup opcional solo SHA-256), `autostart.rs` y `rules_updater.rs`.
- [x] T017 [Tauri] Integrar `commands.rs`, `lib.rs`, `main.rs`, `tauri.conf.json`, System Tray y `tauri-plugin-updater` (Ed25519 + NSIS `currentUser`).

## Fase 4: Interfaz React + TypeScript (`src/`)
- [x] T018 [P] [UI] Scaffold Vite + React + TypeScript + `lucide-react` + `tokens.css` (Hallmark limpio).
- [x] T019 [P] [UI] Crear `src/types/antivirus.ts`, `src/services/tauriBridge.ts` y hooks (`useScanner`, `useQuarantine`, `useProcessGuard`).
- [x] T020 [P] [UI] Crear componentes modulares (`Sidebar`, `ShieldOverview`, `ThreatDecisionCard`, `QuarantineVault`, `ProcessGuardView`, `SettingsView`).

## Fase 5: Pruebas, Verificación Visual y Convergencia
- [x] T021 [QA] Ejecutar `cargo test --workspace` (10/10), `cargo clippy`, `npm run build` y `npx tauri build`.
- [x] T022 [QA] Verificar UI en vivo en navegador integrado (`1440px`, `768px`, `390px`) y registrar `docs/QA_REPORT_FINAL.md`.
- [x] T023 [Converge] Ejecutar Convergence Pass contra `docs/spec.md` y actualizar documentación final.
