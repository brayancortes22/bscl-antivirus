# Checklist de Pruebas — BSCL Antivirus

- [x] `cargo test --workspace` pasa **10/10** pruebas (`bscl-core` 7/7 + `bscl-antivirus` 3/3) con muestras sintéticas inocuas.
- [x] Prueba E2E directa de `bscl-worker.exe` release vía stdin JSON detectando PDF malicioso sintético (`critical`, puntaje `100`, `BSCL_PDF_AutoExec_Javascript`).
- [x] `cargo clippy --workspace --all-targets` limpio (`0` errores, `0` warnings).
- [x] `npm run build` (`tsc && vite build`) limpio (`0` errores).
- [x] Compilación release completa de `bscl-antivirus.exe`, `bscl-worker.exe` y empaquetado NSIS `.exe` + firma Ed25519 `.sig` completados.
- [x] Auditoría de convergencia append-only completada contra `docs/spec.md`.
