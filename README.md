# BSCL Antivirus

Antivirus de escritorio *User-Space* para Windows enfocado en proteger contra malware tradicional, documentos **PDF maliciosos** y **programas trampa / infostealers** (aplicaciones aparentemente legítimas que esconden scripts internos para robar contraseñas, cookies, tokens o billeteras), explicando en lenguaje claro qué intenta hacer cada archivo o proceso para que el usuario decida.

## Instalación y Auto-Actualización
- **Descargar e Instalar (Windows x64):** Descarga `BSCL-Antivirus-0.2.0-x64-setup.exe` desde [GitHub Releases](https://github.com/brayancortes22/bscl-antivirus/releases/latest) (instalador NSIS `perMachine`, instala el servicio protegido `NT AUTHORITY\SYSTEM` en `Program Files` e integra cooperación con Windows Defender).
- **Actualización automática de la app (`tauri-plugin-updater`):** Consulta `https://github.com/brayancortes22/bscl-antivirus/releases/latest/download/latest.json`, verifica la firma criptográfica **Ed25519** (`.sig`) e instala nuevas versiones sin desinstalar manualmente.
- **Actualización de reglas YARA en caliente (`rules_updater.rs`):** Descarga manifiestos HTTPS, valida `SHA-256` y compila con `yara-x` en staging antes de activar nuevas firmas.

## Capacidades Principales
- **Escaneo automático en segundo plano:**
  - Vigilante recursivo (`Descargas`, `Escritorio`, `Documentos` y carpetas personalizadas) con notificaciones nativas de Windows.
  - Monitor en vivo de procesos nuevos (inspecciona binarios recién iniciados + paquete hermano Electron `resources/app.asar` + comandos ocultos en `powershell`/`cmd`/`wscript`/`mshta`).
  - Botón **Escaneo Rápido** y arranque automático opcional en Windows (`HKCU\...\Run`).
- **Motor multi-capa aislado (`bscl-core` + `bscl-worker`):**
  - Identificación real por *magic bytes*, doble extensión engañosa y caracteres Unicode RTLO.
  - Escáner estructural de **PDFs** (`/JS`, `/JavaScript`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/SubmitForm`, `/GoToR`).
  - Inspección de ejecutables **PE** con `goblin` + verificación nativa **Authenticode (`WinVerifyTrust`)**, entropía de secciones ejecutables, tabla IAT y PyInstaller.
  - Política de decisiones sin sobresaltos: las alertas heurísticas notifican con claridad qué hace el proceso y esperan decisión del usuario antes de detener o aislar; solo el malware confirmado de alta confianza se detiene/aísla en cuarentena reversible con deduplicación anti-spam.
  - Desempaquetado seguro `.zip` / Electron `app.asar` con límites anti-*Zip Bomb* y anti-*Path Traversal*.
  - Motor **YARA-X** (`rules/*.yar`) + **Cuarentena cifrada (`AES-256-GCM`)** reversible con 1 clic.
  - Privacidad estricta: el contenido nunca se sube a la nube; consulta opcional únicamente de huella `SHA-256` contra Abuse.ch MalwareBazaar.

## Compilación y Verificación (Windows GNU/WinLibs)
```powershell
npm install
npm run build
cargo test --workspace
cargo clippy --workspace --all-targets
npx tauri build --target x86_64-pc-windows-gnu
```
*(Requiere los binarios sidecar compilados en `src-tauri/binaries/bscl-worker-x86_64-pc-windows-gnu.exe` y `bscl-service-x86_64-pc-windows-gnu.exe`, más `TAURI_SIGNING_PRIVATE_KEY` apuntando a tu llave privada Ed25519 fuera del repositorio).*

## Licencia
Distribuido bajo la licencia **GNU General Public License v3.0 (`GPL-3.0-only`)**. Consulta [LICENSE](./LICENSE) para más detalles.

Copyright (c) 2026 Brayan Stid Cortés Lombana.
