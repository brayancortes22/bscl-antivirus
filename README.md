# BSCL Antivirus

Antivirus de escritorio *User-Space* para Windows enfocado en proteger contra malware tradicional, documentos **PDF maliciosos** y **programas trampa / infostealers** (aplicaciones aparentemente legítimas que esconden scripts internos para robar contraseñas, cookies, tokens o billeteras), explicando en lenguaje claro qué intenta hacer cada archivo o proceso para que el usuario decida.

## Instalador y Auto-Actualización
- **Instalador Windows (`.exe`):** Empaquetado como `BSCL Antivirus_0.1.0_x64-setup.exe` (NSIS modo `currentUser` — instala sin requerir privilegios de administrador).
- **Actualización automática de la app (`tauri-plugin-updater`):** Verifica firmas criptográficas **Ed25519** (`.sig`), descarga e instala nuevas versiones sin desinstalar manualmente. Configura la URL pública de tu repositorio en `plugins.updater.endpoints` dentro de [tauri.conf.json](src-tauri/tauri.conf.json) antes de publicar releases.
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
*(Requiere el binario sidecar compilado en `src-tauri/binaries/bscl-worker-x86_64-pc-windows-gnu.exe` y la variable `TAURI_SIGNING_PRIVATE_KEY` apuntando a tu llave privada Ed25519 fuera del repositorio).*
