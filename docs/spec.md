# Especificación Funcional y Técnica — BSCL Antivirus

- **Estado:** Aprobado para construcción (Fase 1)
- **Plataforma:** Windows (espacio de usuario / *User-Space*, costo $0 en certificados kernel)
- **Stack:** Rust (`bscl-core`, `bscl-worker`, `yara-x`, `lopdf`, `goblin`, `notify`, `sysinfo`, `aes-gcm`, `rusqlite`) + Tauri v2 + React + TypeScript
- **Rama activa:** `development` (flujo estricto `development` -> `qa` -> `production`)

---

## 1. Propósito y Alcance
Proteger al usuario y a clientes finales contra:
1. **Aplicaciones trampa / Infostealers:** Programas que aparentan ser herramientas legítimas (ej. apps para músicos, plugins, utilidades) pero contienen scripts ocultos que roban cookies, contraseñas, tokens o envían datos a servidores/webhooks externos.
2. **Documentos PDF maliciosos:** PDFs con JavaScript embebido, ejecución automática (`/OpenAction`, `/AA`, `/Launch`), archivos adjuntos ocultos (`/EmbeddedFile`) o enlaces de phishing/exfiltración.
3. **Malware tradicional y scripts peligrosos:** Ejecutables `.exe`/`.dll`, scripts `.ps1`/`.bat`/`.vbs`/`.js`/`.py` ofuscados, y paquetes comprimidos/instaladores (`.zip`, Electron `app.asar`, marcadores PyInstaller/NSIS/Inno).

### Fuera de alcance (explícito)
- Drivers de kernel (*Minifilter* / *ELAM*), que requieren firma EV + WHQL + MVI.

---

## 2. Arquitectura de Privacidad e Inteligencia
- **100 % análisis local del contenido:** Ningún PDF, script o programa del usuario se sube automáticamente a servidores externos.
- **Consulta híbrida opcional por SHA-256:** Solo si el usuario lo habilita y hay conexión a internet, se consulta únicamente la huella `SHA-256` contra feeds gratuitos (ej. MalwareBazaar / Abuse.ch), con caché local en SQLite y degradación silenciosa offline.

---

## 3. Política de Respuesta Automática y Cuarentena Explicable
BSCL Antivirus opera de forma automática en segundo plano (bandeja del sistema + inicio automático opcional en Windows):
- **Vigilante recursivo de carpetas:** Analiza automáticamente todo archivo nuevo o modificado dentro de `Descargas`, `Escritorio`, `Documentos` y carpetas agregadas (incluyendo subcarpetas de instaladores extraídos).
- **Monitor automático de procesos nuevos:** Inspecciona cada proceso recién iniciado fuera de rutas base del sistema (`System32`), revisa su ejecutable (+ `resources/app.asar` hermano) y subprocesos de consola (`powershell`, `cmd`, `wscript`, `mshta`).
- **Notificaciones nativas:** Informa en tiempo real incluso con la ventana minimizada.

Cada detección traduce hallazgos técnicos a lenguaje humano claro (*"Qué intenta hacer este archivo o proceso"*):
- **Crítico (Score >= 70 o firma confirmada):**
  - Archivo: Aislamiento preventivo automático en **Cuarentena cifrada AES-256-GCM** (restaurable con 1 clic si el usuario decide confiar en él) y notificación clara.
  - Proceso en ejecución: Alerta inmediata con opción de suspender/detener el subproceso sospechoso.
- **Sospechoso (Score 30–69):**
  - Bloqueo preventivo/alerta informativa explicando el motivo exacto; el usuario decide entre **Enviar a Cuarentena**, **Permitir una vez** o **Añadir a Exclusiones (por SHA-256)**.
- **Limpio (Score < 30):**
  - Registro auditado en historial local sin interrumpir al usuario.

---

## 4. Criterios de Aceptación (DoD)
1. El worker aislado `bscl-worker` analiza archivos hostiles sin privilegios elevados y con límites de tamaño/profundidad anti-*Zip Bomb* y anti-*Path Traversal*.
2. Detecta correctamente pruebas sintéticas seguras: EICAR, PDF con `/OpenAction` + `/JS`, y paquete `.zip`/`.asar` simulando app de música con script PowerShell/exfiltración.
3. El vigilante de carpetas (`Descargas` / configurables) detecta archivos nuevos en vivo.
4. El monitor de procesos detecta procesos hijos sospechosos y respeta exclusiones.
5. Cuarentena cifra el archivo en bóveda (`AES-256-GCM`) y permite restaurarlo bit a bit con integridad verificada (`SHA-256`).
6. Todos los módulos se mantienen <150–200 líneas, sin valores quemados y con pruebas `cargo test` + build frontend/Tauri limpios.
