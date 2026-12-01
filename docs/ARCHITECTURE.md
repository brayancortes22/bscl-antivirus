# Arquitectura de Capas — BSCL Antivirus

## Flujo Unidireccional de Dependencias
```text
Types/DTOs (bscl-core::types)
   └── Analyzers puros (magic, hash, authenticode, authenticode_catalog, pdf, pe, script, cmdline, archive, yara_engine, scoring)
         └── Worker Aislado (bscl-worker: subproceso sin privilegios, JSON por stdin/stdout)
               └── Servicios Tauri (watcher, watcher_helpers, process_monitor, process_helpers, quarantine, threat_intel, storage)
                     └── Comandos IPC + System Tray (src-tauri::commands)
                           └── React UI Modular (types -> services -> hooks -> components)
```

## Límites de Seguridad (Trust Boundaries)
1. **Frontera del Parser (`bscl-worker`):** Ningún PDF, ZIP, ASAR o PE de origen no confiable se parsea dentro del proceso principal UI/Tauri. Se invoca `bscl-worker` como proceso hijo con tiempo máximo de ejecución y límites de lectura/descompresión (anti-Zip-Bomb: máx. 64 MB descomprimidos, máx. 256 entradas, máx. profundidad 3, bloqueo estricto de rutas `..` o absolutas).
2. **Bóveda de Cuarentena (`quarantine.rs`):** Los archivos aislados pierden su nombre y extensión ejecutables originales, se cifran con `AES-256-GCM` usando clave aleatoria generada localmente en el perfil del usuario y solo se restauran bajo acción explícita.
3. **Privacidad de Red (`threat_intel.rs`):** El único dato que puede salir a red (si el usuario activa consultas de reputación) es el digest hexadecimal `SHA-256`.
