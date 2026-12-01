# Checklist de Seguridad — BSCL Antivirus

- [x] Todo archivo no confiable se analiza dentro del subproceso aislado `bscl-worker.exe` (`worker_client.rs` + sidecar empaquetado en `externalBin`).
- [x] Protección anti-Zip-Bomb (límite de bytes descomprimidos, número de archivos y profundidad) verificada por test (`blocks_zip_bomb_exceeding_uncompressed_limit`).
- [x] Protección anti-Path-Traversal (`../`, rutas absolutas) en extractores `.zip` y `.asar` verificada por test (`blocks_zip_path_traversal_attempt`).
- [x] Bóveda de cuarentena cifra archivos con `AES-256-GCM` y clave CSPRNG local (`quarantine_encrypts_and_restores_with_exact_integrity`).
- [x] Privacidad: ninguna rutina de red envía rutas locales ni contenido de PDFs/archivos (solo `SHA-256` opcional en `threat_intel.rs` y validación HTTPS + SHA-256 en `rules_updater.rs`).
- [x] Sin secrets ni rutas absolutas de usuario quemadas en código fuente; llave privada Ed25519 guardada fuera del repositorio (`%USERPROFILE%\.tauri\bscl-antivirus.key`).
- [x] Todos los módulos fuente se mantienen modulares y acotados (`<= 197` líneas).
