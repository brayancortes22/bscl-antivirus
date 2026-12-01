use crate::storage::Storage;
use crate::storage_models::QuarantineRecord;
use aes_gcm::aead::{Aead, KeyInit, OsRng};
use aes_gcm::{Aes256Gcm, Nonce};
use bscl_core::hash::{sha256_bytes, sha256_file};
use rand::RngCore;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const NONCE_LEN: usize = 12;

/// Encrypts suspicious files into an isolated vault using AES-256-GCM so they cannot run accidentally.
pub struct QuarantineVault {
    vault_dir: PathBuf,
    key_path: PathBuf,
}

impl QuarantineVault {
    pub fn new(base_dir: &Path) -> Result<Self, String> {
        let vault_dir = base_dir.join("quarantine_vault");
        let key_path = base_dir.join("vault.key");
        fs::create_dir_all(&vault_dir).map_err(|e| format!("Error creando bóveda: {e}"))?;
        if !key_path.exists() {
            let mut key = [0u8; 32];
            OsRng.fill_bytes(&mut key);
            fs::write(&key_path, key).map_err(|e| format!("Error guardando llave local: {e}"))?;
        }
        Ok(Self { vault_dir, key_path })
    }

    pub fn isolate_file(
        &self,
        storage: &Storage,
        target: &Path,
        reason: &str,
    ) -> Result<QuarantineRecord, String> {
        let plaintext = fs::read(target).map_err(|e| format!("Error leyendo archivo a aislar: {e}"))?;
        let sha256 = sha256_bytes(&plaintext);
        let cipher = self.cipher()?;

        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_ref())
            .map_err(|_| "Error cifrando archivo para cuarentena".to_string())?;

        let id = Uuid::new_v4().to_string();
        let vault_file = self.vault_dir.join(format!("{id}.bsclq"));
        let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        fs::write(&vault_file, out).map_err(|e| format!("Error escribiendo bóveda: {e}"))?;

        if let Err(err) = fs::remove_file(target) {
            let _ = fs::remove_file(&vault_file);
            return Err(format!("No se pudo retirar el archivo original: {err}"));
        }

        let file_name = target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown")
            .to_string();
        let record = QuarantineRecord {
            id,
            original_path: target.display().to_string(),
            file_name,
            sha256,
            vault_file: vault_file.display().to_string(),
            reason: reason.to_string(),
            quarantined_at: chrono::Utc::now().to_rfc3339(),
        };
        storage.insert_quarantine(&record)?;
        Ok(record)
    }

    /// Decrypts and restores a quarantined file to its original location after verifying SHA-256 integrity.
    pub fn restore_file(&self, storage: &Storage, id: &str, exclude_hash: bool) -> Result<String, String> {
        let Some(rec) = storage.remove_quarantine(id)? else {
            return Err("Registro de cuarentena no encontrado".to_string());
        };
        let blob = fs::read(&rec.vault_file).map_err(|e| format!("Error leyendo bóveda: {e}"))?;
        if blob.len() <= NONCE_LEN {
            return Err("Archivo cifrado en bóveda corrupto".to_string());
        }

        let (nonce_bytes, ciphertext) = blob.split_at(NONCE_LEN);
        let cipher = self.cipher()?;
        let plaintext = cipher
            .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
            .map_err(|_| "Fallo al descifrar archivo de cuarentena".to_string())?;

        let restored_sha = sha256_bytes(&plaintext);
        if restored_sha != rec.sha256 {
            return Err("Fallo de integridad SHA-256 al restaurar archivo".to_string());
        }

        let dest = PathBuf::from(&rec.original_path);
        if let Some(parent) = dest.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(&dest, plaintext).map_err(|e| format!("Error restaurando archivo: {e}"))?;
        let _ = fs::remove_file(&rec.vault_file);

        if exclude_hash {
            let _ = storage.add_exclusion(&rec.sha256, &format!("Restaurado por usuario: {}", rec.file_name));
        }
        let _ = sha256_file(&dest);
        Ok(rec.original_path)
    }

    pub fn purge_file(&self, storage: &Storage, id: &str) -> Result<(), String> {
        if let Some(rec) = storage.remove_quarantine(id)? {
            let _ = fs::remove_file(&rec.vault_file);
        }
        Ok(())
    }

    fn cipher(&self) -> Result<Aes256Gcm, String> {
        let key = fs::read(&self.key_path).map_err(|e| format!("Error leyendo vault.key: {e}"))?;
        Aes256Gcm::new_from_slice(&key).map_err(|_| "Llave AES inválida".to_string())
    }
}
