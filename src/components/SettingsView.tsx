import { FolderPlus, RefreshCw } from "lucide-react";
import { useEffect, useState } from "react";
import { checkAndInstallAppUpdate, pickFolderPath, updateYaraRules } from "../services/tauriBridge";
import type { AppSettings } from "../types/antivirus";

interface SettingsViewProps {
  settings: AppSettings;
  message: string | null;
  isError: boolean;
  onDismissMessage: () => void;
  onSave: (next: AppSettings, feedback?: string) => Promise<void> | void;
}

export function SettingsView({
  settings,
  message,
  isError,
  onDismissMessage,
  onSave,
}: SettingsViewProps) {
  const [newFolder, setNewFolder] = useState("");
  const [feedDraft, setFeedDraft] = useState(settings.rules_feed_url);
  const [updateStatus, setUpdateStatus] = useState<string | null>(null);
  const [updating, setUpdating] = useState(false);

  useEffect(() => {
    setFeedDraft(settings.rules_feed_url);
  }, [settings.rules_feed_url]);

  const toggle = (
    key: "watcher_enabled" | "process_guard_enabled" | "hash_intel_enabled" | "auto_start_enabled",
    label: string,
  ) => {
    const nextVal = !settings[key];
    onSave({ ...settings, [key]: nextVal }, `${label}: ${nextVal ? "activado" : "pausado"}.`);
  };

  const handlePickFolder = async () => {
    try {
      const picked = await pickFolderPath();
      if (picked && !settings.watched_folders.includes(picked)) {
        onSave({ ...settings, watched_folders: [...settings.watched_folders, picked] }, `Carpeta añadida: ${picked}`);
      }
    } catch (err) {
      setUpdateStatus(err instanceof Error ? err.message : String(err));
    }
  };

  const handleUpdateAll = async () => {
    setUpdating(true);
    setUpdateStatus(null);
    try {
      const trimmedFeed = feedDraft.trim();
      if (trimmedFeed !== settings.rules_feed_url) {
        await onSave({ ...settings, rules_feed_url: trimmedFeed }, "URL de feed guardada.");
      }
      const rulesRes = await updateYaraRules();
      const appMsg = await checkAndInstallAppUpdate();
      setUpdateStatus(`${rulesRes.message} · ${appMsg}`);
    } catch (err) {
      setUpdateStatus(err instanceof Error ? err.message : String(err));
    } finally {
      setUpdating(false);
    }
  };

  return (
    <section className="panel">
      <h2 style={{ margin: 0, fontSize: "18px" }}>Ajustes de Protección y Privacidad</h2>
      <p style={{ margin: "4px 0 0", fontSize: "13.5px", color: "var(--text-secondary)" }}>
        Tu contenido se analiza 100 % en local. Ningún documento o ejecutable sale de tu equipo.
      </p>

      {message && (
        <div className="divider-row" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px" }}>
          <span style={{ color: isError ? "var(--signal-danger)" : "var(--signal-safe)", fontSize: "13.5px" }}>{message}</span>
          <button type="button" className="btn" onClick={onDismissMessage}>Ocultar</button>
        </div>
      )}

      <div className="divider-row" style={{ display: "flex", flexDirection: "column", gap: "14px" }}>
        <SwitchRow label="Vigilante automático de Descargas y Escritorio" checked={settings.watcher_enabled} onToggle={() => toggle("watcher_enabled", "Vigilante automático")} />
        <SwitchRow label="Monitor de procesos y scripts PowerShell ocultos" checked={settings.process_guard_enabled} onToggle={() => toggle("process_guard_enabled", "Monitor de procesos")} />
        <SwitchRow label="Consulta anónima de huella SHA-256 (Abuse.ch)" checked={settings.hash_intel_enabled} onToggle={() => toggle("hash_intel_enabled", "Consulta SHA-256")} />
        <SwitchRow label="Iniciar BSCL Antivirus automáticamente al encender Windows" checked={settings.auto_start_enabled} onToggle={() => toggle("auto_start_enabled", "Inicio con Windows")} />
      </div>

      <div className="divider-row">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "10px", flexWrap: "wrap", marginBottom: "10px" }}>
          <div style={{ fontWeight: 600 }}>Carpetas protegidas</div>
          <button type="button" className="btn" onClick={() => void handlePickFolder()}>
            <FolderPlus size={16} aria-hidden="true" />
            <span>Examinar carpeta...</span>
          </button>
        </div>
        <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
          {settings.watched_folders.map((folder) => (
            <span key={folder} className="pill mono">
              {folder}{" "}
              <button
                type="button"
                aria-label={`Quitar ${folder}`}
                onClick={() => onSave({ ...settings, watched_folders: settings.watched_folders.filter((f) => f !== folder) }, `Carpeta quitada: ${folder}`)}
                style={{ background: "none", border: "none", cursor: "pointer", padding: 0 }}
              >
                ×
              </button>
            </span>
          ))}
        </div>
      </div>

      <div className="divider-row" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "12px", flexWrap: "wrap" }}>
        <div>
          <div style={{ fontWeight: 600 }}>Actualizaciones del Antivirus y Firmas YARA</div>
          <div style={{ fontSize: "13px", color: "var(--text-secondary)" }}>Comprueba nuevas firmas locales o remotas verificadas.</div>
        </div>
        <button type="button" className="btn" disabled={updating} onClick={() => void handleUpdateAll()}>
          <RefreshCw size={15} aria-hidden="true" />
          <span>{updating ? "Buscando..." : "Buscar actualizaciones"}</span>
        </button>
        {updateStatus && <div style={{ width: "100%", fontSize: "13px", color: "var(--text-secondary)" }}>{updateStatus}</div>}
      </div>

      <div className="divider-row">
        <details>
          <summary className="disclosure-summary">Opciones avanzadas (URL de reglas YARA y ruta manual)</summary>
          <div style={{ display: "flex", flexDirection: "column", gap: "10px", marginTop: "12px" }}>
            <div style={{ display: "flex", flexWrap: "wrap", gap: "8px" }}>
              <input
                type="url"
                className="field-input"
                placeholder="URL HTTPS de manifiesto YARA (opcional)"
                value={feedDraft}
                onChange={(e) => setFeedDraft(e.target.value)}
              />
              <button type="button" className="btn" onClick={() => onSave({ ...settings, rules_feed_url: feedDraft.trim() }, "URL de feed guardada.")}>
                Guardar URL
              </button>
            </div>
            <form
              onSubmit={(e) => {
                e.preventDefault();
                const trimmed = newFolder.trim();
                if (trimmed && !settings.watched_folders.includes(trimmed)) {
                  onSave({ ...settings, watched_folders: [...settings.watched_folders, trimmed] }, `Carpeta añadida: ${trimmed}`);
                  setNewFolder("");
                }
              }}
              style={{ display: "flex", flexWrap: "wrap", gap: "8px" }}
            >
              <input
                type="text"
                className="field-input"
                placeholder="Añadir ruta manual (ej. D:\PluginsVST)"
                value={newFolder}
                onChange={(e) => setNewFolder(e.target.value)}
              />
              <button type="submit" className="btn" disabled={!newFolder.trim()}>Añadir ruta</button>
            </form>
          </div>
        </details>
      </div>
    </section>
  );
}

function SwitchRow({ label, checked, onToggle }: { label: string; checked: boolean; onToggle: () => void }) {
  return (
    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "12px" }}>
      <span style={{ fontSize: "14px" }}>{label}</span>
      <button type="button" role="switch" aria-checked={checked} aria-label={label} className="switch-btn" onClick={onToggle}>
        <span className="switch-knob" />
      </button>
    </div>
  );
}
