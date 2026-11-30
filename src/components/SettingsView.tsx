import { RefreshCw } from "lucide-react";
import { useState } from "react";
import { checkAndInstallAppUpdate, updateYaraRules } from "../services/tauriBridge";
import type { AppSettings } from "../types/antivirus";

interface SettingsViewProps {
  settings: AppSettings;
  onSave: (next: AppSettings) => void;
}

export function SettingsView({ settings, onSave }: SettingsViewProps) {
  const [newFolder, setNewFolder] = useState("");
  const [feedDraft, setFeedDraft] = useState(settings.rules_feed_url);
  const [updateStatus, setUpdateStatus] = useState<string | null>(null);
  const [updating, setUpdating] = useState(false);

  const toggle = (
    key: "watcher_enabled" | "process_guard_enabled" | "hash_intel_enabled" | "auto_start_enabled",
  ) => {
    onSave({ ...settings, [key]: !settings[key] });
  };

  const handleUpdateAll = async () => {
    setUpdating(true);
    setUpdateStatus(null);
    try {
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
        BSCL Antivirus analiza el contenido 100 % en local. Nunca sube documentos ni PDFs a la nube.
      </p>

      <div className="divider-row" style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
        <label style={{ display: "flex", justifyContent: "space-between", alignItems: "center", cursor: "pointer" }}>
          <span>Vigilante automático de carpetas (Descargas / Escritorio)</span>
          <input type="checkbox" checked={settings.watcher_enabled} onChange={() => toggle("watcher_enabled")} />
        </label>

        <label style={{ display: "flex", justifyContent: "space-between", alignItems: "center", cursor: "pointer" }}>
          <span>Monitor de procesos y detección de scripts PowerShell ocultos</span>
          <input type="checkbox" checked={settings.process_guard_enabled} onChange={() => toggle("process_guard_enabled")} />
        </label>

        <label style={{ display: "flex", justifyContent: "space-between", alignItems: "center", cursor: "pointer" }}>
          <span>Consulta híbrida opcional solo por huella SHA-256 (Abuse.ch)</span>
          <input type="checkbox" checked={settings.hash_intel_enabled} onChange={() => toggle("hash_intel_enabled")} />
        </label>

        <label style={{ display: "flex", justifyContent: "space-between", alignItems: "center", cursor: "pointer" }}>
          <span>Iniciar automáticamente en segundo plano al encender Windows</span>
          <input type="checkbox" checked={settings.auto_start_enabled} onChange={() => toggle("auto_start_enabled")} />
        </label>
      </div>

      <div className="divider-row">
        <div style={{ fontWeight: 600, marginBottom: "8px" }}>Actualizaciones Automáticas (App + Firmas YARA)</div>
        <div style={{ display: "flex", flexWrap: "wrap", gap: "8px", marginBottom: "8px" }}>
          <input
            type="url"
            placeholder="URL HTTPS de manifiesto de reglas YARA (opcional)"
            value={feedDraft}
            onChange={(e) => setFeedDraft(e.target.value)}
            onBlur={() => onSave({ ...settings, rules_feed_url: feedDraft.trim() })}
            style={{
              flex: "1 1 260px",
              minWidth: 0,
              padding: "8px 12px",
              borderRadius: "var(--radius-sm)",
              border: "1px solid var(--border-subtle)",
              backgroundColor: "var(--bg-canvas)",
            }}
          />
          <button type="button" className="btn" disabled={updating} onClick={() => void handleUpdateAll()}>
            <RefreshCw size={15} aria-hidden="true" />
            <span>{updating ? "Buscando..." : "Buscar actualizaciones"}</span>
          </button>
        </div>
        {updateStatus && <div style={{ fontSize: "13px", color: "var(--text-secondary)" }}>{updateStatus}</div>}
      </div>

      <div className="divider-row">
        <div style={{ fontWeight: 600, marginBottom: "8px" }}>Carpetas vigiladas</div>
        <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", marginBottom: "10px" }}>
          {settings.watched_folders.map((folder) => (
            <span key={folder} className="pill mono">
              {folder}{" "}
              <button
                type="button"
                aria-label={`Quitar ${folder}`}
                onClick={() =>
                  onSave({ ...settings, watched_folders: settings.watched_folders.filter((f) => f !== folder) })
                }
                style={{ background: "none", border: "none", cursor: "pointer", padding: 0 }}
              >
                ×
              </button>
            </span>
          ))}
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            const trimmed = newFolder.trim();
            if (trimmed && !settings.watched_folders.includes(trimmed)) {
              onSave({ ...settings, watched_folders: [...settings.watched_folders, trimmed] });
              setNewFolder("");
            }
          }}
          style={{ display: "flex", flexWrap: "wrap", gap: "8px" }}
        >
          <input
            type="text"
            placeholder="Añadir ruta de carpeta (ej. D:\PluginsVST)"
            value={newFolder}
            onChange={(e) => setNewFolder(e.target.value)}
            style={{
              flex: "1 1 220px",
              minWidth: 0,
              padding: "8px 12px",
              borderRadius: "var(--radius-sm)",
              border: "1px solid var(--border-subtle)",
              backgroundColor: "var(--bg-canvas)",
            }}
          />
          <button type="submit" className="btn">
            Añadir carpeta
          </button>
        </form>
      </div>
    </section>
  );
}
