import { FolderSearch, ShieldAlert, ShieldCheck, Upload } from "lucide-react";
import { useState } from "react";
import type { AppSettings, ScanHistoryItem } from "../types/antivirus";

interface ShieldOverviewProps {
  settings: AppSettings;
  scanning: boolean;
  onBrowseAndScan: () => void;
  onQuickScan: () => void;
  onManualPathScan: (path: string) => void;
  history: ScanHistoryItem[];
}

export function ShieldOverview({
  settings,
  scanning,
  onBrowseAndScan,
  onQuickScan,
  onManualPathScan,
  history,
}: ShieldOverviewProps) {
  const [manualPath, setManualPath] = useState("");
  const [dragging, setDragging] = useState(false);
  const activeCount = [
    settings.watcher_enabled,
    settings.process_guard_enabled,
    settings.hash_intel_enabled,
  ].filter(Boolean).length;

  return (
    <section style={{ display: "flex", flexDirection: "column", gap: "18px" }}>
      <div className="panel panel-header">
        <div style={{ display: "flex", alignItems: "center", gap: "14px" }}>
          {settings.watcher_enabled ? (
            <ShieldCheck size={28} color="var(--signal-safe)" aria-hidden="true" />
          ) : (
            <ShieldAlert size={28} color="var(--signal-warn)" aria-hidden="true" />
          )}
          <div>
            <div style={{ fontSize: "18px", fontWeight: 650 }}>
              {settings.watcher_enabled
                ? "Protección Activa · Vigilante y Monitor de Procesos"
                : "Vigilancia Automática Pausada"}
            </div>
            <div style={{ fontSize: "13.5px", color: "var(--text-secondary)" }}>
              {activeCount} de 3 capas activas · Escanea automáticamente cada descarga, subcarpeta y proceso nuevo
            </div>
          </div>
        </div>

        <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
          <button
            type="button"
            className="btn"
            onClick={onQuickScan}
            disabled={scanning}
          >
            <ShieldCheck size={17} aria-hidden="true" />
            <span>{scanning ? "Escaneando..." : "Escaneo Rápido"}</span>
          </button>

          <button
            type="button"
            className="btn btn-primary"
            onClick={onBrowseAndScan}
            disabled={scanning}
          >
            <FolderSearch size={17} aria-hidden="true" />
            <span>{scanning ? "Analizando..." : "Escanear Archivo"}</span>
          </button>
        </div>
      </div>

      <div
        className={`dropzone ${dragging ? "dragging" : ""}`}
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragging(false);
          const dropped = e.dataTransfer.files?.[0] as (File & { path?: string }) | undefined;
          if (dropped?.path) onManualPathScan(dropped.path);
        }}
      >
        <Upload size={26} color="var(--text-secondary)" aria-hidden="true" />
        <div style={{ fontSize: "16px", fontWeight: 600 }}>
          Arrastra o selecciona un archivo sospechoso para auditarlo antes de abrirlo
        </div>
        <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", justifyContent: "center" }}>
          <span className="pill">PDFs</span>
          <span className="pill">Programas .exe / .dll</span>
          <span className="pill">Paquetes .zip / .asar</span>
          <span className="pill">Scripts .ps1 / .js / .py</span>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (manualPath.trim()) onManualPathScan(manualPath.trim());
          }}
          style={{ display: "flex", flexWrap: "wrap", gap: "8px", width: "100%", maxWidth: "560px", marginTop: "8px" }}
        >
          <input
            type="text"
            aria-label="Ruta completa del archivo a analizar"
            placeholder="O pega la ruta exacta (ej. C:\Users\...\AudioSetup.exe)"
            value={manualPath}
            onChange={(e) => setManualPath(e.target.value)}
            style={{
              flex: "1 1 220px",
              minWidth: 0,
              padding: "8px 12px",
              borderRadius: "var(--radius-sm)",
              border: "1px solid var(--border-subtle)",
              backgroundColor: "var(--bg-canvas)",
              fontSize: "13.5px",
            }}
          />
          <button type="submit" className="btn" disabled={scanning || !manualPath.trim()}>
            Analizar
          </button>
        </form>
      </div>

      <div className="panel">
        <div style={{ fontSize: "15px", fontWeight: 600, marginBottom: "12px" }}>
          Actividad reciente de análisis ({history.length})
        </div>
        {history.length === 0 ? (
          <div style={{ color: "var(--text-muted)", fontSize: "13.5px" }}>
            Aún no hay escaneos registrados en esta sesión. Selecciona un PDF o ejecutable para empezar.
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
            {history.slice(0, 6).map((item) => (
              <div
                key={item.id}
                className="divider-row"
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: "12px",
                  marginTop: 0,
                }}
              >
                <div style={{ minWidth: 0 }}>
                  <div style={{ fontWeight: 550 }}>{item.file_name}</div>
                  <div style={{ fontSize: "13px", color: "var(--text-secondary)" }}>
                    {item.summary_human}
                  </div>
                </div>
                <span
                  className={`pill ${
                    item.verdict === "critical"
                      ? "pill-danger"
                      : item.verdict === "suspicious"
                        ? "pill-warn"
                        : "pill-safe"
                  }`}
                >
                  {item.risk_score}/100
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </section>
  );
}
