import { FolderSearch, Upload } from "lucide-react";
import { useEffect, useState } from "react";
import { subscribeNativeFileDrop } from "../services/tauriBridge";
import type { ScanHistoryItem } from "../types/antivirus";

interface ScannerViewProps {
  scanning: boolean;
  onBrowseAndScan: () => void;
  onManualPathScan: (path: string) => void;
  history: ScanHistoryItem[];
}

export function ScannerView({
  scanning,
  onBrowseAndScan,
  onManualPathScan,
  history,
}: ScannerViewProps) {
  const [manualPath, setManualPath] = useState("");
  const [dragging, setDragging] = useState(false);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    void subscribeNativeFileDrop(setDragging, (paths) => {
      if (paths[0]) onManualPathScan(paths[0]);
    }).then((fn) => {
      unlisten = fn;
    });
    return () => unlisten?.();
  }, [onManualPathScan]);

  return (
    <section style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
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
        <Upload size={32} color="var(--signal-safe)" aria-hidden="true" />
        <h2 style={{ margin: 0, fontSize: "19px", fontWeight: 650 }}>
          Analiza cualquier archivo antes de abrirlo
        </h2>
        <p style={{ margin: 0, fontSize: "13.5px", color: "var(--text-secondary)", maxWidth: "520px" }}>
          Arrastra aquí un archivo desde Windows o haz clic abajo para elegir un instalador `.exe`, documento `.pdf`, comprimido `.zip`, paquete `.asar` o script.
        </p>

        <button type="button" className="btn btn-primary" onClick={onBrowseAndScan} disabled={scanning}>
          <FolderSearch size={17} aria-hidden="true" />
          <span>{scanning ? "Analizando archivo..." : "Elegir archivo de tu PC"}</span>
        </button>

        <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", justifyContent: "center" }}>
          <span className="pill">Instaladores .exe / .dll</span>
          <span className="pill">Documentos PDF</span>
          <span className="pill">Comprimidos .zip / .asar</span>
          <span className="pill">Scripts .ps1 / .js / .py</span>
        </div>

        <details style={{ width: "100%", maxWidth: "560px", marginTop: "4px" }}>
          <summary className="disclosure-summary">¿Prefieres pegar una ruta manualmente?</summary>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (manualPath.trim()) onManualPathScan(manualPath.trim());
            }}
            style={{ display: "flex", flexWrap: "wrap", gap: "8px", marginTop: "10px" }}
          >
            <input
              type="text"
              className="field-input"
              aria-label="Ruta completa del archivo a analizar"
              placeholder="Ej. C:\Users\TuUsuario\Downloads\archivo.exe"
              value={manualPath}
              onChange={(e) => setManualPath(e.target.value)}
            />
            <button type="submit" className="btn" disabled={scanning || !manualPath.trim()}>
              Analizar ruta
            </button>
          </form>
        </details>
      </div>

      <div className="panel">
        <div style={{ fontSize: "15px", fontWeight: 600, marginBottom: "8px" }}>
          Historial de archivos auditados ({history.length})
        </div>
        {history.length === 0 ? (
          <div style={{ color: "var(--text-muted)", fontSize: "13.5px" }}>
            Aún no analizaste archivos individuales. Arrastra un archivo arriba o pulsa <strong>Elegir archivo de tu PC</strong>.
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
            {history.slice(0, 12).map((item) => (
              <div key={item.id} className="divider-row" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "12px", marginTop: 0 }}>
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div style={{ fontWeight: 550 }}>{item.file_name}</div>
                  <div style={{ fontSize: "13px", color: "var(--text-secondary)" }}>{item.summary_human}</div>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                  <span className={`pill ${item.verdict === "critical" ? "pill-danger" : item.verdict === "suspicious" ? "pill-warn" : "pill-safe"}`}>
                    {item.verdict === "clean" ? "Seguro" : item.verdict === "critical" ? "Peligro" : "Revisar"} · {item.risk_score}/100
                  </span>
                  <button type="button" className="btn" onClick={() => onManualPathScan(item.target_path)}>
                    Volver a analizar
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </section>
  );
}
