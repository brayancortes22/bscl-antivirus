import { RotateCcw, ShieldCheck, Trash2 } from "lucide-react";
import type { QuarantineRecord } from "../types/antivirus";

interface QuarantineVaultProps {
  items: QuarantineRecord[];
  busyId: string | null;
  message: string | null;
  onRestore: (id: string, excludeHash: boolean) => void;
  onPurge: (id: string) => void;
  onDismissMessage: () => void;
}

export function QuarantineVault({
  items,
  busyId,
  message,
  onRestore,
  onPurge,
  onDismissMessage,
}: QuarantineVaultProps) {
  return (
    <section className="panel">
      <div className="panel-header">
        <div>
          <h2 style={{ margin: 0, fontSize: "18px" }}>Bóveda de Cuarentena Cifrada (AES-256-GCM)</h2>
          <p style={{ margin: "4px 0 0", fontSize: "13.5px", color: "var(--text-secondary)" }}>
            Los archivos aislados aquí están cifrados e inertes; puedes restaurarlos si confías en su origen o borrarlos para siempre.
          </p>
        </div>
        <span className="pill">{items.length} aislados</span>
      </div>

      {message && (
        <div className="divider-row" style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <span style={{ color: "var(--signal-safe)", fontSize: "13.5px" }}>{message}</span>
          <button type="button" className="btn" onClick={onDismissMessage}>
            Ocultar
          </button>
        </div>
      )}

      {items.length === 0 ? (
        <div className="divider-row" style={{ display: "flex", alignItems: "center", gap: "10px", color: "var(--text-secondary)" }}>
          <ShieldCheck size={18} color="var(--signal-safe)" aria-hidden="true" />
          <span>No hay archivos en cuarentena actualmente.</span>
        </div>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
          {items.map((item) => (
            <div key={item.id} className="divider-row">
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "12px", flexWrap: "wrap" }}>
                <div>
                  <div style={{ fontWeight: 600 }}>{item.file_name}</div>
                  <div style={{ fontSize: "13px", color: "var(--text-secondary)" }}>{item.reason}</div>
                  <div className="mono" style={{ fontSize: "12px", color: "var(--text-muted)" }}>
                    Ruta original: {item.original_path}
                  </div>
                </div>

                <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
                  <button
                    type="button"
                    className="btn"
                    disabled={busyId === item.id}
                    onClick={() => onRestore(item.id, true)}
                  >
                    <RotateCcw size={15} aria-hidden="true" />
                    <span>Restaurar y Confiar</span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-danger"
                    disabled={busyId === item.id}
                    onClick={() => onPurge(item.id)}
                  >
                    <Trash2 size={15} aria-hidden="true" />
                    <span>Eliminar definitivo</span>
                  </button>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
