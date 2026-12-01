import { RotateCcw, ShieldCheck, Trash2 } from "lucide-react";
import { useState } from "react";
import type { QuarantineRecord } from "../types/antivirus";

interface QuarantineVaultProps {
  items: QuarantineRecord[];
  busyId: string | null;
  message: string | null;
  isError: boolean;
  onRestore: (id: string, excludeHash: boolean) => void;
  onPurge: (id: string) => void;
  onDismissMessage: () => void;
}

export function QuarantineVault({
  items,
  busyId,
  message,
  isError,
  onRestore,
  onPurge,
  onDismissMessage,
}: QuarantineVaultProps) {
  const [confirmPurgeId, setConfirmPurgeId] = useState<string | null>(null);

  return (
    <section className="panel">
      <div className="panel-header">
        <div>
          <h2 style={{ margin: 0, fontSize: "18px" }}>Bóveda de Cuarentena Cifrada</h2>
          <p style={{ margin: "4px 0 0", fontSize: "13.5px", color: "var(--text-secondary)" }}>
            Los archivos aquí están cifrados e inofensivos. Puedes recuperarlos si confías en ellos o eliminarlos para siempre.
          </p>
        </div>
        <span className="pill">{items.length} aislados</span>
      </div>

      {message && (
        <div className="divider-row" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px" }}>
          <span style={{ color: isError ? "var(--signal-danger)" : "var(--signal-safe)", fontSize: "13.5px" }}>{message}</span>
          <button type="button" className="btn" onClick={onDismissMessage}>Ocultar</button>
        </div>
      )}

      {items.length === 0 ? (
        <div className="divider-row" style={{ display: "flex", alignItems: "center", gap: "10px", color: "var(--text-secondary)" }}>
          <ShieldCheck size={18} color="var(--signal-safe)" aria-hidden="true" />
          <span>No hay archivos aislados actualmente.</span>
        </div>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
          {items.map((item) => (
            <div key={item.id} className="divider-row">
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "12px", flexWrap: "wrap" }}>
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div style={{ fontWeight: 600 }}>{item.file_name}</div>
                  <div style={{ fontSize: "13px", color: "var(--text-secondary)" }}>{item.reason}</div>
                  <div className="mono" style={{ fontSize: "12px", color: "var(--text-muted)", wordBreak: "break-all" }}>
                    Origen: {item.original_path}
                  </div>
                </div>

                <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
                  <button type="button" className="btn" disabled={busyId === item.id} onClick={() => onRestore(item.id, true)}>
                    <RotateCcw size={15} aria-hidden="true" />
                    <span>Restaurar y Confiar</span>
                  </button>
                  {confirmPurgeId === item.id ? (
                    <>
                      <button
                        type="button"
                        className="btn btn-danger"
                        disabled={busyId === item.id}
                        onClick={() => {
                          setConfirmPurgeId(null);
                          onPurge(item.id);
                        }}
                      >
                        Confirmar borrado
                      </button>
                      <button type="button" className="btn" onClick={() => setConfirmPurgeId(null)}>Cancelar</button>
                    </>
                  ) : (
                    <button type="button" className="btn btn-danger" disabled={busyId === item.id} onClick={() => setConfirmPurgeId(item.id)}>
                      <Trash2 size={15} aria-hidden="true" />
                      <span>Eliminar definitivo</span>
                    </button>
                  )}
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
