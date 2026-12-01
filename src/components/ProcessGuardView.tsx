import { Activity, OctagonX } from "lucide-react";
import type { ProcessAlert } from "../types/antivirus";

interface ProcessGuardViewProps {
  alerts: ProcessAlert[];
  enabled: boolean;
  onStopProcess: (pid: number) => void;
  onTrustProcess: (alert: ProcessAlert) => void;
  onDismiss: (pid: number) => void;
}

export function ProcessGuardView({
  alerts,
  enabled,
  onStopProcess,
  onTrustProcess,
  onDismiss,
}: ProcessGuardViewProps) {
  return (
    <section className="panel">
      <div className="panel-header">
        <div>
          <h2 style={{ margin: 0, fontSize: "18px" }}>Monitor de Procesos y Scripts Ocultos</h2>
          <p style={{ margin: "4px 0 0", fontSize: "13.5px", color: "var(--text-secondary)" }}>
            Detecta si un programa aparentemente normal lanza PowerShell, CMD o scripts ocultos para robar credenciales.
          </p>
        </div>
        <span className={`pill ${enabled ? "pill-safe" : "pill-warn"}`}>
          {enabled ? "Vigilancia activa" : "Pausado"}
        </span>
      </div>

      {alerts.length === 0 ? (
        <div className="divider-row" style={{ display: "flex", alignItems: "center", gap: "10px", color: "var(--text-secondary)" }}>
          <Activity size={18} color="var(--signal-safe)" aria-hidden="true" />
          <span>Sin procesos lanzando scripts ocultos o comandos sospechosos en este momento.</span>
        </div>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
          {alerts.map((alert) => (
            <div key={`${alert.pid}-${alert.detected_at}`} className="divider-row">
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "12px", flexWrap: "wrap" }}>
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                    <span style={{ fontWeight: 600 }}>
                      {alert.parent_name} → {alert.process_name} (PID {alert.pid})
                    </span>
                    <span className={`pill ${alert.auto_stopped ? "pill-danger" : "pill-warn"}`}>
                      {alert.auto_stopped ? "Detenido automáticamente" : "Esperando tu decisión"}
                    </span>
                  </div>
                  <div style={{ fontSize: "13.5px", color: "var(--text-primary)", marginTop: "4px" }}>
                    {alert.summary_human}
                  </div>
                  {alert.pre_action_detail && (
                    <div style={{ fontSize: "12.5px", color: "var(--text-secondary)", marginTop: "3px" }}>
                      {alert.pre_action_detail}
                    </div>
                  )}
                  <div className="mono" style={{ fontSize: "12px", color: "var(--text-muted)", marginTop: "4px", wordBreak: "break-all" }}>
                    {alert.command_line}
                  </div>
                </div>

                <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
                  {!alert.auto_stopped && (
                    <button
                      type="button"
                      className="btn btn-danger"
                      onClick={() => onStopProcess(alert.pid)}
                    >
                      <OctagonX size={15} aria-hidden="true" />
                      <span>Detener proceso</span>
                    </button>
                  )}
                  {alert.sha256 && (
                    <button type="button" className="btn btn-warn" onClick={() => onTrustProcess(alert)}>
                      Confiar y Excluir
                    </button>
                  )}
                  <button type="button" className="btn" onClick={() => onDismiss(alert.pid)}>
                    {alert.auto_stopped ? "Entendido" : "Ignorar"}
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
