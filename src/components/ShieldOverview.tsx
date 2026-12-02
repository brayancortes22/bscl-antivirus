import { Activity, Cloud, FolderCheck, Search, ShieldAlert, ShieldCheck } from "lucide-react";
import type { AppSettings, DaemonStatus, ScanHistoryItem } from "../types/antivirus";

interface ShieldOverviewProps {
  settings: AppSettings;
  daemonStatus: DaemonStatus | null;
  scanning: boolean;
  pendingCount: number;
  onQuickScan: () => void;
  onOpenScanner: () => void;
  onToggleSetting: (key: "watcher_enabled" | "process_guard_enabled" | "hash_intel_enabled") => void;
  onInspectPath: (path: string) => void;
  history: ScanHistoryItem[];
}

export function ShieldOverview({
  settings,
  daemonStatus,
  scanning,
  pendingCount,
  onQuickScan,
  onOpenScanner,
  onToggleSetting,
  onInspectPath,
  history,
}: ShieldOverviewProps) {
  const activeCount = [
    settings.watcher_enabled,
    settings.process_guard_enabled,
    settings.hash_intel_enabled,
  ].filter(Boolean).length;
  const allProtected = activeCount >= 2 && settings.watcher_enabled && pendingCount === 0;

  return (
    <section style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
      <div className="panel" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "20px", flexWrap: "wrap", padding: "24px" }}>
        <div style={{ display: "flex", alignItems: "center", gap: "16px", minWidth: "240px", flex: 1 }}>
          {allProtected ? (
            <ShieldCheck size={40} color="var(--signal-safe)" aria-hidden="true" />
          ) : (
            <ShieldAlert size={40} color="var(--signal-warn)" aria-hidden="true" />
          )}
          <div>
            <h2 style={{ margin: 0, fontSize: "20px", fontWeight: 650 }}>
              {pendingCount > 0
                ? `Revisión pendiente (${pendingCount} archivo(s))`
                : settings.watcher_enabled
                  ? `Tu PC está protegido · ${activeCount} de 3 capas activas`
                  : "Protección automática en pausa"}
            </h2>
            <p style={{ margin: "4px 0 0", fontSize: "13.5px", color: "var(--text-secondary)" }}>
              {settings.watcher_enabled
                ? "Protección en tiempo real activa sobre tus descargas, escritorio y programas nuevos."
                : "Activa el Vigilante de Descargas para analizar automáticamente todo lo que llegue a tu PC."}
            </p>
            {daemonStatus && (
              <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", marginTop: "8px" }}>
                <span className={`pill ${daemonStatus.running_as_system ? "pill-safe" : "pill-warn"}`}>
                  {daemonStatus.running_as_system
                    ? `Servicio SYSTEM Protegido (PID ${daemonStatus.service_pid})`
                    : "Modo sesión local (sin servicio SYSTEM)"}
                </span>
                <span className={`pill ${daemonStatus.defender.realtime_enabled ? "pill-safe" : "pill-warn"}`}>
                  {daemonStatus.defender.summary_human}
                </span>
              </div>
            )}
          </div>
        </div>

        <div style={{ display: "flex", gap: "10px", flexWrap: "wrap" }}>
          <button type="button" className="btn btn-primary" onClick={onQuickScan} disabled={scanning}>
            <ShieldCheck size={17} aria-hidden="true" />
            <span>{scanning ? "Analizando tu PC..." : "Analizar mi PC ahora"}</span>
          </button>
          <button type="button" className="btn" onClick={onOpenScanner} disabled={scanning}>
            <Search size={17} aria-hidden="true" />
            <span>Analizar un archivo</span>
          </button>
        </div>
      </div>

      <div className="layers-grid">
        <LayerSwitchCard
          icon={<FolderCheck size={18} color={settings.watcher_enabled ? "var(--signal-safe)" : "var(--text-muted)"} aria-hidden="true" />}
          title="Vigilante de Descargas"
          subtitle="Revisa descargas, PDFs y archivos nuevos al instante."
          checked={settings.watcher_enabled}
          onToggle={() => onToggleSetting("watcher_enabled")}
        />
        <LayerSwitchCard
          icon={<Activity size={18} color={settings.process_guard_enabled ? "var(--signal-safe)" : "var(--text-muted)"} aria-hidden="true" />}
          title="Escudo de Procesos"
          subtitle="Supervisa apps en ejecución y scripts ocultos antes de actuar."
          checked={settings.process_guard_enabled}
          onToggle={() => onToggleSetting("process_guard_enabled")}
        />
        <LayerSwitchCard
          icon={<Cloud size={18} color={settings.hash_intel_enabled ? "var(--signal-safe)" : "var(--text-muted)"} aria-hidden="true" />}
          title="Huella SHA-256"
          subtitle="Verifica solo códigos anónimos en línea; nunca sube archivos."
          checked={settings.hash_intel_enabled}
          onToggle={() => onToggleSetting("hash_intel_enabled")}
        />
      </div>

      <div className="panel">
        <div style={{ fontSize: "15px", fontWeight: 600, marginBottom: "8px" }}>
          Actividad reciente ({history.length})
        </div>
        {history.length === 0 ? (
          <div style={{ color: "var(--text-muted)", fontSize: "13.5px" }}>
            Todo tranquilo hasta ahora. Pulsa <strong>Analizar mi PC ahora</strong> para revisar tus carpetas protegidas.
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
            {history.slice(0, 6).map((item) => (
              <div key={item.id} className="divider-row" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "12px", marginTop: 0 }}>
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div style={{ fontWeight: 550 }}>{item.file_name}</div>
                  <div style={{ fontSize: "13px", color: "var(--text-secondary)" }}>{item.summary_human}</div>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                  <span className={`pill ${item.verdict === "critical" ? "pill-danger" : item.verdict === "suspicious" ? "pill-warn" : "pill-safe"}`}>
                    {item.verdict === "clean" ? "Seguro" : item.verdict === "critical" ? "Peligro" : "Revisar"} · {item.risk_score}/100
                  </span>
                  <button type="button" className="btn" onClick={() => onInspectPath(item.target_path)}>
                    Reanalizar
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

interface LayerSwitchCardProps {
  icon: React.ReactNode;
  title: string;
  subtitle: string;
  checked: boolean;
  onToggle: () => void;
}

function LayerSwitchCard({ icon, title, subtitle, checked, onToggle }: LayerSwitchCardProps) {
  return (
    <div className="panel" style={{ display: "flex", flexDirection: "column", justifyContent: "space-between", gap: "12px", padding: "16px 18px" }}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "12px" }}>
        <div style={{ display: "flex", alignItems: "center", gap: "8px", fontWeight: 600, fontSize: "14.5px" }}>
          {icon}
          <span>{title}</span>
        </div>
        <button type="button" role="switch" aria-checked={checked} aria-label={title} className="switch-btn" onClick={onToggle}>
          <span className="switch-knob" />
        </button>
      </div>
      <div style={{ fontSize: "13px", color: "var(--text-secondary)" }}>{subtitle}</div>
    </div>
  );
}
