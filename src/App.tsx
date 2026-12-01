import { useState } from "react";
import { ProcessGuardView } from "./components/ProcessGuardView";
import { QuarantineVault } from "./components/QuarantineVault";
import { SettingsView } from "./components/SettingsView";
import { ShieldOverview } from "./components/ShieldOverview";
import { Sidebar } from "./components/Sidebar";
import { ThreatDecisionCard } from "./components/ThreatDecisionCard";
import { useProcessGuard } from "./hooks/useProcessGuard";
import { useQuarantine } from "./hooks/useQuarantine";
import { useScanner } from "./hooks/useScanner";
import { isTauriRuntime } from "./services/tauriBridge";
import type { NavSection } from "./types/antivirus";

export function App() {
  const [section, setSection] = useState<NavSection>("shield");
  const quarantine = useQuarantine();
  const scanner = useScanner(quarantine.refresh);
  const guard = useProcessGuard();

  return (
    <div className="app-shell">
      <Sidebar
        active={section}
        onSelect={setSection}
        quarantineCount={quarantine.items.length}
        processAlertCount={guard.alerts.length}
      />

      <main className="main-canvas">
        {!isTauriRuntime() && (
          <div className="panel" style={{ padding: "12px 16px", fontSize: "13px", color: "var(--text-secondary)" }}>
            Vista previa web de interfaz · Ejecuta <span className="mono">npm run tauri dev</span> en Windows para activar el motor Rust, el vigilante y la cuarentena AES-256.
          </div>
        )}

        {scanner.error && (
          <div className="panel" style={{ borderColor: "var(--signal-danger)", color: "var(--signal-danger)" }}>
            {scanner.error}
          </div>
        )}

        {scanner.activeOutcome && (
          <ThreatDecisionCard
            outcome={scanner.activeOutcome}
            onQuarantine={() => void scanner.sendActiveToQuarantine()}
            onAllowOnce={scanner.dismissOutcome}
            onExclude={() => void scanner.excludeActiveFile()}
          />
        )}

        {scanner.quickSummary && (
          <div className="panel panel-header" style={{ borderColor: scanner.quickSummary.suspicious_reports.length > 0 ? "var(--signal-warn)" : "var(--signal-safe)" }}>
            <div style={{ fontSize: "14px" }}>
              <strong>Escaneo rápido completado:</strong> {scanner.quickSummary.scanned_files} archivos analizados · {scanner.quickSummary.clean_count} limpios · {scanner.quickSummary.quarantined_count} aislados en cuarentena ({scanner.quickSummary.duration_ms} ms)
            </div>
            <button type="button" className="btn" onClick={scanner.dismissQuickSummary}>
              Cerrar
            </button>
          </div>
        )}

        {(section === "shield" || section === "scanner") && (
          <ShieldOverview
            settings={guard.settings}
            scanning={scanner.scanning}
            onBrowseAndScan={() => void scanner.browseAndScan()}
            onQuickScan={() => void scanner.runQuickScan()}
            onManualPathScan={(p) => void scanner.runScan(p)}
            history={scanner.history}
          />
        )}

        {section === "processes" && (
          <ProcessGuardView
            alerts={guard.alerts}
            enabled={guard.settings.process_guard_enabled}
            onStopProcess={(pid) => void guard.terminateAlertProcess(pid)}
            onTrustProcess={(alert) => void guard.trustAlertProcess(alert)}
            onDismiss={guard.dismissProcessAlert}
          />
        )}

        {section === "quarantine" && (
          <QuarantineVault
            items={quarantine.items}
            busyId={quarantine.busyId}
            message={quarantine.message}
            onRestore={(id, ex) => void quarantine.restore(id, ex)}
            onPurge={(id) => void quarantine.purge(id)}
            onDismissMessage={quarantine.clearMessage}
          />
        )}

        {section === "settings" && (
          <SettingsView settings={guard.settings} onSave={(next) => void guard.saveSettings(next)} />
        )}
      </main>
    </div>
  );
}

export default App;
