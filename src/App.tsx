import { AlertTriangle, RefreshCw, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { ProcessGuardView } from "./components/ProcessGuardView";
import { QuarantineVault } from "./components/QuarantineVault";
import { ScannerView } from "./components/ScannerView";
import { SettingsView } from "./components/SettingsView";
import { ShieldOverview } from "./components/ShieldOverview";
import { Sidebar } from "./components/Sidebar";
import { ThreatDecisionCard } from "./components/ThreatDecisionCard";
import { useProcessGuard } from "./hooks/useProcessGuard";
import { useQuarantine } from "./hooks/useQuarantine";
import { useScanner } from "./hooks/useScanner";
import { isTauriRuntime } from "./services/tauriBridge";
import type { NavSection } from "./types/antivirus";

export default function App() {
  const [section, setSection] = useState<NavSection>("shield");
  const quarantine = useQuarantine();
  const scanner = useScanner(quarantine.refresh);
  const guard = useProcessGuard();

  const quickToggle = (key: "watcher_enabled" | "process_guard_enabled" | "hash_intel_enabled") => {
    const labels: Record<typeof key, string> = {
      watcher_enabled: "Vigilante de Descargas",
      process_guard_enabled: "Escudo de Procesos",
      hash_intel_enabled: "Huella SHA-256",
    };
    const nextVal = !guard.settings[key];
    void guard.saveSettings({ ...guard.settings, [key]: nextVal }, `${labels[key]}: ${nextVal ? "activado" : "pausado"}.`);
  };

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
            Vista previa web · En la app de escritorio instalada el motor Rust y el vigilante operan en tiempo real.
          </div>
        )}

        {scanner.watcherActivity && (
          <div
            className="panel panel-header"
            aria-live="polite"
            style={{
              borderColor:
                scanner.watcherActivity.status === "critical"
                  ? "var(--signal-danger)"
                  : scanner.watcherActivity.status === "suspicious"
                    ? "var(--signal-warn)"
                    : scanner.watcherActivity.status === "clean"
                      ? "var(--signal-safe)"
                      : "var(--accent-primary)",
              padding: "12px 18px",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: "10px", fontSize: "13.5px" }}>
              {scanner.watcherActivity.status === "scanning" ? (
                <RefreshCw size={16} color="var(--accent-primary)" aria-hidden="true" />
              ) : scanner.watcherActivity.status === "clean" ? (
                <ShieldCheck size={16} color="var(--signal-safe)" aria-hidden="true" />
              ) : (
                <AlertTriangle size={16} color="var(--signal-warn)" aria-hidden="true" />
              )}
              <span>
                {scanner.watcherActivity.status === "scanning"
                  ? scanner.watcherActivity.summary_human
                  : `Vigilante en tiempo real: ${scanner.watcherActivity.file_name} · ${scanner.watcherActivity.risk_score ?? 0}/100`}
              </span>
            </div>
            {scanner.watcherActivity.status !== "scanning" && (
              <button type="button" className="btn" onClick={scanner.dismissWatcherActivity}>Ocultar</button>
            )}
          </div>
        )}

        {(scanner.error || scanner.statusMessage) && (
          <div
            className="panel panel-header"
            style={{
              borderColor: scanner.error ? "var(--signal-danger)" : "var(--signal-safe)",
              color: scanner.error ? "var(--signal-danger)" : "var(--signal-safe)",
              padding: "12px 18px",
            }}
          >
            <span style={{ fontSize: "13.5px" }}>{scanner.error ?? scanner.statusMessage}</span>
            <button type="button" className="btn" onClick={scanner.clearMessages}>Ocultar</button>
          </div>
        )}

        {scanner.activeOutcome && (
          <ThreatDecisionCard
            outcome={scanner.activeOutcome}
            remainingCount={scanner.pendingCount}
            onQuarantine={() => void scanner.sendActiveToQuarantine()}
            onAllowOnce={scanner.dismissOutcome}
            onExclude={() => void scanner.excludeActiveFile()}
          />
        )}

        {scanner.quickSummary && (
          <div className="panel panel-header" style={{ borderColor: scanner.quickSummary.suspicious_reports.length > 0 ? "var(--signal-warn)" : "var(--signal-safe)" }}>
            <div style={{ fontSize: "14px" }}>
              <strong>Análisis rápido completado:</strong> {scanner.quickSummary.scanned_files} archivos revisados · {scanner.quickSummary.clean_count} seguros · {scanner.quickSummary.quarantined_count} aislados · {scanner.quickSummary.suspicious_reports.length} para revisar ({scanner.quickSummary.duration_ms} ms)
            </div>
            <button type="button" className="btn" onClick={scanner.dismissQuickSummary}>Cerrar</button>
          </div>
        )}

        {section === "shield" && (
          <ShieldOverview
            settings={guard.settings}
            daemonStatus={guard.daemonStatus}
            scanning={scanner.scanning}
            pendingCount={scanner.pendingCount}
            onQuickScan={() => void scanner.runQuickScan()}
            onOpenScanner={() => setSection("scanner")}
            onToggleSetting={quickToggle}
            onInspectPath={(p) => void scanner.runScan(p)}
            history={scanner.history}
          />
        )}

        {section === "scanner" && (
          <ScannerView
            scanning={scanner.scanning}
            onBrowseAndScan={() => void scanner.browseAndScan()}
            onManualPathScan={(p) => void scanner.runScan(p)}
            history={scanner.history}
          />
        )}

        {section === "processes" && (
          <ProcessGuardView
            alerts={guard.alerts}
            enabled={guard.settings.process_guard_enabled}
            message={guard.guardMessage}
            isError={guard.guardIsError}
            onDismissMessage={guard.clearGuardMessage}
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
            isError={quarantine.isError}
            onRestore={(id, ex) => void quarantine.restore(id, ex)}
            onPurge={(id) => void quarantine.purge(id)}
            onDismissMessage={quarantine.clearMessage}
          />
        )}

        {section === "settings" && (
          <SettingsView
            settings={guard.settings}
            message={guard.guardMessage}
            isError={guard.guardIsError}
            onDismissMessage={guard.clearGuardMessage}
            onSave={(next, feedback) => guard.saveSettings(next, feedback)}
          />
        )}
      </main>
    </div>
  );
}
