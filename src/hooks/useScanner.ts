import { useCallback, useEffect, useState } from "react";
import {
  excludeSha256,
  getScanHistory,
  pickFilePath,
  quarantineFile,
  runQuickScan as invokeQuickScan,
  scanPath,
  subscribeThreatAlerts,
} from "../services/tauriBridge";
import type { FullScanOutcome, QuickScanSummary, ScanHistoryItem } from "../types/antivirus";

export function useScanner(onQuarantineChanged: () => void) {
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [activeOutcome, setActiveOutcome] = useState<FullScanOutcome | null>(null);
  const [quickSummary, setQuickSummary] = useState<QuickScanSummary | null>(null);
  const [history, setHistory] = useState<ScanHistoryItem[]>([]);

  const refreshHistory = useCallback(async () => {
    try {
      setHistory(await getScanHistory(30));
    } catch {
      /* Ignore transient read failures */
    }
  }, []);

  useEffect(() => {
    void refreshHistory();
    let unlisten: (() => void) | undefined;
    void subscribeThreatAlerts((payload) => {
      setActiveOutcome({
        report: payload.report,
        intel: {
          checked: false,
          known_malicious: false,
          family: null,
          source: "Vigilante automático en vivo",
        },
        excluded: false,
        auto_quarantined_id: payload.quarantine_id,
      });
      void refreshHistory();
      if (payload.quarantined) onQuarantineChanged();
    }).then((fn) => {
      unlisten = fn;
    });
    return () => unlisten?.();
  }, [onQuarantineChanged, refreshHistory]);

  const runScan = useCallback(
    async (path: string) => {
      setScanning(true);
      setError(null);
      try {
        const result = await scanPath(path);
        setActiveOutcome(result);
        await refreshHistory();
        if (result.auto_quarantined_id) onQuarantineChanged();
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      } finally {
        setScanning(false);
      }
    },
    [onQuarantineChanged, refreshHistory],
  );

  const browseAndScan = useCallback(async () => {
    const chosen = await pickFilePath();
    if (chosen) await runScan(chosen);
  }, [runScan]);

  const sendActiveToQuarantine = useCallback(async () => {
    if (!activeOutcome) return;
    await quarantineFile(activeOutcome.report.target_path, activeOutcome.report.summary_human);
    setActiveOutcome(null);
    onQuarantineChanged();
  }, [activeOutcome, onQuarantineChanged]);

  const excludeActiveFile = useCallback(async () => {
    if (!activeOutcome) return;
    await excludeSha256(activeOutcome.report.sha256, activeOutcome.report.file_name);
    setActiveOutcome(null);
  }, [activeOutcome]);

  const runQuickScan = useCallback(async () => {
    setScanning(true);
    setError(null);
    try {
      const summary = await invokeQuickScan();
      setQuickSummary(summary);
      if (summary.suspicious_reports.length > 0) {
        setActiveOutcome({
          report: summary.suspicious_reports[0],
          intel: {
            checked: false,
            known_malicious: false,
            family: null,
            source: "Escaneo rápido de carpetas",
          },
          excluded: false,
          auto_quarantined_id: null,
        });
      }
      await refreshHistory();
      if (summary.quarantined_count > 0) onQuarantineChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setScanning(false);
    }
  }, [onQuarantineChanged, refreshHistory]);

  return {
    scanning,
    error,
    activeOutcome,
    quickSummary,
    history,
    runScan,
    runQuickScan,
    browseAndScan,
    dismissOutcome: () => setActiveOutcome(null),
    dismissQuickSummary: () => setQuickSummary(null),
    sendActiveToQuarantine,
    excludeActiveFile,
  };
}
