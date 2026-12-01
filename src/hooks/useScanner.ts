import { useCallback, useEffect, useRef, useState } from "react";
import {
  excludeSha256,
  getScanHistory,
  pickFilePath,
  quarantineFile,
  runQuickScan as invokeQuickScan,
  scanPath,
  subscribeThreatAlerts,
  subscribeTrayQuickScan,
  subscribeWatcherActivity,
} from "../services/tauriBridge";
import type {
  FullScanOutcome,
  QuickScanSummary,
  ScanHistoryItem,
  ScanReport,
  WatcherActivityEvent,
} from "../types/antivirus";

function toQuickOutcome(report: ScanReport): FullScanOutcome {
  return {
    report,
    intel: { checked: false, known_malicious: false, family: null, source: "Escaneo rápido de carpetas" },
    excluded: false,
    auto_quarantined_id: null,
  };
}

export function useScanner(onQuarantineChanged: () => void) {
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [activeOutcome, setActiveOutcome] = useState<FullScanOutcome | null>(null);
  const [pendingQueue, setPendingQueue] = useState<ScanReport[]>([]);
  const [quickSummary, setQuickSummary] = useState<QuickScanSummary | null>(null);
  const [watcherActivity, setWatcherActivity] = useState<WatcherActivityEvent | null>(null);
  const [history, setHistory] = useState<ScanHistoryItem[]>([]);

  const refreshHistory = useCallback(async () => {
    try {
      setHistory(await getScanHistory(30));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  const advanceQueueOrClear = useCallback(() => {
    setPendingQueue((prev) => {
      if (prev.length === 0) {
        setActiveOutcome(null);
        return prev;
      }
      const [next, ...rest] = prev;
      setActiveOutcome(toQuickOutcome(next));
      return rest;
    });
  }, []);

  const runScan = useCallback(
    async (path: string) => {
      setScanning(true);
      setError(null);
      setStatusMessage(null);
      try {
        const result = await scanPath(path);
        setPendingQueue([]);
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
    setError(null);
    try {
      const chosen = await pickFilePath();
      if (chosen) await runScan(chosen);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, [runScan]);

  const sendActiveToQuarantine = useCallback(async () => {
    if (!activeOutcome) return;
    setError(null);
    try {
      await quarantineFile(activeOutcome.report.target_path, activeOutcome.report.summary_human);
      setStatusMessage(`'${activeOutcome.report.file_name}' aislado en Cuarentena Cifrada AES-256.`);
      advanceQueueOrClear();
      await refreshHistory();
      onQuarantineChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, [activeOutcome, advanceQueueOrClear, onQuarantineChanged, refreshHistory]);

  const excludeActiveFile = useCallback(async () => {
    if (!activeOutcome) return;
    setError(null);
    try {
      await excludeSha256(activeOutcome.report.sha256, activeOutcome.report.file_name);
      setStatusMessage(`'${activeOutcome.report.file_name}' agregado a tu lista de confianza.`);
      advanceQueueOrClear();
      await refreshHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, [activeOutcome, advanceQueueOrClear, refreshHistory]);

  const runQuickScan = useCallback(async () => {
    setScanning(true);
    setError(null);
    setStatusMessage(null);
    try {
      const summary = await invokeQuickScan();
      setQuickSummary(summary);
      if (summary.suspicious_reports.length > 0) {
        const [first, ...rest] = summary.suspicious_reports;
        setActiveOutcome(toQuickOutcome(first));
        setPendingQueue(rest);
      } else {
        setPendingQueue([]);
      }
      await refreshHistory();
      if (summary.quarantined_count > 0) onQuarantineChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setScanning(false);
    }
  }, [onQuarantineChanged, refreshHistory]);

  const quickScanRef = useRef(runQuickScan);
  quickScanRef.current = runQuickScan;

  useEffect(() => {
    void refreshHistory();
    let unlistenThreat: (() => void) | undefined;
    let unlistenTray: (() => void) | undefined;
    let unlistenWatcher: (() => void) | undefined;

    void subscribeThreatAlerts((payload) => {
      setActiveOutcome({
        report: payload.report,
        intel: { checked: false, known_malicious: false, family: null, source: "Vigilante automático en vivo" },
        excluded: false,
        auto_quarantined_id: payload.quarantine_id,
      });
      void refreshHistory();
      if (payload.quarantined) onQuarantineChanged();
    }).then((fn) => {
      unlistenThreat = fn;
    });

    void subscribeWatcherActivity((event) => {
      setWatcherActivity(event);
      if (event.status !== "scanning") {
        void refreshHistory();
      }
    }).then((fn) => {
      unlistenWatcher = fn;
    });

    void subscribeTrayQuickScan(() => void quickScanRef.current()).then((fn) => {
      unlistenTray = fn;
    });

    return () => {
      unlistenThreat?.();
      unlistenWatcher?.();
      unlistenTray?.();
    };
  }, [onQuarantineChanged, refreshHistory]);

  return {
    scanning,
    error,
    statusMessage,
    activeOutcome,
    watcherActivity,
    pendingCount: pendingQueue.length,
    quickSummary,
    history,
    runScan,
    runQuickScan,
    browseAndScan,
    dismissOutcome: advanceQueueOrClear,
    dismissQuickSummary: () => setQuickSummary(null),
    dismissWatcherActivity: () => setWatcherActivity(null),
    clearMessages: () => {
      setError(null);
      setStatusMessage(null);
    },
    sendActiveToQuarantine,
    excludeActiveFile,
  };
}
