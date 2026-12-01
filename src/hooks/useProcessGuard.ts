import { useCallback, useEffect, useState } from "react";
import {
  excludeSha256,
  getSettings,
  stopSuspiciousProcess,
  subscribeProcessAlerts,
  updateSettings,
} from "../services/tauriBridge";
import type { AppSettings, ProcessAlert } from "../types/antivirus";

export function useProcessGuard() {
  const [alerts, setAlerts] = useState<ProcessAlert[]>([]);
  const [settings, setSettings] = useState<AppSettings>({
    watcher_enabled: true,
    process_guard_enabled: true,
    hash_intel_enabled: true,
    auto_start_enabled: false,
    rules_feed_url: "",
    watched_folders: [],
  });

  useEffect(() => {
    void getSettings().then(setSettings);
    let unlisten: (() => void) | undefined;
    void subscribeProcessAlerts((alert) => {
      setAlerts((prev) => [alert, ...prev.slice(0, 29)]);
    }).then((fn) => {
      unlisten = fn;
    });
    return () => unlisten?.();
  }, []);

  const saveSettings = useCallback(async (next: AppSettings) => {
    setSettings(next);
    await updateSettings(next);
  }, []);

  const terminateAlertProcess = useCallback(async (pid: number) => {
    await stopSuspiciousProcess(pid);
    setAlerts((prev) => prev.filter((item) => item.pid !== pid));
  }, []);

  const dismissProcessAlert = useCallback((pid: number) => {
    setAlerts((prev) => prev.filter((item) => item.pid !== pid));
  }, []);

  const trustAlertProcess = useCallback(async (alert: ProcessAlert) => {
    if (alert.sha256) {
      await excludeSha256(alert.sha256, `Proceso confiable: ${alert.process_name}`);
    }
    setAlerts((prev) => prev.filter((item) => item.pid !== alert.pid));
  }, []);

  return {
    alerts,
    settings,
    saveSettings,
    terminateAlertProcess,
    dismissProcessAlert,
    trustAlertProcess,
  };
}
