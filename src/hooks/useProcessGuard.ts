import { useCallback, useEffect, useState } from "react";
import {
  excludeSha256,
  getDaemonStatus,
  getSettings,
  stopSuspiciousProcess,
  subscribeProcessAlerts,
  updateSettings,
} from "../services/tauriBridge";
import type { AppSettings, DaemonStatus, ProcessAlert } from "../types/antivirus";

export function useProcessGuard() {
  const [alerts, setAlerts] = useState<ProcessAlert[]>([]);
  const [daemonStatus, setDaemonStatus] = useState<DaemonStatus | null>(null);
  const [guardMessage, setGuardMessage] = useState<string | null>(null);
  const [guardIsError, setGuardIsError] = useState(false);
  const [settings, setSettings] = useState<AppSettings>({
    watcher_enabled: true,
    process_guard_enabled: true,
    hash_intel_enabled: true,
    auto_start_enabled: false,
    rules_feed_url: "",
    watched_folders: [],
  });

  useEffect(() => {
    void getSettings()
      .then(setSettings)
      .catch((err) => {
        setGuardIsError(true);
        setGuardMessage(err instanceof Error ? err.message : String(err));
      });
    void getDaemonStatus().then(setDaemonStatus).catch(() => {});

    let unlisten: (() => void) | undefined;
    void subscribeProcessAlerts((alert) => {
      setAlerts((prev) => [alert, ...prev.slice(0, 29)]);
    }).then((fn) => {
      unlisten = fn;
    });
    return () => unlisten?.();
  }, []);

  const saveSettings = useCallback(async (next: AppSettings, feedback = "Configuración guardada.") => {
    const previous = settings;
    setSettings(next);
    setGuardIsError(false);
    try {
      await updateSettings(next);
      setGuardMessage(feedback);
    } catch (err) {
      setSettings(previous);
      setGuardIsError(true);
      setGuardMessage(err instanceof Error ? err.message : String(err));
    }
  }, [settings]);

  const terminateAlertProcess = useCallback(async (pid: number) => {
    setGuardIsError(false);
    try {
      await stopSuspiciousProcess(pid);
      setAlerts((prev) => prev.filter((item) => item.pid !== pid));
      setGuardMessage(`Proceso PID ${pid} detenido correctamente.`);
    } catch (err) {
      setGuardIsError(true);
      setGuardMessage(err instanceof Error ? err.message : String(err));
    }
  }, []);

  const dismissProcessAlert = useCallback((pid: number) => {
    setAlerts((prev) => prev.filter((item) => item.pid !== pid));
  }, []);

  const trustAlertProcess = useCallback(async (alert: ProcessAlert) => {
    setGuardIsError(false);
    try {
      if (alert.sha256) {
        await excludeSha256(alert.sha256, `Proceso confiable: ${alert.process_name}`);
      }
      setAlerts((prev) => prev.filter((item) => item.pid !== alert.pid));
      setGuardMessage(`'${alert.process_name}' agregado a programas de confianza.`);
    } catch (err) {
      setGuardIsError(true);
      setGuardMessage(err instanceof Error ? err.message : String(err));
    }
  }, []);

  return {
    alerts,
    daemonStatus,
    settings,
    guardMessage,
    guardIsError,
    clearGuardMessage: () => {
      setGuardMessage(null);
      setGuardIsError(false);
    },
    saveSettings,
    terminateAlertProcess,
    dismissProcessAlert,
    trustAlertProcess,
  };
}
