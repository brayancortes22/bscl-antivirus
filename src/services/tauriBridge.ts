import { getVersion } from "@tauri-apps/api/app";
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { open } from "@tauri-apps/plugin-dialog";
import { relaunch } from "@tauri-apps/plugin-process";
import { check } from "@tauri-apps/plugin-updater";
import type {
  AppSettings,
  DaemonStatus,
  FullScanOutcome,
  ProcessAlert,
  QuarantineRecord,
  QuickScanSummary,
  RulesUpdateResult,
  ScanHistoryItem,
  ScanReport,
  WatcherActivityEvent,
} from "../types/antivirus";

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
  }
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && Boolean(window.__TAURI_INTERNALS__);
}

export async function pickFilePath(): Promise<string | null> {
  if (!isTauriRuntime()) {
    throw new Error("El selector de archivos funciona dentro de la aplicación BSCL Antivirus instalada.");
  }
  const selected = await open({ multiple: false, directory: false, title: "Selecciona un archivo para analizar" });
  return typeof selected === "string" ? selected : null;
}

export async function pickFolderPath(): Promise<string | null> {
  if (!isTauriRuntime()) {
    throw new Error("El selector de carpetas funciona dentro de la aplicación BSCL Antivirus instalada.");
  }
  const selected = await open({ multiple: false, directory: true, title: "Elige una carpeta para proteger" });
  return typeof selected === "string" ? selected : null;
}

export async function subscribeNativeFileDrop(
  onHover: (dragging: boolean) => void,
  onDropPaths: (paths: string[]) => void,
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return getCurrentWebview().onDragDropEvent((event) => {
    if (event.payload.type === "enter" || event.payload.type === "over") {
      onHover(true);
    } else if (event.payload.type === "leave") {
      onHover(false);
    } else if (event.payload.type === "drop") {
      onHover(false);
      if (event.payload.paths.length > 0) {
        onDropPaths(event.payload.paths);
      }
    }
  });
}

export async function scanPath(path: string): Promise<FullScanOutcome> {
  if (!isTauriRuntime()) {
    throw new Error("Modo vista web: inicia la app de escritorio Tauri para analizar rutas reales de Windows.");
  }
  return invoke<FullScanOutcome>("scan_path", { path });
}

export async function runQuickScan(): Promise<QuickScanSummary> {
  if (!isTauriRuntime()) {
    throw new Error("Modo vista web: ejecuta la app Tauri para lanzar un escaneo rápido del sistema.");
  }
  return invoke<QuickScanSummary>("run_quick_scan");
}

export async function quarantineFile(path: string, reason: string): Promise<QuarantineRecord> {
  return invoke<QuarantineRecord>("quarantine_file", { path, reason });
}

export async function restoreQuarantine(id: string, excludeHash: boolean): Promise<string> {
  return invoke<string>("restore_quarantine", { id, excludeHash });
}

export async function purgeQuarantine(id: string): Promise<void> {
  return invoke<void>("purge_quarantine", { id });
}

export async function excludeSha256(sha256: string, note: string): Promise<void> {
  return invoke<void>("exclude_sha256", { sha256, note });
}

export async function getQuarantineList(): Promise<QuarantineRecord[]> {
  if (!isTauriRuntime()) return [];
  return invoke<QuarantineRecord[]>("get_quarantine_list");
}

export async function getScanHistory(limit = 30): Promise<ScanHistoryItem[]> {
  if (!isTauriRuntime()) return [];
  return invoke<ScanHistoryItem[]>("get_scan_history", { limit });
}

export async function getSettings(): Promise<AppSettings> {
  if (!isTauriRuntime()) {
    return {
      watcher_enabled: true,
      process_guard_enabled: true,
      hash_intel_enabled: true,
      auto_start_enabled: false,
      rules_feed_url: "",
      watched_folders: ["C:\\Users\\Demo\\Downloads"],
    };
  }
  return invoke<AppSettings>("get_settings");
}

export async function updateSettings(settings: AppSettings): Promise<void> {
  if (!isTauriRuntime()) return;
  return invoke<void>("update_settings", { settings });
}

export async function stopSuspiciousProcess(pid: number): Promise<void> {
  return invoke<void>("stop_suspicious_process", { pid });
}

export async function updateYaraRules(): Promise<RulesUpdateResult> {
  if (!isTauriRuntime()) {
    return {
      updated: false,
      version: "preview",
      rules_count: 4,
      message: "Modo vista web: ejecuta la app Tauri para sincronizar firmas YARA.",
    };
  }
  return invoke<RulesUpdateResult>("update_yara_rules");
}

export async function checkAndInstallAppUpdate(): Promise<string> {
  if (!isTauriRuntime()) {
    return "Modo vista web: el auto-actualizador Ed25519 opera en la aplicación desktop instalada.";
  }
  const currentVersion = await getVersion().catch(() => "local");
  try {
    const update = await check();
    if (!update) {
      return `BSCL Antivirus v${currentVersion} está al día.`;
    }
    await update.downloadAndInstall();
    await relaunch();
    return `Actualización v${update.version} instalada.`;
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return `Instalación v${currentVersion} activa (no se pudo conectar al servidor de releases: ${detail}).`;
  }
}

export interface ThreatAlertPayload {
  report: ScanReport;
  quarantined: boolean;
  quarantine_id: string | null;
}

export async function subscribeThreatAlerts(
  handler: (payload: ThreatAlertPayload) => void,
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return listen<ThreatAlertPayload>("bscl://threat-alert", (event) => handler(event.payload));
}

export async function subscribeProcessAlerts(
  handler: (payload: ProcessAlert) => void,
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return listen<ProcessAlert>("bscl://process-alert", (event) => handler(event.payload));
}

export async function getDaemonStatus(): Promise<DaemonStatus> {
  if (!isTauriRuntime()) {
    return {
      service_connected: false,
      running_as_system: false,
      service_pid: 0,
      uptime_secs: 0,
      defender: {
        available: false,
        service_running: false,
        realtime_enabled: false,
        signature_version: null,
        summary_human: "Vista previa web · En escritorio conecta al servicio SYSTEM y Windows Defender",
      },
    };
  }
  return invoke<DaemonStatus>("get_daemon_status");
}

export async function subscribeTrayQuickScan(handler: () => void): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return listen<unknown>("bscl://tray-quick-scan", () => handler());
}

export async function subscribeWatcherActivity(
  handler: (payload: WatcherActivityEvent) => void,
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return listen<WatcherActivityEvent>("bscl://watcher-activity", (event) => handler(event.payload));
}
