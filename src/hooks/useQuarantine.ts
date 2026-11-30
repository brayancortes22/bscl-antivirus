import { useCallback, useEffect, useState } from "react";
import { getQuarantineList, purgeQuarantine, restoreQuarantine } from "../services/tauriBridge";
import type { QuarantineRecord } from "../types/antivirus";

export function useQuarantine() {
  const [items, setItems] = useState<QuarantineRecord[]>([]);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      setItems(await getQuarantineList());
    } catch {
      /* Ignore offline stub failures */
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const restore = useCallback(
    async (id: string, excludeHash: boolean) => {
      setBusyId(id);
      try {
        const restoredPath = await restoreQuarantine(id, excludeHash);
        setMessage(`Archivo restaurado de forma segura en: ${restoredPath}`);
        await refresh();
      } catch (err) {
        setMessage(err instanceof Error ? err.message : String(err));
      } finally {
        setBusyId(null);
      }
    },
    [refresh],
  );

  const purge = useCallback(
    async (id: string) => {
      setBusyId(id);
      try {
        await purgeQuarantine(id);
        setMessage("Archivo eliminado permanentemente de la bóveda.");
        await refresh();
      } finally {
        setBusyId(null);
      }
    },
    [refresh],
  );

  return { items, busyId, message, refresh, restore, purge, clearMessage: () => setMessage(null) };
}
