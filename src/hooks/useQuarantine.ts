import { useCallback, useEffect, useState } from "react";
import { getQuarantineList, purgeQuarantine, restoreQuarantine } from "../services/tauriBridge";
import type { QuarantineRecord } from "../types/antivirus";

export function useQuarantine() {
  const [items, setItems] = useState<QuarantineRecord[]>([]);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [isError, setIsError] = useState(false);

  const refresh = useCallback(async () => {
    try {
      setItems(await getQuarantineList());
    } catch (err) {
      setIsError(true);
      setMessage(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const restore = useCallback(
    async (id: string, excludeHash: boolean) => {
      setBusyId(id);
      setIsError(false);
      try {
        const restoredPath = await restoreQuarantine(id, excludeHash);
        setMessage(`Archivo restaurado y marcado como confiable en: ${restoredPath}`);
        await refresh();
      } catch (err) {
        setIsError(true);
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
      setIsError(false);
      try {
        await purgeQuarantine(id);
        setMessage("Archivo eliminado permanentemente de la bóveda.");
        await refresh();
      } catch (err) {
        setIsError(true);
        setMessage(err instanceof Error ? err.message : String(err));
      } finally {
        setBusyId(null);
      }
    },
    [refresh],
  );

  return {
    items,
    busyId,
    message,
    isError,
    refresh,
    restore,
    purge,
    clearMessage: () => {
      setMessage(null);
      setIsError(false);
    },
  };
}
