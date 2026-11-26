import { useCallback, useEffect, useState } from "react";

import { clearAllHistory, loadHistory, type UnifiedScanRecord } from "@/lib/scan-history";

export function useScanHistory() {
  const [scans, setScans] = useState<UnifiedScanRecord[]>([]);
  const [isLoaded, setIsLoaded] = useState(false);
  const [offline, setOffline] = useState(false);
  const [error, setError] = useState("");

  const refresh = useCallback(async () => {
    const r = await loadHistory();
    setScans(r.scans);
    setOffline(r.offline);
    setIsLoaded(true);
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const clearHistory = useCallback(async () => {
    try {
      await clearAllHistory();
      setScans([]);
      setError("");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not clear history.");
    }
  }, []);

  return { scans, isLoaded, offline, error, clearHistory, refresh };
}
