import { deleteHistory, fetchHistory, type UnifiedScanRecord } from "./api";

export type { UnifiedScanRecord, ScanCategory } from "./api";

// Backend DB is the source of truth; localStorage is only a backup used when the server is down.
const HISTORY_KEY = "scamshield-scan-history-v2";
const MAX_HISTORY_ITEMS = 200;

export function readLocalHistory(): UnifiedScanRecord[] {
  try {
    const parsed: unknown = JSON.parse(window.localStorage.getItem(HISTORY_KEY) ?? "[]");
    return Array.isArray(parsed) ? (parsed as UnifiedScanRecord[]).filter((r) => r && typeof r.id === "string") : [];
  } catch {
    return [];
  }
}

function writeLocal(items: UnifiedScanRecord[]): void {
  try {
    window.localStorage.setItem(HISTORY_KEY, JSON.stringify(items.slice(0, MAX_HISTORY_ITEMS)));
  } catch {
    /* storage unavailable or full: ignore, backend still has the data */
  }
}

export function backupRecord(record: UnifiedScanRecord): void {
  writeLocal([record, ...readLocalHistory().filter((r) => r.id !== record.id)]);
}

export async function loadHistory(): Promise<{ scans: UnifiedScanRecord[]; offline: boolean }> {
  try {
    const scans = await fetchHistory();
    writeLocal(scans);
    return { scans, offline: false };
  } catch {
    return { scans: readLocalHistory(), offline: true };
  }
}

export async function clearAllHistory(): Promise<void> {
  try {
    window.localStorage.removeItem(HISTORY_KEY);
  } catch {
    /* ignore */
  }
  await deleteHistory();
}
