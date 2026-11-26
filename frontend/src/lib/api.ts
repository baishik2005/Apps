// Single place that configures where the ScamShield backend lives.
// Override with VITE_API_URL (e.g. in .env.local) when the API is hosted elsewhere.
export const API_BASE: string =
  (import.meta.env?.["VITE_API_URL"] as string | undefined)?.replace(/\/$/, "") ??
  "http://localhost:5000";

export type RiskLevel = "Low" | "Medium" | "High";
export type ScanMode = "general" | "job" | "url";
export type ScanCategory = "message" | "url" | "job";

export interface ScanFinding {
  id: string;
  label: string;
  detail: string;
  points: number;
  matchedText?: string | null;
}

export interface ScanResult {
  id: string;
  scannedAt: string;
  content: string;
  riskLevel: RiskLevel;
  riskScore: number;
  findings: ScanFinding[];
  recommendations: string[];
  category?: string;
  explanations?: string[];
  highlight_spans?: Array<{ start: number; end: number; text: string }>;
  ml?: { engine: string; ml_risk: number; probabilities: Record<string, number> } | null;
}

export interface UnifiedScanRecord {
  id: string;
  scanType: ScanCategory;
  content: string;
  scannedAt: string;
  riskScore: number;
  riskLevel: RiskLevel;
  rawResult?: ScanResult;
}

export const MODE_TO_TYPE: Record<ScanMode, ScanCategory> = { general: "message", job: "job", url: "url" };

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${API_BASE}${path}`, {
      ...init,
      headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
    });
  } catch {
    throw new Error(`Cannot reach the ScamShield server at ${API_BASE}. Start the backend (python app.py) and try again.`);
  }
  const data = (await res.json().catch(() => ({}))) as { error?: string } & T;
  if (!res.ok) throw new Error(data.error ?? `Server error (${res.status}).`);
  return data;
}

export async function analyze(text: string, mode: ScanMode): Promise<ScanResult> {
  const d = await request<Record<string, unknown>>("/api/analyze", {
    method: "POST",
    body: JSON.stringify({ text, mode }),
  });
  return toResult(d, text);
}

function toResult(d: Record<string, unknown>, content: string): ScanResult {
  return {
    ...d,
    id: String(d["id"]),
    scannedAt: String(d["scannedAt"] ?? d["scanned_at"] ?? new Date().toISOString()),
    content: String(d["content"] ?? content),
    riskLevel: (d["riskLevel"] ?? d["risk_level"]) as RiskLevel,
    riskScore: Number(d["riskScore"] ?? d["risk_score"] ?? 0),
    findings: (d["findings"] as ScanFinding[] | undefined) ?? [],
    recommendations: (d["recommendations"] as string[] | undefined) ?? [],
  } as ScanResult;
}

export async function fetchScan(id: string): Promise<UnifiedScanRecord> {
  return request<UnifiedScanRecord>(`/api/scan/${encodeURIComponent(id)}`);
}

export async function fetchHistory(): Promise<UnifiedScanRecord[]> {
  const d = await request<{ history: UnifiedScanRecord[] }>("/api/history?limit=200");
  return d.history;
}

export async function deleteHistory(): Promise<void> {
  await request("/api/history", { method: "DELETE" });
}

export function toRecord(r: ScanResult, mode: ScanMode): UnifiedScanRecord {
  return {
    id: r.id, scanType: MODE_TO_TYPE[mode], content: r.content, scannedAt: r.scannedAt,
    riskScore: r.riskScore, riskLevel: r.riskLevel, rawResult: r,
  };
}