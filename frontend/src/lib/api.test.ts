import { afterEach, describe, expect, it, vi } from "vitest";
import { analyze, fetchHistory } from "./api";

afterEach(() => vi.unstubAllGlobals());

describe("api client", () => {
  it("maps backend fields to the frontend shape", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: true, json: async () => ({
      id: 3, scanned_at: "2026-01-01T00:00:00+00:00", risk_level: "High", risk_score: 88,
      findings: [{ id: "a", label: "A", detail: "d", points: 5 }], recommendations: ["r"],
    }) }));
    const r = await analyze("hello", "general");
    expect(r).toMatchObject({ id: "3", riskLevel: "High", riskScore: 88, content: "hello" });
    expect(r.findings).toHaveLength(1);
  });
  it("surfaces a friendly error when the server is down", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("fail")));
    await expect(fetchHistory()).rejects.toThrow(/Cannot reach the ScamShield server/);
  });
});
