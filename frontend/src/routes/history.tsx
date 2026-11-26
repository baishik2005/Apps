import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { ArrowRight, Clock3, History as HistoryIcon, Trash2 } from "lucide-react";

import { RiskBadge } from "@/components/scamshield/RiskBadge";
import { Button } from "@/components/ui/button";
import { useScanHistory } from "@/hooks/use-scan-history";
import type { UnifiedScanRecord } from "@/lib/scan-history";

export const Route = createFileRoute("/history")({
  head: () => ({
    meta: [
      { title: "Scan History · ScamShield" },
      { name: "description", content: "Review past ScamShield scans." },
      { property: "og:title", content: "Scan History · ScamShield" },
      { property: "og:description", content: "Your saved ScamShield scan results." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: HistoryPage,
});

const TYPE_LABELS: Record<UnifiedScanRecord["scanType"], string> = {
  message: "Message",
  url: "URL",
  job: "Job Offer",
};

function HistoryPage() {
  const { scans, isLoaded, offline, error, clearHistory } = useScanHistory();
  const navigate = useNavigate();

  function handleViewScan(scan: UnifiedScanRecord) {
    void navigate({ to: "/results/$scanId", params: { scanId: scan.id } });
  }

  return (
    <main className="content-width page-main history-page">
      <div className="results-heading">
        <div>
          <p className="eyebrow"><Clock3 aria-hidden="true" /> SAVED HISTORY</p>
          <h1>Your scan history</h1>
          <p>Every message, URL and job-offer scan is stored by the ScamShield server.</p>
        </div>
        {isLoaded && scans.length > 0 && (
          <Button variant="outline" onClick={() => void clearHistory()} className="clear-history-button">
            <Trash2 aria-hidden="true" /> Clear history
          </Button>
        )}
      </div>

      {error && <p className="form-error" role="alert">{error}</p>}
      {!isLoaded ? (
        <p className="loading-note">Loading scan history…</p>
      ) : scans.length === 0 ? (
        <section className="history-empty">
          <div className="empty-icon"><HistoryIcon aria-hidden="true" /></div>
          <p className="eyebrow">Nothing saved yet</p>
          <h2>Your next check will show up here.</h2>
          <p>Run a message, URL, or job offer scan and come back to review its notes anytime.</p>
          <Button asChild size="lg"><Link to="/scan">Scan a message <ArrowRight aria-hidden="true" /></Link></Button>
        </section>
      ) : (
        <section className="history-list" aria-label="Previous scans">
          <p className="history-count">{scans.length} {scans.length === 1 ? "scan" : "scans"} saved{offline ? " (server offline — showing this browser’s backup)" : ""}</p>
          {scans.map((scan) => (
            <article className="history-row" key={scan.id}>
              <div className="history-row-main">
                <span className="history-date">
                  <strong>{TYPE_LABELS[scan.scanType]}</strong> ·{" "}
                  {new Date(scan.scannedAt).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })}
                </span>
                <p className="history-preview">{scan.content.replace(/\s+/g, " ")}</p>
                <span className="history-score">Risk score: {scan.riskScore}/100</span>
              </div>
              <div className="history-row-end">
                <RiskBadge level={scan.riskLevel} compact />
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => handleViewScan(scan)}
                  aria-label={`View ${TYPE_LABELS[scan.scanType]} result from ${new Date(scan.scannedAt).toLocaleDateString()}`}
                >
                  View <ArrowRight aria-hidden="true" />
                </Button>
              </div>
            </article>
          ))}
        </section>
      )}
    </main>
  );
}