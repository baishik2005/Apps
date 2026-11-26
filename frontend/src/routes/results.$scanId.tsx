import { createFileRoute, Link } from "@tanstack/react-router";
import { ArrowLeft, ArrowRight, CircleAlert, ShieldCheck } from "lucide-react";

import { HighlightedMessage } from "@/components/scamshield/HighlightedMessage";
import { RiskBadge } from "@/components/scamshield/RiskBadge";
import { Button } from "@/components/ui/button";
import { fetchScan, type UnifiedScanRecord } from "@/lib/api";
import { readLocalHistory } from "@/lib/scan-history";
import { useEffect, useState } from "react";

export const Route = createFileRoute("/results/$scanId")({
  head: () => ({
    meta: [
      { title: "Analysis Results · ScamShield" },
      { name: "description", content: "Review ScamShield's hybrid ML + rules analysis and its matched signals." },
      { property: "og:title", content: "Analysis Results · ScamShield" },
      { property: "og:description", content: "See which signals matched a suspicious message and practical next steps." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: ResultsPage,
});

function ResultsPage() {
  const { scanId } = Route.useParams();
  const [record, setRecord] = useState<UnifiedScanRecord | null>(null);
  const [isLoaded, setIsLoaded] = useState(false);

  useEffect(() => {
    let cancelled = false;
    setIsLoaded(false);
    fetchScan(scanId)
      .catch(() => readLocalHistory().find((r) => r.id === scanId) ?? null)
      .then((r) => { if (!cancelled) { setRecord(r); setIsLoaded(true); } });
    return () => { cancelled = true; };
  }, [scanId]);

  if (!isLoaded) {
    return <main className="content-width page-main"><p className="loading-note">Loading result…</p></main>;
  }

  if (!record) {
    return (
      <main className="content-width page-main missing-result">
        <div className="empty-icon"><CircleAlert aria-hidden="true" /></div>
        <p className="eyebrow">Result unavailable</p>
        <h1>We couldn’t find this scan.</h1>
        <p>It may have been deleted, or the ScamShield server is not running.</p>
        <Button asChild><Link to="/scan">Start a new scan <ArrowRight aria-hidden="true" /></Link></Button>
      </main>
    );
  }

  const raw = record.rawResult;
  const findings = raw?.findings ?? [];
  const recommendations = raw?.recommendations ?? [];

  const resultTone = `risk-summary risk-${record.riskLevel.toLowerCase()}`;
  const date = new Date(record.scannedAt).toLocaleString(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  });

  return (
    <main className="content-width page-main results-page">
      <div className="page-back-link"><Button asChild variant="ghost" size="sm"><Link to="/scan"><ArrowLeft aria-hidden="true" /> New scan</Link></Button></div>
      <div className="results-heading">
        <div>
          <p className="eyebrow"><ShieldCheck aria-hidden="true" /> ANALYSIS · {date}</p>
          <h1>Here’s what stood out.</h1>
          <p>Combines a machine-learning classifier, rule checks and URL analysis. It is guidance, not a guarantee.</p>
        </div>
        <Button asChild variant="outline"><Link to="/history">Scan history <ArrowRight aria-hidden="true" /></Link></Button>
      </div>

      <section className={resultTone} aria-label="Risk result">
        <div className="risk-summary-main">
          <RiskBadge level={record.riskLevel} />
          <h2>{record.riskLevel === "Low" ? "Few scam signals found" : `${record.riskLevel} scam risk`}{raw?.category && raw.category !== "Safe" ? ` · ${raw.category}` : ""}</h2>
          <p>The score blends the ML model, rule matches and link checks. It is not a probability.</p>
        </div>
        <div className="score-display">
          <span className="score-number">{record.riskScore}</span>
          <span className="score-out-of">/ 100</span>
          <span className="score-caption">risk score</span>
          <progress className="risk-progress" max={100} value={record.riskScore} aria-label={`${record.riskScore} out of 100 risk score`} />
        </div>
      </section>

      <section className="message-review" aria-labelledby="message-review-heading">
        <div className="section-heading compact-heading">
          <p className="eyebrow">Your message</p>
          <h2 id="message-review-heading">Matched phrases are highlighted</h2>
        </div>
        <HighlightedMessage content={record.content} findings={findings} spans={raw?.highlight_spans} />
      </section>

      <section className="findings-section" aria-labelledby="findings-heading">
        <div className="section-heading compact-heading">
          <p className="eyebrow">Signals</p>
          <h2 id="findings-heading">What stood out</h2>
        </div>
        {findings.length === 0 ? (
          <div className="no-findings"><ShieldCheck aria-hidden="true" /><p>No scam signals matched. That does not confirm the message is safe.</p></div>
        ) : (
          <ul className="findings-list">
            {findings.map((finding) => (
              <li className="finding-row" key={finding.id + finding.label}>
                <span className="finding-icon"><CircleAlert aria-hidden="true" /></span>
                <div className="finding-copy">
                  <h3>{finding.label}</h3>
                  {finding.matchedText && <p className="matched-label">Matched: <mark className="matched-phrase">{finding.matchedText}</mark></p>}
                  <p>{finding.detail}</p>
                </div>
                <span className="finding-points">+{finding.points > 0 ? `+${finding.points}` : ""}</span>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="recommendations-section" aria-labelledby="recommendations-heading">
        <div className="section-heading compact-heading">
          <p className="eyebrow">A thoughtful next step</p>
          <h2 id="recommendations-heading">What you can do</h2>
        </div>
        <ul className="recommendations-list">
          {recommendations.map((recommendation) => <li key={recommendation}>{recommendation}</li>)}
        </ul>
      </section>

      {raw?.ml && (
        <details className="rules-disclosure">
          <summary>How this was scored</summary>
          <ul>
            <li>ML engine: {raw.ml.engine} (risk {raw.ml.ml_risk}/100)</li>
            {Object.entries(raw.ml.probabilities).map(([k, v]) => <li key={k}>{k}: {Math.round(v * 100)}%</li>)}
          </ul>
        </details>
      )}
    </main>
  );
}