import { createFileRoute, Link } from "@tanstack/react-router";
import { ArrowLeft, Info, ShieldCheck } from "lucide-react";

import { ScanMessageForm } from "@/components/scamshield/ScanMessageForm";
import { Button } from "@/components/ui/button";
const CHECKS = [
  "Machine-learning classifier trained on scam and genuine messages (phishing, job, OTP/bank fraud)",
  "Rule checks: urgency, OTP / PIN requests, fees, fake HR emails, unrealistic pay",
  "URL analysis: shorteners, look-alike domains, IP hosts, risky endings",
  "Highlights the exact words and links that raised the score",
];

export const Route = createFileRoute("/scan")({
  head: () => ({
    meta: [
      { title: "Scan a Message · ScamShield" },
      { name: "description", content: "Paste a message to review it using ScamShield's hybrid ML, rule and link analysis." },
      { property: "og:title", content: "Scan a Message · ScamShield" },
      { property: "og:description", content: "Review message wording with transparent ML and rule-based checks." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
    ],
  }),
  component: ScanPage,
});

function ScanPage() {
  return (
    <main className="content-width page-main scanner-page">
      <div className="page-back-link"><Button asChild variant="ghost" size="sm"><Link to="/"><ArrowLeft aria-hidden="true" /> Home</Link></Button></div>
      <div className="page-intro">
        <p className="eyebrow"><span className="status-dot" /> ScamShield</p>
        <h1>Check a message before you trust it.</h1>
        <p>Paste a text, email, or job offer to see which scam signals it contains.</p>
      </div>

      <div className="scanner-layout">
        <section className="scanner-workspace" aria-label="Message scanner">
          <ScanMessageForm />
        </section>
        <aside className="scanner-side">
          <section className="rules-panel">
            <div className="panel-heading">
              <span className="panel-icon"><ShieldCheck aria-hidden="true" /></span>
              <div><h2>What ScamShield checks</h2><p>Hybrid ML + rules + URL analysis.</p></div>
            </div>
            <ul className="rules-list">
              {CHECKS.map((rule) => <li key={rule}>{rule}</li>)}
            </ul>
          </section>
          <section className="limit-note">
            <Info aria-hidden="true" />
            <p><strong>Important:</strong> a score is not a probability. Sender identity and live threat databases are not checked; English works best.</p>
          </section>
        </aside>
      </div>
    </main>
  );
}