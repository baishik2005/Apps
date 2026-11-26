
import { createFileRoute, Link } from "@tanstack/react-router";
import { ArrowLeft, Info, ShieldCheck } from "lucide-react";

import { ScanJobForm } from "@/components/scamshield/ScanJobForm";
import { Button } from "@/components/ui/button";

export const Route = createFileRoute("/job-scan")({
  component: JobScanPage,
});

function JobScanPage() {
  return (
    <main className="content-width page-main scanner-page">
      <div className="page-back-link">
        <Button asChild variant="ghost" size="sm">
          <Link to="/">
            <ArrowLeft aria-hidden="true" /> Home
          </Link>
        </Button>
      </div>

      <div className="page-intro">
        <p className="eyebrow">
          <span className="status-dot" /> ScamShield · JOB OFFER ANALYSIS
        </p>
        <h1>Check a job offer before you apply.</h1>
        <p>
          Analyse job descriptions, internship offers and recruiter messages
          to identify potentially suspicious patterns.
        </p>
      </div>

      <div className="scanner-layout">
        <section
          className="scanner-workspace"
          aria-label="Job scam scanner"
        >
          <ScanJobForm />
        </section>

        <aside className="scanner-side">
          <section className="rules-panel">
            <div className="panel-heading">
              <span className="panel-icon">
                <ShieldCheck aria-hidden="true" />
              </span>
              <div>
                <h2>What we check</h2>
                <p>Basic job offer pattern analysis.</p>
              </div>
            </div>

            <ul className="rules-list">
              <li>Registration and application fees</li>
              <li>Unrealistic salary promises</li>
              <li>Urgent hiring pressure</li>
              <li>Sensitive personal information requests</li>
              <li>Guaranteed placement claims</li>
            </ul>
          </section>

          <section className="limit-note">
            <Info aria-hidden="true" />
            <p>
              <strong>Important:</strong> ScamShield does not verify employers
              or recruiters. A low score does not guarantee that a job offer
              is genuine.
            </p>
          </section>
        </aside>
      </div>
    </main>
  );
}
