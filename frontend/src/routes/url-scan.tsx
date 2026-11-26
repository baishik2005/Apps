
import { createFileRoute, Link } from "@tanstack/react-router";
import { ArrowLeft, Info, ShieldCheck } from "lucide-react";

import { ScanUrlForm } from "@/components/scamshield/ScanUrlForm";
import { Button } from "@/components/ui/button";

export const Route = createFileRoute("/url-scan")({
  component: UrlScanPage,
});

function UrlScanPage() {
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
          <span className="status-dot" /> ScamShield · URL ANALYSIS
        </p>
        <h1>Check a link before you open it.</h1>
        <p>
          Enter a website address to identify potentially suspicious URL
          patterns.
        </p>
      </div>

      <div className="scanner-layout">
        <section className="scanner-workspace" aria-label="URL scanner">
          <ScanUrlForm />
        </section>

        <aside className="scanner-side">
          <section className="rules-panel">
            <div className="panel-heading">
              <span className="panel-icon">
                <ShieldCheck aria-hidden="true" />
              </span>
              <div>
                <h2>What we check</h2>
                <p>Basic URL pattern analysis.</p>
              </div>
            </div>

            <ul className="rules-list">
              <li>URL shorteners</li>
              <li>Unusual domain structures</li>
              <li>IP addresses used as hosts</li>
              <li>Suspicious URL keywords</li>
              <li>HTTPS availability</li>
            </ul>
          </section>

          <section className="limit-note">
            <Info aria-hidden="true" />
            <p>
              <strong>Important:</strong> ScamShield does not visit the
              website or check live threat databases. A low score does
              not guarantee safety.
            </p>
          </section>
        </aside>
      </div>
    </main>
  );
}
