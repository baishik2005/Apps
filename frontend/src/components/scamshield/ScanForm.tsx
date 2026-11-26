import { useState, type FormEvent } from "react";
import { useNavigate } from "@tanstack/react-router";
import { ArrowRight, Eraser, Loader2, ScanSearch } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { analyze, toRecord, type ScanMode } from "@/lib/api";
import { backupRecord } from "@/lib/scan-history";

interface Props {
  mode: ScanMode;
  label: string;
  placeholder: string;
  hint: string;
  submitText: string;
  rows?: number;
}

/** One form for message, job-offer and URL scans: free text goes to the backend, any input is accepted. */
export function ScanForm({ mode, label, placeholder, hint, submitText, rows = 10 }: Props) {
  const [text, setText] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const navigate = useNavigate();

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const content = text.trim();
    if (!content) {
      setError("Type or paste something to check first.");
      return;
    }
    setError("");
    setBusy(true);
    try {
      const result = await analyze(content, mode);
      backupRecord(toRecord(result, mode));
      await navigate({ to: "/results/$scanId", params: { scanId: result.id } });
    } catch (e) {
      setError(e instanceof Error ? e.message : "Something went wrong.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="scanner-form" onSubmit={(e) => void handleSubmit(e)}>
      <div className="textarea-heading">
        <label htmlFor="scan-input" className="field-label">{label}</label>
        <Button type="button" variant="ghost" size="sm" className="clear-button" disabled={!text || busy}
          onClick={() => { setText(""); setError(""); }}>
          <Eraser aria-hidden="true" /> Clear
        </Button>
      </div>
      <Textarea id="scan-input" className="message-textarea" value={text} rows={rows} maxLength={10000}
        onChange={(e) => { setText(e.target.value); if (error) setError(""); }}
        placeholder={placeholder} aria-invalid={Boolean(error)} />
      {error ? <p className="form-error" role="alert">{error}</p> : <p className="field-hint">{hint}</p>}
      <div className="form-bottom-row">
        <span />
        <Button type="submit" size="lg" className="primary-action scan-submit" disabled={busy}>
          {busy ? <Loader2 className="animate-spin" aria-hidden="true" /> : <ScanSearch aria-hidden="true" />}
          {busy ? "Analysing…" : submitText} {!busy && <ArrowRight aria-hidden="true" />}
        </Button>
      </div>
    </form>
  );
}
