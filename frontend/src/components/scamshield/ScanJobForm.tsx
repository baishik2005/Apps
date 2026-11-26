import { ScanForm } from "./ScanForm";
export function ScanJobForm() {
  return <ScanForm mode="job" label="Job or internship offer" rows={12} submitText="Scan job offer"
    placeholder="Paste a job description, recruiter message or internship offer here…"
    hint="Checks wording, fees, salary claims, recruiter email type and links. Employers are not verified." />;
}
