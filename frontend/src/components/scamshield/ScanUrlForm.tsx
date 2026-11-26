import { ScanForm } from "./ScanForm";
export function ScanUrlForm() {
  return <ScanForm mode="url" label="Website URL to check" rows={4} submitText="Scan URL"
    placeholder="Paste any website address, e.g. http://sbi-kyc-update.xyz/login"
    hint="Rule-based URL analysis only. The site is not opened and no live threat database is queried." />;
}
