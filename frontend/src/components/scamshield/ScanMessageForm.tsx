import { ScanForm } from "./ScanForm";
export function ScanMessageForm() {
  return <ScanForm mode="general" label="Message to check" rows={12} submitText="Scan message"
    placeholder="Paste any suspicious SMS, WhatsApp message, email or text here…"
    hint="Your text is analysed by the ScamShield server (ML classifier + rules + link checks). No sender or link is contacted." />;
}
