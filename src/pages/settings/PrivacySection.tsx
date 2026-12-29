import { useEffect, useState } from "react";
import { RedactedText, RedactionCounts } from "../../components/Redaction";
import { Button, Field, Section } from "../../components/ui";
import { t } from "../../lib/i18n";
import { asAppError, ipc } from "../../lib/ipc";
import type { AppError } from "../../types/generated/AppError";
import type { CustomRule } from "../../types/generated/CustomRule";
import type { RedactionPreview } from "../../types/generated/RedactionPreview";
import type { SectionProps } from "./SettingsPage";

export function PrivacySection({ draft, edit }: SectionProps) {
  const rules = draft.customRules;
  const setRule = (at: number, change: Partial<CustomRule>) => edit({ customRules: rules.map((r, i) => (i === at ? { ...r, ...change } : r)) });
  return (
    <div className="grid gap-x-12 min-[1160px]:grid-cols-2">
      <div>
        <Section title={t("Offline mode")}>
          <label className="flex items-start gap-3">
            <input type="checkbox" role="switch" className="mt-[3px]" checked={draft.offline} onChange={(e) => edit({ offline: e.target.checked })} />
            <span>
              <span className="block font-medium">{t("Block every connection that leaves the internal network")}</span>
              <span className="block text-sm text-ink-2">{t("Importing log files, opening folders, redaction and diagnosis with Ollama still work. Web scans, OSV.dev, cloud connectors and cloud AI are refused")}</span>
            </span>
          </label>
        </Section>
        <Section title={t("Active scanning")}>
          <label className="flex items-start gap-3">
            <input type="checkbox" role="switch" className="mt-[3px]" checked={draft.activeScan} onChange={(e) => edit({ activeScan: e.target.checked })} />
            <span>
              <span className="block font-medium">{t("Let the Web scan page send test requests to a site")}</span>
              <span className="block text-sm text-ink-2">
                {t("When this is on, the Web scan page can run an active scan that crawls pages and probes parameters for reflected XSS and database errors. The probes are non-destructive: no form is submitted, no login is tried, and nothing that changes data is sent. Only scan a site you are allowed to test. Each run asks you to confirm you are authorized")}
              </span>
            </span>
          </label>
        </Section>
        <Section
          title={t("Extra redaction rules")}
          actions={
            <Button small onClick={() => edit({ customRules: [...rules, { name: "", pattern: "" }] })}>
              {t("Add a rule")}
            </Button>
          }
        >
          <p className="pb-3 text-sm text-ink-2">{t("The app already redacts API keys, JWTs, private keys, connection strings, emails, phone numbers, internal IPs, and card and ID numbers. Add a regex for data specific to your company, such as customer numbers")}</p>
          {rules.length > 0 && (
            <ul className="space-y-3">
              {rules.map((rule, i) => (
                <li key={i} className="grid grid-cols-[minmax(0,2fr)_minmax(0,3fr)_auto] items-end gap-2">
                  <Field label={t("Name")}>{(props) => <input {...props} className="input" value={rule.name} onChange={(e) => setRule(i, { name: e.target.value })} />}</Field>
                  <Field label="Regex">
                    {(props) => <input {...props} className="input mono" value={rule.pattern} onChange={(e) => setRule(i, { pattern: e.target.value })} placeholder="CUST-\d{6}" spellCheck={false} autoCapitalize="off" />}
                  </Field>
                  <Button variant="quiet" aria-label={t("Delete rule {name}", { name: rule.name })} onClick={() => edit({ customRules: rules.filter((_, j) => j !== i) })}>
                    {t("Delete")}
                  </Button>
                </li>
              ))}
            </ul>
          )}
        </Section>
      </div>
      <Section title={t("Try the rules")} meta={t("On this computer. Nothing is saved")}>
        <Tester rules={rules} />
      </Section>
    </div>
  );
}

const SAMPLE = "2026-12-29T03:14:07Z ERROR payment failed user=somchai@example.co.th phone=081-234-5678\nDATABASE_URL=postgres://app:s3cretpw@10.0.4.12:5432/orders";

function Tester({ rules }: { rules: CustomRule[] }) {
  const [text, setText] = useState(SAMPLE);
  const [result, setResult] = useState<RedactionPreview | AppError | null>(null);
  const usable = JSON.stringify(rules.filter((r) => r.pattern !== ""));

  useEffect(() => {
    let live = true;
    const timer = setTimeout(async () => {
      const next = await ipc.previewRedaction(text, JSON.parse(usable) as CustomRule[]).catch(asAppError);
      if (live) setResult(next);
    }, 250);
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [text, usable]);

  return (
    <div className="space-y-4">
      <Field label={t("Sample text")}>{(props) => <textarea {...props} className="input mono" rows={6} value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} />}</Field>
      <div aria-live="polite">
        <h3 className="pb-1 text-sm font-medium">{t("What AI will see")}</h3>
        {result === null ? (
          <p className="text-sm text-ink-2">{t("Checking")}</p>
        ) : "kind" in result ? (
          <p className="mono text-critical wrap-anywhere">{t(result.message)}</p>
        ) : (
          <>
            <pre className="code">
              <RedactedText text={result.text} />
            </pre>
            <div className="pt-2 text-sm">
              <RedactionCounts counts={result.redactions} />
            </div>
          </>
        )}
      </div>
    </div>
  );
}
