import { t, tn } from "../lib/i18n";
import { categoryLabel, SEVERITIES } from "../lib/labels";
import type { Finding } from "../types/generated/Finding";
import { SeverityTag } from "./Severity";

export function Findings({ items }: { items: Finding[] }) {
  return (
    <div className="space-y-5">
      {SEVERITIES.map((severity) => {
        const group = items.filter((f) => f.severity === severity);
        if (group.length === 0) return null;
        return (
          <section key={severity} aria-label={severity}>
            <h3 className="flex items-baseline gap-2 pb-1">
              <SeverityTag severity={severity} />
              <span className="text-xs font-normal text-ink-3 tabular-nums">{tn(group.length, "{count} finding", "{count} findings")}</span>
            </h3>
            <ul className="border-t border-line">
              {group.map((f, i) => (
                <li key={`${f.rule}-${f.location}-${i}`} className="border-b border-line">
                  <FindingRow finding={f} open={severity === "critical" || severity === "high"} />
                </li>
              ))}
            </ul>
          </section>
        );
      })}
    </div>
  );
}

function FindingRow({ finding: f, open }: { finding: Finding; open: boolean }) {
  return (
    <details open={open} className="group">
      <summary className="flex list-none items-baseline gap-3 py-2 hover:bg-accent-soft [&::-webkit-details-marker]:hidden">
        <span aria-hidden="true" className="w-3 shrink-0 text-ink-3 transition-transform group-open:rotate-90">
          ›
        </span>
        <span className="min-w-0 flex-1 font-medium">{t(f.title)}</span>
        <span className="shrink-0 pr-1 text-xs text-ink-3">{categoryLabel[f.category]}</span>
      </summary>
      <div className="space-y-2 pb-3 pl-6 text-sm">
        <p className="max-w-[76ch]">{t(f.detail)}</p>
        {f.evidence && <code className="code">{f.evidence}</code>}
        {f.remediation && (
          <p className="max-w-[76ch]">
            <span className="font-semibold">{t("Fix:")} </span>
            {t(f.remediation)}
          </p>
        )}
        <p className="mono wrap-anywhere text-ink-3">
          {f.rule}
          {f.location && ` · ${f.location}`}
        </p>
      </div>
    </details>
  );
}
