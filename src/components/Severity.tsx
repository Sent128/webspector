import { SEVERITIES, severityLabel } from "../lib/labels";
import type { Severity } from "../types/generated/Severity";

const COLOR: Record<Severity, string> = {
  critical: "text-critical",
  high: "text-high",
  medium: "text-medium",
  low: "text-low",
  info: "text-info",
};

/** Four rising bars. The number filled is the rank, so it reads without colour. */
function Meter({ severity }: { severity: Severity }) {
  const filled = 4 - SEVERITIES.indexOf(severity);
  return (
    <svg width="15" height="12" viewBox="0 0 15 12" aria-hidden="true" className="shrink-0">
      {[3, 6, 9, 12].map((h, i) => (
        <rect key={h} x={i * 4 + 0.5} y={12 - h + 0.5} width="2" height={h - 1} fill={i < filled ? "currentColor" : "none"} stroke="currentColor" strokeWidth="1" />
      ))}
    </svg>
  );
}

export function SeverityTag({ severity, label }: { severity: Severity; label?: string }) {
  return (
    <span className={`inline-flex items-baseline gap-1.5 text-xs font-semibold whitespace-nowrap ${COLOR[severity]}`}>
      <Meter severity={severity} />
      {label ?? severityLabel[severity]}
    </span>
  );
}

export function SeverityCounts({ items }: { items: { severity: Severity }[] }) {
  const counts = SEVERITIES.map((severity) => ({ severity, count: items.filter((i) => i.severity === severity).length }));
  return (
    <dl className="grid grid-cols-5 divide-x divide-line border-y border-line">
      {counts.map(({ severity, count }) => (
        <div key={severity} className="flex flex-col-reverse px-3 py-2 first:pl-0">
          <dt>
            <SeverityTag severity={severity} />
          </dt>
          <dd className={`text-2xl font-semibold tabular-nums ${count === 0 ? "text-ink-3" : "text-ink"}`}>{count}</dd>
        </div>
      ))}
    </dl>
  );
}
