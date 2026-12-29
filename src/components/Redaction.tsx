import { formatCount } from "../lib/format";
import { t } from "../lib/i18n";
import { redactionLabel } from "../lib/labels";
import { splitPlaceholders } from "../lib/placeholders";
import type { RedactionCount } from "../types/generated/RedactionCount";

export const totalRedactions = (counts: RedactionCount[]) => counts.reduce((sum, c) => sum + c.count, 0);

export function RedactionCounts({ counts }: { counts: RedactionCount[] }) {
  if (counts.length === 0) return <span className="text-ink-2">{t("Nothing needed redacting")}</span>;
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-0.5">
      {counts.map((c) => (
        <li key={c.kind} className="whitespace-nowrap">
          {t(redactionLabel[c.kind])} <span className="font-semibold tabular-nums">{formatCount(c.count)}</span>
        </li>
      ))}
    </ul>
  );
}

export function RedactedText({ text }: { text: string }) {
  return splitPlaceholders(text).map((s, i) =>
    s.type === "redacted" ? (
      <mark key={i} className="redacted" tabIndex={-1}>
        {s.text}
      </mark>
    ) : (
      s.text
    ),
  );
}
