import { useApp } from "../hooks/useApp";
import { formatShortTime } from "../lib/format";
import { t } from "../lib/i18n";
import type { HistoryKind } from "../types/generated/HistoryKind";
import { Field } from "./ui";

/** Opens an earlier result of one kind. Shows nothing until there is one. */
export function HistoryPicker({ kind, label, value, onPick, className }: { kind: HistoryKind; label: string; value: string | null; onPick: (id: string) => void; className?: string }) {
  const { history } = useApp();
  const items = history.status === "ready" ? history.data.filter((i) => i.kind === kind) : [];
  if (items.length === 0) return null;
  return (
    <Field label={label} className={className}>
      {(props) => (
        <select {...props} className="input" value={value ?? ""} onChange={(e) => onPick(e.target.value)}>
          <option value="" disabled>
            {t("Choose one")}
          </option>
          {items.map((i) => (
            <option key={i.id} value={i.id}>
              {formatShortTime(i.createdAt)} · {i.label}
            </option>
          ))}
        </select>
      )}
    </Field>
  );
}
