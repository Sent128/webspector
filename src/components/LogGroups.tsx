import { type ReactNode, useState } from "react";
import { formatCount, formatLogTime, formatMs } from "../lib/format";
import { t } from "../lib/i18n";
import { eventKindLabel, levelLabel, levelSeverity } from "../lib/labels";
import type { ErrorGroup } from "../types/generated/ErrorGroup";
import type { StackFrame } from "../types/generated/StackFrame";
import { RedactedText } from "./Redaction";
import { SeverityTag } from "./Severity";

export function LogGroups({
  groups,
  selected,
  onToggle,
  detailAction,
}: {
  groups: ErrorGroup[];
  selected: ReadonlySet<string>;
  onToggle: (fingerprint: string) => void;
  detailAction: (group: ErrorGroup) => ReactNode;
}) {
  const [openId, setOpenId] = useState<string | null>(null);
  return (
    <table className="tbl">
      <thead>
        <tr>
          <th className="w-7">
            <span className="sr-only">{t("Select")}</span>
          </th>
          <th className="num w-16">{t("Count")}</th>
          <th className="w-20">Level</th>
          <th>{t("Error group")}</th>
          <th className="w-32">Service</th>
          <th className="w-36">{t("First and last seen")}</th>
        </tr>
      </thead>
      <tbody>
        {groups.map((g) => {
          const open = g.fingerprint === openId;
          return (
            <GroupRows
              key={g.fingerprint}
              group={g}
              open={open}
              selected={selected.has(g.fingerprint)}
              onOpen={() => setOpenId(open ? null : g.fingerprint)}
              onToggle={() => onToggle(g.fingerprint)}
              action={detailAction(g)}
            />
          );
        })}
      </tbody>
    </table>
  );
}

function GroupRows({ group: g, open, selected, onOpen, onToggle, action }: { group: ErrorGroup; open: boolean; selected: boolean; onOpen: () => void; onToggle: () => void; action: ReactNode }) {
  return (
    <>
      <tr className={selected ? "bg-accent-soft" : ""}>
        <td className="!pl-1.5">
          <input type="checkbox" className="mt-[3px]" checked={selected} onChange={onToggle} aria-label={t("Select {title}", { title: g.title })} />
        </td>
        <td className="num font-semibold">{formatCount(g.count)}</td>
        <td>
          <SeverityTag severity={levelSeverity[g.level]} label={levelLabel[g.level]} />
        </td>
        <td className="min-w-0">
          <button type="button" aria-expanded={open} onClick={onOpen} className="block w-full text-left wrap-anywhere hover:underline">
            <span className="line-clamp-2">
              <RedactedText text={g.title} />
            </span>
          </button>
          {g.kind !== "error" && (
            <span className="text-xs text-ink-3 tabular-nums">
              {eventKindLabel[g.kind]}
              {g.maxDurationMs !== null && ` · ${t("longest {duration}", { duration: formatMs(g.maxDurationMs) })}`}
            </span>
          )}
        </td>
        <td className="mono wrap-anywhere">{g.service ?? t("Not given")}</td>
        <td className="whitespace-nowrap text-ink-2 tabular-nums">
          <Seen first={g.firstSeen} last={g.lastSeen} />
        </td>
      </tr>
      {open && (
        <tr>
          <td colSpan={6} className="!pr-0">
            <div className="space-y-4 border-l-2 border-accent py-1 pl-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <p className="mono text-ink-3">fingerprint {g.fingerprint}</p>
                {action}
              </div>
              <Frames frames={g.frames} />
              <div>
                <h4 className="pb-1 text-xs text-ink-3">{t("Sample event, redacted")}</h4>
                <pre className="code max-h-80 overflow-y-auto" tabIndex={0}>
                  <RedactedText text={g.sample} />
                </pre>
              </div>
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

function Seen({ first, last }: { first: string | null; last: string | null }) {
  const from = first && formatLogTime(first);
  const to = last && formatLogTime(last);
  if (!from || !to || from === to) return to || from || t("No time");
  return (
    <>
      {from}
      <br />
      {t("to {to}", { to })}
    </>
  );
}

/** Crash site first, because that is the line people look for. */
function Frames({ frames }: { frames: StackFrame[] }) {
  if (frames.length === 0) return <p className="text-sm text-ink-2">{t("This event has no stack trace")}</p>;
  return (
    <div>
      <h4 className="pb-1 text-xs text-ink-3">{t("Stack trace. The top line is where it failed. Faded lines are runtime or library code")}</h4>
      <ol className="mono">
        {frames.toReversed().map((f, i) => (
          <li key={i} className={`flex flex-wrap gap-x-3 border-b border-line py-0.5 wrap-anywhere ${f.inApp ? "font-semibold" : "text-ink-3"}`}>
            <span>
              {f.file}
              {f.line !== null && `:${f.line}`}
            </span>
            {f.function && <span className="font-normal">{f.function}</span>}
            {!f.inApp && <span className="sr-only">{t("Library code")}</span>}
          </li>
        ))}
      </ol>
    </div>
  );
}
