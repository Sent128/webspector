import { open as openDialog } from "@tauri-apps/plugin-dialog";
import { useMemo, useState } from "react";
import { HistoryPicker } from "../components/HistoryPicker";
import { LogGroups } from "../components/LogGroups";
import { RedactedText, RedactionCounts } from "../components/Redaction";
import { ActionError, Button, Empty, Facts, Field, Loaded, Loading, Notice, PageHeader, Section } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useApp } from "../hooks/useApp";
import { useResource } from "../hooks/useResource";
import { isBusy } from "../lib/diagnose";
import { formatCount, formatDateTime, formatMetric } from "../lib/format";
import { msg, t, tn } from "../lib/i18n";
import { ipc } from "../lib/ipc";
import { connectorLabel, logSourceLabel } from "../lib/labels";
import type { LogBatch } from "../types/generated/LogBatch";

const HOURS = [
  { value: 1, label: msg("Last hour") },
  { value: 6, label: msg("Last 6 hours") },
  { value: 24, label: msg("Last 24 hours") },
  { value: 72, label: msg("Last 3 days") },
  { value: 168, label: msg("Last 7 days") },
];

export function Logs() {
  const { open, go, show, reloadHistory, settings } = useApp();
  const [picked, setConnector] = useState(0);
  // A connector may have been removed in settings since it was picked.
  const connector = Math.min(picked, settings.connectors.length - 1);
  const [hours, setHours] = useState(24);

  const loaded = (batch: LogBatch) => {
    reloadHistory();
    show({ page: "logs", id: batch.id });
  };
  const load = useAction(async (from: "file" | "connector") => {
    if (from === "file") {
      const path = await openDialog({ title: t("Choose a log file"), multiple: false, directory: false, filters: [{ name: "Log", extensions: ["log", "txt", "json", "jsonl"] }] });
      if (path) loaded(await ipc.importLogFile(path));
      return;
    }
    const chosen = settings.connectors[connector];
    if (chosen) loaded(await ipc.fetchLogs(chosen, hours));
  });

  return (
    <>
      <PageHeader title="Logs" lead={t("Keeps only WARN and above, HTTP 5xx and slow queries. Groups repeated errors, and redacts secrets and personal data before saving on this computer")} />
      <div className="mb-8 flex flex-wrap items-end gap-x-3 gap-y-4">
        <Button variant="primary" busy={load.running} onClick={() => load.start("file")}>
          {t("Import a file")}
        </Button>
        {settings.connectors.length > 0 ? (
          <>
            <Field label={t("Fetch from a connector")} className="ml-3 w-64">
              {(props) => (
                <select {...props} className="input" value={connector} onChange={(e) => setConnector(Number(e.target.value))}>
                  {settings.connectors.map((c, i) => (
                    <option key={i} value={i}>
                      {connectorLabel(c)}
                    </option>
                  ))}
                </select>
              )}
            </Field>
            <Field label={t("Time range")} className="w-40">
              {(props) => (
                <select {...props} className="input" value={hours} onChange={(e) => setHours(Number(e.target.value))}>
                  {HOURS.map((h) => (
                    <option key={h.value} value={h.value}>
                      {t(h.label)}
                    </option>
                  ))}
                </select>
              )}
            </Field>
            <Button busy={load.running} disabled={!settings.connectors[connector]} onClick={() => load.start("connector")}>
              {t("Fetch logs")}
            </Button>
          </>
        ) : (
          <Button onClick={() => go({ page: "settings", section: "connectors" })}>{t("Add a connector to fetch from Sentry, Datadog, CloudWatch and Jaeger")}</Button>
        )}
        <HistoryPicker kind="logs" label={t("Earlier logs")} value={open.logsId} onPick={(id) => go({ page: "logs", id })} className="ml-auto w-64" />
      </div>
      <div className="space-y-6">
        <ActionError state={load.state} />
        {load.running ? (
          <Loading label={t("Reading, grouping and redacting")} />
        ) : open.logsId ? (
          <Batch key={open.logsId} id={open.logsId} />
        ) : (
          load.state.status !== "error" && <Empty title={t("No logs open")}>{t("Import a .log, .txt, .json or .jsonl file. It is read on this computer only")}</Empty>
        )}
      </div>
    </>
  );
}

function Batch({ id }: { id: string }) {
  const { resource, reload } = useResource(id, () => ipc.getLogs(id));
  return (
    <Loaded from={resource} onRetry={reload} loading={t("Loading logs")}>
      {(batch) => <BatchDetail batch={batch} />}
    </Loaded>
  );
}

function BatchDetail({ batch }: { batch: LogBatch }) {
  const { go, active, diagnose, dispatchDiagnose } = useApp();
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const [filter, setFilter] = useState("");
  const groups = useMemo(() => {
    const needle = filter.trim().toLowerCase();
    return batch.groups
      .filter((g) => needle === "" || `${g.title} ${g.service ?? ""} ${g.level}`.toLowerCase().includes(needle))
      .toSorted((a, b) => b.count - a.count);
  }, [batch.groups, filter]);

  const toggle = (fingerprint: string) => {
    const next = new Set(selected);
    if (!next.delete(fingerprint)) next.add(fingerprint);
    setSelected(next);
  };
  const busy = isBusy(diagnose);
  const start = (fingerprints: string[]) => {
    dispatchDiagnose({ type: "prefill", draft: { agent: "bugTriage", workspaceId: active?.id ?? null, scanId: null, logs: [{ id: batch.id, fingerprints }], note: "" } });
    go({ page: "diagnose" });
  };

  return (
    <>
      <div className="border-y border-line bg-panel px-4 py-3">
        <p className="mono text-base font-semibold wrap-anywhere">{batch.label}</p>
        <Facts
          className="mt-1"
          rows={[
            [t("Source"), t("{source} · imported {time}", { source: t(logSourceLabel[batch.source]), time: formatDateTime(batch.importedAt) })],
            [t("Kept"), t("{kept} of {total} events · Groups: {groups}", { kept: formatCount(batch.keptEvents), total: formatCount(batch.totalEvents), groups: batch.groups.length })],
            [t("Redacted"), <RedactionCounts counts={batch.redactions} />],
          ]}
        />
      </div>
      {batch.warnings.length > 0 && (
        <Notice tone="warn" title={tn(batch.warnings.length, "{count} part could not be read", "{count} parts could not be read")}>
          <ul>
            {batch.warnings.map((w, i) => (
              <li key={i}>{t(w)}</li>
            ))}
          </ul>
        </Notice>
      )}
      {batch.groups.length === 0 ? (
        <Empty title={t("No errors in these logs")}>{t("Read {count} events. None are WARN or above, HTTP 5xx or a slow query", { count: formatCount(batch.totalEvents) })}</Empty>
      ) : (
        <Section
          title={t("Error groups")}
          meta={t("Showing {shown} of {total}. Choose the ones to diagnose", { shown: groups.length, total: batch.groups.length })}
          actions={<input className="input w-60" type="search" aria-label={t("Filter error groups")} placeholder={t("Filter by text or service")} value={filter} onChange={(e) => setFilter(e.target.value)} />}
        >
          {groups.length === 0 ? (
            <Empty title={t("No groups match the filter")} action={<Button onClick={() => setFilter("")}>{t("Clear filter")}</Button>} />
          ) : (
            <LogGroups
              groups={groups}
              selected={selected}
              onToggle={toggle}
              detailAction={(g) => (
                <Button small disabled={busy} onClick={() => start([g.fingerprint])}>
                  {t("Diagnose this bug")}
                </Button>
              )}
            />
          )}
          {selected.size > 0 && (
            <div className="sticky bottom-[-40px] mt-3 flex flex-wrap items-center gap-4 border-t border-line-strong bg-bg py-3">
              <Button variant="primary" disabled={busy} onClick={() => start([...selected])}>
                {selected.size > 1 ? tn(selected.size, "Diagnose {count} group", "Diagnose {count} groups") : t("Diagnose this bug")}
              </Button>
              <Button onClick={() => setSelected(new Set())}>{t("Clear selection")}</Button>
              <p className="text-sm text-ink-2">{busy ? t("A diagnosis is still running. Wait for it or cancel it first") : t("Next you check the payload. Nothing is sent yet")}</p>
            </div>
          )}
        </Section>
      )}
      {batch.metrics.length > 0 && (
        <Section title="Metrics" meta={t("{count} series from the same period", { count: batch.metrics.length })}>
          <table className="tbl">
            <thead>
              <tr>
                <th>{t("Name")}</th>
                <th className="num w-24">{t("Min")}</th>
                <th className="num w-24">{t("Average")}</th>
                <th className="num w-24">{t("Max")}</th>
                <th className="w-40">{t("Max at")}</th>
                <th className="num w-24">{t("Latest")}</th>
              </tr>
            </thead>
            <tbody>
              {batch.metrics.map((m) => (
                <tr key={`${m.name} ${m.unit}`}>
                  <td className="mono wrap-anywhere">
                    <RedactedText text={m.name} />
                    {m.unit && <span className="text-ink-3"> ({m.unit})</span>}
                  </td>
                  <td className="num">{formatMetric(m.min)}</td>
                  <td className="num">{formatMetric(m.avg)}</td>
                  <td className="num">{formatMetric(m.max)}</td>
                  <td className="tabular-nums">{formatDateTime(m.peakAt)}</td>
                  <td className="num">{formatMetric(m.last)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Section>
      )}
      {batch.dependencies.length > 0 && (
        <Section title={t("Calls between services")} meta={t("From traces")}>
          <table className="tbl max-w-2xl">
            <thead>
              <tr>
                <th>{t("From")}</th>
                <th>{t("To")}</th>
                <th className="num w-24">{t("Calls")}</th>
              </tr>
            </thead>
            <tbody>
              {batch.dependencies.map((d) => (
                <tr key={`${d.from}>${d.to}`}>
                  <td className="mono">{d.from}</td>
                  <td className="mono">{d.to}</td>
                  <td className="num">{formatCount(d.calls)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Section>
      )}
    </>
  );
}
