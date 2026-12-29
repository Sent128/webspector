import type { ReactNode } from "react";
import { RedactedText, totalRedactions } from "../components/Redaction";
import { SeverityCounts, SeverityTag } from "../components/Severity";
import { Button, Empty, Loaded, PageHeader, Section } from "../components/ui";
import { useApp } from "../hooks/useApp";
import { useResource } from "../hooks/useResource";
import { formatCount, formatDateTime, formatLogTime } from "../lib/format";
import { t } from "../lib/i18n";
import { ipc } from "../lib/ipc";
import { providerLabel, SEVERITIES } from "../lib/labels";
import { readiness } from "../lib/provider";
import type { HistoryItem } from "../types/generated/HistoryItem";
import type { HistoryKind } from "../types/generated/HistoryKind";

export function Dashboard() {
  const { history, reloadHistory, workspaces, reloadWorkspaces } = useApp();
  return (
    <Loaded from={history} onRetry={reloadHistory} loading={t("Loading history")}>
      {(items) => (
        <Loaded from={workspaces} onRetry={reloadWorkspaces} loading={t("Loading workspaces")}>
          {(list) => (items.length === 0 && list.length === 0 ? <FirstRun /> : <Overview items={items} />)}
        </Loaded>
      )}
    </Loaded>
  );
}

function FirstRun() {
  const { go } = useApp();
  return (
    <>
      <PageHeader title={t("Start with what you have")} lead={t("Webspector only reads. It changes nothing in production and sends nothing to AI until you have checked the payload and pressed send")} />
      <ul className="max-w-3xl border-t border-line-strong">
        <Start title={t("I have the URL of a production website")} text={t("Checks security headers, TLS, cookies, CORS and TTFB. No setup needed")}>
          <Button variant="primary" onClick={() => go({ page: "scan" })}>
            {t("Scan a website")}
          </Button>
        </Start>
        <Start title={t("I have a log file or an error to track down")} text={t("Groups repeated errors, and redacts secrets and personal data on this computer first")}>
          <Button onClick={() => go({ page: "logs" })}>{t("Import logs")}</Button>
        </Start>
        <Start title={t("I have the system's source code")} text={t("Reads Dockerfile, docker-compose, Kubernetes, Terraform and nginx.conf, then draws the system")}>
          <Button onClick={() => go({ page: "workspace" })}>{t("Open a workspace")}</Button>
        </Start>
        <Start title={t("I want AI to diagnose")} text={t("Use Ollama on this computer so no data leaves it, or add an Anthropic, OpenAI or Gemini API key")}>
          <Button onClick={() => go({ page: "settings", section: "ai" })}>{t("Choose an AI")}</Button>
        </Start>
      </ul>
    </>
  );
}

function Start({ title, text, children }: { title: string; text: string; children: ReactNode }) {
  return (
    <li className="flex items-center justify-between gap-8 border-b border-line py-4">
      <div>
        <h2 className="text-base">{title}</h2>
        <p className="text-sm text-ink-2">{text}</p>
      </div>
      <div className="shrink-0">{children}</div>
    </li>
  );
}

function Overview({ items }: { items: HistoryItem[] }) {
  const { go } = useApp();
  const latest = (kind: HistoryKind) => items.find((i) => i.kind === kind);
  const scan = latest("webScan");
  const logs = latest("logs");
  const diagnoses = items.filter((i) => i.kind === "diagnosis").slice(0, 5);
  return (
    <>
      <PageHeader
        title={t("Overview")}
        actions={
          <>
            <Button onClick={() => go({ page: "scan" })}>{t("Scan a website")}</Button>
            <Button onClick={() => go({ page: "logs" })}>{t("Import logs")}</Button>
            <Button variant="primary" onClick={() => go({ page: "diagnose" })}>
              {t("Diagnose")}
            </Button>
          </>
        }
      />
      <StatusLine />
      <div className="grid gap-x-10 min-[1160px]:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <div className="min-w-0">
          <Section
            title={t("Findings from the latest scan")}
            meta={scan && formatDateTime(scan.createdAt)}
            actions={
              scan && (
                <Button variant="quiet" small onClick={() => go({ page: "scan", id: scan.id })}>
                  {t("Open scan")}
                </Button>
              )
            }
          >
            {scan ? (
              <LatestScan id={scan.id} />
            ) : (
              <Empty title={t("No web scans yet")} action={<Button onClick={() => go({ page: "scan" })}>{t("Scan your first site")}</Button>}>
                {t("Enter a production URL to check headers, TLS, cookies and CORS")}
              </Empty>
            )}
          </Section>
          <Section
            title={t("Most frequent errors")}
            meta={logs && `${logs.label} · ${formatDateTime(logs.createdAt)}`}
            actions={
              logs && (
                <Button variant="quiet" small onClick={() => go({ page: "logs", id: logs.id })}>
                  {t("Open these logs")}
                </Button>
              )
            }
          >
            {logs ? (
              <LatestLogs id={logs.id} />
            ) : (
              <Empty title={t("No logs yet")} action={<Button onClick={() => go({ page: "logs" })}>{t("Import logs")}</Button>}>
                {t("Import a file, or fetch from Sentry, Datadog, CloudWatch and Jaeger")}
              </Empty>
            )}
          </Section>
        </div>
        <Section title={t("Latest diagnoses")}>
          {diagnoses.length > 0 ? (
            <ul className="-mt-3">
              {diagnoses.map((d) => (
                <li key={d.id} className="border-b border-line">
                  <button type="button" onClick={() => go({ page: "reports", id: d.id })} className="block w-full py-2.5 text-left hover:bg-accent-soft">
                    <span className="block font-medium">{d.label}</span>
                    <span className="block text-xs text-ink-3 tabular-nums">{formatDateTime(d.createdAt)}</span>
                  </button>
                </li>
              ))}
            </ul>
          ) : (
            <Empty title={t("No diagnoses yet")} action={<Button onClick={() => go({ page: "diagnose" })}>{t("Start a diagnosis")}</Button>}>
              {t("Choose logs, a scan or a workspace and let AI find the cause. You see the whole payload before it is sent")}
            </Empty>
          )}
        </Section>
      </div>
    </>
  );
}

function StatusLine() {
  const { active, settings, secrets, destination, go } = useApp();
  const ready = readiness(settings, secrets, destination);
  const ai = {
    ready: `${providerLabel[settings.provider]} · ${settings.models[settings.provider]}`,
    noModel: t("{provider} has no model chosen", { provider: providerLabel[settings.provider] }),
    offline: t("{provider} does not work in offline mode", { provider: providerLabel[settings.provider] }),
    missingKey: t("{provider} has no API key", { provider: providerLabel[settings.provider] }),
    retention: t("Your settings do not allow {provider} to keep data", { provider: providerLabel[settings.provider] }),
  }[ready.kind];
  return (
    <dl className="mb-8 grid grid-cols-[minmax(0,3fr)_minmax(0,2fr)] gap-x-10 border-y border-line py-3 text-sm">
      <div className="min-w-0">
        <dt className="text-xs text-ink-3">{t("Active workspace")}</dt>
        <dd>
          {active ? (
            <>
              <button type="button" className="link font-semibold" onClick={() => go({ page: "workspace" })}>
                {active.label}
              </button>
              <span className="mono block truncate text-ink-2" title={active.root}>
                {active.root}
                {active.branch && ` (${active.branch})`}
              </span>
            </>
          ) : (
            <button type="button" className="link" onClick={() => go({ page: "workspace" })}>
              {t("Open a folder, or fetch from GitHub")}
            </button>
          )}
        </dd>
      </div>
      <div className="min-w-0">
        <dt className="text-xs text-ink-3">{t("AI for diagnosis")}</dt>
        <dd>
          <button type="button" className="link font-semibold" onClick={() => go({ page: "settings", section: ready.kind === "missingKey" ? "secrets" : "ai" })}>
            {ai}
          </button>
          <span className="block text-ink-2">{settings.offline ? t("Offline mode is on") : t("Payload limit {limit} tokens", { limit: formatCount(settings.maxPayloadTokens) })}</span>
        </dd>
      </div>
    </dl>
  );
}

function LatestScan({ id }: { id: string }) {
  const { resource, reload } = useResource(id, () => ipc.getScan(id));
  return (
    <Loaded from={resource} onRetry={reload} loading={t("Loading the scan")}>
      {({ value }) => {
        const worst = value.findings.toSorted((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity)).slice(0, 4);
        return (
          <>
            <p className="mono pb-2 wrap-anywhere">{value.finalUrl}</p>
            <SeverityCounts items={value.findings} />
            <ul className="pt-1">
              {worst.map((f, i) => (
                <li key={`${f.rule}-${i}`} className="grid grid-cols-[84px_minmax(0,1fr)] items-baseline gap-2 border-b border-line py-1.5 text-sm">
                  <SeverityTag severity={f.severity} />
                  {t(f.title)}
                </li>
              ))}
            </ul>
          </>
        );
      }}
    </Loaded>
  );
}

function LatestLogs({ id }: { id: string }) {
  const { resource, reload } = useResource(id, () => ipc.getLogs(id));
  return (
    <Loaded from={resource} onRetry={reload} loading={t("Loading logs")}>
      {(batch) => (
        <>
          <table className="tbl">
            <thead>
              <tr>
                <th className="num w-16">{t("Count")}</th>
                <th>{t("Error group")}</th>
                <th className="w-28">{t("Last seen")}</th>
              </tr>
            </thead>
            <tbody>
              {batch.groups
                .toSorted((a, b) => b.count - a.count)
                .slice(0, 4)
                .map((g) => (
                  <tr key={g.fingerprint}>
                    <td className="num font-semibold">{formatCount(g.count)}</td>
                    <td className="wrap-anywhere">
                      <RedactedText text={g.title} />
                    </td>
                    <td className="whitespace-nowrap text-ink-2 tabular-nums">{g.lastSeen ? formatLogTime(g.lastSeen) : t("No time")}</td>
                  </tr>
                ))}
            </tbody>
          </table>
          <p className="pt-2 text-xs text-ink-3 tabular-nums">
            {t("Groups: {groups} · Events: {events} · Redactions: {redactions}", { groups: batch.groups.length, events: formatCount(batch.keptEvents), redactions: formatCount(totalRedactions(batch.redactions)) })}
          </p>
        </>
      )}
    </Loaded>
  );
}
