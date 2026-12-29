import { useState } from "react";
import { Button, Empty, Field, Section } from "../../components/ui";
import { msg, t } from "../../lib/i18n";
import type { ConnectorConfig } from "../../types/generated/ConnectorConfig";
import type { Message } from "../../types/generated/Message";
import type { SectionProps } from "./SettingsPage";

type Kind = ConnectorConfig["kind"];
interface FieldSpec {
  key: string;
  label: string;
  placeholder?: string;
  hint?: Message;
  optional?: true;
}

const KINDS: Record<Kind, { name: string; blank: ConnectorConfig; token: Message; fields: FieldSpec[] }> = {
  sentry: {
    name: "Sentry",
    blank: { kind: "sentry", baseUrl: "https://sentry.io", organization: "", project: null },
    token: msg("Uses a Sentry auth token that can read"),
    fields: [
      { key: "baseUrl", label: "Base URL", hint: msg("Change only for self-hosted") },
      { key: "organization", label: "Organization slug" },
      { key: "project", label: "Project slug", hint: msg("Leave empty for all projects"), optional: true },
    ],
  },
  datadog: {
    name: "Datadog",
    blank: { kind: "datadog", site: "datadoghq.com", query: "status:error", metricQuery: null },
    token: msg("Uses a Datadog token that can read logs, and timeseries_query for metrics"),
    fields: [
      { key: "site", label: "Site", placeholder: "us3.datadoghq.com" },
      { key: "query", label: "Log query", placeholder: "service:checkout status:error" },
      { key: "metricQuery", label: "Metric query", placeholder: "avg:system.cpu.user{service:checkout}", hint: msg("Leave empty to skip metrics"), optional: true },
    ],
  },
  cloudWatch: {
    name: "CloudWatch",
    blank: { kind: "cloudWatch", region: "ap-southeast-1", logGroup: "", filterPattern: null, metricQuery: null },
    token: msg("Uses an AWS access key whose policy allows only logs:FilterLogEvents, and cloudwatch:GetMetricData for metrics"),
    fields: [
      { key: "region", label: "Region" },
      { key: "logGroup", label: "Log group", placeholder: "/ecs/checkout" },
      { key: "filterPattern", label: "Filter pattern", hint: msg("Leave empty for everything"), optional: true },
      { key: "metricQuery", label: "Metric expression", placeholder: 'SELECT AVG(CPUUtilization) FROM "AWS/ECS"', hint: msg("Metrics Insights or SEARCH. Leave empty to skip metrics"), optional: true },
    ],
  },
  jaeger: {
    name: "Jaeger",
    blank: { kind: "jaeger", baseUrl: "http://127.0.0.1:16686", service: "" },
    token: msg("Reads traces through the query API. Uses no token"),
    fields: [
      { key: "baseUrl", label: "Query URL" },
      { key: "service", label: "Service" },
    ],
  },
};
const KIND_ORDER: Kind[] = ["sentry", "datadog", "cloudWatch", "jaeger"];

export function ConnectorsSection({ draft, edit }: SectionProps) {
  const list = draft.connectors;
  const [kind, setKind] = useState<Kind>("sentry");
  const replace = (at: number, next: ConnectorConfig) => edit({ connectors: list.map((c, i) => (i === at ? next : c)) });
  return (
    <Section
      title="Connectors"
      meta={t("Fetches logs, traces and metrics, read-only")}
      actions={
        <>
          <select className="input !w-40" aria-label={t("Connector type")} value={kind} onChange={(e) => setKind(e.target.value as Kind)}>
            {KIND_ORDER.map((k) => (
              <option key={k} value={k}>
                {KINDS[k].name}
              </option>
            ))}
          </select>
          <Button onClick={() => edit({ connectors: [...list, KINDS[kind].blank] })}>{t("Add")}</Button>
        </>
      }
    >
      {list.length === 0 ? (
        <Empty title={t("No connectors yet")}>{t("Choose a type above and press Add, then add its token under Keys and tokens")}</Empty>
      ) : (
        <ul>
          {list.map((c, i) => (
            <li key={i} className="border-b border-line py-4 first:pt-1">
              <div className="flex items-baseline justify-between gap-4 pb-2">
                <h3>
                  {KINDS[c.kind].name} <span className="pl-2 text-xs font-normal text-ink-3">{t(KINDS[c.kind].token)}</span>
                </h3>
                <Button variant="quiet" small aria-label={t("Delete connector {name}", { name: KINDS[c.kind].name })} onClick={() => edit({ connectors: list.filter((_, j) => j !== i) })}>
                  {t("Delete")}
                </Button>
              </div>
              <div className="grid grid-cols-3 items-start gap-3">
                {KINDS[c.kind].fields.map((f) => (
                  <Field key={f.key} label={f.label} hint={f.hint && t(f.hint)}>
                    {(props) => (
                      <input
                        {...props}
                        className="input mono"
                        value={(c as Record<string, string | null>)[f.key] ?? ""}
                        placeholder={f.placeholder}
                        spellCheck={false}
                        autoCapitalize="off"
                        onChange={(e) => replace(i, { ...c, [f.key]: f.optional ? e.target.value || null : e.target.value } as ConnectorConfig)}
                      />
                    )}
                  </Field>
                ))}
              </div>
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}
