import { useState } from "react";
import { Button, Empty, Field, Section } from "../../components/ui";
import type { ConnectorConfig } from "../../types/generated/ConnectorConfig";
import type { SectionProps } from "./SettingsPage";

type Kind = ConnectorConfig["kind"];
interface FieldSpec {
  key: string;
  label: string;
  placeholder?: string;
  hint?: string;
  optional?: true;
}

const KINDS: Record<Kind, { name: string; blank: ConnectorConfig; token: string; fields: FieldSpec[] }> = {
  sentry: {
    name: "Sentry",
    blank: { kind: "sentry", baseUrl: "https://sentry.io", organization: "", project: null },
    token: "ใช้ Sentry auth token ที่มีสิทธิ์อ่าน",
    fields: [
      { key: "baseUrl", label: "Base URL", hint: "แก้เฉพาะแบบ self-hosted" },
      { key: "organization", label: "Organization slug" },
      { key: "project", label: "Project slug", hint: "เว้นว่างเพื่อดึงทุก project", optional: true },
    ],
  },
  datadog: {
    name: "Datadog",
    blank: { kind: "datadog", site: "datadoghq.com", query: "status:error", metricQuery: null },
    token: "ใช้ Datadog token ที่มีสิทธิ์อ่าน logs และ timeseries_query ถ้าดึง metric",
    fields: [
      { key: "site", label: "Site", placeholder: "us3.datadoghq.com" },
      { key: "query", label: "Log query", placeholder: "service:checkout status:error" },
      { key: "metricQuery", label: "Metric query", placeholder: "avg:system.cpu.user{service:checkout}", hint: "เว้นว่างถ้าไม่ดึง metric", optional: true },
    ],
  },
  cloudWatch: {
    name: "CloudWatch",
    blank: { kind: "cloudWatch", region: "ap-southeast-1", logGroup: "", filterPattern: null, metricQuery: null },
    token: "ใช้ AWS access key ที่ policy มีแค่ logs:FilterLogEvents และ cloudwatch:GetMetricData ถ้าดึง metric",
    fields: [
      { key: "region", label: "Region" },
      { key: "logGroup", label: "Log group", placeholder: "/ecs/checkout" },
      { key: "filterPattern", label: "Filter pattern", hint: "เว้นว่างเพื่อดึงทั้งหมด", optional: true },
      { key: "metricQuery", label: "Metric expression", placeholder: 'SELECT AVG(CPUUtilization) FROM "AWS/ECS"', hint: "Metrics Insights หรือ SEARCH เว้นว่างถ้าไม่ดึง metric", optional: true },
    ],
  },
  jaeger: {
    name: "Jaeger",
    blank: { kind: "jaeger", baseUrl: "http://127.0.0.1:16686", service: "" },
    token: "อ่าน trace ผ่าน query API ไม่ใช้ token",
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
      meta="ดึง logs, traces และ metrics แบบอ่านอย่างเดียว"
      actions={
        <>
          <select className="input !w-40" aria-label="ชนิดของ connector" value={kind} onChange={(e) => setKind(e.target.value as Kind)}>
            {KIND_ORDER.map((k) => (
              <option key={k} value={k}>
                {KINDS[k].name}
              </option>
            ))}
          </select>
          <Button onClick={() => edit({ connectors: [...list, KINDS[kind].blank] })}>เพิ่ม</Button>
        </>
      }
    >
      {list.length === 0 ? (
        <Empty title="ยังไม่มี connector">เลือกชนิดด้านบนแล้วกดเพิ่ม จากนั้นใส่ token ในหมวด Keys และ tokens</Empty>
      ) : (
        <ul>
          {list.map((c, i) => (
            <li key={i} className="border-b border-line py-4 first:pt-1">
              <div className="flex items-baseline justify-between gap-4 pb-2">
                <h3>
                  {KINDS[c.kind].name} <span className="pl-2 text-xs font-normal text-ink-3">{KINDS[c.kind].token}</span>
                </h3>
                <Button variant="quiet" small aria-label={`ลบ connector ${KINDS[c.kind].name}`} onClick={() => edit({ connectors: list.filter((_, j) => j !== i) })}>
                  ลบ
                </Button>
              </div>
              <div className="grid grid-cols-3 items-start gap-3">
                {KINDS[c.kind].fields.map((f) => (
                  <Field key={f.key} label={f.label} hint={f.hint}>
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
