import type { ReactNode } from "react";
import { RedactedText, totalRedactions } from "../components/Redaction";
import { SeverityCounts, SeverityTag } from "../components/Severity";
import { Button, Empty, Loaded, PageHeader, Section } from "../components/ui";
import { useApp } from "../hooks/useApp";
import { useResource } from "../hooks/useResource";
import { formatCount, formatDateTime, formatLogTime } from "../lib/format";
import { ipc } from "../lib/ipc";
import { providerLabel, SEVERITIES } from "../lib/labels";
import { readiness } from "../lib/provider";
import type { HistoryItem } from "../types/generated/HistoryItem";
import type { HistoryKind } from "../types/generated/HistoryKind";

export function Dashboard() {
  const { history, reloadHistory, workspaces, reloadWorkspaces } = useApp();
  return (
    <Loaded from={history} onRetry={reloadHistory} loading="กำลังโหลดประวัติ">
      {(items) => (
        <Loaded from={workspaces} onRetry={reloadWorkspaces} loading="กำลังโหลด workspace">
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
      <PageHeader title="เริ่มจากข้อมูลที่มีอยู่" lead="Webspector อ่านอย่างเดียว ไม่แก้อะไรบน production และไม่ส่งข้อมูลให้ AI จนกว่าคุณจะตรวจ payload แล้วกดส่งเอง" />
      <ul className="max-w-3xl border-t border-line-strong">
        <Start title="มี URL ของเว็บ production" text="ตรวจ security headers, TLS, cookies, CORS และ TTFB ไม่ต้องตั้งค่าอะไรก่อน">
          <Button variant="primary" onClick={() => go({ page: "scan" })}>
            สแกนเว็บ
          </Button>
        </Start>
        <Start title="มีไฟล์ log หรือ error ที่กำลังไล่อยู่" text="รวม error ที่ซ้ำกันเป็นกลุ่ม และปิดบัง secret กับข้อมูลส่วนตัวในเครื่องก่อน">
          <Button onClick={() => go({ page: "logs" })}>นำ log เข้า</Button>
        </Start>
        <Start title="มี source code ของระบบ" text="อ่าน Dockerfile, docker-compose, Kubernetes, Terraform และ nginx.conf แล้ววาดผังระบบ">
          <Button onClick={() => go({ page: "workspace" })}>เปิด workspace</Button>
        </Start>
        <Start title="จะให้ AI ช่วยวินิจฉัย" text="ใช้ Ollama ในเครื่องเพื่อไม่ให้ข้อมูลออกไปไหน หรือใส่ API key ของ Anthropic, OpenAI หรือ Gemini">
          <Button onClick={() => go({ page: "settings", section: "ai" })}>เลือก AI</Button>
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
        title="ภาพรวม"
        actions={
          <>
            <Button onClick={() => go({ page: "scan" })}>สแกนเว็บ</Button>
            <Button onClick={() => go({ page: "logs" })}>นำ log เข้า</Button>
            <Button variant="primary" onClick={() => go({ page: "diagnose" })}>
              วินิจฉัย
            </Button>
          </>
        }
      />
      <StatusLine />
      <div className="grid gap-x-10 min-[1160px]:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <div className="min-w-0">
          <Section
            title="Findings จากสแกนล่าสุด"
            meta={scan && formatDateTime(scan.createdAt)}
            actions={
              scan && (
                <Button variant="quiet" small onClick={() => go({ page: "scan", id: scan.id })}>
                  ดูผลสแกน
                </Button>
              )
            }
          >
            {scan ? (
              <LatestScan id={scan.id} />
            ) : (
              <Empty title="ยังไม่เคยสแกนเว็บ" action={<Button onClick={() => go({ page: "scan" })}>สแกนเว็บแรก</Button>}>
                ใส่ URL ของ production เพื่อตรวจ headers, TLS, cookies และ CORS
              </Empty>
            )}
          </Section>
          <Section
            title="Error ที่เกิดบ่อยที่สุด"
            meta={logs && `${logs.label} · ${formatDateTime(logs.createdAt)}`}
            actions={
              logs && (
                <Button variant="quiet" small onClick={() => go({ page: "logs", id: logs.id })}>
                  ดู logs ชุดนี้
                </Button>
              )
            }
          >
            {logs ? (
              <LatestLogs id={logs.id} />
            ) : (
              <Empty title="ยังไม่มี logs" action={<Button onClick={() => go({ page: "logs" })}>นำ log เข้า</Button>}>
                import ไฟล์ หรือดึงจาก Sentry, Datadog, CloudWatch และ Jaeger
              </Empty>
            )}
          </Section>
        </div>
        <Section title="ผลวินิจฉัยล่าสุด">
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
            <Empty title="ยังไม่เคยวินิจฉัย" action={<Button onClick={() => go({ page: "diagnose" })}>เริ่มวินิจฉัย</Button>}>
              เลือก logs, ผลสแกน หรือ workspace แล้วให้ AI หาต้นตอ คุณจะเห็น payload ทั้งหมดก่อนส่ง
            </Empty>
          )}
        </Section>
      </div>
    </>
  );
}

function StatusLine() {
  const { active, settings, secrets, go } = useApp();
  const ready = readiness(settings, secrets.status === "ready" ? secrets.data : null);
  const ai = {
    ready: `${providerLabel[settings.provider]} · ${settings.models[settings.provider]}`,
    noModel: `${providerLabel[settings.provider]} ยังไม่ได้เลือก model`,
    offline: `${providerLabel[settings.provider]} ใช้ไม่ได้ในโหมดออฟไลน์`,
    missingKey: `${providerLabel[settings.provider]} ยังไม่ได้ใส่ API key`,
  }[ready.kind];
  return (
    <dl className="mb-8 grid grid-cols-[minmax(0,3fr)_minmax(0,2fr)] gap-x-10 border-y border-line py-3 text-sm">
      <div className="min-w-0">
        <dt className="text-xs text-ink-3">Workspace ที่ใช้อยู่</dt>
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
              เปิดโฟลเดอร์หรือดึงจาก GitHub
            </button>
          )}
        </dd>
      </div>
      <div className="min-w-0">
        <dt className="text-xs text-ink-3">AI สำหรับวินิจฉัย</dt>
        <dd>
          <button type="button" className="link font-semibold" onClick={() => go({ page: "settings", section: ready.kind === "missingKey" ? "secrets" : "ai" })}>
            {ai}
          </button>
          <span className="block text-ink-2">{settings.offline ? "โหมดออฟไลน์เปิดอยู่" : `จำกัด payload ${formatCount(settings.maxPayloadTokens)} tokens`}</span>
        </dd>
      </div>
    </dl>
  );
}

function LatestScan({ id }: { id: string }) {
  const { resource, reload } = useResource(id, () => ipc.getScan(id));
  return (
    <Loaded from={resource} onRetry={reload} loading="กำลังโหลดผลสแกน">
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
                  {f.title}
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
    <Loaded from={resource} onRetry={reload} loading="กำลังโหลด logs">
      {(batch) => (
        <>
          <table className="tbl">
            <thead>
              <tr>
                <th className="num w-16">ครั้ง</th>
                <th>กลุ่ม error</th>
                <th className="w-28">เจอล่าสุด</th>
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
                    <td className="whitespace-nowrap text-ink-2 tabular-nums">{g.lastSeen ? formatLogTime(g.lastSeen) : "ไม่มีเวลา"}</td>
                  </tr>
                ))}
            </tbody>
          </table>
          <p className="pt-2 text-xs text-ink-3 tabular-nums">
            {batch.groups.length} กลุ่ม จาก {formatCount(batch.keptEvents)} events ปิดบังข้อมูล {formatCount(totalRedactions(batch.redactions))} จุด
          </p>
        </>
      )}
    </Loaded>
  );
}
