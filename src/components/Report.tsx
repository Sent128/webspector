import { save } from "@tauri-apps/plugin-dialog";
import { type ReactNode, useState } from "react";
import { useAction } from "../hooks/useAction";
import { useApp } from "../hooks/useApp";
import { countChanges, parseDiff } from "../lib/diff";
import { formatCount, formatDateTime, shortCommit } from "../lib/format";
import { ipc } from "../lib/ipc";
import { agentLabel, confidenceLabel, patchStatusLabel, providerLabel } from "../lib/labels";
import type { AgentReport } from "../types/generated/AgentReport";
import type { Concern } from "../types/generated/Concern";
import type { Confidence } from "../types/generated/Confidence";
import type { Diagnosis } from "../types/generated/Diagnosis";
import type { ExportFormat } from "../types/generated/ExportFormat";
import type { PatchFile } from "../types/generated/PatchFile";
import type { ProposedEdit } from "../types/generated/ProposedEdit";
import type { RootCause } from "../types/generated/RootCause";
import type { SecurityIssue } from "../types/generated/SecurityIssue";
import type { Severity } from "../types/generated/Severity";
import { ArchGraphView } from "./ArchGraphView";
import { DiffRow, DiffView } from "./DiffView";
import { RedactedText, RedactionCounts } from "./Redaction";
import { SeverityTag } from "./Severity";
import { ActionError, Button, ConfirmButton, CopyButton, Empty, Facts, Section } from "./ui";

export function Report({ diagnosis: d }: { diagnosis: Diagnosis }) {
  const { deleteHistory } = useApp();
  return (
    <article>
      <header className="pb-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 className="text-xl">{agentLabel[d.output.agent].name}</h1>
            <p className="text-sm text-ink-2 tabular-nums">
              {formatDateTime(d.createdAt)} · {providerLabel[d.provider]} · <span className="mono">{d.model}</span>
            </p>
          </div>
          <div className="no-print">
            <ConfirmButton label="ลบรายงาน" question="ลบถาวร?" confirm="ลบ" onConfirm={() => deleteHistory(d.id)} />
          </div>
        </div>
        <Export diagnosis={d} />
        <p className="max-w-[78ch] pt-5 text-lg whitespace-pre-wrap">
          <RedactedText text={d.output.report.summary} />
        </p>
      </header>
      <Findings output={d.output} />
      {d.graph && (
        <Section title="ผังระบบ" meta={`${d.graph.nodes.length} component · ${d.graph.edges.length} การเชื่อมต่อ`}>
          <ArchGraphView graph={d.graph} />
        </Section>
      )}
      {d.output.agent !== "architecture" && <Patches patches={d.patches} edits={d.output.report.edits} />}
      {d.output.agent === "bugTriage" && d.output.report.verification.length > 0 && (
        <Section title="วิธียืนยันว่าแก้ถูก">
          <ol className="max-w-[78ch] list-decimal space-y-1 pl-5">
            {d.output.report.verification.map((v, i) => (
              <li key={i}>
                <RedactedText text={v} />
              </li>
            ))}
          </ol>
        </Section>
      )}
      <div className="keep">
        <Section title="ข้อมูลที่ส่งให้ AI">
          <Facts
            rows={[
              ["Tokens", `ส่ง ${formatCount(d.inputTokens)} · ได้กลับ ${formatCount(d.outputTokens)}`],
              ["ปิดบังก่อนส่ง", <RedactionCounts counts={d.redactions} />],
            ]}
          />
          <p className="pt-3 text-sm text-ink-2">รายงานนี้เขียนโดย AI ตรวจหลักฐานกับระบบจริงก่อนตัดสินใจ</p>
        </Section>
      </div>
    </article>
  );
}

const EXPORTS: Record<ExportFormat, { label: string; extension: string }> = {
  markdown: { label: "Markdown", extension: "md" },
  json: { label: "JSON", extension: "json" },
  patch: { label: "Patch", extension: "patch" },
};

function Export({ diagnosis: d }: { diagnosis: Diagnosis }) {
  const [saved, setSaved] = useState<string | null>(null);
  const run = useAction(async (format: ExportFormat) => {
    setSaved(null);
    const { label, extension } = EXPORTS[format];
    const path = await save({ title: `Export ${label}`, defaultPath: `webspector-${d.createdAt.slice(0, 10)}-${d.output.agent}.${extension}`, filters: [{ name: label, extensions: [extension] }] });
    if (!path) return;
    await ipc.exportDiagnosis(d.id, format, path);
    setSaved(path);
  });
  const print = useAction(() => ipc.printPage());
  const formats: ExportFormat[] = d.patches.some((p) => p.status === "applies") ? ["markdown", "json", "patch"] : ["markdown", "json"];
  return (
    <div className="no-print pt-3">
      <div className="flex flex-wrap items-center gap-2">
        {formats.map((f) => (
          <Button key={f} small busy={run.running} onClick={() => run.start(f)}>
            Export {EXPORTS[f].label}
          </Button>
        ))}
        <Button small busy={print.running} onClick={() => print.start()}>
          พิมพ์หรือบันทึก PDF
        </Button>
        <span role="status" className="mono text-ink-2 wrap-anywhere">
          {saved && `บันทึกที่ ${saved}`}
        </span>
      </div>
      <div className="pt-2 empty:hidden">
        <ActionError state={run.state} />
        <ActionError state={print.state} />
      </div>
    </div>
  );
}

function Findings({ output }: { output: AgentReport }) {
  switch (output.agent) {
    case "bugTriage":
      return (
        <Section title="Root cause ที่เป็นไปได้" meta="เรียงจากมั่นใจมากไปน้อย">
          {output.report.rootCauses.length === 0 ? (
            <Empty title="AI หาต้นตอไม่ได้จากข้อมูลชุดนี้">ลองเพิ่ม workspace ที่มีโค้ดตรงกับ production หรือเลือกกลุ่ม error ที่มี stack trace</Empty>
          ) : (
            <ol>
              {output.report.rootCauses.map((c, i) => (
                <Cause key={i} cause={c} rank={i + 1} />
              ))}
            </ol>
          )}
        </Section>
      );
    case "architecture":
      return (
        <>
          <Concerns title="Bottlenecks" none="ไม่พบ bottleneck จากข้อมูลชุดนี้" items={output.report.bottlenecks} />
          <Concerns title="Single points of failure" none="ไม่พบ single point of failure จากข้อมูลชุดนี้" items={output.report.singlePointsOfFailure} />
        </>
      );
    case "security":
      return (
        <Section title="ความเสี่ยง" meta={`${output.report.issues.length} รายการ เรียงจากรุนแรงที่สุด`}>
          {output.report.issues.length === 0 ? <Empty title="AI ไม่พบความเสี่ยงจากข้อมูลชุดนี้" /> : output.report.issues.map((issue, i) => <Issue key={i} issue={issue} />)}
        </Section>
      );
  }
}

const Prose = ({ children }: { children: string }) => (
  <p className="max-w-[78ch] whitespace-pre-wrap">
    <RedactedText text={children} />
  </p>
);

const CONFIDENCE_FILL: Record<Confidence, number> = { high: 3, medium: 2, low: 1 };

function ConfidenceTag({ confidence }: { confidence: Confidence }) {
  return (
    <span className="inline-flex items-center gap-2 text-xs font-medium whitespace-nowrap text-ink-2">
      <svg width="30" height="8" aria-hidden="true">
        {[1, 2, 3].map((n) => (
          <circle key={n} cx={n * 10 - 5} cy="4" r="3.5" stroke="currentColor" fill={n <= CONFIDENCE_FILL[confidence] ? "currentColor" : "none"} />
        ))}
      </svg>
      {confidenceLabel[confidence]}
    </span>
  );
}

function Cause({ cause: c, rank }: { cause: RootCause; rank: number }) {
  return (
    <li className="grid grid-cols-[28px_minmax(0,1fr)] border-b border-line py-4 first:pt-1">
      <span className="text-lg font-semibold text-ink-3 tabular-nums">{rank}</span>
      <div className="space-y-3">
        <div className="flex flex-wrap items-baseline justify-between gap-x-6">
          <h3 className="text-lg">
            <RedactedText text={c.title} />
          </h3>
          <ConfidenceTag confidence={c.confidence} />
        </div>
        <Prose>{c.explanation}</Prose>
        {c.locations.length > 0 && (
          <Labelled label="ตำแหน่งในโค้ด">
            <ul className="space-y-1 text-sm">
              {c.locations.map((l, i) => (
                <li key={i}>
                  <span className="mono font-semibold wrap-anywhere">
                    {l.file}:{l.line}
                  </span>{" "}
                  {l.why}
                </li>
              ))}
            </ul>
          </Labelled>
        )}
        {c.evidence.length > 0 && (
          <Labelled label="หลักฐาน">
            <ul className="space-y-1.5">
              {c.evidence.map((e, i) => (
                <li key={i} className="code">
                  <RedactedText text={e} />
                </li>
              ))}
            </ul>
          </Labelled>
        )}
        {c.suspectCommit && (
          <p className="text-sm">
            <span className="text-ink-3">Commit ที่น่าสงสัย </span>
            <code title={c.suspectCommit}>{shortCommit(c.suspectCommit)}</code>
          </p>
        )}
      </div>
    </li>
  );
}

function Labelled({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <h4 className="pb-1 text-xs font-medium text-ink-3">{label}</h4>
      {children}
    </div>
  );
}

function Row({ severity, title, children }: { severity: Severity; title: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[92px_minmax(0,1fr)] border-b border-line py-4 first:pt-1">
      <span className="pt-0.5">
        <SeverityTag severity={severity} />
      </span>
      <div className="space-y-2">
        <h3>
          <RedactedText text={title} />
        </h3>
        {children}
      </div>
    </div>
  );
}

function Advice({ children }: { children: string }) {
  return (
    <p className="max-w-[78ch] text-sm">
      <span className="font-semibold">วิธีแก้ </span>
      <RedactedText text={children} />
    </p>
  );
}

function Concerns({ title, none, items }: { title: string; none: string; items: Concern[] }) {
  return (
    <Section title={title} meta={items.length > 0 ? `${items.length} จุด` : undefined}>
      {items.length === 0 && <p className="text-sm text-ink-2">{none}</p>}
      {items.map((c, i) => (
        <Row key={i} severity={c.severity} title={c.title}>
          <Prose>{c.explanation}</Prose>
          {c.components.length > 0 && <p className="mono text-ink-2">{c.components.join(", ")}</p>}
          <Advice>{c.recommendation}</Advice>
        </Row>
      ))}
    </Section>
  );
}

function Issue({ issue }: { issue: SecurityIssue }) {
  return (
    <Row severity={issue.severity} title={issue.title}>
      <Prose>{issue.explanation}</Prose>
      {issue.evidence && (
        <p className="code">
          <RedactedText text={issue.evidence} />
        </p>
      )}
      <Advice>{issue.remediation}</Advice>
    </Row>
  );
}

/** The core names patches by this form of the path the model wrote. */
const patchPath = (file: string) => file.trim().replace(/^(\.\/)+/, "").replaceAll("\\", "/");

function Patches({ patches, edits }: { patches: PatchFile[]; edits: ProposedEdit[] }) {
  return (
    <Section title="Patch ที่เสนอ" meta={patches.length > 0 ? `${patches.length} ไฟล์` : undefined}>
      {patches.length === 0 ? (
        <p className="text-sm text-ink-2">AI ไม่ได้เสนอการแก้ไฟล์</p>
      ) : (
        <>
          <p className="max-w-[78ch] border-l-4 border-accent pl-3 text-sm">
            <strong>Webspector ไม่แก้ไฟล์และไม่ apply patch ให้</strong> คัดลอกหรือ export แล้ว review และทดสอบก่อนใช้ <code>git apply</code> เอง
          </p>
          <div className="space-y-7 pt-5">
            {patches.map((p, i) => (
              <Patch key={i} patch={p} edit={edits.find((e) => patchPath(e.file) === p.file && e.rationale === p.rationale)} />
            ))}
          </div>
        </>
      )}
    </Section>
  );
}

function Patch({ patch: p, edit }: { patch: PatchFile; edit: ProposedEdit | undefined }) {
  const applies = p.status === "applies";
  const status = patchStatusLabel[p.status];
  const { added, removed } = countChanges(parseDiff(p.diff));
  return (
    <section aria-label={p.file}>
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 pb-1">
        <h3 className="mono wrap-anywhere">{p.file}</h3>
        <div className="flex items-center gap-3 text-xs tabular-nums">
          {applies && (
            <span>
              <span className="font-semibold text-ok">+{added}</span> <span className="font-semibold text-critical">-{removed}</span>
            </span>
          )}
          <span className={applies ? "text-ink-2" : "font-semibold text-high"}>{status.name}</span>
          {applies && <CopyButton text={p.diff} label="คัดลอก diff" />}
        </div>
      </div>
      <p className="max-w-[78ch] pb-2 text-sm">
        <RedactedText text={p.rationale} />
      </p>
      {applies ? (
        <DiffView diff={p.diff} label={`Diff ของ ${p.file}`} />
      ) : (
        <div className="border-l-4 border-warn-line bg-warn-bg px-4 py-2.5 text-sm">
          <p className="max-w-[78ch]">{status.why}</p>
          {!p.diff && edit && <RawEdit edit={edit} />}
        </div>
      )}
      {!applies && p.diff && <DiffView diff={p.diff} label={`Diff ของ ${p.file} ที่ปิดข้อมูลลับแล้ว`} />}
    </section>
  );
}

/** What the model wanted, for a human to place by hand. It has no line numbers because the app could not find it. */
function RawEdit({ edit }: { edit: ProposedEdit }) {
  return (
    <details className="pt-1">
      <summary className="font-medium">ดูสิ่งที่ AI เสนอ</summary>
      <div className="mt-2 border border-line bg-panel">
        {edit.search.split("\n").map((text, i) => (
          <DiffRow key={`d${i}`} line={{ kind: "del", oldNo: null, text }} />
        ))}
        {edit.replace.split("\n").map((text, i) => (
          <DiffRow key={`a${i}`} line={{ kind: "add", newNo: null, text }} />
        ))}
      </div>
    </details>
  );
}
