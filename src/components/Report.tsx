import { save } from "@tauri-apps/plugin-dialog";
import { type ReactNode, useState } from "react";
import { useAction } from "../hooks/useAction";
import { useApp } from "../hooks/useApp";
import { countChanges, parseDiff } from "../lib/diff";
import { formatCount, formatDateTime, shortCommit } from "../lib/format";
import { t, tn } from "../lib/i18n";
import { ipc } from "../lib/ipc";
import { agentLabel, confidenceLabel, patchStatusLabel, providerLabel } from "../lib/labels";
import type { AgentReport } from "../types/generated/AgentReport";
import type { ClaimCheck } from "../types/generated/ClaimCheck";
import type { CodeIssue } from "../types/generated/CodeIssue";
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
            <h1 className="text-xl">{t(agentLabel[d.output.agent].name)}</h1>
            <p className="text-sm text-ink-2 tabular-nums">
              {formatDateTime(d.createdAt)} · {providerLabel[d.provider]} · <span className="mono">{d.model}</span>
            </p>
            {d.answeredBy && (
              <p className="text-sm text-ink-2">
                <span className="mono">{d.answeredBy}</span> {t("answered, because the chosen model declined. It is of the same model family and went through the same checks")}
              </p>
            )}
            <EvidenceSummary checks={d.checks} />
          </div>
          <div className="no-print">
            <ConfirmButton label={t("Delete report")} question={t("Delete for good?")} confirm={t("Delete")} onConfirm={() => deleteHistory(d.id)} />
          </div>
        </div>
        <Export diagnosis={d} />
        <p className="max-w-[78ch] pt-5 text-lg whitespace-pre-wrap">
          <RedactedText text={d.output.report.summary} />
        </p>
      </header>
      <Findings output={d.output} checks={d.checks} />
      {d.graph && (
        <Section title={t("System diagram")} meta={t("Components: {components} · Connections: {connections}", { components: d.graph.nodes.length, connections: d.graph.edges.length })}>
          <ArchGraphView graph={d.graph} />
        </Section>
      )}
      {d.output.agent !== "architecture" && <Patches patches={d.patches} edits={d.output.report.edits} />}
      {d.output.agent === "bugTriage" && d.output.report.verification.length > 0 && (
        <Section title={t("How to confirm the fix")}>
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
        <Section title={t("Data sent to the AI")}>
          <Facts
            rows={[
              ["Tokens", t("Sent {sent} · Received {received}", { sent: formatCount(d.inputTokens), received: formatCount(d.outputTokens) })],
              [t("Redacted before sending"), <RedactionCounts counts={d.redactions} />],
            ]}
          />
          <p className="pt-3 text-sm text-ink-2">{t("AI wrote this report. Check its evidence against the real system before you decide")}</p>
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
          {t("Print or save as PDF")}
        </Button>
        <span role="status" className="mono text-ink-2 wrap-anywhere">
          {saved && t("Saved to {path}", { path: saved })}
        </span>
      </div>
      <div className="pt-2 empty:hidden">
        <ActionError state={run.state} />
        <ActionError state={print.state} />
      </div>
    </div>
  );
}

function EvidenceSummary({ checks }: { checks: ClaimCheck[] }) {
  if (checks.length === 0) return null;
  const passed = checks.filter((c) => c.problems.length === 0).length;
  return (
    <p className={`text-sm ${passed === checks.length ? "text-ink-2" : "font-semibold text-high"}`}>
      {t("Claims whose evidence the app found: {passed} of {total}", { passed, total: checks.length })}
    </p>
  );
}

/** The same test for every model, so a weaker answer shows itself. */
function Unconfirmed({ check }: { check: ClaimCheck | undefined }) {
  if (!check || check.problems.length === 0) return null;
  return (
    <div className="max-w-[78ch] border-l-4 border-warn-line bg-warn-bg px-4 py-2 text-sm">
      <p className="font-semibold">{t("Not confirmed by the evidence")}</p>
      <ul className="list-inside list-disc">
        {check.problems.map((p, i) => (
          <li key={i} className="wrap-anywhere">
            <RedactedText text={t(p)} />
          </li>
        ))}
      </ul>
    </div>
  );
}

function Findings({ output, checks }: { output: AgentReport; checks: ClaimCheck[] }) {
  switch (output.agent) {
    case "bugTriage":
      return (
        <Section title={t("Possible root causes")} meta={t("Most confident first")}>
          {output.report.rootCauses.length === 0 ? (
            <Empty title={t("AI found no root cause in this data")}>{t("Try adding a workspace whose code matches production, or choose error groups that have a stack trace")}</Empty>
          ) : (
            <ol>
              {output.report.rootCauses.map((c, i) => (
                <Cause key={i} cause={c} rank={i + 1} check={checks[i]} />
              ))}
            </ol>
          )}
        </Section>
      );
    case "architecture":
      return (
        <>
          <Concerns title="Bottlenecks" none={t("No bottlenecks found in this data")} items={output.report.bottlenecks} checks={checks} />
          <Concerns title="Single points of failure" none={t("No single points of failure found in this data")} items={output.report.singlePointsOfFailure} checks={checks.slice(output.report.bottlenecks.length)} />
        </>
      );
    case "security":
      return (
        <Section title={t("Risks")} meta={tn(output.report.issues.length, "{count} risk, worst first", "{count} risks, worst first")}>
          {output.report.issues.length === 0 ? <Empty title={t("AI found no risks in this data")} /> : output.report.issues.map((issue, i) => <Issue key={i} issue={issue} check={checks[i]} />)}
        </Section>
      );
    case "codeReview":
      return (
        <Section title={t("Issues")} meta={tn(output.report.issues.length, "{count} issue, worst first", "{count} issues, worst first")}>
          {output.report.issues.length === 0 ? (
            <Empty title={t("AI found no issues in this code")}>{t("Try a workspace whose code matches production, or add a note about what to look at")}</Empty>
          ) : (
            output.report.issues.map((issue, i) => <CodeIssueRow key={i} issue={issue} check={checks[i]} />)
          )}
        </Section>
      );
  }
}

function CodeIssueRow({ issue, check }: { issue: CodeIssue; check: ClaimCheck | undefined }) {
  return (
    <Row severity={issue.severity} title={issue.title}>
      <Prose>{issue.explanation}</Prose>
      <Unconfirmed check={check} />
      {issue.locations.length > 0 && (
        <Labelled label={t("Where in the code")}>
          <ul className="space-y-1 text-sm">
            {issue.locations.map((l, i) => (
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
      <Quotes quotes={issue.evidence} />
      <Advice>{issue.recommendation}</Advice>
    </Row>
  );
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
      {t(confidenceLabel[confidence])}
    </span>
  );
}

function Cause({ cause: c, rank, check }: { cause: RootCause; rank: number; check: ClaimCheck | undefined }) {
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
        <Unconfirmed check={check} />
        {c.locations.length > 0 && (
          <Labelled label={t("Where in the code")}>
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
        <Quotes quotes={c.evidence} />
        {c.suspectCommit && (
          <p className="text-sm">
            <span className="text-ink-3">{t("Suspect commit")} </span>
            <code title={c.suspectCommit}>{shortCommit(c.suspectCommit)}</code>
          </p>
        )}
      </div>
    </li>
  );
}

function Quotes({ quotes }: { quotes: string[] }) {
  if (quotes.length === 0) return null;
  return (
    <Labelled label={t("Evidence")}>
      <ul className="space-y-1.5">
        {quotes.map((q, i) => (
          <li key={i} className="code">
            <RedactedText text={q} />
          </li>
        ))}
      </ul>
    </Labelled>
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
      <span className="font-semibold">{t("How to fix")} </span>
      <RedactedText text={children} />
    </p>
  );
}

function Concerns({ title, none, items, checks }: { title: string; none: string; items: Concern[]; checks: ClaimCheck[] }) {
  return (
    <Section title={title} meta={items.length > 0 ? tn(items.length, "{count} item", "{count} items") : undefined}>
      {items.length === 0 && <p className="text-sm text-ink-2">{none}</p>}
      {items.map((c, i) => (
        <Row key={i} severity={c.severity} title={c.title}>
          <Prose>{c.explanation}</Prose>
          <Unconfirmed check={checks[i]} />
          {c.components.length > 0 && <p className="mono text-ink-2">{c.components.join(", ")}</p>}
          <Quotes quotes={c.evidence} />
          <Advice>{c.recommendation}</Advice>
        </Row>
      ))}
    </Section>
  );
}

function Issue({ issue, check }: { issue: SecurityIssue; check: ClaimCheck | undefined }) {
  return (
    <Row severity={issue.severity} title={issue.title}>
      <Prose>{issue.explanation}</Prose>
      <Unconfirmed check={check} />
      <Quotes quotes={issue.evidence} />
      <Advice>{issue.remediation}</Advice>
    </Row>
  );
}

/** The core names patches by this form of the path the model wrote. */
const patchPath = (file: string) => file.trim().replace(/^(\.\/)+/, "").replaceAll("\\", "/");

function Patches({ patches, edits }: { patches: PatchFile[]; edits: ProposedEdit[] }) {
  return (
    <Section title={t("Suggested patches")} meta={patches.length > 0 ? tn(patches.length, "{count} file", "{count} files") : undefined}>
      {patches.length === 0 ? (
        <p className="text-sm text-ink-2">{t("AI suggested no file changes")}</p>
      ) : (
        <>
          <p className="max-w-[78ch] border-l-4 border-accent pl-3 text-sm">
            <strong>{t("Webspector never edits files or applies patches.")}</strong> {t("Copy or export them, then review and test before you run")} <code>git apply</code> {t("yourself")}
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
          <span className={applies ? "text-ink-2" : "font-semibold text-high"}>{t(status.name)}</span>
          {applies && <CopyButton text={p.diff} label={t("Copy diff")} />}
        </div>
      </div>
      <p className="max-w-[78ch] pb-2 text-sm">
        <RedactedText text={p.rationale} />
      </p>
      {applies ? (
        <DiffView diff={p.diff} label={t("Diff of {file}", { file: p.file })} />
      ) : (
        <div className="border-l-4 border-warn-line bg-warn-bg px-4 py-2.5 text-sm">
          {status.why && <p className="max-w-[78ch]">{t(status.why)}</p>}
          {!p.diff && edit && <RawEdit edit={edit} />}
        </div>
      )}
      {!applies && p.diff && <DiffView diff={p.diff} label={p.status === "touchesRedacted" ? t("Diff of {file} with secrets redacted", { file: p.file }) : t("Diff of {file}", { file: p.file })} />}
    </section>
  );
}

/** What the model wanted, for a human to place by hand. It has no line numbers because the app could not find it. */
function RawEdit({ edit }: { edit: ProposedEdit }) {
  return (
    <details className="pt-1">
      <summary className="font-medium">{t("Show what AI suggested")}</summary>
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
