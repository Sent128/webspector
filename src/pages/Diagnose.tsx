import { type ReactNode, type RefObject, useRef, useState } from "react";
import { RedactedText, RedactionCounts, totalRedactions } from "../components/Redaction";
import { Button, Choice, Empty, ErrorNotice, Facts, Field, Loaded, Loading, Notice, PageHeader } from "../components/ui";
import { useApp } from "../hooks/useApp";
import { useElapsed } from "../hooks/useElapsed";
import { useResource } from "../hooks/useResource";
import { type DiagnoseState, type Draft, emptyDraft, type LogPick, missingInput, type SendNotice } from "../lib/diagnose";
import { formatCount, formatDateTime, formatElapsed } from "../lib/format";
import { ipc } from "../lib/ipc";
import { AGENTS, agentLabel, providerLabel } from "../lib/labels";
import { readiness } from "../lib/provider";
import type { HistoryItem } from "../types/generated/HistoryItem";
import type { PayloadPreview } from "../types/generated/PayloadPreview";

export function Diagnose() {
  const { diagnose } = useApp();
  return (
    <>
      <PageHeader title="วินิจฉัย" lead="แอปเตรียม payload และปิดบังข้อมูลในเครื่องก่อน คุณจะเห็นข้อความทั้งหมดก่อนกดส่งทุกครั้ง" />
      <Steps state={diagnose} />
      <Body state={diagnose} />
    </>
  );
}

const STEPS = ["เลือกข้อมูล", "ตรวจ payload", "รอผล"];

function Steps({ state }: { state: DiagnoseState }) {
  const now = { compose: 0, preparing: 0, preview: 1, running: 2, cancelling: 2, done: 2 }[state.step];
  return (
    <ol className="mb-7 flex gap-1">
      {STEPS.map((label, i) => (
        <li key={label} aria-current={i === now ? "step" : undefined} className={`flex-1 border-t-3 pt-1.5 text-sm ${i <= now ? "border-accent" : "border-line"} ${i === now ? "font-semibold" : "text-ink-3"}`}>
          <span className="tabular-nums">{i + 1}</span> {label}
        </li>
      ))}
    </ol>
  );
}

function Body({ state }: { state: DiagnoseState }) {
  const { dispatchDiagnose, go, active } = useApp();
  switch (state.step) {
    case "compose":
      return <Compose draft={state.draft} error={state.error && <ErrorNotice error={state.error} />} />;
    case "preparing":
      return (
        <div className="space-y-4">
          <Loading label="กำลังรวบรวมข้อมูลและปิดบัง secret ในเครื่อง ยังไม่มีอะไรถูกส่ง" />
          <Button onClick={() => dispatchDiagnose({ type: "back" })}>กลับไปแก้</Button>
        </div>
      );
    case "preview":
      return <Preview payload={state.payload} notice={state.notice} />;
    case "running":
    case "cancelling":
      return <Running payload={state.payload} startedAt={state.startedAt} cancelling={state.step === "cancelling"} />;
    case "done":
      return (
        <Notice
          tone="ok"
          title={`วินิจฉัยเสร็จใน ${formatElapsed(state.tookMs)} นาที`}
          action={
            <>
              <Button variant="primary" onClick={() => go({ page: "reports", id: state.diagnosisId })}>
                เปิดรายงาน
              </Button>
              <Button onClick={() => dispatchDiagnose({ type: "back" })}>แก้ข้อมูลแล้ววินิจฉัยอีกครั้ง</Button>
              <Button onClick={() => dispatchDiagnose({ type: "prefill", draft: { ...emptyDraft, workspaceId: active?.id ?? null } })}>เริ่มใหม่</Button>
            </>
          }
        />
      );
  }
}

function Compose({ draft, error }: { draft: Draft; error: ReactNode }) {
  const { dispatchDiagnose, prepareDiagnosis, history, reloadHistory, workspaces, reloadWorkspaces } = useApp();
  const edit = (change: Partial<Draft>) => dispatchDiagnose({ type: "edit", change });
  const missing = missingInput(draft);
  return (
    <form
      className="space-y-8"
      onSubmit={(e) => {
        e.preventDefault();
        prepareDiagnosis();
      }}
    >
      <fieldset>
        <legend className="pb-2 text-lg font-semibold">อยากรู้อะไร</legend>
        <div className="grid grid-cols-3 border border-line bg-panel max-[1100px]:grid-cols-1">
          {AGENTS.map((agent) => (
            <label key={agent} className="flex gap-3 border-line p-4 not-last:border-r has-checked:bg-accent-soft max-[1100px]:not-last:border-r-0 max-[1100px]:not-last:border-b">
              <input type="radio" name="agent" className="mt-[3px]" checked={draft.agent === agent} onChange={() => edit({ agent })} />
              <span>
                <span className="block font-semibold">{agentLabel[agent].name}</span>
                <span className="block text-sm">{agentLabel[agent].does}</span>
                <span className="block text-xs text-ink-2">{agentLabel[agent].needs}</span>
              </span>
            </label>
          ))}
        </div>
      </fieldset>

      <Loaded from={history} onRetry={reloadHistory} loading="กำลังโหลดประวัติ">
        {(items) => (
          <Loaded from={workspaces} onRetry={reloadWorkspaces} loading="กำลังโหลด workspace">
            {(list) => (
              <fieldset className="space-y-5">
                <legend className="pb-2 text-lg font-semibold">ใช้ข้อมูลไหน</legend>
                <div className="grid max-w-4xl grid-cols-2 gap-5">
                  <Field label="Workspace" hint={list.length === 0 ? "ยังไม่มี เปิดได้ในหน้า Workspace" : "ใช้ค้นโค้ด config และ commit ที่เกี่ยวข้อง"}>
                    {(props) => (
                      <select {...props} className="input" value={draft.workspaceId ?? ""} onChange={(e) => edit({ workspaceId: e.target.value || null })}>
                        <option value="">ไม่ใช้</option>
                        {list.map((w) => (
                          <option key={w.id} value={w.id}>
                            {w.label}
                            {w.branch && ` · ${w.branch}`}
                          </option>
                        ))}
                      </select>
                    )}
                  </Field>
                  <ScanSelect scans={items.filter((i) => i.kind === "webScan")} value={draft.scanId} onChange={(scanId) => edit({ scanId })} />
                </div>
                <LogSelect batches={items.filter((i) => i.kind === "logs")} draft={draft} onChange={(logs) => edit({ logs })} />
                <Field label="โน้ตถึง AI" hint="เช่น เริ่มพังหลัง deploy ตอนบ่าย ข้อความนี้ผ่านการปิดบังเหมือนข้อมูลอื่น" className="max-w-4xl">
                  {(props) => <textarea {...props} className="input" rows={3} value={draft.note} onChange={(e) => edit({ note: e.target.value })} />}
                </Field>
              </fieldset>
            )}
          </Loaded>
        )}
      </Loaded>

      <ProviderWarning />
      {error}
      <div className="flex flex-wrap items-center gap-4 border-t border-line-strong pt-4">
        <Button type="submit" variant="primary" disabled={missing !== null}>
          เตรียม payload
        </Button>
        <p className="text-sm text-ink-2">{missing ?? "ทำในเครื่องนี้ทั้งหมด ยังไม่ส่งอะไรออกไป"}</p>
      </div>
    </form>
  );
}

function ScanSelect({ scans, value, onChange }: { scans: HistoryItem[]; value: string | null; onChange: (id: string | null) => void }) {
  return (
    <Field label="ผลสแกนเว็บ" hint={scans.length === 0 ? "ยังไม่มี สแกนได้ในหน้าสแกนเว็บ" : undefined}>
      {(props) => (
        <select {...props} className="input" value={value ?? ""} onChange={(e) => onChange(e.target.value || null)}>
          <option value="">ไม่ใช้</option>
          {scans.map((s) => (
            <option key={s.id} value={s.id}>
              {s.label} · {formatDateTime(s.createdAt)}
            </option>
          ))}
        </select>
      )}
    </Field>
  );
}

function LogSelect({ batches, draft, onChange }: { batches: HistoryItem[]; draft: Draft; onChange: (logs: LogPick[]) => void }) {
  const { go } = useApp();
  if (batches.length === 0) {
    return (
      <Empty title="ยังไม่มี logs" action={<Button onClick={() => go({ page: "logs" })}>นำ log เข้า</Button>} />
    );
  }
  const picksGroups = draft.agent === "bugTriage";
  const chosen = draft.logs.flatMap((l) => l.fingerprints).length;
  return (
    <fieldset className="max-w-4xl">
      <legend className="pb-1 text-sm font-medium">Logs</legend>
      <ul className="border-t border-line">
        {batches.map((b) => {
          const pick = draft.logs.find((l) => l.id === b.id);
          return (
            <li key={b.id} className="border-b border-line">
              <label className="flex items-center gap-3 py-1.5 text-sm">
                <input
                  type="checkbox"
                  checked={pick !== undefined}
                  onChange={() => onChange(pick ? draft.logs.filter((l) => l !== pick) : [...draft.logs, { id: b.id, fingerprints: [] }])}
                />
                <span className="mono min-w-0 flex-1 truncate">{b.label}</span>
                <span className="text-xs text-ink-3 tabular-nums">{formatDateTime(b.createdAt)}</span>
              </label>
              {pick && picksGroups && (
                <GroupPicker pick={pick} onChange={(fingerprints) => onChange(draft.logs.map((l) => (l === pick ? { ...l, fingerprints } : l)))} />
              )}
            </li>
          );
        })}
      </ul>
      {picksGroups && draft.logs.length > 0 && (
        <p className="pt-1 text-xs text-ink-3 tabular-nums">{chosen === 0 ? "ไม่ได้เจาะจงกลุ่ม แอปจะใช้กลุ่มที่เกิดบ่อยที่สุด" : `ใช้เฉพาะ ${chosen} กลุ่มที่เลือก กลุ่มอื่นจะไม่ถูกส่ง`}</p>
      )}
    </fieldset>
  );
}

function GroupPicker({ pick, onChange }: { pick: LogPick; onChange: (fingerprints: string[]) => void }) {
  const { resource, reload } = useResource(pick.id, () => ipc.getLogs(pick.id));
  return (
    <div className="pb-3 pl-7">
      <Loaded from={resource} onRetry={reload} loading="กำลังโหลดกลุ่ม error">
        {(batch) => (
          <ul className="max-h-56 overflow-y-auto">
            {batch.groups
              .toSorted((a, b) => b.count - a.count)
              .map(({ fingerprint, title, count }) => {
                const on = pick.fingerprints.includes(fingerprint);
                return (
                  <li key={fingerprint}>
                    <label className="flex items-start gap-3 py-1 text-sm">
                      <input type="checkbox" className="mt-[3px]" checked={on} onChange={() => onChange(on ? pick.fingerprints.filter((f) => f !== fingerprint) : [...pick.fingerprints, fingerprint])} />
                      <span className="w-12 shrink-0 text-right font-semibold tabular-nums">{formatCount(count)}</span>
                      <span className="line-clamp-2 min-w-0 wrap-anywhere">
                        <RedactedText text={title} />
                      </span>
                    </label>
                  </li>
                );
              })}
          </ul>
        )}
      </Loaded>
    </div>
  );
}

function ProviderWarning() {
  const { settings, secrets, go } = useApp();
  const ready = readiness(settings, secrets.status === "ready" ? secrets.data : null);
  const name = providerLabel[settings.provider];
  switch (ready.kind) {
    case "ready":
      return null;
    case "noModel":
      return (
        <Notice tone="warn" title={`ยังไม่ได้เลือก model ของ ${name}`} action={<Button small onClick={() => go({ page: "settings", section: "ai" })}>เลือก model</Button>}>
          ต้องเลือกก่อนจึงจะส่งได้
        </Notice>
      );
    case "offline":
      return (
        <Notice tone="warn" title={`${name} ใช้ไม่ได้ในโหมดออฟไลน์`} action={<Button small onClick={() => go({ page: "settings", section: "ai" })}>เปลี่ยน AI</Button>}>
          ใช้ Ollama ในเครื่อง หรือปิดโหมดออฟไลน์
        </Notice>
      );
    case "missingKey":
      return (
        <Notice tone="warn" title={`ยังไม่ได้ใส่ API key ของ ${name}`} action={<Button small onClick={() => go({ page: "settings", section: "secrets" })}>ใส่ key</Button>}>
          เตรียมและตรวจ payload ได้ แต่จะส่งไม่ได้จนกว่าจะใส่ key
        </Notice>
      );
  }
}

type Part = "user" | "system";

function Preview({ payload, notice }: { payload: PayloadPreview; notice: SendNotice | null }) {
  const { dispatchDiagnose, sendDiagnosis, settings } = useApp();
  const [part, setPart] = useState<Part>("user");
  const text = useRef<HTMLPreElement>(null);
  return (
    <div className="space-y-5">
      {notice?.kind === "cancelled" && (
        <Notice tone="warn" title="ยกเลิกแล้ว">
          แอปหยุดรอคำตอบ แต่ payload อาจไปถึงปลายทางแล้วบางส่วนหรือทั้งหมด
        </Notice>
      )}
      {notice?.kind === "failed" && <ErrorNotice error={notice.error} />}

      <div className={`flex flex-wrap items-center justify-between gap-5 border-2 px-5 py-4 ${payload.isLocal ? "border-accent bg-accent-soft" : "border-warn-line bg-warn-bg"}`}>
        <div className="min-w-0">
          <p className="text-lg font-semibold">
            {payload.isLocal ? "Local: ข้อมูลไม่ออกนอกเครื่องหรือเครือข่ายภายใน" : `Cloud: ข้อมูลด้านล่างจะออกจากเครื่องนี้ไปที่ ${providerLabel[payload.provider]}`}
          </p>
          <p className="text-sm">
            จะส่งไปที่ <span className="mono font-semibold wrap-anywhere">{payload.destination}</span>
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button onClick={() => dispatchDiagnose({ type: "back" })}>กลับไปแก้</Button>
          <Button variant="primary" onClick={sendDiagnosis}>
            {payload.isLocal ? "ส่งให้ AI ในเครือข่าย" : "ส่งขึ้น Cloud"}
          </Button>
        </div>
      </div>

      <Facts
        rows={[
          ["งาน", agentLabel[payload.agent].name],
          ["Model", <span className="mono">{payload.model}</span>],
          ["ขนาด", `ประมาณ ${formatCount(payload.estimatedTokens)} tokens จากเพดาน ${formatCount(settings.maxPayloadTokens)}`],
          ["ปิดบังแล้ว", <RedactionCounts counts={payload.redactions} />],
          [
            "ตัดออก",
            payload.omissions.length === 0 ? (
              "ไม่ได้ตัดอะไรออก"
            ) : (
              <ul className="list-inside list-disc">
                {payload.omissions.map((o, i) => (
                  <li key={i}>{o}</li>
                ))}
              </ul>
            ),
          ],
        ]}
      />

      <section aria-label="ข้อความที่จะส่ง">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div className="flex-1">
            <Choice
              label="ส่วนของ payload"
              value={part}
              onChange={setPart}
              options={[
                { value: "user", label: `ข้อมูลของคุณ (${formatCount(payload.user.length)} ตัวอักษร)` },
                { value: "system", label: `คำสั่งระบบ (${formatCount(payload.system.length)} ตัวอักษร)` },
              ]}
            />
          </div>
          {part === "user" && totalRedactions(payload.redactions) > 0 && <MarkStepper within={text} />}
        </div>
        <pre ref={text} tabIndex={0} aria-label="ข้อความเต็ม" className="code mt-3 max-h-[60vh] min-h-48 overflow-y-auto border border-line !bg-panel !p-4">
          <RedactedText text={payload[part]} />
        </pre>
      </section>
    </div>
  );
}

/** Walks through the redacted spots, so checking a long payload does not mean reading all of it. */
function MarkStepper({ within }: { within: RefObject<HTMLPreElement | null> }) {
  const at = useRef(-1);
  const [label, setLabel] = useState("ดูจุดที่ปิดบัง");
  const step = (by: 1 | -1) => {
    const marks = within.current?.querySelectorAll("mark") ?? [];
    if (marks.length === 0) return;
    at.current = (at.current + by + marks.length) % marks.length;
    const mark = marks[at.current];
    mark?.scrollIntoView({ block: "center" });
    mark?.focus({ preventScroll: true });
    setLabel(`${at.current + 1} จาก ${marks.length}`);
  };
  return (
    <div role="group" aria-label="เลื่อนดูจุดที่ปิดบัง" className="flex items-center gap-2 text-xs text-ink-2 tabular-nums">
      <span aria-live="polite">{label}</span>
      <Button small onClick={() => step(-1)}>
        ก่อนหน้า
      </Button>
      <Button small onClick={() => step(1)}>
        ถัดไป
      </Button>
    </div>
  );
}

function Running({ payload, startedAt, cancelling }: { payload: PayloadPreview; startedAt: number; cancelling: boolean }) {
  const { cancelDiagnosis } = useApp();
  const elapsed = useElapsed(startedAt);
  return (
    <div className="max-w-2xl space-y-5">
      <div className="flex items-end justify-between gap-6">
        <div>
          <p className="text-sm text-ink-2">{cancelling ? "กำลังยกเลิก" : "กำลังรอคำตอบ"}</p>
          <p className="text-2xl font-semibold tabular-nums" role="timer">
            {formatElapsed(elapsed)}
          </p>
        </div>
        <Button variant="danger" busy={cancelling} onClick={cancelDiagnosis}>
          {cancelling ? "กำลังยกเลิก" : "ยกเลิก"}
        </Button>
      </div>
      <div className="sweep" />
      <Facts
        rows={[
          ["งาน", agentLabel[payload.agent].name],
          ["ปลายทาง", <span className="mono">{payload.destination}</span>],
          ["Model", <span className="mono">{payload.model}</span>],
          ["ส่งไป", `ประมาณ ${formatCount(payload.estimatedTokens)} tokens`],
        ]}
      />
      <p className="text-sm text-ink-2">model ใหญ่หรือ model ในเครื่องอาจใช้เวลาหลายนาที เปิดหน้าอื่นระหว่างรอได้ งานนี้ยังทำต่อ</p>
    </div>
  );
}
