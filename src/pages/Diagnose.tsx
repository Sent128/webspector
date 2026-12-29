import { type ReactNode, type RefObject, useRef, useState } from "react";
import { RedactedText, RedactionCounts, totalRedactions } from "../components/Redaction";
import { Button, Choice, Empty, ErrorNotice, Facts, Field, Loaded, Loading, Notice, PageHeader } from "../components/ui";
import { useApp } from "../hooks/useApp";
import { useElapsed } from "../hooks/useElapsed";
import { useResource } from "../hooks/useResource";
import { type DiagnoseState, type Draft, emptyDraft, type LogPick, missingInput, type SendNotice } from "../lib/diagnose";
import { formatCount, formatDateTime, formatElapsed } from "../lib/format";
import { msg, t, tn } from "../lib/i18n";
import { ipc } from "../lib/ipc";
import { AGENTS, agentLabel, providerLabel } from "../lib/labels";
import { readiness } from "../lib/provider";
import type { HistoryItem } from "../types/generated/HistoryItem";
import type { PayloadPreview } from "../types/generated/PayloadPreview";

export function Diagnose() {
  const { diagnose } = useApp();
  return (
    <>
      <PageHeader title={t("Diagnose")} lead={t("The app builds the payload and redacts it on this computer. You see the whole text before every send")} />
      <Steps state={diagnose} />
      <Body state={diagnose} />
    </>
  );
}

const STEPS = [msg("Choose data"), msg("Check the payload"), msg("Wait for the answer")];

function Steps({ state }: { state: DiagnoseState }) {
  const now = { compose: 0, preparing: 0, preview: 1, running: 2, cancelling: 2, done: 2 }[state.step];
  return (
    <ol className="mb-7 flex gap-1">
      {STEPS.map((label, i) => (
        <li key={i} aria-current={i === now ? "step" : undefined} className={`flex-1 border-t-3 pt-1.5 text-sm ${i <= now ? "border-accent" : "border-line"} ${i === now ? "font-semibold" : "text-ink-3"}`}>
          <span className="tabular-nums">{i + 1}</span> {t(label)}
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
          <Loading label={t("Collecting data and redacting secrets on this computer. Nothing has been sent")} />
          <Button onClick={() => dispatchDiagnose({ type: "back" })}>{t("Back to edit")}</Button>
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
          title={t("Diagnosis finished in {time} minutes", { time: formatElapsed(state.tookMs) })}
          action={
            <>
              <Button variant="primary" onClick={() => go({ page: "reports", id: state.diagnosisId })}>
                {t("Open report")}
              </Button>
              <Button onClick={() => dispatchDiagnose({ type: "back" })}>{t("Change the data and diagnose again")}</Button>
              <Button onClick={() => dispatchDiagnose({ type: "prefill", draft: { ...emptyDraft, workspaceId: active?.id ?? null } })}>{t("Start over")}</Button>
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
        <legend className="pb-2 text-lg font-semibold">{t("What do you want to know?")}</legend>
        <div className="grid grid-cols-3 border border-line bg-panel max-[1100px]:grid-cols-1">
          {AGENTS.map((agent) => (
            <label key={agent} className="flex gap-3 border-line p-4 not-last:border-r has-checked:bg-accent-soft max-[1100px]:not-last:border-r-0 max-[1100px]:not-last:border-b">
              <input type="radio" name="agent" className="mt-[3px]" checked={draft.agent === agent} onChange={() => edit({ agent })} />
              <span>
                <span className="block font-semibold">{t(agentLabel[agent].name)}</span>
                <span className="block text-sm">{t(agentLabel[agent].does)}</span>
                <span className="block text-xs text-ink-2">{t(agentLabel[agent].needs)}</span>
              </span>
            </label>
          ))}
        </div>
      </fieldset>

      <Loaded from={history} onRetry={reloadHistory} loading={t("Loading history")}>
        {(items) => (
          <Loaded from={workspaces} onRetry={reloadWorkspaces} loading={t("Loading workspaces")}>
            {(list) => (
              <fieldset className="space-y-5">
                <legend className="pb-2 text-lg font-semibold">{t("Which data to use?")}</legend>
                <div className="grid max-w-4xl grid-cols-2 gap-5">
                  <Field label="Workspace" hint={list.length === 0 ? t("None yet. Open one on the Workspace page") : t("Used to find related code, config and commits")}>
                    {(props) => (
                      <select {...props} className="input" value={draft.workspaceId ?? ""} onChange={(e) => edit({ workspaceId: e.target.value || null })}>
                        <option value="">{t("Not used")}</option>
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
                <Field label={t("Note to the AI")} hint={t("Such as: broke after this afternoon's deploy. This text is redacted like other data")} className="max-w-4xl">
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
          {t("Build payload")}
        </Button>
        <p className="text-sm text-ink-2">{missing ? t(missing) : t("All on this computer. Nothing is sent yet")}</p>
      </div>
    </form>
  );
}

function ScanSelect({ scans, value, onChange }: { scans: HistoryItem[]; value: string | null; onChange: (id: string | null) => void }) {
  return (
    <Field label={t("Web scan result")} hint={scans.length === 0 ? t("None yet. Scan on the Web scan page") : undefined}>
      {(props) => (
        <select {...props} className="input" value={value ?? ""} onChange={(e) => onChange(e.target.value || null)}>
          <option value="">{t("Not used")}</option>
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
      <Empty title={t("No logs yet")} action={<Button onClick={() => go({ page: "logs" })}>{t("Import logs")}</Button>} />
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
        <p className="pt-1 text-xs text-ink-3 tabular-nums">{chosen === 0 ? t("No groups chosen. The app uses the most frequent ones") : tn(chosen, "Only the {count} chosen group is sent", "Only the {count} chosen groups are sent")}</p>
      )}
    </fieldset>
  );
}

function GroupPicker({ pick, onChange }: { pick: LogPick; onChange: (fingerprints: string[]) => void }) {
  const { resource, reload } = useResource(pick.id, () => ipc.getLogs(pick.id));
  return (
    <div className="pb-3 pl-7">
      <Loaded from={resource} onRetry={reload} loading={t("Loading error groups")}>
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
  const { settings, secrets, destination, go } = useApp();
  const ready = readiness(settings, secrets, destination);
  const name = providerLabel[settings.provider];
  switch (ready.kind) {
    case "ready":
      return null;
    case "noModel":
      return (
        <Notice tone="warn" title={t("No model chosen for {provider}", { provider: name })} action={<Button small onClick={() => go({ page: "settings", section: "ai" })}>{t("Choose a model")}</Button>}>
          {t("A model is needed before you can send")}
        </Notice>
      );
    case "offline":
      return (
        <Notice tone="warn" title={t("{provider} does not work in offline mode", { provider: name })} action={<Button small onClick={() => go({ page: "settings", section: "ai" })}>{t("Change AI")}</Button>}>
          {t("Use a model that runs on this computer, or turn offline mode off")}
        </Notice>
      );
    case "missingKey":
      return (
        <Notice tone="warn" title={t("No API key for {provider}", { provider: name })} action={<Button small onClick={() => go({ page: "settings", section: "secrets" })}>{t("Add a key")}</Button>}>
          {t("You can build and check the payload, but cannot send it until there is a key")}
        </Notice>
      );
    case "retention":
      return (
        <Notice tone="warn" title={t("Your settings do not allow {provider} to keep data", { provider: name })} action={<Button small onClick={() => go({ page: "settings", section: "ai" })}>{t("Choose what to allow")}</Button>}>
          {t("You can build and check the payload, but cannot send it until you allow this")}
        </Notice>
      );
  }
}

type Part = "user" | "system";

function Preview({ payload, notice }: { payload: PayloadPreview; notice: SendNotice | null }) {
  const { dispatchDiagnose, sendDiagnosis, settings, go } = useApp();
  const { address, isLocal, retention, blocked } = payload.destination;
  const [part, setPart] = useState<Part>("user");
  const text = useRef<HTMLPreElement>(null);
  return (
    <div className="space-y-5">
      {notice?.kind === "cancelled" && (
        <Notice tone="warn" title={t("Cancelled")}>
          {t("The app stopped waiting for the answer, but some or all of the payload may already have arrived")}
        </Notice>
      )}
      {notice?.kind === "failed" && <ErrorNotice error={notice.error} />}

      <div className={`flex flex-wrap items-center justify-between gap-5 border-2 px-5 py-4 ${isLocal ? "border-accent bg-accent-soft" : "border-warn-line bg-warn-bg"}`}>
        <div className="min-w-0">
          <p className="text-lg font-semibold">
            {isLocal ? t("Local: the data stays on this computer or the internal network") : t("Cloud: the data below will leave this computer for {provider}", { provider: providerLabel[payload.provider] })}
          </p>
          <p className="text-sm">
            {t("It goes to")} <span className="mono font-semibold wrap-anywhere">{address}</span>
          </p>
          <p className="max-w-[78ch] text-sm">{t(retention)}</p>
          {blocked && <p className="max-w-[78ch] pt-1 text-sm font-semibold text-high">{t(blocked)}</p>}
        </div>
        <div className="flex flex-wrap gap-2">
          <Button onClick={() => dispatchDiagnose({ type: "back" })}>{t("Back to edit")}</Button>
          {blocked ? (
            <Button variant="primary" onClick={() => go({ page: "settings", section: "ai" })}>
              {t("Go to AI settings")}
            </Button>
          ) : (
            <Button variant="primary" onClick={sendDiagnosis}>
              {isLocal ? t("Send to the AI on this network") : t("Send to the cloud")}
            </Button>
          )}
        </div>
      </div>

      <Facts
        rows={[
          [t("Task"), t(agentLabel[payload.agent].name)],
          ["Model", <span className="mono">{payload.model}</span>],
          [t("Size"), t("About {tokens} tokens of the {limit} limit", { tokens: formatCount(payload.estimatedTokens), limit: formatCount(settings.maxPayloadTokens) })],
          [t("Redacted"), <RedactionCounts counts={payload.redactions} />],
          [
            t("Left out"),
            payload.omissions.length === 0 ? (
              t("Nothing was left out")
            ) : (
              <ul className="list-inside list-disc">
                {payload.omissions.map((o, i) => (
                  <li key={i}>{t(o)}</li>
                ))}
              </ul>
            ),
          ],
        ]}
      />

      <section aria-label={t("Text to send")}>
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div className="flex-1">
            <Choice
              label={t("Payload parts")}
              value={part}
              onChange={setPart}
              options={[
                { value: "user", label: t("Your data ({count} characters)", { count: formatCount(payload.user.length) }) },
                { value: "system", label: t("System prompt ({count} characters)", { count: formatCount(payload.system.length) }) },
              ]}
            />
          </div>
          {part === "user" && totalRedactions(payload.redactions) > 0 && <MarkStepper within={text} />}
        </div>
        <pre ref={text} tabIndex={0} aria-label={t("Full text")} className="code mt-3 max-h-[60vh] min-h-48 overflow-y-auto border border-line !bg-panel !p-4">
          <RedactedText text={payload[part]} />
        </pre>
      </section>
    </div>
  );
}

/** Walks through the redacted spots, so checking a long payload does not mean reading all of it. */
function MarkStepper({ within }: { within: RefObject<HTMLPreElement | null> }) {
  const at = useRef(-1);
  const [label, setLabel] = useState(t("Show redactions"));
  const step = (by: 1 | -1) => {
    const marks = within.current?.querySelectorAll("mark") ?? [];
    if (marks.length === 0) return;
    at.current = (at.current + by + marks.length) % marks.length;
    const mark = marks[at.current];
    mark?.scrollIntoView({ block: "center" });
    mark?.focus({ preventScroll: true });
    setLabel(t("{shown} of {total}", { shown: at.current + 1, total: marks.length }));
  };
  return (
    <div role="group" aria-label={t("Step through redactions")} className="flex items-center gap-2 text-xs text-ink-2 tabular-nums">
      <span aria-live="polite">{label}</span>
      <Button small onClick={() => step(-1)}>
        {t("Previous")}
      </Button>
      <Button small onClick={() => step(1)}>
        {t("Next")}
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
          <p className="text-sm text-ink-2">{cancelling ? t("Cancelling") : t("Waiting for the answer")}</p>
          <p className="text-2xl font-semibold tabular-nums" role="timer">
            {formatElapsed(elapsed)}
          </p>
        </div>
        <Button variant="danger" busy={cancelling} onClick={cancelDiagnosis}>
          {cancelling ? t("Cancelling") : t("Cancel")}
        </Button>
      </div>
      <div className="sweep" />
      <Facts
        rows={[
          [t("Task"), t(agentLabel[payload.agent].name)],
          [t("Destination"), <span className="mono">{payload.destination.address}</span>],
          ["Model", <span className="mono">{payload.model}</span>],
          [t("Sent"), t("About {tokens} tokens", { tokens: formatCount(payload.estimatedTokens) })],
        ]}
      />
      <p className="text-sm text-ink-2">{t("Large or local models can take minutes. You can open other pages meanwhile. This keeps running")}</p>
    </div>
  );
}
