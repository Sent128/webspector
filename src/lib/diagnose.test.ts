import { expect, test } from "vitest";
import type { AppError } from "../types/generated/AppError";
import type { PayloadPreview } from "../types/generated/PayloadPreview";
import { type DiagnoseAction, diagnoseReducer, type DiagnoseState, type Draft, emptyDraft, initialDiagnose, missingInput, toRequest } from "./diagnose";
import { msg } from "./i18n";

const payload = { id: "p1" } as PayloadPreview;
const boom: AppError = { kind: "network", message: msg("down") };
const draft: Draft = { agent: "bugTriage", workspaceId: "w", scanId: "s", logs: [{ id: "l", fingerprints: ["f1", "f2"] }], note: " เริ่มพัง " };
const run = (...actions: DiagnoseAction[]): DiagnoseState => actions.reduce(diagnoseReducer, initialDiagnose);

const toPreview: DiagnoseAction[] = [
  { type: "prefill", draft },
  { type: "prepare", ticket: 1 },
  { type: "prepared", ticket: 1, payload },
];
const toRunning: DiagnoseAction[] = [...toPreview, { type: "send", at: 1000 }];

test("the normal path ends at the stored diagnosis with the time it took", () => {
  expect(run(...toRunning, { type: "finished", payloadId: "p1", diagnosisId: "d1", at: 61_000 })).toEqual({ step: "done", draft, diagnosisId: "d1", tookMs: 60_000 });
});

test("sending is ignored unless a payload is on screen", () => {
  expect(run({ type: "send", at: 0 }).step).toBe("compose");
  expect(run({ type: "prepare", ticket: 1 }, { type: "send", at: 0 }).step).toBe("preparing");
  expect(run(...toPreview, { type: "back" }, { type: "send", at: 0 }).step).toBe("compose");
});

test("a late answer for an abandoned preparation is dropped", () => {
  const state = run({ type: "prepare", ticket: 1 }, { type: "back" }, { type: "prepare", ticket: 2 }, { type: "prepared", ticket: 1, payload });
  expect(state).toMatchObject({ step: "preparing", ticket: 2 });
});

test("a failed preparation keeps the draft and shows why", () => {
  expect(run({ type: "prefill", draft }, { type: "prepare", ticket: 1 }, { type: "prepareFailed", ticket: 1, error: boom })).toEqual({ step: "compose", draft, error: boom });
});

test("a failed run goes back to the preview with the error", () => {
  expect(run(...toRunning, { type: "failed", payloadId: "p1", error: boom })).toMatchObject({ step: "preview", payload, notice: { kind: "failed", error: boom } });
});

test("a run that rejects after cancel reads as cancelled, not as an error", () => {
  expect(run(...toRunning, { type: "cancel" }, { type: "failed", payloadId: "p1", error: boom })).toMatchObject({ step: "preview", notice: { kind: "cancelled" } });
});

test("a run that finishes before the cancel lands still counts", () => {
  expect(run(...toRunning, { type: "cancel" }, { type: "finished", payloadId: "p1", diagnosisId: "d1", at: 2000 }).step).toBe("done");
});

test("a cancel that fails returns to waiting", () => {
  expect(run(...toRunning, { type: "cancel" }, { type: "cancelFailed" })).toMatchObject({ step: "running", startedAt: 1000 });
});

test("a run in progress cannot be replaced or left", () => {
  expect(run(...toRunning, { type: "prefill", draft: emptyDraft }, { type: "back" })).toMatchObject({ step: "running", draft });
});

test("an answer for another payload changes nothing", () => {
  expect(run(...toRunning, { type: "failed", payloadId: "other", error: boom }).step).toBe("running");
});

test("a deleted input leaves the draft", () => {
  const state = run({ type: "prefill", draft }, { type: "forget", id: "l" }, { type: "forget", id: "w" });
  expect(state.draft).toMatchObject({ workspaceId: null, scanId: "s", logs: [] });
});

test("each agent asks for the input it needs", () => {
  expect(missingInput({ ...emptyDraft, agent: "bugTriage", workspaceId: "w" })).not.toBeNull();
  expect(missingInput({ ...emptyDraft, agent: "architecture", workspaceId: "w" })).toBeNull();
  expect(missingInput({ ...emptyDraft, agent: "security", logs: [{ id: "l", fingerprints: [] }] })).not.toBeNull();
  expect(missingInput({ ...emptyDraft, agent: "security", scanId: "s" })).toBeNull();
});

test("fingerprints only limit bug triage, and an empty note is null", () => {
  expect(toRequest(draft)).toEqual({ agent: "bugTriage", workspaceId: "w", scanId: "s", logIds: ["l"], fingerprints: ["f1", "f2"], note: "เริ่มพัง" });
  expect(toRequest({ ...draft, agent: "architecture", note: "  " })).toMatchObject({ logIds: ["l"], fingerprints: [], note: null });
});

test("a preview ends when its settings or inputs change", () => {
  expect(run(...toPreview, { type: "settingsChanged" })).toMatchObject({ step: "compose", draft, error: { kind: "invalid" } });
  const state = run(...toPreview, { type: "forget", id: "l" });
  expect(state).toMatchObject({ step: "compose", draft: { logs: [], scanId: "s" } });
  expect(diagnoseReducer(state, { type: "send", at: 0 })).toBe(state);
  expect(run(...toRunning, { type: "settingsChanged" }).step).toBe("running");
});

test("deleting the shown diagnosis leaves its page, deleting something else keeps an untouched draft", () => {
  const done: DiagnoseAction[] = [...toRunning, { type: "finished", payloadId: "p1", diagnosisId: "d1", at: 2000 }];
  expect(run(...done, { type: "forget", id: "d1" }).step).toBe("compose");
  expect(run({ type: "forget", id: "other" }).draft).toBe(emptyDraft);
});
