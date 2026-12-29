import type { AgentKind } from "../types/generated/AgentKind";
import type { AppError } from "../types/generated/AppError";
import type { DiagnosisRequest } from "../types/generated/DiagnosisRequest";
import type { Message } from "../types/generated/Message";
import type { PayloadPreview } from "../types/generated/PayloadPreview";
import { msg } from "./i18n";

export interface LogPick {
  id: string;
  /** Empty means the core picks the most frequent groups. */
  fingerprints: string[];
}

export interface Draft {
  agent: AgentKind;
  workspaceId: string | null;
  scanId: string | null;
  logs: LogPick[];
  note: string;
}

export type SendNotice = { kind: "cancelled" } | { kind: "failed"; error: AppError };

/** Only `preview` can lead to `running`, so nothing is sent before its payload was on screen. */
export type DiagnoseState =
  | { step: "compose"; draft: Draft; error: AppError | null }
  | { step: "preparing"; draft: Draft; ticket: number }
  | { step: "preview"; draft: Draft; payload: PayloadPreview; notice: SendNotice | null }
  | { step: "running"; draft: Draft; payload: PayloadPreview; startedAt: number }
  | { step: "cancelling"; draft: Draft; payload: PayloadPreview; startedAt: number }
  | { step: "done"; draft: Draft; diagnosisId: string; tookMs: number };

export type DiagnoseAction =
  | { type: "edit"; change: Partial<Draft> }
  | { type: "prefill"; draft: Draft }
  | { type: "forget"; id: string }
  | { type: "settingsChanged" }
  | { type: "prepare"; ticket: number }
  | { type: "prepared"; ticket: number; payload: PayloadPreview }
  | { type: "prepareFailed"; ticket: number; error: AppError }
  | { type: "back" }
  | { type: "send"; at: number }
  | { type: "cancel" }
  | { type: "cancelFailed" }
  | { type: "finished"; payloadId: string; diagnosisId: string; at: number }
  | { type: "failed"; payloadId: string; error: AppError };

export const emptyDraft: Draft = { agent: "bugTriage", workspaceId: null, scanId: null, logs: [], note: "" };
export const initialDiagnose: DiagnoseState = { step: "compose", draft: emptyDraft, error: null };

export const isBusy = (state: DiagnoseState) => state.step === "running" || state.step === "cancelling";

export function diagnoseReducer(state: DiagnoseState, action: DiagnoseAction): DiagnoseState {
  switch (action.type) {
    case "edit":
      return state.step === "compose" ? { ...state, draft: { ...state.draft, ...action.change }, error: null } : state;
    case "prefill":
      return isBusy(state) ? state : { step: "compose", draft: action.draft, error: null };
    // The core drops prepared payloads in both cases, so a preview on screen could not be sent.
    case "forget": {
      const draft = withoutInput(state.draft, action.id);
      if (state.step === "done" && state.diagnosisId === action.id) return { step: "compose", draft, error: null };
      return expirePreview({ ...state, draft });
    }
    case "settingsChanged":
      return expirePreview(state);
    case "prepare":
      return state.step === "compose" ? { step: "preparing", draft: state.draft, ticket: action.ticket } : state;
    // A reply for a preparation the user already left carries an old ticket and is dropped.
    case "prepared":
      return state.step === "preparing" && state.ticket === action.ticket
        ? { step: "preview", draft: state.draft, payload: action.payload, notice: null }
        : state;
    case "prepareFailed":
      return state.step === "preparing" && state.ticket === action.ticket
        ? { step: "compose", draft: state.draft, error: action.error }
        : state;
    case "back":
      return isBusy(state) ? state : { step: "compose", draft: state.draft, error: null };
    case "send":
      return state.step === "preview" ? { step: "running", draft: state.draft, payload: state.payload, startedAt: action.at } : state;
    case "cancel":
      return state.step === "running" ? { ...state, step: "cancelling" } : state;
    case "cancelFailed":
      return state.step === "cancelling" ? { ...state, step: "running" } : state;
    case "finished":
      return "startedAt" in state && state.payload.id === action.payloadId
        ? { step: "done", draft: state.draft, diagnosisId: action.diagnosisId, tookMs: action.at - state.startedAt }
        : state;
    case "failed": {
      if (!("startedAt" in state) || state.payload.id !== action.payloadId) return state;
      const notice: SendNotice = state.step === "cancelling" ? { kind: "cancelled" } : { kind: "failed", error: action.error };
      return { step: "preview", draft: state.draft, payload: state.payload, notice };
    }
  }
}

function expirePreview(state: DiagnoseState): DiagnoseState {
  if (state.step !== "preview" && state.step !== "preparing") return state;
  return { step: "compose", draft: state.draft, error: { kind: "invalid", message: msg("The settings or the data changed. Create a new preview before you send") } };
}

/** Returns the same object when nothing used `id`, because an untouched draft is recognised by identity. */
function withoutInput(draft: Draft, id: string): Draft {
  if (draft.workspaceId !== id && draft.scanId !== id && !draft.logs.some((l) => l.id === id)) return draft;
  return {
    ...draft,
    workspaceId: draft.workspaceId === id ? null : draft.workspaceId,
    scanId: draft.scanId === id ? null : draft.scanId,
    logs: draft.logs.filter((l) => l.id !== id),
  };
}

/** Why the agent has nothing to work with, or null when the draft can be prepared. */
export function missingInput(draft: Draft): Message | null {
  switch (draft.agent) {
    case "bugTriage":
      return draft.logs.length === 0 ? msg("Choose at least one set of logs") : null;
    case "architecture":
      return draft.workspaceId === null && draft.logs.length === 0 ? msg("Choose a workspace, or logs that have traces") : null;
    case "security":
      return draft.workspaceId === null && draft.scanId === null ? msg("Choose a web scan or a workspace") : null;
    case "codeReview":
      return draft.workspaceId === null ? msg("Choose a workspace") : null;
  }
}

export function toRequest(draft: Draft): DiagnosisRequest {
  return {
    agent: draft.agent,
    workspaceId: draft.workspaceId,
    scanId: draft.scanId,
    logIds: draft.logs.map((l) => l.id),
    fingerprints: draft.agent === "bugTriage" ? draft.logs.flatMap((l) => l.fingerprints) : [],
    note: draft.note.trim() || null,
  };
}
