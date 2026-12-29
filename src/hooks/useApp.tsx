import { createContext, type Dispatch, type ReactNode, use, useEffect, useReducer, useRef, useState } from "react";
import { type DiagnoseAction, type DiagnoseState, diagnoseReducer, emptyDraft, initialDiagnose, toRequest } from "../lib/diagnose";
import { localeTag, setLanguage } from "../lib/i18n";
import { asAppError, ipc } from "../lib/ipc";
import type { Page, Route, SettingsSection } from "../lib/nav";
import { destinationKey } from "../lib/provider";
import type { AppError } from "../types/generated/AppError";
import type { Destination } from "../types/generated/Destination";
import type { Finding } from "../types/generated/Finding";
import type { HistoryItem } from "../types/generated/HistoryItem";
import type { Language } from "../types/generated/Language";
import type { SecretStatus } from "../types/generated/SecretStatus";
import type { Settings } from "../types/generated/Settings";
import type { WorkspaceInfo } from "../types/generated/WorkspaceInfo";
import { type Resource, useResource } from "./useResource";

interface Open {
  scanId: string | null;
  logsId: string | null;
  reportId: string | null;
  settingsSection: SettingsSection;
}

interface App {
  page: Page;
  open: Open;
  go: (route: Route) => void;
  /** Puts a result on its page without taking the user there, for work that ends after they moved on. */
  show: (route: Route) => void;

  settings: Settings;
  saveSettings: (next: Settings) => Promise<Settings>;
  /** Applies at once, without the save button in settings. */
  changeLanguage: (language: Language) => Promise<void>;
  secrets: Resource<SecretStatus[]>;
  reloadSecrets: () => void;
  /** Where the saved settings send a payload. An error means it could not be told, such as when Ollama is not running. */
  destination: Resource<Destination>;

  history: Resource<HistoryItem[]>;
  reloadHistory: () => void;
  deleteHistory: (id: string) => Promise<void>;

  workspaces: Resource<WorkspaceInfo[]>;
  reloadWorkspaces: () => void;
  /** The workspace other pages use by default. */
  active: WorkspaceInfo | null;
  setActive: (id: string) => void;
  forgetWorkspace: (id: string) => Promise<void>;

  /** Long work on a workspace. It outlives the tab or workspace that started it. */
  jobs: Readonly<Record<string, Job>>;
  startJob: (key: string, run: () => Promise<Finding[] | null>) => Promise<void>;
  /** Drops finished results about files that were read again or forgotten. */
  dropResults: (workspaceId: string) => void;

  diagnose: DiagnoseState;
  dispatchDiagnose: Dispatch<DiagnoseAction>;
  prepareDiagnosis: () => Promise<void>;
  sendDiagnosis: () => Promise<void>;
  cancelDiagnosis: () => Promise<void>;
}

export type Job = { status: "running" } | { status: "error"; error: AppError } | { status: "done"; findings: Finding[] | null };

const AppContext = createContext<App | null>(null);

export function useApp(): App {
  const app = use(AppContext);
  if (!app) throw new Error("useApp needs AppProvider");
  return app;
}

export function AppProvider({ initialSettings, children }: { initialSettings: Settings; children: ReactNode }) {
  const [page, setPage] = useState<Page>("dashboard");
  const [open, setOpen] = useState<Open>({ scanId: null, logsId: null, reportId: null, settingsSection: "ai" });
  const [settings, setSettings] = useState(initialSettings);
  setLanguage(settings.language);
  const [activeId, setActive] = useState<string | null>(null);
  const [jobs, setJobs] = useState<Record<string, Job>>({});
  const [diagnose, dispatchDiagnose] = useReducer(diagnoseReducer, initialDiagnose);
  const secrets = useResource("secrets", ipc.secretStatus);
  const destination = useResource(destinationKey(settings), () => ipc.checkDestination(settings));
  const history = useResource("history", ipc.listHistory);
  const workspaces = useResource("workspaces", ipc.listWorkspaces);

  const pageNow = useRef(page);
  useEffect(() => {
    pageNow.current = page;
  }, [page]);
  const ticket = useRef(0);
  useEffect(() => {
    document.documentElement.lang = localeTag();
  }, [settings.language]);

  const show = (route: Route) => {
    if (route.page === "scan" && route.id !== undefined) setOpen((o) => ({ ...o, scanId: route.id ?? null }));
    if (route.page === "logs" && route.id !== undefined) setOpen((o) => ({ ...o, logsId: route.id ?? null }));
    if (route.page === "reports" && route.id !== undefined) setOpen((o) => ({ ...o, reportId: route.id ?? null }));
    if (route.page === "settings" && route.section) {
      const settingsSection = route.section;
      setOpen((o) => ({ ...o, settingsSection }));
    }
  };

  const list = workspaces.resource.status === "ready" ? workspaces.resource.data : [];
  const active = list.find((w) => w.id === activeId) ?? list[0] ?? null;

  const go = (route: Route) => {
    show(route);
    setPage(route.page);
    if (route.page === "diagnose" && active && diagnose.draft === emptyDraft) {
      dispatchDiagnose({ type: "edit", change: { workspaceId: active.id } });
    }
  };

  const saveSettings = async (next: Settings) => {
    const saved = await ipc.saveSettings(next);
    setSettings(saved);
    dispatchDiagnose({ type: "settingsChanged" });
    return saved;
  };

  const changeLanguage = async (language: Language) => {
    await saveSettings({ ...settings, language });
  };

  const deleteHistory = async (id: string) => {
    await ipc.deleteHistory(id);
    const unless = (current: string | null) => (current === id ? null : current);
    setOpen((o) => ({ ...o, scanId: unless(o.scanId), logsId: unless(o.logsId), reportId: unless(o.reportId) }));
    dispatchDiagnose({ type: "forget", id });
    history.reload();
  };

  const startJob = async (key: string, run: () => Promise<Finding[] | null>) => {
    const set = (job: Job) => setJobs((all) => ({ ...all, [key]: job }));
    set({ status: "running" });
    try {
      set({ status: "done", findings: await run() });
    } catch (error) {
      set({ status: "error", error: asAppError(error) });
    }
  };

  const dropResults = (workspaceId: string) =>
    setJobs((all) => Object.fromEntries(Object.entries(all).filter(([key, job]) => !key.endsWith(` ${workspaceId}`) || job.status === "running")));

  const forgetWorkspace = async (id: string) => {
    await ipc.forgetWorkspace(id);
    dropResults(id);
    dispatchDiagnose({ type: "forget", id });
    workspaces.reload();
  };

  const prepareDiagnosis = async () => {
    if (diagnose.step !== "compose") return;
    const mine = ++ticket.current;
    dispatchDiagnose({ type: "prepare", ticket: mine });
    try {
      dispatchDiagnose({ type: "prepared", ticket: mine, payload: await ipc.prepareDiagnosis(toRequest(diagnose.draft)) });
    } catch (error) {
      dispatchDiagnose({ type: "prepareFailed", ticket: mine, error: asAppError(error) });
    }
  };

  const sendDiagnosis = async () => {
    if (diagnose.step !== "preview") return;
    const payloadId = diagnose.payload.id;
    dispatchDiagnose({ type: "send", at: Date.now() });
    try {
      const result = await ipc.runDiagnosis(payloadId);
      dispatchDiagnose({ type: "finished", payloadId, diagnosisId: result.id, at: Date.now() });
      history.reload();
      if (pageNow.current === "diagnose") go({ page: "reports", id: result.id });
    } catch (error) {
      dispatchDiagnose({ type: "failed", payloadId, error: asAppError(error) });
    }
  };

  const cancelDiagnosis = async () => {
    if (diagnose.step !== "running") return;
    dispatchDiagnose({ type: "cancel" });
    try {
      await ipc.cancelDiagnosis(diagnose.payload.id);
    } catch {
      dispatchDiagnose({ type: "cancelFailed" });
    }
  };

  return (
    <AppContext
      value={{
        page,
        open,
        go,
        show,
        settings,
        saveSettings,
        changeLanguage,
        secrets: secrets.resource,
        reloadSecrets: secrets.reload,
        destination: destination.resource,
        history: history.resource,
        reloadHistory: history.reload,
        deleteHistory,
        workspaces: workspaces.resource,
        reloadWorkspaces: workspaces.reload,
        active,
        setActive,
        forgetWorkspace,
        jobs,
        startJob,
        dropResults,
        diagnose,
        dispatchDiagnose,
        prepareDiagnosis,
        sendDiagnosis,
        cancelDiagnosis,
      }}
    >
      {children}
    </AppContext>
  );
}
