// The whole surface between the UI and the Rust core. Command names and argument names match
// `src-tauri/src/commands.rs`. Rejections are always an `AppError`.
import { invoke } from "@tauri-apps/api/core";
import type { AppError } from "../types/generated/AppError";
import type { ConnectorConfig } from "../types/generated/ConnectorConfig";
import type { CustomRule } from "../types/generated/CustomRule";
import type { Destination } from "../types/generated/Destination";
import type { Diagnosis } from "../types/generated/Diagnosis";
import type { DiagnosisRequest } from "../types/generated/DiagnosisRequest";
import type { ExportFormat } from "../types/generated/ExportFormat";
import type { Finding } from "../types/generated/Finding";
import type { HistoryItem } from "../types/generated/HistoryItem";
import type { IndexStatus } from "../types/generated/IndexStatus";
import type { LogBatch } from "../types/generated/LogBatch";
import type { PayloadPreview } from "../types/generated/PayloadPreview";
import type { ProviderKind } from "../types/generated/ProviderKind";
import type { QaLogin } from "../types/generated/QaLogin";
import type { QaReport } from "../types/generated/QaReport";
import type { RedactionPreview } from "../types/generated/RedactionPreview";
import type { RemoteRepo } from "../types/generated/RemoteRepo";
import type { SecretSlot } from "../types/generated/SecretSlot";
import type { SecretStatus } from "../types/generated/SecretStatus";
import type { Settings } from "../types/generated/Settings";
import type { Stored } from "../types/generated/Stored";
import type { TokenCheck } from "../types/generated/TokenCheck";
import type { WebAuth } from "../types/generated/WebAuth";
import type { WebScan } from "../types/generated/WebScan";
import type { WorkspaceAnalysis } from "../types/generated/WorkspaceAnalysis";
import type { WorkspaceInfo } from "../types/generated/WorkspaceInfo";
import { msg } from "./i18n";

export const ipc = {
  getSettings: () => invoke<Settings>("get_settings"),
  /** Rejects with `invalid` when a custom rule or URL is unusable. Returns what was saved. */
  saveSettings: (settings: Settings) => invoke<Settings>("save_settings", { settings }),

  /** Values go to the OS keychain and never come back to the UI. */
  secretStatus: () => invoke<SecretStatus[]>("secret_status"),
  setSecret: (slot: SecretSlot, value: string) => invoke<void>("set_secret", { slot, value }),
  deleteSecret: (slot: SecretSlot) => invoke<void>("delete_secret", { slot }),
  /** Asks the provider which scopes the stored token has. `baseUrl` is for self-hosted Sentry or GitLab. */
  checkToken: (slot: SecretSlot, baseUrl: string | null) => invoke<TokenCheck>("check_token", { slot, baseUrl }),

  /** `authorizedHost` runs the opt-in active scan, and must be the host the user confirmed owning. `auth` signs in or carries a session. */
  scanWeb: (url: string, authorizedHost: string | null = null, auth: WebAuth | null = null) => invoke<Stored<WebScan>>("scan_web", { url, authorizedHost, auth }),
  /** Drives a real browser over the site like a QA tester. Needs a Chromium browser installed. */
  qaTest: (url: string, login: QaLogin | null = null) => invoke<QaReport>("qa_test", { url, login }),
  importLogFile: (path: string) => invoke<LogBatch>("import_log_file", { path }),
  fetchLogs: (connector: ConnectorConfig, hours: number) => invoke<LogBatch>("fetch_logs", { connector, hours }),

  openWorkspace: (path: string) => invoke<WorkspaceInfo>("open_workspace", { path }),
  fetchRemoteWorkspace: (repo: RemoteRepo) => invoke<WorkspaceInfo>("fetch_remote_workspace", { repo }),
  listWorkspaces: () => invoke<WorkspaceInfo[]>("list_workspaces"),
  /** Forgets the workspace. Files on disk stay. */
  forgetWorkspace: (id: string) => invoke<void>("forget_workspace", { id }),
  /** Builds the local code index. Adds embeddings when an embedding model is set. */
  indexWorkspace: (id: string) => invoke<IndexStatus>("index_workspace", { id }),
  analyzeWorkspace: (id: string) => invoke<WorkspaceAnalysis>("analyze_workspace", { id }),
  /** Sends dependency names and versions to OSV.dev. */
  checkDependencies: (id: string) => invoke<Finding[]>("check_dependencies", { id }),

  /** Asks the provider for its live model list. */
  listModels: (provider: ProviderKind) => invoke<string[]>("list_models", { provider }),
  previewRedaction: (text: string, rules: CustomRule[]) => invoke<RedactionPreview>("preview_redaction", { text, rules }),

  /** Where a payload would go with these settings, and whether they allow it. Sends no data of yours. */
  checkDestination: (settings: Settings) => invoke<Destination>("check_destination", { settings }),
  /** Builds and sanitizes the payload locally. Sends nothing. */
  prepareDiagnosis: (request: DiagnosisRequest) => invoke<PayloadPreview>("prepare_diagnosis", { request }),
  /** Sends exactly the previewed payload. Can take minutes. */
  runDiagnosis: (payloadId: string) => invoke<Diagnosis>("run_diagnosis", { payloadId }),
  /** The pending `runDiagnosis` rejects. */
  cancelDiagnosis: (payloadId: string) => invoke<void>("cancel_diagnosis", { payloadId }),

  /** Newest first. */
  listHistory: () => invoke<HistoryItem[]>("list_history"),
  getScan: (id: string) => invoke<Stored<WebScan>>("get_scan", { id }),
  getLogs: (id: string) => invoke<LogBatch>("get_logs", { id }),
  getDiagnosis: (id: string) => invoke<Diagnosis>("get_diagnosis", { id }),
  deleteHistory: (id: string) => invoke<void>("delete_history", { id }),

  /** `path` comes from the save dialog. */
  exportDiagnosis: (id: string, format: ExportFormat, path: string) => invoke<void>("export_diagnosis", { id, format, path }),
  /** Opens the OS print dialog for the current page, which can save a PDF. */
  printPage: () => invoke<void>("print_page"),
};

export function asAppError(error: unknown): AppError {
  if (typeof error === "object" && error !== null && "kind" in error && "message" in error) return error as AppError;
  return { kind: "upstream", message: msg(String(error)) };
}
