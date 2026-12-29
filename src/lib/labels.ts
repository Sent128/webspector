import type { AgentKind } from "../types/generated/AgentKind";
import type { Confidence } from "../types/generated/Confidence";
import type { ConnectorConfig } from "../types/generated/ConnectorConfig";
import type { EdgeOrigin } from "../types/generated/EdgeOrigin";
import type { EventKind } from "../types/generated/EventKind";
import type { FindingCategory } from "../types/generated/FindingCategory";
import type { HistoryKind } from "../types/generated/HistoryKind";
import type { LogLevel } from "../types/generated/LogLevel";
import type { LogSource } from "../types/generated/LogSource";
import type { Message } from "../types/generated/Message";
import type { NodeKind } from "../types/generated/NodeKind";
import type { PatchStatus } from "../types/generated/PatchStatus";
import type { ProviderKind } from "../types/generated/ProviderKind";
import type { RedactionKind } from "../types/generated/RedactionKind";
import type { RetentionChoice } from "../types/generated/RetentionChoice";
import type { Severity } from "../types/generated/Severity";
import type { TokenVerdict } from "../types/generated/TokenVerdict";
import type { WorkspaceSource } from "../types/generated/WorkspaceSource";
import { type Label, msg } from "./i18n";

/** Worst first. */
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
export const severityLabel: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

export const AGENTS: AgentKind[] = ["bugTriage", "codeReview", "architecture", "security"];
export const agentLabel: Record<AgentKind, { name: Message; does: Message; needs: Message }> = {
  bugTriage: {
    name: msg("Find root causes"),
    does: msg("Matches stack traces to code and recent commits, explains the root cause and suggests a patch"),
    needs: msg("Needs logs. With a workspace it can point to the line of code"),
  },
  codeReview: {
    name: msg("Review the code"),
    does: msg("Reads the source and reports likely bugs, risky patterns and unhandled errors, worst first"),
    needs: msg("Needs a workspace. It reads the recently changed files first"),
  },
  architecture: {
    name: msg("Review the architecture"),
    does: msg("Draws the system and looks for bottlenecks and single points of failure"),
    needs: msg("Needs a workspace, or logs that have traces"),
  },
  security: {
    name: msg("Check security"),
    does: msg("Ranks the risks in scan results, config files and dependencies"),
    needs: msg("Needs a web scan or a workspace"),
  },
};

export const PROVIDERS: ProviderKind[] = ["ollama", "openAiCompatible", "anthropic", "openAi", "gemini"];
export const providerLabel: Record<ProviderKind, string> = {
  ollama: "Ollama",
  openAiCompatible: "OpenAI-compatible",
  anthropic: "Anthropic",
  openAi: "OpenAI",
  gemini: "Gemini",
};

export const RETENTION_CHOICES: RetentionChoice[] = ["refuse", "zeroRetention", "accept"];
export const retentionLabel: Record<RetentionChoice, { name: Message; about: Message }> = {
  refuse: { name: msg("Do not send"), about: msg("Payloads stay on this computer. You can still build and check them") },
  zeroRetention: { name: msg("Send, because my account has zero data retention"), about: msg("An agreement you sign with the provider for your organization. The app cannot check that you have one") },
  accept: { name: msg("Send, and accept that the provider keeps it"), about: msg("The provider follows its public policy, shown below") },
};

export const redactionLabel: Record<RedactionKind, Label> = {
  privateKey: "Private key",
  awsCredential: "AWS credential",
  jwt: "JWT",
  apiKey: "API key",
  password: "Password",
  connectionString: "Connection string",
  highEntropy: msg("Random string"),
  cookie: "Cookie",
  email: msg("Email"),
  phone: msg("Phone number"),
  internalIp: msg("Internal IP"),
  nationalId: msg("National ID"),
  creditCard: msg("Card number"),
  custom: msg("Custom rule"),
};

export const levelLabel: Record<LogLevel, string> = { fatal: "FATAL", error: "ERROR", warn: "WARN" };
export const levelSeverity: Record<LogLevel, Severity> = { fatal: "critical", error: "high", warn: "medium" };
export const eventKindLabel: Record<EventKind, string> = {
  error: "Error",
  httpServerError: "HTTP 5xx",
  slowQuery: "Slow query",
};
export const logSourceLabel: Record<LogSource, Label> = {
  file: msg("File"),
  sentry: "Sentry",
  datadog: "Datadog",
  cloudWatch: "CloudWatch",
  jaeger: "Jaeger",
};
export const workspaceSourceLabel: Record<WorkspaceSource, Label> = { local: msg("Local"), gitHub: "GitHub", gitLab: "GitLab" };
export const historyKindLabel: Record<HistoryKind, Label> = { diagnosis: msg("Diagnosis"), webScan: msg("Web scan"), logs: "Logs" };
export const categoryLabel: Record<FindingCategory, string> = {
  headers: "Headers",
  tls: "TLS",
  cookies: "Cookies",
  cors: "CORS",
  performance: "Performance",
  config: "Config",
  dependency: "Dependency",
  exposure: "Exposure",
  injection: "Injection",
  console: "Console",
  availability: "Availability",
  accessibility: "Accessibility",
  rendering: "Rendering",
};

export const nodeKindLabel: Record<NodeKind, string> = {
  service: "Service",
  database: "Database",
  cache: "Cache",
  queue: "Queue",
  proxy: "Proxy",
  storage: "Storage",
  external: "External",
};
export const EDGE_ORIGINS: EdgeOrigin[] = ["config", "trace", "ai"];
export const edgeOriginLabel: Record<EdgeOrigin, Message> = { config: msg("From config"), trace: msg("From traces"), ai: msg("Inferred by AI") };

export const confidenceLabel: Record<Confidence, Message> = { high: msg("High confidence"), medium: msg("Medium confidence"), low: msg("Low confidence") };

export const patchStatusLabel: Record<PatchStatus, { name: Message; why: Message | null }> = {
  applies: { name: msg("Applies to the current file"), why: null },
  breaksFile: {
    name: msg("Would break the file"),
    why: msg("The edit fits the current file, but afterwards the file no longer parses or its brackets do not match. AI may have repeated lines that are already there. Use the diff as a hint and edit by hand"),
  },
  searchNotFound: {
    name: msg("Original code not found"),
    why: msg("The code AI quoted is not in the current file. The file may have changed, or AI copied it wrong, so the app made no diff"),
  },
  ambiguous: {
    name: msg("Original code found more than once"),
    why: msg("The code AI quoted occurs in more than one place. The app does not guess which one to change, so open the file and choose"),
  },
  touchesRedacted: {
    name: msg("Touches a redacted value"),
    why: msg("The place to change holds a value replaced by [REDACTED]. Using the diff as it is would lose the real value, so edit by hand with the real file open"),
  },
  fileMissing: { name: msg("No such file"), why: msg("This file is not in the workspace used for the diagnosis") },
  unreadable: { name: msg("File could not be read"), why: msg("The file is not UTF-8 text or is larger than 1 MB, so a diff would not match it. Edit by hand following what AI suggested") },
  outsideWorkspace: { name: msg("Outside the workspace"), why: msg("The path points outside the opened folder. The app neither reads that file nor makes a diff for it") },
};

export const verdictLabel: Record<TokenVerdict, Message> = {
  readOnly: msg("Read-only"),
  hasWrite: msg("Can write"),
  unknown: msg("Permissions unknown"),
  invalid: msg("Token not accepted"),
};

export function connectorLabel(c: ConnectorConfig): string {
  switch (c.kind) {
    case "sentry":
      return `Sentry · ${c.organization}${c.project ? `/${c.project}` : ""}`;
    case "datadog":
      return `Datadog · ${c.query || c.site}`;
    case "cloudWatch":
      return `CloudWatch · ${c.logGroup}`;
    case "jaeger":
      return `Jaeger · ${c.service}`;
  }
}
