import { type Label, msg } from "./i18n";

export type SettingsSection = "ai" | "privacy" | "connectors" | "secrets";

export type Route =
  | { page: "dashboard" }
  | { page: "scan"; id?: string | null }
  | { page: "qa" }
  | { page: "logs"; id?: string | null }
  | { page: "workspace" }
  | { page: "diagnose" }
  | { page: "reports"; id?: string | null }
  | { page: "settings"; section?: SettingsSection };

export type Page = Route["page"];

export const PAGES: { page: Page; label: Label }[] = [
  { page: "dashboard", label: msg("Overview") },
  { page: "scan", label: msg("Web scan") },
  { page: "qa", label: msg("QA test") },
  { page: "logs", label: "Logs" },
  { page: "workspace", label: "Workspace" },
  { page: "diagnose", label: msg("Diagnose") },
  { page: "reports", label: msg("Reports") },
  { page: "settings", label: msg("Settings") },
];
