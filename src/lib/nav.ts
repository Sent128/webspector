export type SettingsSection = "ai" | "privacy" | "connectors" | "secrets";

export type Route =
  | { page: "dashboard" }
  | { page: "scan"; id?: string | null }
  | { page: "logs"; id?: string | null }
  | { page: "workspace" }
  | { page: "diagnose" }
  | { page: "reports"; id?: string | null }
  | { page: "settings"; section?: SettingsSection };

export type Page = Route["page"];

export const PAGES: { page: Page; label: string }[] = [
  { page: "dashboard", label: "ภาพรวม" },
  { page: "scan", label: "สแกนเว็บ" },
  { page: "logs", label: "Logs" },
  { page: "workspace", label: "Workspace" },
  { page: "diagnose", label: "วินิจฉัย" },
  { page: "reports", label: "รายงาน" },
  { page: "settings", label: "ตั้งค่า" },
];
