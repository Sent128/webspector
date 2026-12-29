import type { AgentKind } from "../types/generated/AgentKind";
import type { Confidence } from "../types/generated/Confidence";
import type { ConnectorConfig } from "../types/generated/ConnectorConfig";
import type { EdgeOrigin } from "../types/generated/EdgeOrigin";
import type { EventKind } from "../types/generated/EventKind";
import type { FindingCategory } from "../types/generated/FindingCategory";
import type { HistoryKind } from "../types/generated/HistoryKind";
import type { LogLevel } from "../types/generated/LogLevel";
import type { LogSource } from "../types/generated/LogSource";
import type { NodeKind } from "../types/generated/NodeKind";
import type { PatchStatus } from "../types/generated/PatchStatus";
import type { ProviderKind } from "../types/generated/ProviderKind";
import type { RedactionKind } from "../types/generated/RedactionKind";
import type { Severity } from "../types/generated/Severity";
import type { TokenVerdict } from "../types/generated/TokenVerdict";
import type { WorkspaceSource } from "../types/generated/WorkspaceSource";

/** Worst first. */
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
export const severityLabel: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

export const AGENTS: AgentKind[] = ["bugTriage", "architecture", "security"];
export const agentLabel: Record<AgentKind, { name: string; does: string; needs: string }> = {
  bugTriage: {
    name: "หาต้นตอบัค",
    does: "จับคู่ stack trace กับโค้ดและ commit ล่าสุด อธิบาย root cause และเสนอ patch",
    needs: "ต้องมี logs ถ้ามี workspace จะชี้บรรทัดในโค้ดได้",
  },
  architecture: {
    name: "วิเคราะห์สถาปัตยกรรม",
    does: "วาดผังระบบ หา bottleneck และ single point of failure",
    needs: "ต้องมี workspace หรือ logs ที่มี trace",
  },
  security: {
    name: "ตรวจความปลอดภัย",
    does: "จัดลำดับความเสี่ยงจากผลสแกน config และ dependency",
    needs: "ต้องมีผลสแกนเว็บหรือ workspace",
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

export const redactionLabel: Record<RedactionKind, string> = {
  privateKey: "Private key",
  awsCredential: "AWS credential",
  jwt: "JWT",
  apiKey: "API key",
  password: "Password",
  connectionString: "Connection string",
  highEntropy: "สตริงสุ่ม",
  cookie: "Cookie",
  email: "อีเมล",
  phone: "เบอร์โทร",
  internalIp: "IP ภายใน",
  nationalId: "เลขบัตรประชาชน",
  creditCard: "เลขบัตรเครดิต",
  custom: "กฎที่เพิ่มเอง",
};

export const levelLabel: Record<LogLevel, string> = { fatal: "FATAL", error: "ERROR", warn: "WARN" };
export const levelSeverity: Record<LogLevel, Severity> = { fatal: "critical", error: "high", warn: "medium" };
export const eventKindLabel: Record<EventKind, string> = {
  error: "Error",
  httpServerError: "HTTP 5xx",
  slowQuery: "Slow query",
};
export const logSourceLabel: Record<LogSource, string> = {
  file: "ไฟล์",
  sentry: "Sentry",
  datadog: "Datadog",
  cloudWatch: "CloudWatch",
  jaeger: "Jaeger",
};
export const workspaceSourceLabel: Record<WorkspaceSource, string> = { local: "ในเครื่อง", gitHub: "GitHub", gitLab: "GitLab" };
export const historyKindLabel: Record<HistoryKind, string> = { diagnosis: "ผลวินิจฉัย", webScan: "สแกนเว็บ", logs: "Logs" };
export const categoryLabel: Record<FindingCategory, string> = {
  headers: "Headers",
  tls: "TLS",
  cookies: "Cookies",
  cors: "CORS",
  performance: "Performance",
  config: "Config",
  dependency: "Dependency",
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
export const edgeOriginLabel: Record<EdgeOrigin, string> = { config: "จาก config", trace: "จาก trace", ai: "AI อนุมาน" };

export const confidenceLabel: Record<Confidence, string> = { high: "ความมั่นใจสูง", medium: "ความมั่นใจปานกลาง", low: "ความมั่นใจต่ำ" };

export const patchStatusLabel: Record<PatchStatus, { name: string; why: string }> = {
  applies: { name: "ใช้กับไฟล์ปัจจุบันได้", why: "" },
  searchNotFound: {
    name: "หาโค้ดเดิมไม่เจอ",
    why: "โค้ดที่ AI อ้างไม่มีในไฟล์ปัจจุบัน ไฟล์อาจเปลี่ยนไปแล้ว หรือ AI คัดลอกมาไม่ตรง แอปจึงไม่สร้าง diff",
  },
  ambiguous: {
    name: "เจอโค้ดเดิมหลายที่",
    why: "โค้ดที่ AI อ้างมีมากกว่าหนึ่งจุดในไฟล์ แอปไม่เดาว่าต้องแก้จุดไหน ให้เปิดไฟล์แล้วเลือกจุดเอง",
  },
  touchesRedacted: {
    name: "แตะค่าที่ถูกปิดบัง",
    why: "จุดที่จะแก้มีค่าที่ถูกแทนด้วย [REDACTED] ถ้าใช้ diff ตรงๆ ค่าจริงจะหาย ให้แก้เองโดยดูค่าจริงในไฟล์",
  },
  fileMissing: { name: "ไม่มีไฟล์นี้", why: "ไม่พบไฟล์นี้ใน workspace ที่ใช้วินิจฉัย" },
  unreadable: { name: "อ่านไฟล์นี้ไม่ได้", why: "ไฟล์ไม่ใช่ข้อความ UTF-8 หรือใหญ่เกิน 1 MB diff ที่สร้างจะไม่ตรงกับไฟล์จริง ให้แก้เองตามที่ AI เสนอ" },
  outsideWorkspace: { name: "อยู่นอก workspace", why: "path ชี้ออกนอกโฟลเดอร์ที่เปิดไว้ แอปไม่อ่านและไม่สร้าง diff ให้ไฟล์นั้น" },
};

export const verdictLabel: Record<TokenVerdict, string> = {
  readOnly: "อ่านอย่างเดียว",
  hasWrite: "มีสิทธิ์เขียน",
  unknown: "ตรวจสิทธิ์ไม่ได้",
  invalid: "token ใช้ไม่ได้",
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
