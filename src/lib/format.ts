import { localeTag } from "./i18n";

const integer = new Intl.NumberFormat("en-US");
const metric = new Intl.NumberFormat("en-US", { maximumSignificantDigits: 4, notation: "compact" });

export const formatCount = (n: number) => integer.format(n);
/** Metric values run from fractions to billions, so keep four significant digits. */
export const formatMetric = (n: number) => metric.format(n);

/** Making a formatter is slow, and long tables use one per row. */
const formatters = new Map<string, Intl.DateTimeFormat>();
function formatWith(name: string, options: Intl.DateTimeFormatOptions) {
  return (iso: string) => {
    const key = `${localeTag()} ${name}`;
    const formatter = formatters.get(key) ?? new Intl.DateTimeFormat(localeTag(), options);
    formatters.set(key, formatter);
    return formatter.format(new Date(iso));
  };
}
const DAY = { day: "numeric", month: "short" } as const;
const MINUTE = { hour: "2-digit", minute: "2-digit", hour12: false } as const;
export const formatShortTime = formatWith("short", { ...DAY, ...MINUTE });
export const formatDateTime = formatWith("dateTime", { ...DAY, year: "numeric", ...MINUTE });
export const formatDate = formatWith("date", { ...DAY, year: "numeric" });
export const formatLogTime = formatWith("log", { ...DAY, ...MINUTE, second: "2-digit" });

export function formatMs(ms: number): string {
  if (ms >= 10_000) return `${(ms / 1000).toFixed(1)} s`;
  return `${integer.format(Math.round(ms))} ms`;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

/** Minutes and seconds, such as `1:05`. */
export function formatElapsed(ms: number): string {
  const seconds = Math.max(0, Math.floor(ms / 1000));
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
}

export const shortCommit = (id: string) => id.slice(0, 8);

/** People paste bare hosts. The scan needs a scheme. */
export function normalizeUrl(input: string): string {
  const text = input.trim();
  return text === "" || /^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : `https://${text}`;
}
