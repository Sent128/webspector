const LOCALE = "th-TH-u-ca-gregory";
const integer = new Intl.NumberFormat("en-US");
const metric = new Intl.NumberFormat("en-US", { maximumSignificantDigits: 4, notation: "compact" });
const dateTime = new Intl.DateTimeFormat(LOCALE, { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
const dateOnly = new Intl.DateTimeFormat(LOCALE, { day: "numeric", month: "short", year: "numeric" });
const logTime = new Intl.DateTimeFormat(LOCALE, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });

const shortTime = new Intl.DateTimeFormat(LOCALE, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", hour12: false });

export const formatShortTime = (iso: string) => shortTime.format(new Date(iso));
export const formatCount = (n: number) => integer.format(n);
/** Metric values run from fractions to billions, so keep four significant digits. */
export const formatMetric = (n: number) => metric.format(n);
export const formatDateTime = (iso: string) => dateTime.format(new Date(iso));
export const formatDate = (iso: string) => dateOnly.format(new Date(iso));
export const formatLogTime = (iso: string) => logTime.format(new Date(iso));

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
