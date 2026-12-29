export type Segment = { type: "text"; text: string } | { type: "redacted"; text: string };

const PLACEHOLDER = /\[REDACTED_[A-Z_]+(?::[0-9a-f]+)?\]/g;

/** Splits text at the redaction placeholders the core writes, such as `[REDACTED_API_KEY:3fa1]`. */
export function splitPlaceholders(text: string): Segment[] {
  const segments: Segment[] = [];
  let at = 0;
  for (const match of text.matchAll(PLACEHOLDER)) {
    if (match.index > at) segments.push({ type: "text", text: text.slice(at, match.index) });
    segments.push({ type: "redacted", text: match[0] });
    at = match.index + match[0].length;
  }
  if (at < text.length) segments.push({ type: "text", text: text.slice(at) });
  return segments;
}
