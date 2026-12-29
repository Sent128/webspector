export type DiffLine =
  | { kind: "context"; oldNo: number; newNo: number; text: string }
  | { kind: "add"; newNo: number; text: string }
  | { kind: "del"; oldNo: number; text: string }
  | { kind: "note"; text: string };

export interface Hunk {
  header: string;
  lines: DiffLine[];
}

const HUNK = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/;

/**
 * Reads the hunks of a one-file unified diff. The counts in each hunk header decide where it ends,
 * so a removed line that itself starts with `--` is not mistaken for a file header.
 */
export function parseDiff(diff: string): Hunk[] {
  const hunks: Hunk[] = [];
  let hunk: Hunk | null = null;
  let oldNo = 0;
  let newNo = 0;
  let oldLeft = 0;
  let newLeft = 0;

  for (const raw of diff.split("\n")) {
    const line = raw.endsWith("\r") ? raw.slice(0, -1) : raw;
    if (hunk && line.startsWith("\\")) {
      hunk.lines.push({ kind: "note", text: line.slice(1).trim() });
      continue;
    }
    if (hunk && (oldLeft > 0 || newLeft > 0)) {
      const text = line.slice(1);
      if (line.startsWith("+")) {
        hunk.lines.push({ kind: "add", newNo: newNo++, text });
        newLeft--;
      } else if (line.startsWith("-")) {
        hunk.lines.push({ kind: "del", oldNo: oldNo++, text });
        oldLeft--;
      } else {
        hunk.lines.push({ kind: "context", oldNo: oldNo++, newNo: newNo++, text });
        oldLeft--;
        newLeft--;
      }
      continue;
    }
    const header = HUNK.exec(line);
    if (header) {
      hunk = { header: line, lines: [] };
      hunks.push(hunk);
      oldNo = Number(header[1]);
      oldLeft = Number(header[2] ?? 1);
      newNo = Number(header[3]);
      newLeft = Number(header[4] ?? 1);
    }
  }
  return hunks;
}

export function countChanges(hunks: Hunk[]): { added: number; removed: number } {
  const lines = hunks.flatMap((h) => h.lines);
  return { added: lines.filter((l) => l.kind === "add").length, removed: lines.filter((l) => l.kind === "del").length };
}
