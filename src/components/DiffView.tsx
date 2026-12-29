import { type DiffLine, parseDiff } from "../lib/diff";

const SIGN: Record<DiffLine["kind"], string> = { add: "+", del: "-", context: "", note: "" };

export function DiffView({ diff, label }: { diff: string; label: string }) {
  return (
    <div role="group" aria-label={label} className="border border-line bg-panel">
      {parseDiff(diff).map((hunk, i) => (
        <div key={i}>
          <p className="diff-head mono border-b border-line bg-sunk px-2 py-0.5 text-ink-3 [&:not(:first-child)]:border-t">{hunk.header}</p>
          {hunk.lines.map((line, j) => (
            <DiffRow key={j} line={line} />
          ))}
        </div>
      ))}
    </div>
  );
}

/** Line numbers are null for an edit that could not be placed in the file. */
type Row = DiffLine | { kind: "add"; newNo: null; text: string } | { kind: "del"; oldNo: null; text: string };

export function DiffRow({ line }: { line: Row }) {
  return (
    <div className="diff-row" data-kind={line.kind}>
      <span className="no">{"oldNo" in line ? line.oldNo : ""}</span>
      <span className="no">{"newNo" in line ? line.newNo : ""}</span>
      <span className="sign text-center">{SIGN[line.kind]}</span>
      <span className={`text ${line.kind === "note" ? "text-ink-3 italic" : ""}`}>{line.text || " "}</span>
    </div>
  );
}
