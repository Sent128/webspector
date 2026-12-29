import { expect, test } from "vitest";
import { countChanges, parseDiff } from "./diff";

test("numbers old and new lines separately", () => {
  const [hunk] = parseDiff("--- a/x.ts\n+++ b/x.ts\n@@ -10,3 +10,4 @@ fn\n keep\n-old\n+new\n+more\n tail\n");
  expect(hunk?.header).toBe("@@ -10,3 +10,4 @@ fn");
  expect(hunk?.lines).toEqual([
    { kind: "context", oldNo: 10, newNo: 10, text: "keep" },
    { kind: "del", oldNo: 11, text: "old" },
    { kind: "add", newNo: 11, text: "new" },
    { kind: "add", newNo: 12, text: "more" },
    { kind: "context", oldNo: 12, newNo: 13, text: "tail" },
  ]);
});

test("a removed SQL comment is a change, not a file header", () => {
  const [hunk] = parseDiff("--- a/q.sql\n+++ b/q.sql\n@@ -1,2 +1,2 @@\n--- drop later\n+++ keep\n select 1\n");
  expect(hunk?.lines.map((l) => [l.kind, l.text])).toEqual([
    ["del", "-- drop later"],
    ["add", "++ keep"],
    ["context", "select 1"],
  ]);
});

test("reads several hunks, one-line counts and a missing final newline", () => {
  const hunks = parseDiff("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n\\ No newline at end of file\n+b\n@@ -9,0 +10,1 @@\n+c\n");
  expect(hunks.map((h) => h.lines.map((l) => l.kind))).toEqual([["del", "note", "add"], ["add"]]);
  expect(countChanges(hunks)).toEqual({ added: 2, removed: 1 });
});

test("an empty context line that lost its leading space still counts", () => {
  const [hunk] = parseDiff("@@ -1,3 +1,3 @@\n a\n\n-b\n+c\n");
  expect(hunk?.lines.map((l) => l.kind)).toEqual(["context", "context", "del", "add"]);
});

test("text without hunks has no changes", () => {
  expect(parseDiff("")).toEqual([]);
});
