import { afterEach, expect, test } from "vitest";
import thai from "../../locales/th.json";
import { formatDateTime } from "./format";
import { msg, setLanguage, t, tn } from "./i18n";

const rust = import.meta.glob<string>(["../../src-tauri/src/**/*.rs", "!../../src-tauri/src/i18n.rs"], { query: "?raw", import: "default", eager: true });
const web = import.meta.glob<string>(["../**/*.{ts,tsx}", "../../scripts/fixtures.ts", "!../**/*.test.ts"], { query: "?raw", import: "default", eager: true });

const STRING = String.raw`"((?:[^"\\]|\\.)*)"`;
const unquote = (literal: string) => JSON.parse(`"${literal}"`) as string;
const all = (source: string, pattern: string) => [...source.matchAll(new RegExp(pattern, "g"))].flatMap((m) => m.slice(1).map(unquote));

/** Every English text in the code that people can see, and the file it is in. */
function textsInCode(): Map<string, string> {
  const found = new Map<string, string>();
  for (const [file, source] of Object.entries(rust)) {
    const code = source.split("\n#[cfg(test)]\nmod tests {")[0] ?? "";
    // The table in `rules!` holds a title, a detail and a fix per rule, one on each line.
    const table = file.endsWith("iac/rules.rs") ? all(code, String.raw`\n        ${STRING}(?=[,;]\n)`) : [];
    if (!file.endsWith("tests.rs")) for (const text of [...all(code, String.raw`\btr!\(\s*${STRING}`), ...table]) found.set(text, file);
  }
  for (const [file, source] of Object.entries(web)) {
    for (const text of [...all(source, String.raw`\b(?:t|msg)\(\s*${STRING}`), ...all(source, String.raw`\btn\([^"]*${STRING},\s*${STRING}`)]) found.set(text, file);
  }
  return found;
}

const catalog: Record<string, string> = thai;
const code = textsInCode();
const holes = (text: string) => [...text.matchAll(/\{\w+\}/g)].map((m) => m[0]).sort();

test("every text in the code has a translation, and no translation is left over", () => {
  expect(code.size).toBeGreaterThan(500);
  expect([...code].filter(([text]) => !(text in catalog)).map(([text, file]) => `${file}: ${text}`)).toEqual([]);
  expect(Object.keys(catalog).filter((text) => !code.has(text))).toEqual([]);
});

test("a translation has the same values to fill in as the English text", () => {
  for (const [english, translated] of Object.entries(catalog)) expect(holes(translated), english).toEqual(holes(english));
});

afterEach(() => setLanguage("english"));

test("text, nested messages, plurals and dates follow the language", () => {
  const error = msg("Could not fetch metrics from CloudWatch: {error}", { error: msg("The certificate has expired") });
  const seen = () => [t(error), tn(1, "{count} finding", "{count} findings"), tn(1200, "{count} finding", "{count} findings"), formatDateTime("2026-12-29T12:00:00Z").replace(/\d\d:\d\d/, "")];
  expect(seen()).toEqual(["Could not fetch metrics from CloudWatch: The certificate has expired", "1 finding", "1,200 findings", "29 Dec 2026, "]);
  setLanguage("thai");
  expect(seen()).toEqual(["ดึง metric จาก CloudWatch ไม่ได้: certificate หมดอายุแล้ว", "1 รายการ", "1,200 รายการ", "29 ธ.ค. 2026 "]);
});

test("text from outside the app stays as it is", () => {
  setLanguage("thai");
  expect(t(msg("raw {x} text"))).toBe("raw {x} text");
  expect(t("{path}: could not be read: {reason}", { path: "a{reason}", reason: "$& bad" })).toContain("$& bad");
});
