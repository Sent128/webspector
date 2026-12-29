import { expect, test } from "vitest";
import { splitPlaceholders } from "./placeholders";

const redacted = (text: string) => splitPlaceholders(text).filter((s) => s.type === "redacted").map((s) => s.text);

test("marks placeholders with and without a tag", () => {
  expect(splitPlaceholders("user=[REDACTED_EMAIL:3fa1] key=[REDACTED_API_KEY]")).toEqual([
    { type: "text", text: "user=" },
    { type: "redacted", text: "[REDACTED_EMAIL:3fa1]" },
    { type: "text", text: " key=" },
    { type: "redacted", text: "[REDACTED_API_KEY]" },
  ]);
});

test("neighbouring placeholders stay separate", () => {
  expect(redacted("[REDACTED_JWT:b27e][REDACTED_PHONE:91c0]")).toEqual(["[REDACTED_JWT:b27e]", "[REDACTED_PHONE:91c0]"]);
});

test("look-alikes are plain text", () => {
  expect(redacted("[REDACTED] [REDACTED_] [redacted_email:3fa1] [REDACTED_EMAIL:zz]")).toEqual([]);
});

test("the segments always add up to the original text", () => {
  for (const text of ["", "ไม่มีอะไร", "[REDACTED_EMAIL:3fa1]", "ก [REDACTED_EMAIL:3fa1] ข\n[REDACTED_JWT:0000]"]) {
    expect(splitPlaceholders(text).map((s) => s.text).join("")).toBe(text);
  }
});
