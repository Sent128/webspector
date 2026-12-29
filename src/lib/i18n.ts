// Text for people. Code holds the English text, and `locales/<language>.json` maps it to a
// translation. The Rust core uses the same files, and `i18n.test.ts` finds missing entries.
import thai from "../../locales/th.json";
import type { Language } from "../types/generated/Language";
import type { Message } from "../types/generated/Message";

type Value = string | number | Message;
/** A name such as "Sentry" is the same in every language, so tables hold it as plain text. */
export type Label = string | Message;

const TRANSLATIONS: Record<Language, Record<string, string>> = { english: {}, thai };
/** For dates and the `lang` attribute. */
const TAG: Record<Language, string> = { english: "en-GB", thai: "th-TH-u-ca-gregory" };
/** Each language in its own words, so people can find it whatever the app shows now. */
export const LANGUAGES: { value: Language; label: string; tag: string }[] = [
  { value: "english", label: "English", tag: "en" },
  { value: "thai", label: "ไทย", tag: "th" },
];

let current: Language = "english";
export const language = () => current;
export const localeTag = () => TAG[current];

/** Text on screen changes when its component renders again, so call this while the app root renders. */
export function setLanguage(next: Language) {
  current = next;
}

/** Text to translate later, for tables and state that outlive a change of language. */
export function msg(text: string, params: Record<string, Value> = {}): Message {
  return { text, params: Object.fromEntries(Object.entries(params).map(([name, v]) => [name, typeof v === "number" ? String(v) : v])) };
}

export function t(message: string | Message, params: Record<string, Value> = {}): string {
  const { text, params: values } = typeof message === "string" ? { text: message, params } : message;
  return (TRANSLATIONS[current][text] ?? text).replace(/\{(\w+)\}/g, (hole, name: string) => {
    const value = values[name];
    if (value === undefined) return hole;
    return typeof value === "object" ? t(value) : String(value);
  });
}

const integer = new Intl.NumberFormat("en-US");

/** Text with a `{count}`. English has one form for 1 and another for the rest. */
export function tn(count: number, one: string, other: string, params: Record<string, Value> = {}): string {
  return t(count === 1 ? one : other, { count: integer.format(count), ...params });
}
