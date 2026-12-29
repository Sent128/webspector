import { expect, test } from "vitest";
import { fixtures } from "../../scripts/fixtures";
import type { Resource } from "../hooks/useResource";
import type { Destination } from "../types/generated/Destination";
import type { Settings } from "../types/generated/Settings";
import { destinationKey, readiness } from "./provider";

const { settings, destinations } = fixtures;
const ready = <T,>(data: T): Resource<T> => ({ status: "ready", data });
const key = ready([{ slot: "anthropic" as const, present: true }]);
const failed = (kind: "offlineBlocked" | "network"): Resource<Destination> => ({ status: "error", error: { kind, message: { text: "", params: {} } } });
const kind = (change: Partial<Settings>, secrets = key, place: Resource<Destination> = ready(destinations.accept)) => readiness({ ...settings, ...change }, secrets, place).kind;

test("the first thing that stops a payload is named", () => {
  expect(kind({})).toBe("ready");
  expect(kind({ offline: true })).toBe("offline");
  expect(kind({}, ready([]))).toBe("missingKey");
  expect(kind({ models: { ...settings.models, anthropic: " " } })).toBe("noModel");
  expect(kind({}, key, ready(destinations.refuse))).toBe("retention");
});

test("a local server that forwards to a cloud is blocked offline, and one that is not running is not a problem yet", () => {
  const ollama = { provider: "ollama" as const, offline: true };
  expect(kind(ollama, key, failed("offlineBlocked"))).toBe("offline");
  expect(kind(ollama, key, failed("network"))).toBe("ready");
  expect(kind({}, { status: "loading" }, { status: "loading" })).toBe("ready");
});

test("the destination is checked again when something that decides it changes, and only then", () => {
  const same = (change: Partial<Settings>) => destinationKey({ ...settings, ...change }) === destinationKey(settings);
  expect(same({ language: "thai", maxPayloadTokens: 1 })).toBe(true);
  expect(same({ retention: { ...settings.retention, anthropic: "refuse" } })).toBe(false);
  expect(same({ models: { ...settings.models, anthropic: "x" } })).toBe(false);
  expect(same({ provider: "ollama" })).toBe(false);
});
