import type { Resource } from "../hooks/useResource";
import type { Destination } from "../types/generated/Destination";
import type { ProviderKind } from "../types/generated/ProviderKind";
import type { SecretSlot } from "../types/generated/SecretSlot";
import type { SecretStatus } from "../types/generated/SecretStatus";
import type { Settings } from "../types/generated/Settings";

/** The vendors that only exist off this machine, with the slot that holds their key. */
const CLOUD_KEY: Partial<Record<ProviderKind, SecretSlot>> = { anthropic: "anthropic", openAi: "openAi", gemini: "gemini" };

export type Readiness = { kind: "ready" } | { kind: "noModel" } | { kind: "offline" } | { kind: "missingKey" } | { kind: "retention" };

export const isCloud = (provider: ProviderKind) => provider in CLOUD_KEY;

/** What cannot be told yet, such as while the keychain or Ollama has not answered, is not a problem. */
export function readiness(settings: Settings, secrets: Resource<SecretStatus[]>, destination: Resource<Destination>): Readiness {
  const slot = CLOUD_KEY[settings.provider];
  if ((slot && settings.offline) || (destination.status === "error" && destination.error.kind === "offlineBlocked")) return { kind: "offline" };
  if (slot && secrets.status === "ready" && !secrets.data.some((s) => s.slot === slot && s.present)) return { kind: "missingKey" };
  if (settings.models[settings.provider].trim() === "") return { kind: "noModel" };
  if (destination.status === "ready" && destination.data.blocked) return { kind: "retention" };
  return { kind: "ready" };
}

export function hostOf(url: string): string {
  return URL.canParse(url) ? new URL(url).host : url;
}

/** Where the configured server answers. A cloud vendor is known by its name instead. */
export function configuredHost(settings: Settings): string | null {
  if (settings.provider === "ollama") return hostOf(settings.ollamaUrl);
  if (settings.provider === "openAiCompatible") return hostOf(settings.openAiCompatibleUrl);
  return null;
}

/** The part of the settings that decides where a payload goes. */
export const destinationKey = (s: Settings) =>
  JSON.stringify([s.provider, s.models[s.provider], s.retention[s.provider], s.offline, configuredHost(s)]);
