import type { ProviderKind } from "../types/generated/ProviderKind";
import type { SecretSlot } from "../types/generated/SecretSlot";
import type { SecretStatus } from "../types/generated/SecretStatus";
import type { Settings } from "../types/generated/Settings";

/** The vendors that only exist off this machine, with the slot that holds their key. */
const CLOUD_KEY: Partial<Record<ProviderKind, SecretSlot>> = { anthropic: "anthropic", openAi: "openAi", gemini: "gemini" };

export type Readiness = { kind: "ready" } | { kind: "noModel" } | { kind: "offline" } | { kind: "missingKey" };

export const isCloud = (provider: ProviderKind) => provider in CLOUD_KEY;

/** `secrets` is null while the keychain has not answered, and an unknown key is not a missing one. */
export function readiness(settings: Settings, secrets: SecretStatus[] | null): Readiness {
  const slot = CLOUD_KEY[settings.provider];
  if (slot && settings.offline) return { kind: "offline" };
  if (slot && secrets && !secrets.some((s) => s.slot === slot && s.present)) return { kind: "missingKey" };
  if (settings.models[settings.provider].trim() === "") return { kind: "noModel" };
  return { kind: "ready" };
}

/** Where the configured provider answers. The preview screen shows the core's own answer before anything is sent. */
export function configuredHost(settings: Settings): string {
  if (settings.provider === "ollama") return hostOf(settings.ollamaUrl);
  if (settings.provider === "openAiCompatible") return hostOf(settings.openAiCompatibleUrl);
  return "Cloud";
}

function hostOf(url: string): string {
  return URL.canParse(url) ? new URL(url).host : url;
}
