import type { AppError } from "../types/generated/AppError";
import type { Message } from "../types/generated/Message";
import { msg } from "./i18n";
import type { Route } from "./nav";

export interface NextStep {
  title: Message;
  hint: Message;
  link: { label: Message; route: Route } | null;
}

export const nextStep: Record<AppError["kind"], NextStep> = {
  invalid: { title: msg("That input cannot be used"), hint: msg("Fix what the details below say, then try again"), link: null },
  offlineBlocked: {
    title: msg("Offline mode blocked this connection"),
    hint: msg("Nothing left this computer. To connect, turn offline mode off first"),
    link: { label: msg("Go to offline mode settings"), route: { page: "settings", section: "privacy" } },
  },
  retentionBlocked: {
    title: msg("Your settings do not allow this provider to keep data"),
    hint: msg("Nothing was sent. Choose what the provider may do with your data, or use a model on this computer"),
    link: { label: msg("Go to AI settings"), route: { page: "settings", section: "ai" } },
  },
  circuitOpen: {
    title: msg("Requests to this host are paused for now"),
    hint: msg("The host failed several times in a row, so the app stopped to avoid adding load on production. Wait a moment, then try again"),
    link: null,
  },
  missingSecret: {
    title: msg("A key or token is missing"),
    hint: msg("Add it to this computer's keychain first, then try again"),
    link: { label: msg("Go to Keys and tokens"), route: { page: "settings", section: "secrets" } },
  },
  unauthorized: {
    title: msg("This key or token was rejected"),
    hint: msg("It may have expired, been revoked or lack permissions. Check its permissions or add a new one"),
    link: { label: msg("Go to Keys and tokens"), route: { page: "settings", section: "secrets" } },
  },
  network: { title: msg("Could not connect"), hint: msg("Check the URL, internet connection, VPN and firewall. For Ollama, check that it is running"), link: null },
  upstream: { title: msg("The answer that came back cannot be used"), hint: msg("Try again. If it keeps happening, see the details below"), link: null },
  storage: { title: msg("Could not read or write data on this computer"), hint: msg("Check free disk space and file permissions"), link: null },
  notFound: { title: msg("Not found"), hint: msg("It may have been deleted or moved"), link: null },
};
