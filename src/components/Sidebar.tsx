import { useApp } from "../hooks/useApp";
import { useAction } from "../hooks/useAction";
import { useElapsed } from "../hooks/useElapsed";
import { isBusy } from "../lib/diagnose";
import { formatElapsed } from "../lib/format";
import { LANGUAGES, t } from "../lib/i18n";
import { providerLabel } from "../lib/labels";
import { PAGES } from "../lib/nav";
import { configuredHost, hostOf, isCloud, readiness } from "../lib/provider";

export function Sidebar() {
  const { page, go, diagnose } = useApp();
  return (
    <div className="no-print flex min-h-0 flex-col border-r border-line bg-side">
      <div className="flex items-center gap-2.5 px-5 pt-6 pb-5">
        <svg width="26" height="26" viewBox="0 0 1024 1024" aria-hidden="true">
          <rect x="64" y="64" width="896" height="896" rx="200" fill="#12201d" stroke="var(--line)" strokeWidth="24" />
          <path d="M212 540h140l70-190 120 400 92-300 46 90h132" fill="none" stroke="#5fd3b0" strokeWidth="64" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
        <span className="text-lg font-semibold tracking-tight">Webspector</span>
      </div>
      <nav aria-label={t("Main pages")} className="min-h-0 flex-1 overflow-y-auto">
        {PAGES.map((p) => (
          <button
            key={p.page}
            type="button"
            aria-current={p.page === page ? "page" : undefined}
            onClick={() => go({ page: p.page })}
            className="flex w-full items-center justify-between border-l-3 border-transparent py-1.5 pr-4 pl-[17px] text-left text-base text-ink-2 -outline-offset-2 hover:bg-bg hover:text-ink aria-[current]:border-accent aria-[current]:bg-bg aria-[current]:font-semibold aria-[current]:text-ink"
          >
            {t(p.label)}
            {p.page === "diagnose" && isBusy(diagnose) && "startedAt" in diagnose && <RunningClock startedAt={diagnose.startedAt} />}
            {p.page === "diagnose" && diagnose.step === "done" && page !== "diagnose" && page !== "reports" && <span className="text-xs text-accent">{t("Done")}</span>}
          </button>
        ))}
      </nav>
      <Destination />
    </div>
  );
}

function RunningClock({ startedAt }: { startedAt: number }) {
  return (
    <span className="text-xs font-normal text-accent tabular-nums">
      <span className="sr-only">{t("Diagnosing")} </span>
      {formatElapsed(useElapsed(startedAt))}
    </span>
  );
}

/** Always on screen, so nobody has to open settings to know where data would go. */
function Destination() {
  const { settings, secrets, destination, active, go } = useApp();
  const model = settings.models[settings.provider];
  const problem = {
    ready: null,
    noModel: t("No model chosen"),
    offline: t("Blocked by offline mode"),
    missingKey: t("No API key"),
    retention: t("Not allowed to keep data"),
  }[readiness(settings, secrets, destination).kind];
  // Ollama on this computer can forward a model to its cloud.
  const place = destination.status === "ready" ? destination.data : null;
  const leaves = isCloud(settings.provider) || place?.isLocal === false;
  const host = place && !place.isLocal ? hostOf(place.address) : configuredHost(settings);
  return (
    <div className="border-t border-line py-3 text-xs">
      <button type="button" onClick={() => go({ page: "workspace" })} className="block w-full px-5 py-1.5 text-left -outline-offset-2 hover:bg-bg">
        <span className="block text-ink-3">Workspace</span>
        <span className="block truncate font-medium">{active ? active.label : t("None open")}</span>
      </button>
      <button type="button" onClick={() => go({ page: "settings", section: "ai" })} className="block w-full px-5 py-1.5 text-left -outline-offset-2 hover:bg-bg">
        <span className="block text-ink-3">{t("AI destination")}</span>
        <span className="block truncate font-medium">
          {leaves ? `Cloud · ${providerLabel[settings.provider]}` : providerLabel[settings.provider]}
        </span>
        {!isCloud(settings.provider) && <span className="mono block truncate text-xs text-ink-2">{host}</span>}
        {problem ? <span className="block font-medium text-high">{problem}</span> : <span className="mono block truncate text-xs text-ink-2">{model}</span>}
      </button>
      <button type="button" onClick={() => go({ page: "settings", section: "privacy" })} className="block w-full px-5 py-1.5 text-left -outline-offset-2 hover:bg-bg">
        <span className="block text-ink-3">{t("Connection")}</span>
        <span className="block font-medium">{settings.offline ? t("Offline mode") : t("Online")}</span>
      </button>
      <LanguageSwitch />
    </div>
  );
}

function LanguageSwitch() {
  const { settings, changeLanguage } = useApp();
  const { start, running } = useAction(changeLanguage);
  return (
    <div role="group" aria-label={t("Language")} className="flex gap-3 px-5 pt-1.5">
      {LANGUAGES.map(({ value, label, tag }) => (
        <button
          key={value}
          type="button"
          lang={tag}
          aria-pressed={value === settings.language}
          disabled={running}
          onClick={() => start(value)}
          className="border-b-2 border-transparent py-0.5 text-ink-2 hover:text-ink aria-pressed:border-accent aria-pressed:font-semibold aria-pressed:text-ink"
        >
          {label}
        </button>
      ))}
    </div>
  );
}
