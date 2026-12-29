import { useApp } from "../hooks/useApp";
import { useElapsed } from "../hooks/useElapsed";
import { isBusy } from "../lib/diagnose";
import { formatElapsed } from "../lib/format";
import { providerLabel } from "../lib/labels";
import { PAGES } from "../lib/nav";
import { configuredHost, isCloud, readiness } from "../lib/provider";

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
      <nav aria-label="หน้าหลัก" className="min-h-0 flex-1 overflow-y-auto">
        {PAGES.map((p) => (
          <button
            key={p.page}
            type="button"
            aria-current={p.page === page ? "page" : undefined}
            onClick={() => go({ page: p.page })}
            className="flex w-full items-center justify-between border-l-3 border-transparent py-1.5 pr-4 pl-[17px] text-left text-base text-ink-2 -outline-offset-2 hover:bg-bg hover:text-ink aria-[current]:border-accent aria-[current]:bg-bg aria-[current]:font-semibold aria-[current]:text-ink"
          >
            {p.label}
            {p.page === "diagnose" && isBusy(diagnose) && "startedAt" in diagnose && <RunningClock startedAt={diagnose.startedAt} />}
            {p.page === "diagnose" && diagnose.step === "done" && page !== "diagnose" && page !== "reports" && <span className="text-xs text-accent">เสร็จแล้ว</span>}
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
      <span className="sr-only">กำลังวินิจฉัย </span>
      {formatElapsed(useElapsed(startedAt))}
    </span>
  );
}

/** Always on screen, so nobody has to open settings to know where data would go. */
function Destination() {
  const { settings, secrets, active, go } = useApp();
  const ready = readiness(settings, secrets.status === "ready" ? secrets.data : null);
  const model = settings.models[settings.provider];
  const problem = { ready: null, noModel: "ยังไม่ได้เลือก model", offline: "ถูกบล็อกโดยโหมดออฟไลน์", missingKey: "ยังไม่ได้ใส่ API key" }[ready.kind];
  return (
    <div className="border-t border-line py-3 text-xs">
      <button type="button" onClick={() => go({ page: "workspace" })} className="block w-full px-5 py-1.5 text-left -outline-offset-2 hover:bg-bg">
        <span className="block text-ink-3">Workspace</span>
        <span className="block truncate font-medium">{active ? active.label : "ยังไม่ได้เปิด"}</span>
      </button>
      <button type="button" onClick={() => go({ page: "settings", section: "ai" })} className="block w-full px-5 py-1.5 text-left -outline-offset-2 hover:bg-bg">
        <span className="block text-ink-3">ปลายทาง AI</span>
        <span className="block truncate font-medium">
          {isCloud(settings.provider) ? `Cloud · ${providerLabel[settings.provider]}` : providerLabel[settings.provider]}
        </span>
        {!isCloud(settings.provider) && <span className="mono block truncate text-xs text-ink-2">{configuredHost(settings)}</span>}
        {problem ? <span className="block font-medium text-high">{problem}</span> : <span className="mono block truncate text-xs text-ink-2">{model}</span>}
      </button>
      <button type="button" onClick={() => go({ page: "settings", section: "privacy" })} className="block w-full px-5 py-1.5 text-left -outline-offset-2 hover:bg-bg">
        <span className="block text-ink-3">การเชื่อมต่อ</span>
        <span className="block font-medium">{settings.offline ? "โหมดออฟไลน์" : "ออนไลน์"}</span>
      </button>
    </div>
  );
}
