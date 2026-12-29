import { Activity, type ComponentType, type ReactNode, useEffect, useRef, useState } from "react";
import { Sidebar } from "./components/Sidebar";
import { Button, Loading } from "./components/ui";
import { AppProvider, useApp } from "./hooks/useApp";
import { useResource } from "./hooks/useResource";
import { nextStep } from "./lib/errors";
import { t } from "./lib/i18n";
import { ipc } from "./lib/ipc";
import { type Page, PAGES } from "./lib/nav";
import { Dashboard } from "./pages/Dashboard";
import { Diagnose } from "./pages/Diagnose";
import { Logs } from "./pages/Logs";
import { Qa } from "./pages/Qa";
import { Reports } from "./pages/Reports";
import { Scan } from "./pages/Scan";
import { SettingsPage } from "./pages/settings/SettingsPage";
import { WorkspacePage } from "./pages/Workspace";

const VIEW: Record<Page, ComponentType> = {
  dashboard: Dashboard,
  scan: Scan,
  qa: Qa,
  logs: Logs,
  workspace: WorkspacePage,
  diagnose: Diagnose,
  reports: Reports,
  settings: SettingsPage,
};

export function App() {
  const { resource, reload } = useResource("boot", ipc.getSettings);
  if (resource.status === "loading") {
    return (
      <main className="p-8">
        <Loading label={t("Opening Webspector")} />
      </main>
    );
  }
  if (resource.status === "error") {
    return (
      <main className="grid h-full place-items-center p-8">
        <div role="alert" className="max-w-lg space-y-2">
          <h1 className="text-xl">{t("Webspector could not start")}</h1>
          <p>
            {t(nextStep[resource.error.kind].title)} {t(nextStep[resource.error.kind].hint)}
          </p>
          <p className="mono wrap-anywhere text-ink-2">{t(resource.error.message)}</p>
          <Button variant="primary" onClick={reload}>
            {t("Try again")}
          </Button>
        </div>
      </main>
    );
  }
  return (
    <AppProvider initialSettings={resource.data}>
      <Shell />
    </AppProvider>
  );
}

function Shell() {
  const { page, open } = useApp();
  const showing: Partial<Record<Page, string | null>> = { scan: open.scanId, logs: open.logsId, reports: open.reportId, settings: open.settingsSection };
  const [visited, setVisited] = useState<ReadonlySet<Page>>(new Set([page]));
  if (!visited.has(page)) setVisited(new Set([...visited, page]));

  return (
    <div className="shell grid h-full grid-cols-[208px_minmax(0,1fr)]">
      <Sidebar />
      <div className="shell-main relative min-h-0">
        {PAGES.filter((p) => visited.has(p.page)).map(({ page: name }) => {
          const View = VIEW[name];
          return (
            <Activity key={name} mode={name === page ? "visible" : "hidden"}>
              <Frame showing={showing[name] ?? ""}>
                <View />
              </Frame>
            </Activity>
          );
        })}
      </div>
    </div>
  );
}

/** `showing` names what the page displays. A new one starts at the top, and coming back to the old one does not. */
function Frame({ showing, children }: { showing: string; children: ReactNode }) {
  const main = useRef<HTMLElement>(null);
  const last = useRef(showing);

  useEffect(() => {
    if (last.current !== showing) main.current?.scrollTo(0, 0);
    last.current = showing;
  }, [showing]);

  // A button on one page can lead to another, and hiding the first page drops the keyboard focus with it.
  // The browser may still name the hidden button as the active element here, so no boxes counts as lost too.
  useEffect(() => {
    const frame = requestAnimationFrame(() => {
      const active = document.activeElement;
      const lost = !active || active === document.body || active.getClientRects().length === 0;
      if (lost) main.current?.focus({ preventScroll: true });
    });
    return () => cancelAnimationFrame(frame);
  }, []);

  return (
    <main ref={main} tabIndex={-1} className="shell-main h-full overflow-y-auto px-8 pt-6 pb-10 focus:outline-none">
      <div className="mx-auto max-w-[1240px]">{children}</div>
    </main>
  );
}
