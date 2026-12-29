import { useState } from "react";
import { Findings } from "../components/Findings";
import { ActionError, Button, Empty, Field, Loading, PageHeader, Section } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { formatMs, normalizeUrl } from "../lib/format";
import { t, tn } from "../lib/i18n";
import { ipc } from "../lib/ipc";
import type { QaLogin } from "../types/generated/QaLogin";
import type { QaReport } from "../types/generated/QaReport";

export function Qa() {
  const [url, setUrl] = useState("");
  const [report, setReport] = useState<QaReport | null>(null);
  const [withLogin, setWithLogin] = useState(false);
  const [login, setLogin] = useState({ loginUrl: "", username: "", password: "" });
  const run = useAction(async (target: string, creds: QaLogin | null) => setReport(await ipc.qaTest(target, creds)));
  const edit = (change: Partial<QaLogin>) => setLogin((l) => ({ ...l, ...change }));
  const ready = withLogin && login.username !== "" && login.password !== "";

  return (
    <>
      <PageHeader
        title={t("QA test")}
        lead={t("Opens the site in a real browser and walks through it like a tester, then lists the defects it finds. It only reads pages: it never submits a form, logs in, or changes data")}
      />
      <form
        className="mb-8 space-y-4"
        onSubmit={(e) => {
          e.preventDefault();
          const target = normalizeUrl(url);
          setUrl(target);
          run.start(target, ready ? { ...login, loginUrl: login.loginUrl.trim() } : null);
        }}
      >
        <div className="flex flex-wrap items-end gap-3">
          <Field label="URL" className="min-w-72 flex-1">
            {(props) => (
              <input {...props} className="input mono" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://staging.example.com" spellCheck={false} autoCapitalize="off" autoCorrect="off" required />
            )}
          </Field>
          <Button type="submit" variant="primary" busy={run.running} disabled={url.trim() === "" || (withLogin && !ready)}>
            {run.running ? t("Testing") : t("Run QA test")}
          </Button>
        </div>
        <div className="border border-line bg-panel">
          <label className="flex items-start gap-3 p-3 text-sm">
            <input type="checkbox" className="mt-[3px]" checked={withLogin} onChange={(e) => setWithLogin(e.target.checked)} />
            <span>
              <span className="block font-medium">{t("Also test pages behind a login")}</span>
              <span className="block text-ink-2">{t("The tester signs in once with these details and tests pages a logged-out visitor cannot reach. They are used for this run only and never saved. Use a test account on a site you control")}</span>
            </span>
          </label>
          {withLogin && (
            <div className="grid grid-cols-[minmax(0,1fr)_minmax(0,1fr)_minmax(0,1.3fr)] gap-3 border-t border-line p-3 max-[900px]:grid-cols-1">
              <Field label={t("Username")}>
                {(props) => <input {...props} className="input" value={login.username} onChange={(e) => edit({ username: e.target.value })} autoCapitalize="off" autoCorrect="off" required />}
              </Field>
              <Field label={t("Password")}>
                {(props) => <input {...props} type="password" className="input" value={login.password} onChange={(e) => edit({ password: e.target.value })} required />}
              </Field>
              <Field label={t("Login page")} hint={t("Leave empty to use the URL above")}>
                {(props) => <input {...props} className="input mono" value={login.loginUrl} onChange={(e) => edit({ loginUrl: e.target.value })} placeholder="https://staging.example.com/login" spellCheck={false} autoCapitalize="off" />}
              </Field>
            </div>
          )}
        </div>
      </form>
      <div className="space-y-6">
        <ActionError state={run.state} />
        {run.running ? (
          <Loading label={t("Testing {url} in a real browser. It opens several pages, so this takes a while", { url })} />
        ) : report ? (
          <QaResult report={report} />
        ) : (
          run.state.status !== "error" && <Empty title={t("No QA run yet")}>{t("Enter a URL and press Run. Only test a site you are allowed to")}</Empty>
        )}
      </div>
    </>
  );
}

function QaResult({ report }: { report: QaReport }) {
  return (
    <>
      <div className="mb-6 flex flex-wrap items-center justify-between gap-4 border-y border-line bg-panel px-4 py-3">
        <div className="min-w-0">
          <p className="mono text-base font-semibold wrap-anywhere">{report.url}</p>
          <p className="text-sm text-ink-2 tabular-nums">
            {tn(report.pagesTested, "{count} page tested", "{count} pages tested")} · {report.browser}
            {report.interactive && ` · ${t("signed in")}`}
          </p>
        </div>
      </div>
      {report.warnings.length > 0 && (
        <details className="mb-6 border-l-4 border-warn-line bg-warn-bg px-4 py-2">
          <summary className="font-medium">{tn(report.warnings.length, "{count} page could not be tested", "{count} pages could not be tested")}</summary>
          <ul className="mono py-1 text-sm">
            {report.warnings.map((w, i) => (
              <li key={i}>{t(w)}</li>
            ))}
          </ul>
        </details>
      )}
      <div className="grid gap-x-10 min-[1160px]:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <div className="min-w-0">
          <Section title={t("Defects")} meta={tn(report.findings.length, "{count} defect", "{count} defects")}>
            {report.findings.length > 0 ? (
              <Findings items={report.findings} />
            ) : (
              <Empty title={t("No defects found")}>{t("The pages that were visited loaded without the errors a tester checks for")}</Empty>
            )}
          </Section>
        </div>
        <div className="min-w-0">
          <Section title={t("Pages visited")}>
            <table className="tbl">
              <thead>
                <tr>
                  <th>URL</th>
                  <th className="num w-16">{t("Status")}</th>
                  <th className="num w-20">{t("Load")}</th>
                </tr>
              </thead>
              <tbody>
                {report.pages.map((p, i) => (
                  <tr key={i}>
                    <td className="mono wrap-anywhere">
                      {p.url}
                      <span className="block text-xs text-ink-3">{p.title || t("no title")}</span>
                    </td>
                    <td className={`num ${p.status >= 400 || p.status === 0 ? "font-semibold text-high" : ""}`}>{p.status || "—"}</td>
                    <td className="num">{formatMs(p.loadMs)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Section>
        </div>
      </div>
    </>
  );
}
