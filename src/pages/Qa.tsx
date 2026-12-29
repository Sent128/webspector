import { useState } from "react";
import { Findings } from "../components/Findings";
import { ActionError, Button, Empty, Field, Loading, PageHeader, Section } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { formatMs, normalizeUrl } from "../lib/format";
import { t, tn } from "../lib/i18n";
import { ipc } from "../lib/ipc";
import type { QaReport } from "../types/generated/QaReport";

export function Qa() {
  const [url, setUrl] = useState("");
  const [report, setReport] = useState<QaReport | null>(null);
  const run = useAction(async (target: string) => setReport(await ipc.qaTest(target)));

  return (
    <>
      <PageHeader
        title={t("QA test")}
        lead={t("Opens the site in a real browser and walks through it like a tester, then lists the defects it finds. It only reads pages: it never submits a form, logs in, or changes data")}
      />
      <form
        className="mb-8 flex flex-wrap items-end gap-3"
        onSubmit={(e) => {
          e.preventDefault();
          const target = normalizeUrl(url);
          setUrl(target);
          run.start(target);
        }}
      >
        <Field label="URL" className="min-w-72 flex-1">
          {(props) => (
            <input {...props} className="input mono" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://staging.example.com" spellCheck={false} autoCapitalize="off" autoCorrect="off" required />
          )}
        </Field>
        <Button type="submit" variant="primary" busy={run.running} disabled={url.trim() === ""}>
          {run.running ? t("Testing") : t("Run QA test")}
        </Button>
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
