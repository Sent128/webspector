import { type ReactNode, useEffect, useState } from "react";
import { Findings } from "../components/Findings";
import { HistoryPicker } from "../components/HistoryPicker";
import { ActionError, Button, Empty, Facts, Field, Loaded, Loading, Notice, PageHeader, Section } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useApp } from "../hooks/useApp";
import { useResource } from "../hooks/useResource";
import { formatBytes, formatCount, formatDate, formatDateTime, formatMs, normalizeUrl } from "../lib/format";
import { t, tn } from "../lib/i18n";
import { ipc } from "../lib/ipc";
import type { Route } from "../lib/nav";
import type { ActiveScanReport } from "../types/generated/ActiveScanReport";
import type { Settings } from "../types/generated/Settings";
import type { TimingInfo } from "../types/generated/TimingInfo";
import type { TlsInfo } from "../types/generated/TlsInfo";
import type { WebScan } from "../types/generated/WebScan";

function hostOf(url: string): string | null {
  try {
    return new URL(normalizeUrl(url)).hostname || null;
  } catch {
    return null;
  }
}

export function Scan() {
  const { open, go, show, reloadHistory, settings } = useApp();
  const [url, setUrl] = useState("");
  const scan = useAction(async (target: string, host: string | null) => {
    const { id } = await ipc.scanWeb(target, host);
    reloadHistory();
    show({ page: "scan", id });
  });

  return (
    <>
      <PageHeader title={t("Web scan")} lead={t("Opens the page a few times like a normal visitor and reads what the server answers. It does not attack, fill in forms or flood the server with requests")} />
      <form
        className="mb-8 flex flex-wrap items-end gap-3"
        onSubmit={(e) => {
          e.preventDefault();
          const target = normalizeUrl(url);
          setUrl(target);
          scan.start(target, null);
        }}
      >
        <Field label="URL" className="min-w-72 flex-1">
          {(props) => (
            <input {...props} className="input mono" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://www.example.com" spellCheck={false} autoCapitalize="off" autoCorrect="off" required />
          )}
        </Field>
        <Button type="submit" variant="primary" busy={scan.running} disabled={url.trim() === ""}>
          {scan.running ? t("Scanning") : t("Scan")}
        </Button>
        <HistoryPicker kind="webScan" label={t("Earlier scans")} value={open.scanId} onPick={(id) => go({ page: "scan", id })} className="w-72" />
      </form>
      <ActiveScanControl settings={settings} url={url} busy={scan.running} onRun={(host) => scan.start(normalizeUrl(url), host)} go={go} />
      <div className="space-y-6">
        <ActionError state={scan.state} />
        {scan.running ? (
          <Loading label={t("Scanning {url}. The app waits between requests, so this takes several seconds", { url })} />
        ) : open.scanId ? (
          <ScanResult id={open.scanId} />
        ) : (
          scan.state.status !== "error" && <Empty title={t("No scan open")}>{t("Enter a URL and press Scan. Only scan sites you are allowed to test")}</Empty>
        )}
      </div>
    </>
  );
}

function ActiveScanControl({ settings, url, busy, onRun, go }: { settings: Settings; url: string; busy: boolean; onRun: (host: string) => void; go: (route: Route) => void }) {
  const [owned, setOwned] = useState(false);
  const host = hostOf(url);
  // Re-confirm authorization whenever the target host changes.
  useEffect(() => setOwned(false), [host]);
  if (!settings.activeScan) {
    return (
      <p className="mb-8 -mt-4 text-sm text-ink-2">
        {t("To test a site you own for vulnerabilities, turn on active scanning in")}{" "}
        <button type="button" className="link" onClick={() => go({ page: "settings", section: "privacy" })}>
          {t("Settings")}
        </button>
        .
      </p>
    );
  }
  return (
    <div className="mb-8 -mt-4 space-y-3 border border-warn-line bg-warn-bg p-4">
      <div>
        <p className="font-semibold">{t("Active scan")}</p>
        <p className="max-w-[78ch] text-sm">
          {t("Sends test requests to the site: it crawls pages and probes parameters for reflected XSS and database errors. It never submits a form, logs in, or sends anything that changes data. Only run it on a site you are allowed to test")}
        </p>
      </div>
      <label className="flex items-start gap-3 text-sm">
        <input type="checkbox" className="mt-[3px]" checked={owned} disabled={host === null} onChange={(e) => setOwned(e.target.checked)} />
        <span>{host ? t("I am authorized to actively test {host}", { host }) : t("Enter a URL above first")}</span>
      </label>
      <Button variant="primary" busy={busy} disabled={!owned || host === null} onClick={() => host && onRun(host)}>
        {busy ? t("Scanning") : t("Run active scan")}
      </Button>
    </div>
  );
}

function ActiveReport({ report }: { report: ActiveScanReport }) {
  return (
    <div className="mb-6 border-l-4 border-warn-line bg-warn-bg px-4 py-3 text-sm">
      <p className="font-semibold">{t("Active scan ran on {host}", { host: report.authorizedHost })}</p>
      <p className="text-ink-2 tabular-nums">
        {t("Crawled {pages} pages, tested {params} parameters, sent {requests} active requests", {
          pages: formatCount(report.pagesCrawled),
          params: formatCount(report.paramsTested),
          requests: formatCount(report.requestCount),
        })}
      </p>
      {report.warnings.length > 0 && (
        <ul className="mt-1 list-inside list-disc text-ink-2">
          {report.warnings.map((w, i) => (
            <li key={i}>{t(w)}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

function ScanResult({ id }: { id: string }) {
  const { resource, reload } = useResource(id, () => ipc.getScan(id));
  return (
    <Loaded from={resource} onRetry={reload} loading={t("Loading the scan")}>
      {({ value }) => <ScanDetail id={id} scan={value} />}
    </Loaded>
  );
}

function ScanDetail({ id, scan }: { id: string; scan: WebScan }) {
  const { go, active, dispatchDiagnose } = useApp();
  const diagnose = () => {
    dispatchDiagnose({ type: "prefill", draft: { agent: "security", workspaceId: active?.id ?? null, scanId: id, logs: [], note: "" } });
    go({ page: "diagnose" });
  };
  // The core stops after the TLS handshake when it cannot trust the certificate, so there is no
  // response to describe and "no cookies" or "CORS not sent" would be claims nobody checked.
  const answered = scan.status !== 0;
  return (
    <>
      <div className="mb-6 flex flex-wrap items-center justify-between gap-4 border-y border-line bg-panel px-4 py-3">
        <div className="min-w-0">
          <p className="mono text-base font-semibold wrap-anywhere">{scan.finalUrl}</p>
          <p className="text-sm text-ink-2 tabular-nums">
            {answered && `HTTP ${scan.status} · ${scan.httpVersion} · `}
            {tn(scan.requestCount, "{date} · {count} request sent", "{date} · {count} requests sent", { date: formatDateTime(scan.scannedAt) })}
          </p>
        </div>
        <Button onClick={diagnose}>{t("Let AI rank the risks")}</Button>
      </div>
      {scan.active && <ActiveReport report={scan.active} />}
      <div className="grid gap-x-10 min-[1160px]:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <div className="min-w-0">
          <Section title="Findings" meta={tn(scan.findings.length, "{count} finding", "{count} findings")}>
            {scan.findings.length > 0 ? <Findings items={scan.findings} /> : <Empty title={t("No problems found by passive checks")}>{t("This does not mean there are no vulnerabilities. The scan only sees what the server sends back")}</Empty>}
          </Section>
          {answered ? (
            <Section title="Response headers" meta={t("Without Set-Cookie")}>
              <Facts className="mono" rows={scan.headers.map((h) => [h.name, h.value])} />
            </Section>
          ) : (
            <Notice tone="warn" title={t("Headers, cookies, CORS and response time were not checked")}>
              {t("The app stopped after the TLS handshake because the certificate failed verification. Fix the certificate, then scan again")}
            </Notice>
          )}
        </div>
        <div className="min-w-0">
          <Section title={t("TLS and certificate")}>
            <Tls tls={scan.tls} />
          </Section>
          {answered && (
            <>
              <Section title={t("Response time")} meta={tn(scan.timing.samples.length, "{count} sample · body {size}", "{count} samples · body {size}", { size: formatBytes(scan.timing.bodyBytes) })}>
                <Timing timing={scan.timing} />
              </Section>
              <Section title="Cookies" meta={t("Cookie values are not stored")}>
                <Cookies scan={scan} />
              </Section>
              <Section title="CORS">
                <Facts
                  rows={[
                    ["Allow-Origin", scan.cors.allowOrigin ? <span className="mono">{scan.cors.allowOrigin}</span> : t("This header was not sent")],
                    ["Credentials", scan.cors.allowCredentials ? t("Allowed") : t("Not allowed")],
                    [t("Foreign origin"), scan.cors.reflectsOrigin ? <Bad>{t("The server accepted and echoed the test origin")}</Bad> : t("Not echoed")],
                  ]}
                />
              </Section>
            </>
          )}
          <Section title="Redirects" meta={tn(scan.redirects.length, "{count} redirect", "{count} redirects")}>
            {scan.redirects.length === 0 ? (
              <p className="text-sm text-ink-2">{t("No redirects")}</p>
            ) : (
              <ol className="space-y-2 text-sm">
                {scan.redirects.map((r, i) => (
                  <li key={i} className="grid grid-cols-[40px_minmax(0,1fr)]">
                    <span className="font-semibold tabular-nums">{r.status}</span>
                    <span className="mono wrap-anywhere">
                      {r.from}
                      <span className="block text-ink-3">{t("goes to {to}", { to: r.to })}</span>
                    </span>
                  </li>
                ))}
              </ol>
            )}
          </Section>
        </div>
      </div>
    </>
  );
}

const Bad = ({ children }: { children: ReactNode }) => <span className="font-semibold text-high">{children}</span>;

function Tls({ tls }: { tls: TlsInfo | null }) {
  if (!tls) return <Notice tone="warn" title={t("This site does not use HTTPS")}>{t("Data between users and the server is not encrypted")}</Notice>;
  const cert = tls.certificate;
  return (
    <div className="space-y-4">
      {!tls.trusted && (
        <Notice tone="danger" title={t("The certificate failed verification")}>
          {tls.trustError && t(tls.trustError)}
        </Notice>
      )}
      <Facts
        rows={[
          [t("Negotiated"), `${tls.version} · ${tls.cipherSuite}`],
          ["ALPN", tls.alpn ?? t("None negotiated")],
          ["TLS 1.3", tls.supportsTls13 ? t("Supported") : <Bad>{t("Not supported")}</Bad>],
          ["TLS 1.2", tls.supportsTls12 ? t("Supported") : t("Not supported")],
          ["TLS 1.0 / 1.1", t("Not tested. The app cannot tell whether the server still allows them")],
          [t("Connect time"), `TCP ${formatMs(tls.connectMs)} · handshake ${formatMs(tls.handshakeMs)}`],
        ]}
      />
      {cert && (
        <Facts
          className="border-t border-line pt-4"
          rows={[
            [
              t("Expires"),
              cert.daysUntilExpiry < 0 ? (
                <Bad>{tn(-cert.daysUntilExpiry, "Expired {count} day ago", "Expired {count} days ago")}</Bad>
              ) : cert.daysUntilExpiry <= 30 ? (
                <Bad>
                  {tn(cert.daysUntilExpiry, "In {count} day ({date})", "In {count} days ({date})", { date: formatDate(cert.notAfter) })}
                </Bad>
              ) : (
                tn(cert.daysUntilExpiry, "In {count} day ({date})", "In {count} days ({date})", { date: formatDate(cert.notAfter) })
              ),
            ],
            [t("Issued to"), cert.subject],
            [t("Issued by"), cert.issuer],
            [t("Covers"), <span className="mono">{cert.sans.join(", ")}</span>],
            ["Key", `${cert.publicKey} · ${cert.signatureAlgorithm}`],
          ]}
        />
      )}
    </div>
  );
}

function Timing({ timing }: { timing: TimingInfo }) {
  const longest = Math.max(1, ...timing.samples.map((s) => s.totalMs));
  return (
    <>
      <dl className="flex gap-10 pb-3">
        <div className="flex flex-col-reverse">
          <dt className="text-xs text-ink-3">TTFB (median)</dt>
          <dd className="text-xl font-semibold tabular-nums">{formatMs(timing.medianTtfbMs)}</dd>
        </div>
        <div className="flex flex-col-reverse">
          <dt className="text-xs text-ink-3">{t("Whole page (median)")}</dt>
          <dd className="text-xl font-semibold tabular-nums">{formatMs(timing.medianTotalMs)}</dd>
        </div>
      </dl>
      <table className="tbl">
        <thead>
          <tr>
            <th className="w-10">{t("Run")}</th>
            <th className="num w-20">TTFB</th>
            <th className="num w-20">{t("Total")}</th>
            <th className="!whitespace-normal">
              <span className="mr-3 inline-block whitespace-nowrap">
                <span className="mr-1 inline-block size-2 bg-ink-3" aria-hidden="true" />
                {t("Waiting for the first byte")}
              </span>
              <span className="inline-block whitespace-nowrap">
                <span className="mr-1 inline-block size-2 bg-accent" aria-hidden="true" />
                {t("Receiving the body")}
              </span>
            </th>
          </tr>
        </thead>
        <tbody>
          {timing.samples.map((s, i) => (
            <tr key={i}>
              <td className="tabular-nums">{i + 1}</td>
              <td className="num">{formatMs(s.ttfbMs)}</td>
              <td className="num">{formatMs(s.totalMs)}</td>
              <td className="!align-middle">
                <div className="flex h-2.5 gap-0.5" aria-hidden="true">
                  <div className="bg-ink-3" style={{ width: `${(s.ttfbMs / longest) * 100}%` }} />
                  <div className="rounded-r-[3px] bg-accent" style={{ width: `${(Math.max(0, s.totalMs - s.ttfbMs) / longest) * 100}%` }} />
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

function Cookies({ scan }: { scan: WebScan }) {
  if (scan.cookies.length === 0) return <p className="text-sm text-ink-2">{t("This page sets no cookies")}</p>;
  const flag = (on: boolean) => (on ? t("Set") : <Bad>{t("Missing")}</Bad>);
  return (
    <table className="tbl">
      <thead>
        <tr>
          <th>{t("Name")}</th>
          <th>Secure</th>
          <th>HttpOnly</th>
          <th>SameSite</th>
          <th>{t("Lifetime")}</th>
        </tr>
      </thead>
      <tbody>
        {scan.cookies.map((c, i) => (
          <tr key={`${c.name}-${i}`}>
            <td className="wrap-anywhere">
              <span className="mono">{c.name}</span>
              <span className="block text-xs text-ink-3">
                {c.domain ?? t("This host only")}
                {c.path && c.path !== "/" && ` · ${c.path}`}
              </span>
            </td>
            <td>{flag(c.secure)}</td>
            <td>{flag(c.httpOnly)}</td>
            <td>{c.sameSite ?? <Bad>{t("Not set")}</Bad>}</td>
            <td>{c.persistent ? t("Persistent") : "Session"}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
