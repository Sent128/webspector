import { type ReactNode, useState } from "react";
import { Findings } from "../components/Findings";
import { HistoryPicker } from "../components/HistoryPicker";
import { ActionError, Button, Empty, Facts, Field, Loaded, Loading, Notice, PageHeader, Section } from "../components/ui";
import { useAction } from "../hooks/useAction";
import { useApp } from "../hooks/useApp";
import { useResource } from "../hooks/useResource";
import { formatBytes, formatDate, formatDateTime, formatMs, normalizeUrl } from "../lib/format";
import { ipc } from "../lib/ipc";
import type { TimingInfo } from "../types/generated/TimingInfo";
import type { TlsInfo } from "../types/generated/TlsInfo";
import type { WebScan } from "../types/generated/WebScan";

export function Scan() {
  const { open, go, show, reloadHistory } = useApp();
  const [url, setUrl] = useState("");
  const scan = useAction(async (target: string) => {
    const { id } = await ipc.scanWeb(target);
    reloadHistory();
    show({ page: "scan", id });
  });

  return (
    <>
      <PageHeader title="สแกนเว็บ" lead="เปิดหน้าเว็บแบบผู้ใช้ทั่วไปไม่กี่ครั้งแล้วอ่านสิ่งที่ server ตอบ ไม่ทดสอบเจาะ ไม่กรอกฟอร์ม และจำกัดความถี่ของ request" />
      <form
        className="mb-8 flex flex-wrap items-end gap-3"
        onSubmit={(e) => {
          e.preventDefault();
          const target = normalizeUrl(url);
          setUrl(target);
          scan.start(target);
        }}
      >
        <Field label="URL" className="min-w-72 flex-1">
          {(props) => (
            <input {...props} className="input mono" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://www.example.com" spellCheck={false} autoCapitalize="off" autoCorrect="off" required />
          )}
        </Field>
        <Button type="submit" variant="primary" busy={scan.running} disabled={url.trim() === ""}>
          {scan.running ? "กำลังสแกน" : "สแกน"}
        </Button>
        <HistoryPicker kind="webScan" label="ผลก่อนหน้า" value={open.scanId} onPick={(id) => go({ page: "scan", id })} className="w-72" />
      </form>
      <div className="space-y-6">
        <ActionError state={scan.state} />
        {scan.running ? (
          <Loading label={`กำลังสแกน ${url} แอปเว้นจังหวะระหว่าง request จึงใช้เวลาหลายวินาที`} />
        ) : open.scanId ? (
          <ScanResult id={open.scanId} />
        ) : (
          scan.state.status !== "error" && <Empty title="ยังไม่ได้เปิดผลสแกน">ใส่ URL แล้วกดสแกน สแกนเฉพาะเว็บที่คุณมีสิทธิ์ตรวจ</Empty>
        )}
      </div>
    </>
  );
}

function ScanResult({ id }: { id: string }) {
  const { resource, reload } = useResource(id, () => ipc.getScan(id));
  return (
    <Loaded from={resource} onRetry={reload} loading="กำลังโหลดผลสแกน">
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
            {formatDateTime(scan.scannedAt)} · ส่งไป {scan.requestCount} request
          </p>
        </div>
        <Button onClick={diagnose}>ให้ AI จัดลำดับความเสี่ยง</Button>
      </div>
      <div className="grid gap-x-10 min-[1160px]:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <div className="min-w-0">
          <Section title="Findings" meta={`${scan.findings.length} รายการ`}>
            {scan.findings.length > 0 ? <Findings items={scan.findings} /> : <Empty title="ไม่พบปัญหาจากการตรวจแบบ passive">ผลนี้ไม่ได้แปลว่าไม่มีช่องโหว่ การสแกนดูเฉพาะสิ่งที่ server ตอบกลับมา</Empty>}
          </Section>
          {answered ? (
            <Section title="Response headers" meta="ไม่รวม Set-Cookie">
              <Facts className="mono" rows={scan.headers.map((h) => [h.name, h.value])} />
            </Section>
          ) : (
            <Notice tone="warn" title="ยังไม่ได้ตรวจ headers, cookies, CORS และเวลาตอบสนอง">
              แอปหยุดหลัง TLS handshake เพราะ certificate ไม่ผ่านการตรวจสอบ แก้ certificate แล้วสแกนใหม่
            </Notice>
          )}
        </div>
        <div className="min-w-0">
          <Section title="TLS และ certificate">
            <Tls tls={scan.tls} />
          </Section>
          {answered && (
            <>
              <Section title="เวลาตอบสนอง" meta={`${scan.timing.samples.length} ครั้ง · body ${formatBytes(scan.timing.bodyBytes)}`}>
                <Timing timing={scan.timing} />
              </Section>
              <Section title="Cookies" meta="แอปไม่เก็บค่าของ cookie">
                <Cookies scan={scan} />
              </Section>
              <Section title="CORS">
                <Facts
                  rows={[
                    ["Allow-Origin", scan.cors.allowOrigin ? <span className="mono">{scan.cors.allowOrigin}</span> : "ไม่ได้ส่ง header นี้"],
                    ["Credentials", scan.cors.allowCredentials ? "อนุญาต" : "ไม่อนุญาต"],
                    ["Origin แปลกปลอม", scan.cors.reflectsOrigin ? <Bad>server ตอบรับ origin ที่ส่งไปลองกลับมาทั้งค่า</Bad> : "ไม่ถูกตอบรับกลับมา"],
                  ]}
                />
              </Section>
            </>
          )}
          <Section title="Redirects" meta={`${scan.redirects.length} ครั้ง`}>
            {scan.redirects.length === 0 ? (
              <p className="text-sm text-ink-2">ไม่มี redirect</p>
            ) : (
              <ol className="space-y-2 text-sm">
                {scan.redirects.map((r, i) => (
                  <li key={i} className="grid grid-cols-[40px_minmax(0,1fr)]">
                    <span className="font-semibold tabular-nums">{r.status}</span>
                    <span className="mono wrap-anywhere">
                      {r.from}
                      <span className="block text-ink-3">ไปที่ {r.to}</span>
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
  if (!tls) return <Notice tone="warn" title="เว็บนี้ไม่ได้ใช้ HTTPS">ข้อมูลระหว่างผู้ใช้กับ server ไม่ได้เข้ารหัส</Notice>;
  const cert = tls.certificate;
  return (
    <div className="space-y-4">
      {!tls.trusted && (
        <Notice tone="danger" title="Certificate ไม่ผ่านการตรวจสอบ">
          {tls.trustError}
        </Notice>
      )}
      <Facts
        rows={[
          ["ที่ใช้จริง", `${tls.version} · ${tls.cipherSuite}`],
          ["ALPN", tls.alpn ?? "ไม่ได้ตกลง"],
          ["TLS 1.3", tls.supportsTls13 ? "รองรับ" : <Bad>ไม่รองรับ</Bad>],
          ["TLS 1.2", tls.supportsTls12 ? "รองรับ" : "ไม่รองรับ"],
          ["TLS 1.0 / 1.1", "ไม่ได้ทดสอบ แอปบอกไม่ได้ว่า server ยังเปิดอยู่หรือไม่"],
          ["เวลาเชื่อมต่อ", `TCP ${formatMs(tls.connectMs)} · handshake ${formatMs(tls.handshakeMs)}`],
        ]}
      />
      {cert && (
        <Facts
          className="border-t border-line pt-4"
          rows={[
            [
              "หมดอายุ",
              cert.daysUntilExpiry < 0 ? (
                <Bad>หมดอายุแล้ว {-cert.daysUntilExpiry} วัน</Bad>
              ) : cert.daysUntilExpiry <= 30 ? (
                <Bad>
                  อีก {cert.daysUntilExpiry} วัน ({formatDate(cert.notAfter)})
                </Bad>
              ) : (
                `อีก ${cert.daysUntilExpiry} วัน (${formatDate(cert.notAfter)})`
              ),
            ],
            ["ออกให้", cert.subject],
            ["ออกโดย", cert.issuer],
            ["ครอบคลุม", <span className="mono">{cert.sans.join(", ")}</span>],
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
          <dt className="text-xs text-ink-3">รวมทั้งหน้า (median)</dt>
          <dd className="text-xl font-semibold tabular-nums">{formatMs(timing.medianTotalMs)}</dd>
        </div>
      </dl>
      <table className="tbl">
        <thead>
          <tr>
            <th className="w-10">ครั้งที่</th>
            <th className="num w-20">TTFB</th>
            <th className="num w-20">รวม</th>
            <th>
              <span className="mr-1 inline-block size-2 bg-ink-3" aria-hidden="true" />
              รอ byte แรก <span className="mr-1 ml-2 inline-block size-2 bg-accent" aria-hidden="true" />
              รับ body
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
  if (scan.cookies.length === 0) return <p className="text-sm text-ink-2">หน้านี้ไม่ได้ตั้ง cookie</p>;
  const flag = (on: boolean) => (on ? "มี" : <Bad>ไม่มี</Bad>);
  return (
    <table className="tbl">
      <thead>
        <tr>
          <th>ชื่อ</th>
          <th>Secure</th>
          <th>HttpOnly</th>
          <th>SameSite</th>
          <th>อายุ</th>
        </tr>
      </thead>
      <tbody>
        {scan.cookies.map((c, i) => (
          <tr key={`${c.name}-${i}`}>
            <td className="wrap-anywhere">
              <span className="mono">{c.name}</span>
              <span className="block text-xs text-ink-3">
                {c.domain ?? "เฉพาะ host นี้"}
                {c.path && c.path !== "/" && ` · ${c.path}`}
              </span>
            </td>
            <td>{flag(c.secure)}</td>
            <td>{flag(c.httpOnly)}</td>
            <td>{c.sameSite ?? <Bad>ไม่ระบุ</Bad>}</td>
            <td>{c.persistent ? "ถาวร" : "Session"}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
