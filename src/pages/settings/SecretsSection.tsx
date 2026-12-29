import { type FormEvent, useId, useRef, useState } from "react";
import { ActionError, Button, ConfirmButton, Loaded, Notice } from "../../components/ui";
import { useAction } from "../../hooks/useAction";
import { useApp } from "../../hooks/useApp";
import { ipc } from "../../lib/ipc";
import { verdictLabel } from "../../lib/labels";
import type { SecretSlot } from "../../types/generated/SecretSlot";
import type { Settings } from "../../types/generated/Settings";
import type { TokenCheck } from "../../types/generated/TokenCheck";

interface SlotSpec {
  slot: SecretSlot;
  name: string;
  hint: string;
  /** Set when the app can judge the token. `host` is where a check sends it. */
  checkable?: { host: string | null };
}

const GROUPS: { title: string; slots: SlotSpec[] }[] = [
  {
    title: "AI",
    slots: [
      { slot: "anthropic", name: "Anthropic API key", hint: "ใช้เมื่อเลือก Anthropic" },
      { slot: "openAi", name: "OpenAI API key", hint: "ใช้เมื่อเลือก OpenAI" },
      { slot: "gemini", name: "Gemini API key", hint: "ใช้เมื่อเลือก Gemini" },
      { slot: "openAiCompatible", name: "OpenAI-compatible key", hint: "ใส่เฉพาะเมื่อ server ต้องการ LM Studio มักไม่ต้องใช้" },
    ],
  },
  {
    title: "Source code",
    slots: [
      { slot: "gitHub", name: "GitHub token", hint: "Fine-grained token ที่ให้ Contents: Read-only เฉพาะ repository ที่ใช้", checkable: { host: "https://api.github.com" } },
      { slot: "gitLab", name: "GitLab token", hint: "Scope read_api และ read_repository", checkable: { host: "https://gitlab.com" } },
    ],
  },
  {
    title: "Observability",
    slots: [
      { slot: "sentry", name: "Sentry auth token", hint: "Scope event:read, project:read และ org:read", checkable: { host: "https://sentry.io" } },
      { slot: "datadog", name: "Datadog token", hint: "สิทธิ์ logs_read_data และ timeseries_query ถ้าดึง metric", checkable: { host: null } },
      { slot: "awsAccessKeyId", name: "AWS access key ID", hint: "ใช้ IAM user ที่ policy มีแค่ logs:FilterLogEvents และ cloudwatch:GetMetricData ถ้าดึง metric แอปตรวจ IAM policy ให้ไม่ได้" },
      { slot: "awsSecretAccessKey", name: "AWS secret access key", hint: "คู่กับ access key ID ด้านบน" },
      { slot: "awsSessionToken", name: "AWS session token", hint: "ใส่เฉพาะเมื่อใช้ credential ชั่วคราว" },
    ],
  },
];

export function SecretsSection() {
  const { secrets, reloadSecrets } = useApp();
  return (
    <>
      <p className="max-w-[78ch] pb-6 text-sm text-ink-2">
        เก็บใน Keychain ของระบบปฏิบัติการ (macOS Keychain, Windows Credential Manager หรือ Linux Secret Service) ไม่เขียนลงไฟล์ settings เมื่อบันทึกแล้วหน้าจอนี้แสดงค่าเดิมไม่ได้ ทำได้แค่ใส่ค่าใหม่ทับหรือลบ
      </p>
      <Loaded from={secrets} onRetry={reloadSecrets} loading="กำลังถาม Keychain">
        {(status) => (
          <div className="space-y-9">
            {GROUPS.map((g) => (
              <section key={g.title} aria-label={g.title}>
                <h2 className="border-b border-line-strong pb-1 text-lg">{g.title}</h2>
                <ul>
                  {g.slots.map((s) => (
                    <SecretRow key={s.slot} spec={s} present={status.some((x) => x.slot === s.slot && x.present)} />
                  ))}
                </ul>
              </section>
            ))}
          </div>
        )}
      </Loaded>
    </>
  );
}

function sentryUrl(settings: Settings): string {
  return settings.connectors.find((c) => c.kind === "sentry")?.baseUrl ?? "";
}

function SecretRow({ spec, present }: { spec: SlotSpec; present: boolean }) {
  const { reloadSecrets, settings } = useApp();
  const id = useId();
  const [typed, setTyped] = useState(false);
  const [baseUrl, setBaseUrl] = useState(spec.slot === "sentry" ? sentryUrl(settings) : "");
  const [check, setCheck] = useState<TokenCheck | null>(null);

  const host = spec.checkable?.host ?? null;
  const target = baseUrl.trim() || host;
  // Counts stored values, so a slow answer about the previous token is not shown for the new one.
  const version = useRef(0);

  const verify = useAction(async () => {
    const mine = version.current;
    const result = await ipc.checkToken(spec.slot, target);
    if (mine === version.current) setCheck(result);
  });
  const store = useAction(async (value: string) => {
    version.current++;
    setCheck(null);
    await ipc.setSecret(spec.slot, value);
    reloadSecrets();
    // A token of a self-hosted server must not reach the public one, so a check that sends it
    // waits for the user to see the address and press the button.
    if (spec.checkable && host === null) verify.start();
  });
  const remove = async () => {
    version.current++;
    await ipc.deleteSecret(spec.slot);
    setCheck(null);
    reloadSecrets();
  };

  // The field is uncontrolled and emptied on submit, so the value lives in the page only between typing and saving.
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const input = e.currentTarget.elements.namedItem("secret");
    if (!(input instanceof HTMLInputElement) || input.value.trim() === "") return;
    const value = input.value.trim();
    input.value = "";
    setTyped(false);
    store.start(value);
  };

  return (
    <li className="space-y-3 border-b border-line py-3">
      <div className="grid grid-cols-[minmax(0,2fr)_minmax(0,3fr)] items-start gap-x-6 gap-y-2">
        <div>
          <label htmlFor={id} className="font-medium">
            {spec.name}
          </label>
          <span className={`pl-3 text-xs font-semibold ${present ? "text-ok" : "text-ink-3"}`}>{present ? "มีแล้ว" : "ยังไม่มี"}</span>
          <p id={`${id}-hint`} className="text-xs text-ink-3">
            {spec.hint}
          </p>
        </div>
        <div className="space-y-2">
          <form className="flex gap-2" onSubmit={submit} autoComplete="off">
            <input
              id={id}
              name="secret"
              type="password"
              className="input mono"
              autoComplete="off"
              spellCheck={false}
              aria-describedby={`${id}-hint`}
              placeholder={present ? "ใส่ค่าใหม่เพื่อแทนที่" : "วางที่นี่"}
              onChange={(e) => setTyped(e.target.value.trim() !== "")}
            />
            <Button type="submit" busy={store.running} disabled={!typed}>
              บันทึก
            </Button>
          </form>
          {present && host && (
            <input className="input mono" type="url" aria-label={`Base URL ที่จะส่ง ${spec.name} ไปตรวจสิทธิ์`} placeholder={`${host} (แก้ถ้าเป็น self-hosted)`} value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} spellCheck={false} />
          )}
          {present && (
            <div className="flex flex-wrap items-center gap-2">
              {spec.checkable && (
                <Button small busy={verify.running} onClick={() => verify.start()}>
                  {verify.running ? "กำลังตรวจสิทธิ์" : target ? `ตรวจสิทธิ์กับ ${target.replace(/^https?:\/\//, "")}` : "ตรวจสิทธิ์"}
                </Button>
              )}
              {host && !check && !verify.running && <span className="text-xs font-medium text-high">ยังไม่ได้ตรวจว่า token นี้มีสิทธิ์เขียนหรือไม่</span>}
              <ConfirmButton label="ลบ" question="ลบออกจาก Keychain?" confirm="ลบ" onConfirm={remove} />
            </div>
          )}
        </div>
      </div>
      <ActionError state={store.state} />
      <ActionError state={verify.state} />
      {check && <CheckResult check={check} />}
    </li>
  );
}

function CheckResult({ check }: { check: TokenCheck }) {
  const tone = { readOnly: "ok", hasWrite: "danger", unknown: "warn", invalid: "danger" } as const;
  return (
    <Notice tone={tone[check.verdict]} title={verdictLabel[check.verdict]}>
      {check.verdict === "hasWrite" && (
        <p>
          แอปนี้ไม่ใช้สิทธิ์เขียน แต่ถ้า token หลุดจะแก้ระบบของคุณได้ ควรสร้าง token ใหม่ที่อ่านได้อย่างเดียวแล้วถอนตัวนี้ สิทธิ์ที่เกิน{" "}
          <strong className="mono">{check.excessive.join(", ")}</strong>
        </p>
      )}
      {check.note && <p>{check.note}</p>}
      {check.scopes.length > 0 && <p className="mono text-ink-2 wrap-anywhere">scope: {check.scopes.join(", ")}</p>}
    </Notice>
  );
}
