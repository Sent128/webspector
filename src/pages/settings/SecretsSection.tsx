import { type FormEvent, useId, useRef, useState } from "react";
import { ActionError, Button, ConfirmButton, Loaded, Notice } from "../../components/ui";
import { useAction } from "../../hooks/useAction";
import { useApp } from "../../hooks/useApp";
import { msg, t } from "../../lib/i18n";
import { ipc } from "../../lib/ipc";
import { verdictLabel } from "../../lib/labels";
import type { Message } from "../../types/generated/Message";
import type { SecretSlot } from "../../types/generated/SecretSlot";
import type { Settings } from "../../types/generated/Settings";
import type { TokenCheck } from "../../types/generated/TokenCheck";

interface SlotSpec {
  slot: SecretSlot;
  name: string;
  hint: Message;
  /** Set when the app can judge the token. `host` is where a check sends it. */
  checkable?: { host: string | null };
}

const GROUPS: { title: string; slots: SlotSpec[] }[] = [
  {
    title: "AI",
    slots: [
      { slot: "anthropic", name: "Anthropic API key", hint: msg("Used when Anthropic is chosen") },
      { slot: "openAi", name: "OpenAI API key", hint: msg("Used when OpenAI is chosen") },
      { slot: "gemini", name: "Gemini API key", hint: msg("Used when Gemini is chosen") },
      { slot: "openAiCompatible", name: "OpenAI-compatible key", hint: msg("Only when the server needs one. LM Studio usually does not") },
    ],
  },
  {
    title: "Source code",
    slots: [
      { slot: "gitHub", name: "GitHub token", hint: msg("Fine-grained token with Contents: Read-only, for the repositories you use"), checkable: { host: "https://api.github.com" } },
      { slot: "gitLab", name: "GitLab token", hint: msg("Scopes read_api and read_repository"), checkable: { host: "https://gitlab.com" } },
    ],
  },
  {
    title: "Observability",
    slots: [
      { slot: "sentry", name: "Sentry auth token", hint: msg("Scopes event:read, project:read and org:read"), checkable: { host: "https://sentry.io" } },
      { slot: "datadog", name: "Datadog token", hint: msg("Permissions logs_read_data, and timeseries_query for metrics"), checkable: { host: null } },
      { slot: "awsAccessKeyId", name: "AWS access key ID", hint: msg("An IAM user whose policy allows only logs:FilterLogEvents, and cloudwatch:GetMetricData for metrics. The app cannot check IAM policies") },
      { slot: "awsSecretAccessKey", name: "AWS secret access key", hint: msg("Goes with the access key ID above") },
      { slot: "awsSessionToken", name: "AWS session token", hint: msg("Only for temporary credentials") },
    ],
  },
];

export function SecretsSection() {
  const { secrets, reloadSecrets } = useApp();
  return (
    <>
      <p className="max-w-[78ch] pb-6 text-sm text-ink-2">
        {t("Stored in the operating system's keychain (macOS Keychain, Windows Credential Manager or Linux Secret Service), never in the settings file. A saved value cannot be shown again. You can only replace or delete it")}
      </p>
      <Loaded from={secrets} onRetry={reloadSecrets} loading={t("Asking the keychain")}>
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
          <span className={`pl-3 text-xs font-semibold ${present ? "text-ok" : "text-ink-3"}`}>{present ? t("Saved") : t("Not added")}</span>
          <p id={`${id}-hint`} className="text-xs text-ink-3">
            {t(spec.hint)}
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
              placeholder={present ? t("Enter a new value to replace it") : t("Paste it here")}
              onChange={(e) => setTyped(e.target.value.trim() !== "")}
            />
            <Button type="submit" busy={store.running} disabled={!typed}>
              {t("Save")}
            </Button>
          </form>
          {present && host && (
            <input className="input mono" type="url" aria-label={t("Base URL that checks {name}", { name: spec.name })} placeholder={t("{host} (change it for self-hosted)", { host })} value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} spellCheck={false} />
          )}
          {present && (
            <div className="flex flex-wrap items-center gap-2">
              {spec.checkable && (
                <Button small busy={verify.running} onClick={() => verify.start()}>
                  {verify.running ? t("Checking permissions") : target ? t("Check permissions with {host}", { host: target.replace(/^https?:\/\//, "") }) : t("Check permissions")}
                </Button>
              )}
              {host && !check && !verify.running && <span className="text-xs font-medium text-high">{t("Not checked yet whether this token can write")}</span>}
              <ConfirmButton label={t("Delete")} question={t("Delete from the keychain?")} confirm={t("Delete")} onConfirm={remove} />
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
    <Notice tone={tone[check.verdict]} title={t(verdictLabel[check.verdict])}>
      {check.verdict === "hasWrite" && (
        <p>
          {t("This app never uses write access, but a leaked token could change your systems. Create a read-only token and revoke this one. Excess permissions:")}{" "}
          <strong className="mono">{check.excessive.join(", ")}</strong>
        </p>
      )}
      {check.note.text && <p>{t(check.note)}</p>}
      {check.scopes.length > 0 && <p className="mono text-ink-2 wrap-anywhere">scope: {check.scopes.join(", ")}</p>}
    </Notice>
  );
}
