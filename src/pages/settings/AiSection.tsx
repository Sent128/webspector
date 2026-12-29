import { useState } from "react";
import { ActionError, Button, Field, Section } from "../../components/ui";
import { useAction } from "../../hooks/useAction";
import { useApp } from "../../hooks/useApp";
import { useResource } from "../../hooks/useResource";
import { msg, t } from "../../lib/i18n";
import { ipc } from "../../lib/ipc";
import { PROVIDERS, providerLabel, RETENTION_CHOICES, retentionLabel } from "../../lib/labels";
import { destinationKey, isCloud } from "../../lib/provider";
import type { Message } from "../../types/generated/Message";
import type { ModelChoices } from "../../types/generated/ModelChoices";
import type { ProviderKind } from "../../types/generated/ProviderKind";
import type { SectionProps } from "./SettingsPage";

const ABOUT: Record<ProviderKind, Message> = {
  ollama: msg("Runs on this computer and works offline, except models from Ollama's cloud"),
  openAiCompatible: msg("LM Studio, vLLM or a company gateway"),
  anthropic: msg("Cloud. Needs an API key"),
  openAi: msg("Cloud. Needs an API key"),
  gemini: msg("Cloud. Needs an API key"),
};

export function AiSection({ draft, edit }: SectionProps) {
  const { settings } = useApp();
  const { provider } = draft;
  const setModel = (key: keyof ModelChoices, value: string) => edit({ models: { ...draft.models, [key]: value } });
  return (
    <div className="grid gap-x-12 min-[1160px]:grid-cols-2">
      <Section title={t("AI for diagnosis")}>
        <fieldset className="pb-5">
          <legend className="pb-1 text-sm font-medium">{t("Provider")}</legend>
          {PROVIDERS.map((p) => (
            <label key={p} className="flex items-center gap-3 border-b border-line px-2 py-2 has-checked:bg-accent-soft">
              <input type="radio" name="provider" checked={p === provider} onChange={() => edit({ provider: p })} />
              <span className="w-40 shrink-0 font-medium">{providerLabel[p]}</span>
              <span className="text-sm text-ink-2">{t(ABOUT[p])}</span>
            </label>
          ))}
        </fieldset>
        <div className="space-y-5">
          {provider === "ollama" && <UrlField label="Ollama URL" value={draft.ollamaUrl} onChange={(ollamaUrl) => edit({ ollamaUrl })} />}
          {provider === "openAiCompatible" && (
            <UrlField label="Base URL" hint={t("Ends with /v1, such as http://127.0.0.1:1234/v1")} value={draft.openAiCompatibleUrl} onChange={(openAiCompatibleUrl) => edit({ openAiCompatibleUrl })} />
          )}
          <ModelField
            key={provider}
            label={t("{provider} model", { provider: providerLabel[provider] })}
            source={provider}
            value={draft.models[provider]}
            onChange={(v) => setModel(provider, v)}
            unsavedUrl={(provider === "ollama" && draft.ollamaUrl !== settings.ollamaUrl) || (provider === "openAiCompatible" && draft.openAiCompatibleUrl !== settings.openAiCompatibleUrl)}
          />
          <Retention draft={draft} edit={edit} />
        </div>
      </Section>
      <div>
        <Section title={t("Code search in the workspace")}>
          <div className="space-y-5">
            {provider !== "ollama" && <UrlField label="Ollama URL" value={draft.ollamaUrl} onChange={(ollamaUrl) => edit({ ollamaUrl })} />}
            <ModelField
              label="Embedding model"
              hint={t("Runs through Ollama. Leave empty to search by keyword only. After a change, update the index on the Workspace page")}
              source="ollama"
              value={draft.models.embedding}
              onChange={(v) => setModel("embedding", v)}
              unsavedUrl={draft.ollamaUrl !== settings.ollamaUrl}
            />
          </div>
        </Section>
        <Section title={t("Answers")}>
          <div className="space-y-5">
            <TokenLimit value={draft.maxPayloadTokens} onChange={(maxPayloadTokens) => edit({ maxPayloadTokens })} />
          </div>
        </Section>
      </div>
    </div>
  );
}

/** Only for a destination outside this network. For a server the user runs, that is known once its URL is saved. */
function Retention({ draft, edit }: SectionProps) {
  const { settings, destination: saved } = useApp();
  const { provider } = draft;
  const vendor = isCloud(provider);
  const drafted = useResource(destinationKey(draft), () => (vendor ? ipc.checkDestination(draft) : Promise.resolve(null)));
  const shown = vendor ? drafted.resource : provider === settings.provider ? saved : null;
  const place = shown?.status === "ready" ? shown.data : null;
  if (!vendor && (!place || place.isLocal)) return null;
  const chosen = draft.retention[provider];
  // Ollama's own cloud says it keeps nothing, so there is nothing to allow.
  if (!vendor && !place?.blocked && chosen === "refuse") return place && <p className="text-sm text-ink-2">{t(place.retention)}</p>;
  return (
    <fieldset>
      <legend className="pb-1 text-sm font-medium">{t("May {provider} keep the data you send?", { provider: providerLabel[provider] })}</legend>
      {RETENTION_CHOICES.map((choice) => (
        <label key={choice} className="flex items-start gap-3 border-b border-line px-2 py-2 has-checked:bg-accent-soft">
          <input type="radio" name="retention" className="mt-[3px]" checked={chosen === choice} onChange={() => edit({ retention: { ...draft.retention, [provider]: choice } })} />
          <span>
            <span className="block font-medium">{t(retentionLabel[choice].name)}</span>
            <span className="block text-sm text-ink-2">{t(retentionLabel[choice].about)}</span>
          </span>
        </label>
      ))}
      {place && (
        <div role="status" className="pt-2 text-sm text-ink-2">
          <p>{t(place.retention)}</p>
          {vendor && place.blocked && chosen !== "refuse" && <p className="font-semibold text-high">{t(place.blocked)}</p>}
        </div>
      )}
    </fieldset>
  );
}

function UrlField({ label, hint, value, onChange }: { label: string; hint?: string; value: string; onChange: (value: string) => void }) {
  return (
    <Field label={label} hint={hint}>
      {(props) => <input {...props} className="input mono" type="url" value={value} onChange={(e) => onChange(e.target.value)} spellCheck={false} />}
    </Field>
  );
}

function ModelField({
  label,
  hint,
  source,
  value,
  onChange,
  unsavedUrl,
}: {
  label: string;
  hint?: string;
  source: ProviderKind;
  value: string;
  onChange: (value: string) => void;
  /** The core lists models from the saved URL, so an edited one would answer for the wrong server. */
  unsavedUrl: boolean;
}) {
  const [models, setModels] = useState<string[] | null>(null);
  const load = useAction(async () => setModels(await ipc.listModels(source)));
  return (
    <div className="space-y-2">
      <div className="flex items-end gap-2">
        <Field label={label} className="flex-1">
          {(props) => <input {...props} className="input mono" value={value} onChange={(e) => onChange(e.target.value)} placeholder={t("Type a name or load the list")} spellCheck={false} autoCapitalize="off" />}
        </Field>
        <Button busy={load.running} disabled={unsavedUrl} onClick={() => load.start()}>
          {load.running ? t("Loading") : t("Load list")}
        </Button>
      </div>
      {models && models.length > 0 && (
        <select className="input mono" aria-label={t("Choose: {label}", { label })} value={models.includes(value) ? value : ""} onChange={(e) => onChange(e.target.value)}>
          <option value="" disabled>
            {t("Choose from {count} models", { count: models.length })}
          </option>
          {models.map((m) => (
            <option key={m}>{m}</option>
          ))}
        </select>
      )}
      {models?.length === 0 && <p className="text-xs text-high">{t("The server has no models. For Ollama, run ollama pull first")}</p>}
      {unsavedUrl ? <p className="text-xs text-ink-3">{t("Save the new URL first to load the list")}</p> : hint && <p className="text-xs text-ink-3">{hint}</p>}
      <ActionError state={load.state} />
    </div>
  );
}

function TokenLimit({ value, onChange }: { value: number; onChange: (value: number) => void }) {
  const [text, setText] = useState(String(value));
  const parse = (t: string) => (/^\d+$/.test(t.trim()) && Number(t) > 0 ? Number(t) : null);
  // Discarding edits changes the value from outside while the box still holds the old text.
  if (parse(text) !== null && parse(text) !== value) setText(String(value));
  return (
    <Field label={t("Largest payload (tokens)")} className="max-w-60" error={parse(text) === null ? t("Enter a whole number above 0") : null} hint={t("Beyond this, the app leaves out less important parts and says so on the payload page")}>
      {(props) => (
        <input
          {...props}
          className="input tabular-nums"
          inputMode="numeric"
          value={text}
          onChange={(e) => {
            setText(e.target.value);
            const parsed = parse(e.target.value);
            if (parsed !== null) onChange(parsed);
          }}
        />
      )}
    </Field>
  );
}
