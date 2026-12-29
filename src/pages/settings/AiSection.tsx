import { useState } from "react";
import { ActionError, Button, Field, Section } from "../../components/ui";
import { useAction } from "../../hooks/useAction";
import { useApp } from "../../hooks/useApp";
import { ipc } from "../../lib/ipc";
import { PROVIDERS, providerLabel } from "../../lib/labels";
import type { Language } from "../../types/generated/Language";
import type { ModelChoices } from "../../types/generated/ModelChoices";
import type { ProviderKind } from "../../types/generated/ProviderKind";
import type { SectionProps } from "./SettingsPage";

const ABOUT: Record<ProviderKind, string> = {
  ollama: "รันในเครื่อง ใช้ได้แบบออฟไลน์",
  openAiCompatible: "LM Studio, vLLM หรือ gateway ขององค์กร",
  anthropic: "Cloud ต้องใช้ API key",
  openAi: "Cloud ต้องใช้ API key",
  gemini: "Cloud ต้องใช้ API key",
};

export function AiSection({ draft, edit }: SectionProps) {
  const { settings } = useApp();
  const { provider } = draft;
  const setModel = (key: keyof ModelChoices, value: string) => edit({ models: { ...draft.models, [key]: value } });
  return (
    <div className="grid gap-x-12 min-[1160px]:grid-cols-2">
      <Section title="AI ที่ใช้วินิจฉัย">
        <fieldset className="pb-5">
          <legend className="pb-1 text-sm font-medium">ผู้ให้บริการ</legend>
          {PROVIDERS.map((p) => (
            <label key={p} className="flex items-center gap-3 border-b border-line px-2 py-2 has-checked:bg-accent-soft">
              <input type="radio" name="provider" checked={p === provider} onChange={() => edit({ provider: p })} />
              <span className="w-40 font-medium">{providerLabel[p]}</span>
              <span className="text-sm text-ink-2">{ABOUT[p]}</span>
            </label>
          ))}
        </fieldset>
        <div className="space-y-5">
          {provider === "ollama" && <UrlField label="Ollama URL" value={draft.ollamaUrl} onChange={(ollamaUrl) => edit({ ollamaUrl })} />}
          {provider === "openAiCompatible" && (
            <UrlField label="Base URL" hint="ลงท้ายด้วย /v1 เช่น http://127.0.0.1:1234/v1" value={draft.openAiCompatibleUrl} onChange={(openAiCompatibleUrl) => edit({ openAiCompatibleUrl })} />
          )}
          <ModelField
            key={provider}
            label={`Model ของ ${providerLabel[provider]}`}
            source={provider}
            value={draft.models[provider]}
            onChange={(v) => setModel(provider, v)}
            unsavedUrl={(provider === "ollama" && draft.ollamaUrl !== settings.ollamaUrl) || (provider === "openAiCompatible" && draft.openAiCompatibleUrl !== settings.openAiCompatibleUrl)}
          />
        </div>
      </Section>
      <div>
        <Section title="ค้นโค้ดใน workspace">
          <div className="space-y-5">
            {provider !== "ollama" && <UrlField label="Ollama URL" value={draft.ollamaUrl} onChange={(ollamaUrl) => edit({ ollamaUrl })} />}
            <ModelField
              label="Embedding model"
              hint="รันผ่าน Ollama เว้นว่างเพื่อค้นด้วย keyword อย่างเดียว เปลี่ยนแล้วต้องอัปเดต index ในหน้า Workspace"
              source="ollama"
              value={draft.models.embedding}
              onChange={(v) => setModel("embedding", v)}
              unsavedUrl={draft.ollamaUrl !== settings.ollamaUrl}
            />
          </div>
        </Section>
        <Section title="คำตอบ">
          <div className="space-y-5">
            <Field label="ภาษาของรายงาน" className="max-w-60">
              {(props) => (
                <select {...props} className="input" value={draft.language} onChange={(e) => edit({ language: e.target.value as Language })}>
                  <option value="thai">ไทย</option>
                  <option value="english">English</option>
                </select>
              )}
            </Field>
            <TokenLimit value={draft.maxPayloadTokens} onChange={(maxPayloadTokens) => edit({ maxPayloadTokens })} />
          </div>
        </Section>
      </div>
    </div>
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
          {(props) => <input {...props} className="input mono" value={value} onChange={(e) => onChange(e.target.value)} placeholder="พิมพ์ชื่อ หรือโหลดรายชื่อ" spellCheck={false} autoCapitalize="off" />}
        </Field>
        <Button busy={load.running} disabled={unsavedUrl} onClick={() => load.start()}>
          {load.running ? "กำลังโหลด" : "โหลดรายชื่อ"}
        </Button>
      </div>
      {models && models.length > 0 && (
        <select className="input mono" aria-label={`เลือก${label}`} value={models.includes(value) ? value : ""} onChange={(e) => onChange(e.target.value)}>
          <option value="" disabled>
            เลือกจาก {models.length} model
          </option>
          {models.map((m) => (
            <option key={m}>{m}</option>
          ))}
        </select>
      )}
      {models?.length === 0 && <p className="text-xs text-high">ปลายทางตอบว่าไม่มี model เลย ถ้าใช้ Ollama ให้ ollama pull ก่อน</p>}
      {unsavedUrl ? <p className="text-xs text-ink-3">บันทึก URL ใหม่ก่อน จึงจะโหลดรายชื่อได้</p> : hint && <p className="text-xs text-ink-3">{hint}</p>}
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
    <Field label="ขนาด payload สูงสุด (tokens)" className="max-w-60" error={parse(text) === null ? "ใส่จำนวนเต็มที่มากกว่า 0" : null} hint="ถ้าเกิน แอปจะตัดส่วนที่สำคัญน้อยออก และบอกไว้ในหน้าตรวจ payload">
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
