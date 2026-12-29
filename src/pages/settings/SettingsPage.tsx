import { useState } from "react";
import { ActionError, Button, Choice, PageHeader } from "../../components/ui";
import { useAction } from "../../hooks/useAction";
import { useApp } from "../../hooks/useApp";
import { t } from "../../lib/i18n";
import type { Settings } from "../../types/generated/Settings";
import { AiSection } from "./AiSection";
import { ConnectorsSection } from "./ConnectorsSection";
import { PrivacySection } from "./PrivacySection";
import { SecretsSection } from "./SecretsSection";

export interface SectionProps {
  draft: Settings;
  edit: (change: Partial<Settings>) => void;
}

export function SettingsPage() {
  const { settings, saveSettings, open, go } = useApp();
  const [edits, setDraft] = useState(settings);
  // The language applies at once, also from the sidebar, so a draft never holds an older one.
  const draft = { ...edits, language: settings.language };
  const save = useAction(async () => setDraft(await saveSettings(draft)));
  const edit = (change: Partial<Settings>) => setDraft((d) => ({ ...d, ...change }));
  const dirty = JSON.stringify(draft) !== JSON.stringify(settings);
  const section = open.settingsSection;

  return (
    <>
      <PageHeader title={t("Settings")} />
      <Choice
        label={t("Settings sections")}
        value={section}
        onChange={(next) => go({ page: "settings", section: next })}
        options={[
          { value: "ai", label: "AI" },
          { value: "privacy", label: t("Privacy") },
          { value: "connectors", label: "Connectors" },
          { value: "secrets", label: t("Keys and tokens") },
        ]}
      />
      <div className="pt-6">
        {section === "ai" && <AiSection draft={draft} edit={edit} />}
        {section === "privacy" && <PrivacySection draft={draft} edit={edit} />}
        {section === "connectors" && <ConnectorsSection draft={draft} edit={edit} />}
        {section === "secrets" && <SecretsSection />}
      </div>
      {(dirty || save.state.status === "error") && (
        <div className="sticky bottom-[-40px] space-y-3 border-t border-line-strong bg-bg py-3">
          <ActionError state={save.state} />
          <div className="flex flex-wrap items-center gap-3">
            <Button variant="primary" busy={save.running} onClick={() => save.start()}>
              {t("Save")}
            </Button>
            <Button disabled={save.running} onClick={() => setDraft(settings)}>
              {t("Discard changes")}
            </Button>
            <p className="text-sm text-ink-2">{t("There are unsaved changes")}</p>
          </div>
        </div>
      )}
    </>
  );
}
