import { useState } from "react";
import { Button, Choice, ConfirmButton, Empty, Loaded, PageHeader } from "../components/ui";
import { Report } from "../components/Report";
import { useApp } from "../hooks/useApp";
import { useResource } from "../hooks/useResource";
import { formatDateTime } from "../lib/format";
import { t } from "../lib/i18n";
import { ipc } from "../lib/ipc";
import { historyKindLabel } from "../lib/labels";
import type { HistoryItem } from "../types/generated/HistoryItem";
import type { HistoryKind } from "../types/generated/HistoryKind";

export function Reports() {
  const { open, history, reloadHistory } = useApp();
  if (open.reportId) return <OpenReport key={open.reportId} id={open.reportId} />;
  return (
    <>
      <PageHeader title={t("Reports")} lead={t("Past diagnoses, scans and logs. They are kept on this computer only")} />
      <Loaded from={history} onRetry={reloadHistory} loading={t("Loading history")}>
        {(items) => <HistoryTable items={items} />}
      </Loaded>
    </>
  );
}

function OpenReport({ id }: { id: string }) {
  const { go } = useApp();
  const { resource, reload } = useResource(id, () => ipc.getDiagnosis(id));
  return (
    <>
      <Button variant="quiet" small className="no-print -ml-2 mb-2" onClick={() => go({ page: "reports", id: null })}>
        {t("‹ All reports")}
      </Button>
      <Loaded from={resource} onRetry={reload} loading={t("Loading the report")}>
        {(diagnosis) => <Report diagnosis={diagnosis} />}
      </Loaded>
    </>
  );
}

const KINDS: HistoryKind[] = ["diagnosis", "webScan", "logs"];

function HistoryTable({ items }: { items: HistoryItem[] }) {
  const { go, deleteHistory } = useApp();
  const [kind, setKind] = useState<HistoryKind | "all">("all");
  if (items.length === 0) {
    return (
      <Empty title={t("No reports yet")} action={<Button onClick={() => go({ page: "scan" })}>{t("Scan a website")}</Button>}>
        {t("Results appear here once you scan a site, import logs or finish a diagnosis")}
      </Empty>
    );
  }
  const openItem = (item: HistoryItem) => {
    if (item.kind === "webScan") go({ page: "scan", id: item.id });
    else if (item.kind === "logs") go({ page: "logs", id: item.id });
    else go({ page: "reports", id: item.id });
  };
  const shown = items.filter((i) => kind === "all" || i.kind === kind);
  return (
    <>
      <Choice
        label={t("Filter by type")}
        value={kind}
        onChange={setKind}
        options={[{ value: "all", label: t("All ({count})", { count: items.length }) }, ...KINDS.map((k) => ({ value: k, label: `${t(historyKindLabel[k])} (${items.filter((i) => i.kind === k).length})` }))]}
      />
      {shown.length === 0 ? (
        <div className="pt-5">
          <Empty title={t("Nothing of this type")} />
        </div>
      ) : (
        <table className="tbl">
          <thead>
            <tr>
              <th className="w-24 pt-3">{t("Type")}</th>
              <th>{t("Name")}</th>
              <th className="w-40">{t("Time")}</th>
              <th className="w-44">
                <span className="sr-only">{t("Delete")}</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {shown.map((item) => (
              <tr key={item.id}>
                <td className="text-ink-2">{t(historyKindLabel[item.kind])}</td>
                <td className="wrap-anywhere">
                  <button type="button" className="link font-medium" onClick={() => openItem(item)}>
                    {item.label}
                  </button>
                </td>
                <td className="whitespace-nowrap text-ink-2 tabular-nums">{formatDateTime(item.createdAt)}</td>
                <td className="!py-1 text-right">
                  <ConfirmButton label={t("Delete")} question={t("Delete for good?")} confirm={t("Delete")} onConfirm={() => deleteHistory(item.id)} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}
