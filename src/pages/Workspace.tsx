import { open as openDialog } from "@tauri-apps/plugin-dialog";
import { useState } from "react";
import { ArchGraphView } from "../components/ArchGraphView";
import { Findings } from "../components/Findings";
import { ActionError, Button, Choice, ConfirmButton, Empty, Facts, Field, Loaded, Loading, PageHeader, Section } from "../components/ui";
import { type ActionState, useAction } from "../hooks/useAction";
import { type Job, useApp } from "../hooks/useApp";
import { useResource } from "../hooks/useResource";
import { formatCount, formatDateTime, shortCommit } from "../lib/format";
import { t, tn } from "../lib/i18n";
import { ipc } from "../lib/ipc";
import { workspaceSourceLabel } from "../lib/labels";
import type { IndexStatus } from "../types/generated/IndexStatus";
import type { RemoteRepo } from "../types/generated/RemoteRepo";
import type { WorkspaceAnalysis } from "../types/generated/WorkspaceAnalysis";
import type { WorkspaceInfo } from "../types/generated/WorkspaceInfo";

export function WorkspacePage() {
  const { workspaces, reloadWorkspaces, active, setActive, dropResults } = useApp();
  const [remote, setRemote] = useState(false);
  // Opening the same folder again keeps its id, so this is what makes the analysis load again.
  const [opened, setOpened] = useState(0);
  const show = (info: WorkspaceInfo) => {
    reloadWorkspaces();
    setActive(info.id);
    dropResults(info.id);
    setRemote(false);
    setOpened((n) => n + 1);
  };
  const fetchRepo = useAction(async (repo: RemoteRepo) => show(await ipc.fetchRemoteWorkspace(repo)));
  const openFolder = useAction(async () => {
    const path = await openDialog({ title: t("Choose the project folder"), directory: true, multiple: false });
    if (path) show(await ipc.openWorkspace(path));
  });

  return (
    <>
      <PageHeader
        title="Workspace"
        lead={t("Source code and config used in a diagnosis. The app only reads. It never edits files or commits")}
        actions={
          <>
            <Button aria-expanded={remote} disabled={fetchRepo.running} onClick={() => setRemote(!remote)}>
              {t("Fetch from GitHub / GitLab")}
            </Button>
            <Button variant="primary" busy={openFolder.running} onClick={() => openFolder.start()}>
              {t("Open a folder")}
            </Button>
          </>
        }
      />
      <div className="space-y-6">
        <ActionError state={openFolder.state} />
        {openFolder.running && <Loading label={t("Reading the folder")} />}
        {remote && <RemoteForm fetchRepo={fetchRepo} />}
        <Loaded from={workspaces} onRetry={reloadWorkspaces} loading={t("Loading workspaces")}>
          {(list) => (
            <>
              {list.length > 1 && <WorkspaceTable list={list} />}
              {active ? (
                <WorkspaceDetail key={`${active.id} ${opened}`} info={active} />
              ) : (
                <Empty title={t("No workspaces yet")}>{t("Open the folder of the project that runs in production, or fetch a snapshot from GitHub or GitLab with a read-only token")}</Empty>
              )}
            </>
          )}
        </Loaded>
      </div>
    </>
  );
}

const HOST: Record<"gitHub" | "gitLab", string> = { gitHub: "https://api.github.com", gitLab: "https://gitlab.com" };

function RemoteForm({ fetchRepo }: { fetchRepo: { state: ActionState; start: (repo: RemoteRepo) => void; running: boolean } }) {
  const { secrets, go } = useApp();
  const [repo, setRepo] = useState<RemoteRepo & { source: "gitHub" | "gitLab" }>({ source: "gitHub", baseUrl: HOST.gitHub, repo: "", reference: null });
  const hasToken = secrets.status !== "ready" || secrets.data.some((s) => s.slot === repo.source && s.present);
  return (
    <form
      className="space-y-4 border border-line bg-panel p-4"
      aria-label={t("Fetch a snapshot from GitHub or GitLab")}
      onSubmit={(e) => {
        e.preventDefault();
        fetchRepo.start(repo);
      }}
    >
      <div className="grid grid-cols-[130px_minmax(0,1fr)_minmax(0,1fr)_minmax(0,0.7fr)] items-start gap-3">
        <Field label={t("From")}>
          {(props) => (
            <select
              {...props}
              className="input"
              value={repo.source}
              onChange={(e) => {
                const source = e.target.value === "gitLab" ? "gitLab" : "gitHub";
                setRepo({ ...repo, source, baseUrl: HOST[source] });
              }}
            >
              <option value="gitHub">GitHub</option>
              <option value="gitLab">GitLab</option>
            </select>
          )}
        </Field>
        <Field label="API URL" hint={t("Change only for self-hosted")}>
          {(props) => <input {...props} className="input mono" type="url" required value={repo.baseUrl} onChange={(e) => setRepo({ ...repo, baseUrl: e.target.value })} spellCheck={false} />}
        </Field>
        <Field label="Repository">
          {(props) => (
            <input {...props} className="input mono" required value={repo.repo} onChange={(e) => setRepo({ ...repo, repo: e.target.value })} placeholder={repo.source === "gitHub" ? "owner/name" : "group/project"} spellCheck={false} autoCapitalize="off" />
          )}
        </Field>
        <Field label={t("Branch or commit")} hint={t("Leave empty for the default branch")}>
          {(props) => <input {...props} className="input mono" value={repo.reference ?? ""} onChange={(e) => setRepo({ ...repo, reference: e.target.value || null })} spellCheck={false} autoCapitalize="off" />}
        </Field>
      </div>
      <div className="flex flex-wrap items-center gap-4">
        <Button type="submit" variant="primary" busy={fetchRepo.running} disabled={repo.repo.trim() === ""}>
          {fetchRepo.running ? t("Fetching") : t("Fetch snapshot")}
        </Button>
        {!hasToken && (
          <p className="text-sm text-ink-2">
            {t("There is no {source} token, so only public repositories can be fetched.", { source: workspaceSourceLabel[repo.source] })}{" "}
            <button type="button" className="link" onClick={() => go({ page: "settings", section: "secrets" })}>
              {t("Add a token")}
            </button>
          </p>
        )}
      </div>
      <ActionError state={fetchRepo.state} />
    </form>
  );
}

function WorkspaceTable({ list }: { list: WorkspaceInfo[] }) {
  const { active, setActive } = useApp();
  return (
    <fieldset>
      <legend className="sr-only">{t("Active workspace")}</legend>
      <table className="tbl">
        <thead>
          <tr>
            <th className="w-7">
              <span className="sr-only">{t("Use")}</span>
            </th>
            <th>{t("Name")}</th>
            <th className="w-28">{t("Source")}</th>
            <th className="w-40">Branch</th>
            <th className="num w-20">{t("Files")}</th>
          </tr>
        </thead>
        <tbody>
          {list.map((w) => (
            <tr key={w.id} className={w.id === active?.id ? "bg-accent-soft" : ""}>
              <td className="!pl-1.5">
                <input id={`ws-${w.id}`} type="radio" name="active-workspace" className="mt-[3px]" checked={w.id === active?.id} onChange={() => setActive(w.id)} />
              </td>
              <td>
                <label htmlFor={`ws-${w.id}`} className="font-medium">
                  {w.label}
                </label>
              </td>
              <td>{t(workspaceSourceLabel[w.source])}</td>
              <td className="mono wrap-anywhere">{w.branch ?? t("Not git")}</td>
              <td className="num">{formatCount(w.fileCount)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </fieldset>
  );
}

type Tab = "graph" | "config" | "dependencies" | "files";

function WorkspaceDetail({ info }: { info: WorkspaceInfo }) {
  const { forgetWorkspace, reloadWorkspaces, jobs, startJob } = useApp();
  const [tab, setTab] = useState<Tab>("graph");
  const analysis = useResource(info.id, () => ipc.analyzeWorkspace(info.id), { refreshOnShow: false });
  const index = jobs[`index ${info.id}`];
  const buildIndex = () =>
    startJob(`index ${info.id}`, async () => {
      await ipc.indexWorkspace(info.id);
      reloadWorkspaces();
      return null;
    });
  const ready = analysis.resource.status === "ready" ? analysis.resource.data : null;
  const count = (n: number | undefined) => (n === undefined ? "" : ` (${formatCount(n)})`);

  return (
    <>
      <div className="flex flex-wrap items-start justify-between gap-4 border-y border-line bg-panel px-4 py-3">
        <div className="min-w-0 flex-1">
          <h2 className="text-lg">{info.label}</h2>
          <Facts
            className="mt-1"
            rows={[
              [t("Location"), <span className="mono">{info.root}</span>],
              [t("Source"), `${t(workspaceSourceLabel[info.source])}${info.branch ? ` · branch ${info.branch}` : ""}${info.isGit ? "" : ` · ${t("no git history, so it cannot be compared with commits")}`}`],
              [t("Files"), t("{files} in total · {config} config", { files: formatCount(info.fileCount), config: info.configFiles.length })],
              ["Code index", <IndexState index={info.index} />],
            ]}
          />
        </div>
        <div className="flex flex-col items-end gap-2">
          <Button busy={index?.status === "running"} onClick={buildIndex}>
            {index?.status === "running" ? t("Building index") : info.index.chunks === 0 ? t("Build index") : t("Update index")}
          </Button>
          <Button variant="quiet" small disabled={analysis.resource.status === "loading"} onClick={analysis.reload}>
            {t("Analyze again")}
          </Button>
          <ConfirmButton label={t("Remove from list")} question={t("Remove this workspace? Files on disk stay")} confirm={t("Remove")} onConfirm={() => forgetWorkspace(info.id)} />
        </div>
      </div>
      <JobError job={index} />
      <Choice
        label={t("Workspace views")}
        value={tab}
        onChange={setTab}
        options={[
          { value: "graph", label: t("System diagram") },
          { value: "config", label: `Config findings${count(ready?.findings.length)}` },
          { value: "dependencies", label: `Dependencies${count(ready?.dependencies.length)}` },
          { value: "files", label: t("Commits and config files") },
        ]}
      />
      {tab === "files" ? (
        <Files info={info} />
      ) : (
        <Loaded from={analysis.resource} onRetry={analysis.reload} loading={t("Reading config and drawing the diagram")}>
          {(data) => (
            <div className="space-y-6">
              {tab !== "dependencies" && data.warnings.length > 0 && (
                <details className="border-l-4 border-warn-line bg-warn-bg px-4 py-2">
                  <summary className="font-medium">{tn(data.warnings.length, "{count} file could not be read, so the results below may be incomplete", "{count} files could not be read, so the results below may be incomplete")}</summary>
                  <ul className="mono py-1">
                    {data.warnings.map((w, i) => (
                      <li key={i}>{t(w)}</li>
                    ))}
                  </ul>
                </details>
              )}
              {tab === "graph" && <ArchGraphView graph={data.graph} />}
              {tab === "config" && (data.findings.length > 0 ? <Findings items={data.findings} /> : <Empty title={t("No problems in the config that could be read")} />)}
              {tab === "dependencies" && <Dependencies id={info.id} data={data} />}
            </div>
          )}
        </Loaded>
      )}
    </>
  );
}

function IndexState({ index }: { index: IndexStatus }) {
  if (index.chunks === 0) return <>{t("Not built yet. AI sees only files named in stack traces")}</>;
  if (index.embedded === 0) return <>{t("{count} chunks, keyword search only. Choose an embedding model in Settings to search by meaning", { count: formatCount(index.chunks) })}</>;
  return (
    <>
      {t("{count} chunks, {embedded} searchable by meaning ({model})", { count: formatCount(index.chunks), embedded: formatCount(index.embedded), model: index.embeddingModel ?? "" })}
    </>
  );
}

function JobError({ job }: { job: Job | undefined }) {
  return job?.status === "error" ? <ActionError state={job} /> : null;
}

function Dependencies({ id, data }: { id: string; data: WorkspaceAnalysis }) {
  const { jobs, startJob } = useApp();
  const key = `osv ${id}`;
  const check = jobs[key];
  const findings = check?.status === "done" ? check.findings : null;
  if (data.dependencies.length === 0) return <Empty title={t("No dependencies with exact versions")}>{t("The app reads only lockfiles and requirements with pinned versions")}</Empty>;
  return (
    <>
      <div className="flex flex-wrap items-center gap-4 border-l-4 border-line-strong bg-panel px-4 py-3">
        <Button variant="primary" busy={check?.status === "running"} onClick={() => startJob(key, () => ipc.checkDependencies(id))}>
          {check?.status === "running" ? t("Checking with OSV.dev") : t("Check vulnerabilities with OSV.dev")}
        </Button>
        <p className="min-w-0 flex-1 text-sm text-ink-2">
          {t("Pressing this sends package names and versions ({count}) to OSV.dev. Source code and the project name stay here", { count: formatCount(data.dependencies.length) })}
        </p>
      </div>
      <JobError job={check} />
      {findings && (
        <Section title={t("Vulnerabilities found")} meta={tn(findings.length, "{count} finding", "{count} findings")}>
          {findings.length > 0 ? <Findings items={findings} /> : <Empty title={t("OSV.dev knows no vulnerabilities in these versions")} />}
        </Section>
      )}
      <Section title={t("All packages")} meta={t("{count} in total", { count: formatCount(data.dependencies.length) })}>
        <div className="max-h-[420px] overflow-y-auto" tabIndex={0} role="region" aria-label={t("Package list")}>
          <table className="tbl">
            <thead>
              <tr>
                <th>{t("Name")}</th>
                <th>{t("Version")}</th>
                <th>Ecosystem</th>
                <th>{t("Found in")}</th>
              </tr>
            </thead>
            <tbody>
              {data.dependencies.map((d, i) => (
                <tr key={i}>
                  <td className="mono wrap-anywhere">{d.name}</td>
                  <td className="mono whitespace-nowrap">{d.version}</td>
                  <td>{{ npm: "npm", cargo: "Cargo", pyPi: "PyPI" }[d.ecosystem]}</td>
                  <td className="mono wrap-anywhere text-ink-2">{d.manifest}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Section>
    </>
  );
}

function Files({ info }: { info: WorkspaceInfo }) {
  return (
    <div className="grid gap-x-10 min-[1160px]:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
      <Section title={t("Recent commits")} meta={info.branch ?? undefined}>
        {info.recentCommits.length === 0 ? (
          <p className="text-sm text-ink-2">{t("No commit history")}</p>
        ) : (
          <ul>
            {info.recentCommits.map((c) => (
              <li key={c.id} className="border-b border-line py-2 text-sm">
                <p className="font-medium wrap-anywhere">{c.summary}</p>
                <p className="text-xs text-ink-3 tabular-nums">
                  <code>{shortCommit(c.id)}</code> · {tn(c.files.length, "{date} · {count} file", "{date} · {count} files", { date: formatDateTime(c.timestamp) })}
                </p>
              </li>
            ))}
          </ul>
        )}
      </Section>
      <Section title={t("Config files that were read")} meta={tn(info.configFiles.length, "{count} file", "{count} files")}>
        <ul className="mono space-y-1">
          {info.configFiles.map((f) => (
            <li key={f} className="wrap-anywhere">
              {f}
            </li>
          ))}
        </ul>
      </Section>
    </div>
  );
}
