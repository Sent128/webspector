import { open as openDialog } from "@tauri-apps/plugin-dialog";
import { useState } from "react";
import { ArchGraphView } from "../components/ArchGraphView";
import { Findings } from "../components/Findings";
import { ActionError, Button, Choice, ConfirmButton, Empty, Facts, Field, Loaded, Loading, PageHeader, Section } from "../components/ui";
import { type ActionState, useAction } from "../hooks/useAction";
import { type Job, useApp } from "../hooks/useApp";
import { useResource } from "../hooks/useResource";
import { formatCount, formatDateTime, shortCommit } from "../lib/format";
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
    const path = await openDialog({ title: "เลือกโฟลเดอร์ของ project", directory: true, multiple: false });
    if (path) show(await ipc.openWorkspace(path));
  });

  return (
    <>
      <PageHeader
        title="Workspace"
        lead="Source code และ config ที่ใช้ประกอบการวินิจฉัย แอปอ่านอย่างเดียว ไม่แก้ไฟล์และไม่ commit"
        actions={
          <>
            <Button aria-expanded={remote} disabled={fetchRepo.running} onClick={() => setRemote(!remote)}>
              ดึงจาก GitHub / GitLab
            </Button>
            <Button variant="primary" busy={openFolder.running} onClick={() => openFolder.start()}>
              เปิดโฟลเดอร์
            </Button>
          </>
        }
      />
      <div className="space-y-6">
        <ActionError state={openFolder.state} />
        {openFolder.running && <Loading label="กำลังอ่านโฟลเดอร์" />}
        {remote && <RemoteForm fetchRepo={fetchRepo} />}
        <Loaded from={workspaces} onRetry={reloadWorkspaces} loading="กำลังโหลด workspace">
          {(list) => (
            <>
              {list.length > 1 && <WorkspaceTable list={list} />}
              {active ? (
                <WorkspaceDetail key={`${active.id} ${opened}`} info={active} />
              ) : (
                <Empty title="ยังไม่มี workspace">เปิดโฟลเดอร์ของ project ที่รันบน production หรือดึง snapshot จาก GitHub / GitLab ด้วย token แบบอ่านอย่างเดียว</Empty>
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
      aria-label="ดึง snapshot จาก GitHub หรือ GitLab"
      onSubmit={(e) => {
        e.preventDefault();
        fetchRepo.start(repo);
      }}
    >
      <div className="grid grid-cols-[130px_minmax(0,1fr)_minmax(0,1fr)_minmax(0,0.7fr)] items-start gap-3">
        <Field label="จาก">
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
        <Field label="API URL" hint="แก้เฉพาะแบบ self-hosted">
          {(props) => <input {...props} className="input mono" type="url" required value={repo.baseUrl} onChange={(e) => setRepo({ ...repo, baseUrl: e.target.value })} spellCheck={false} />}
        </Field>
        <Field label="Repository">
          {(props) => (
            <input {...props} className="input mono" required value={repo.repo} onChange={(e) => setRepo({ ...repo, repo: e.target.value })} placeholder={repo.source === "gitHub" ? "owner/name" : "group/project"} spellCheck={false} autoCapitalize="off" />
          )}
        </Field>
        <Field label="Branch หรือ commit" hint="เว้นว่างเพื่อใช้ default branch">
          {(props) => <input {...props} className="input mono" value={repo.reference ?? ""} onChange={(e) => setRepo({ ...repo, reference: e.target.value || null })} spellCheck={false} autoCapitalize="off" />}
        </Field>
      </div>
      <div className="flex flex-wrap items-center gap-4">
        <Button type="submit" variant="primary" busy={fetchRepo.running} disabled={repo.repo.trim() === ""}>
          {fetchRepo.running ? "กำลังดึง" : "ดึง snapshot"}
        </Button>
        {!hasToken && (
          <p className="text-sm text-ink-2">
            ยังไม่มี {workspaceSourceLabel[repo.source]} token ดึงได้เฉพาะ public repository{" "}
            <button type="button" className="link" onClick={() => go({ page: "settings", section: "secrets" })}>
              ใส่ token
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
      <legend className="sr-only">Workspace ที่ใช้อยู่</legend>
      <table className="tbl">
        <thead>
          <tr>
            <th className="w-7">
              <span className="sr-only">ใช้</span>
            </th>
            <th>ชื่อ</th>
            <th className="w-28">ที่มา</th>
            <th className="w-40">Branch</th>
            <th className="num w-20">ไฟล์</th>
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
              <td>{workspaceSourceLabel[w.source]}</td>
              <td className="mono wrap-anywhere">{w.branch ?? "ไม่ใช่ git"}</td>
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
              ["ที่อยู่", <span className="mono">{info.root}</span>],
              ["ที่มา", `${workspaceSourceLabel[info.source]}${info.branch ? ` · branch ${info.branch}` : ""}${info.isGit ? "" : " · ไม่มีประวัติ git จึงเทียบกับ commit ไม่ได้"}`],
              ["ไฟล์", `${formatCount(info.fileCount)} ไฟล์ · config ${info.configFiles.length} ไฟล์`],
              ["Code index", <IndexState index={info.index} />],
            ]}
          />
        </div>
        <div className="flex flex-col items-end gap-2">
          <Button busy={index?.status === "running"} onClick={buildIndex}>
            {index?.status === "running" ? "กำลังสร้าง index" : info.index.chunks === 0 ? "สร้าง index" : "อัปเดต index"}
          </Button>
          <Button variant="quiet" small disabled={analysis.resource.status === "loading"} onClick={analysis.reload}>
            วิเคราะห์ใหม่
          </Button>
          <ConfirmButton label="เอาออกจากรายการ" question="เอา workspace นี้ออก? ไฟล์บนดิสก์ยังอยู่" confirm="เอาออก" onConfirm={() => forgetWorkspace(info.id)} />
        </div>
      </div>
      <JobError job={index} />
      <Choice
        label="มุมมอง workspace"
        value={tab}
        onChange={setTab}
        options={[
          { value: "graph", label: "ผังระบบ" },
          { value: "config", label: `Config findings${count(ready?.findings.length)}` },
          { value: "dependencies", label: `Dependencies${count(ready?.dependencies.length)}` },
          { value: "files", label: "Commit และไฟล์ config" },
        ]}
      />
      {tab === "files" ? (
        <Files info={info} />
      ) : (
        <Loaded from={analysis.resource} onRetry={analysis.reload} loading="กำลังอ่าน config และวาดผัง">
          {(data) => (
            <div className="space-y-6">
              {tab !== "dependencies" && data.warnings.length > 0 && (
                <details className="border-l-4 border-warn-line bg-warn-bg px-4 py-2">
                  <summary className="font-medium">อ่านไม่ได้ {data.warnings.length} ไฟล์ ผลด้านล่างจึงอาจไม่ครบ</summary>
                  <ul className="mono py-1">
                    {data.warnings.map((w) => (
                      <li key={w}>{w}</li>
                    ))}
                  </ul>
                </details>
              )}
              {tab === "graph" && <ArchGraphView graph={data.graph} />}
              {tab === "config" && (data.findings.length > 0 ? <Findings items={data.findings} /> : <Empty title="ไม่พบปัญหาใน config ที่อ่านได้" />)}
              {tab === "dependencies" && <Dependencies id={info.id} data={data} />}
            </div>
          )}
        </Loaded>
      )}
    </>
  );
}

function IndexState({ index }: { index: IndexStatus }) {
  if (index.chunks === 0) return <>ยังไม่ได้สร้าง AI จะเห็นเฉพาะไฟล์ที่อยู่ใน stack trace</>;
  if (index.embedded === 0) return <>{formatCount(index.chunks)} ชิ้น ค้นด้วย keyword เท่านั้น เลือก embedding model ในตั้งค่าเพื่อค้นตามความหมาย</>;
  return (
    <>
      {formatCount(index.chunks)} ชิ้น ค้นตามความหมายได้ {formatCount(index.embedded)} ชิ้น ({index.embeddingModel})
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
  if (data.dependencies.length === 0) return <Empty title="ไม่พบ dependency ที่ระบุเวอร์ชันแน่นอน">แอปอ่านจาก lockfile และ requirements ที่ pin เวอร์ชันไว้เท่านั้น</Empty>;
  return (
    <>
      <div className="flex flex-wrap items-center gap-4 border-l-4 border-line-strong bg-panel px-4 py-3">
        <Button variant="primary" busy={check?.status === "running"} onClick={() => startJob(key, () => ipc.checkDependencies(id))}>
          {check?.status === "running" ? "กำลังตรวจกับ OSV.dev" : "ตรวจช่องโหว่กับ OSV.dev"}
        </Button>
        <p className="min-w-0 flex-1 text-sm text-ink-2">
          เมื่อกด แอปจะส่งชื่อ package และเวอร์ชัน {formatCount(data.dependencies.length)} รายการออกไปที่ OSV.dev ไม่ส่ง source code หรือชื่อ project
        </p>
      </div>
      <JobError job={check} />
      {findings && (
        <Section title="ช่องโหว่ที่พบ" meta={`${findings.length} รายการ`}>
          {findings.length > 0 ? <Findings items={findings} /> : <Empty title="ไม่พบช่องโหว่ที่ OSV.dev รู้จักในเวอร์ชันเหล่านี้" />}
        </Section>
      )}
      <Section title="Package ทั้งหมด" meta={`${formatCount(data.dependencies.length)} รายการ`}>
        <div className="max-h-[420px] overflow-y-auto" tabIndex={0} role="region" aria-label="รายการ package">
          <table className="tbl">
            <thead>
              <tr>
                <th>ชื่อ</th>
                <th>เวอร์ชัน</th>
                <th>Ecosystem</th>
                <th>มาจาก</th>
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
      <Section title="Commit ล่าสุด" meta={info.branch ?? undefined}>
        {info.recentCommits.length === 0 ? (
          <p className="text-sm text-ink-2">ไม่มีประวัติ commit</p>
        ) : (
          <ul>
            {info.recentCommits.map((c) => (
              <li key={c.id} className="border-b border-line py-2 text-sm">
                <p className="font-medium wrap-anywhere">{c.summary}</p>
                <p className="text-xs text-ink-3 tabular-nums">
                  <code>{shortCommit(c.id)}</code> · {formatDateTime(c.timestamp)} · {c.files.length} ไฟล์
                </p>
              </li>
            ))}
          </ul>
        )}
      </Section>
      <Section title="ไฟล์ config ที่อ่าน" meta={`${info.configFiles.length} ไฟล์`}>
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
