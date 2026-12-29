// Walks every page in headless Chrome against a fake IPC, checks the result and saves screenshots.
//   node scripts/ui-shots.mjs <output dir>
import { mkdir, mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import puppeteer from "puppeteer-core";
import { build, createServer, preview } from "vite";
import thai from "../locales/th.json" with { type: "json" };
import { fixtures } from "./fixtures.ts";

const CHROME = process.env.CHROME_PATH ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const out = path.resolve(process.argv[2] ?? path.join(tmpdir(), "webspector-shots"));
const LANGUAGE = { light: "english", dark: "thai" };
const WIDE = { width: 1280, height: 820 };
const NARROW = { width: 960, height: 640 };
const SECRET = "ghp_fixtureValueThatMustNotStay";

const problems = [];
const problem = (where, what) => problems.push(`${where}: ${what}`);

/** Runs inside the page, before any app code. */
function installFakeIpc(fx, language, empty) {
  const db = structuredClone(fx);
  db.settings.language = language;
  if (empty) {
    Object.assign(db, { workspaces: [], history: [], secrets: [] });
    Object.assign(db.settings, { provider: "ollama", connectors: [], customRules: [] });
    db.settings.models.ollama = "";
  }
  const fake = { calls: [], fail: {}, delay: {}, dialog: null, finishRun: null };
  window.__fake = fake;
  const find = (list, id) => list.find((x) => x.id === id) ?? Promise.reject({ kind: "notFound", message: { text: `no ${id}`, params: {} } });
  const remember = (item) => {
    if (!db.history.some((h) => h.id === item.id)) db.history.unshift(item);
  };
  const commands = {
    get_settings: () => db.settings,
    save_settings: ({ settings }) => (db.settings = settings),
    secret_status: () =>
      ["anthropic", "openAi", "gemini", "openAiCompatible", "sentry", "datadog", "awsAccessKeyId", "awsSecretAccessKey", "awsSessionToken", "gitHub", "gitLab"].map((slot) => ({ slot, present: db.secrets.includes(slot) })),
    set_secret: ({ slot }) => void db.secrets.push(slot),
    delete_secret: ({ slot }) => void (db.secrets = db.secrets.filter((s) => s !== slot)),
    check_token: ({ slot }) => db.checks[slot],
    scan_web: () => {
      remember(fx.history.find((h) => h.kind === "webScan"));
      return db.scans[0];
    },
    qa_test: () => db.qa,
    import_log_file: () => {
      remember(fx.history.find((h) => h.kind === "logs"));
      return db.logs[0];
    },
    fetch_logs: () => db.logs[0],
    open_workspace: () => {
      db.workspaces = structuredClone(fx.workspaces.slice(0, 1));
      return db.workspaces[0];
    },
    fetch_remote_workspace: () => fx.workspaces[1],
    list_workspaces: () => db.workspaces,
    forget_workspace: ({ id }) => void (db.workspaces = db.workspaces.filter((w) => w.id !== id)),
    index_workspace: ({ id }) => db.workspaces.find((w) => w.id === id).index,
    analyze_workspace: () => db.analysis,
    check_dependencies: () => db.vulnerable,
    list_models: () => db.models,
    preview_redaction: ({ text }) => {
      const cleaned = text
        .replace(/\S+@\S+\.\S+(?= phone)/, "[REDACTED_EMAIL:3fa1]")
        .replace(/\d{3}-\d{3}-\d{4}/, "[REDACTED_PHONE:91c0]")
        .replace(/app:s3cretpw@[^\s]+/, "[REDACTED_CONNECTION_STRING:0d44]");
      return { text: cleaned, redactions: [{ kind: "email", count: 1 }, { kind: "phone", count: 1 }, { kind: "connectionString", count: 1 }] };
    },
    check_destination: ({ settings }) => db.destinations[settings.provider === "ollama" ? "local" : settings.retention[settings.provider]],
    prepare_diagnosis: () => ({ ...db.preview, destination: commands.check_destination({ settings: db.settings }) }),
    run_diagnosis: () =>
      new Promise((resolve, reject) => {
        fake.finishRun = () => resolve(db.diagnoses[0]);
        fake.abortRun = () => reject({ kind: "upstream", message: { text: "cancelled", params: {} } });
      }),
    cancel_diagnosis: () => fake.abortRun(),
    list_history: () => db.history,
    get_scan: ({ id }) => find(db.scans, id),
    get_logs: ({ id }) => find(db.logs, id),
    get_diagnosis: ({ id }) => find(db.diagnoses, id),
    delete_history: ({ id }) => void (db.history = db.history.filter((h) => h.id !== id)),
    export_diagnosis: () => null,
    print_page: () => null,
    "plugin:dialog|open": () => fake.dialog,
    "plugin:dialog|save": () => fake.dialog,
  };
  window.__TAURI_INTERNALS__ = {
    transformCallback: () => 0,
    unregisterCallback: () => {},
    convertFileSrc: (p) => p,
    async invoke(cmd, args) {
      fake.calls.push({ cmd, args });
      await new Promise((r) => setTimeout(r, fake.delay[cmd] ?? 5));
      if (fake.fail[cmd]) throw fake.fail[cmd];
      if (!commands[cmd]) console.error(`The app called ${cmd}, which is not in the contract`);
      return structuredClone(await commands[cmd](args ?? {}));
    },
  };
}

/** Runs inside the page. Returns a list of visible layout, contrast and labelling faults. */
function audit(checkColor) {
  const faults = [];
  const shown = (el) => el.checkVisibility({ visibilityProperty: true, opacityProperty: true });
  const name = (el) => `<${el.tagName.toLowerCase()}> "${(el.textContent ?? "").trim().slice(0, 40)}"`;
  const mains = [...document.querySelectorAll("main")].filter(shown);
  for (const box of [document.scrollingElement, ...mains]) {
    if (box.scrollWidth > box.clientWidth + 1) {
      const wide = [...box.querySelectorAll("*")].filter((el) => shown(el) && el.getBoundingClientRect().right > box.getBoundingClientRect().right + 1 && !el.closest(".react-flow"));
      faults.push(`overflows by ${box.scrollWidth - box.clientWidth}px, widest ${wide.slice(-2).map(name).join(", ")}`);
    }
  }
  for (const el of document.querySelectorAll("body *")) {
    if (!shown(el) || el.closest("svg, .react-flow__viewport")) continue;
    const style = getComputedStyle(el);
    const hasText = [...el.childNodes].some((n) => n.nodeType === 3 && n.data.trim());
    if (hasText && style.overflowY === "hidden" && el.clientHeight > 1 && el.scrollHeight > el.clientHeight + 1 && style.webkitLineClamp === "none") faults.push(`clips its text vertically ${name(el)}`);
    if (hasText && style.display !== "inline" && parseFloat(style.lineHeight) / parseFloat(style.fontSize) < 1.4) faults.push(`line height too tight for Thai ${name(el)}`);
    if (hasText && checkColor && !el.closest(":disabled, .sr-only")) {
      const ratio = contrast(el, style);
      if (ratio < 4.5) faults.push(`contrast ${ratio.toFixed(2)} ${name(el)}`);
    }
    if (el.matches("input, select, textarea") && !el.labels?.length && !el.getAttribute("aria-label")) faults.push(`has no label ${el.outerHTML.slice(0, 80)}`);
    if (el.matches("button") && !el.textContent.trim() && !el.getAttribute("aria-label")) faults.push(`button has no name ${el.outerHTML.slice(0, 80)}`);
  }
  return [...new Set(faults)];

  function rgba(color) {
    const canvas = (audit.canvas ??= Object.assign(document.createElement("canvas"), { width: 1, height: 1 }).getContext("2d", { willReadFrequently: true }));
    canvas.clearRect(0, 0, 1, 1);
    canvas.fillStyle = color;
    canvas.fillRect(0, 0, 1, 1);
    return canvas.getImageData(0, 0, 1, 1).data;
  }
  function contrast(el, style) {
    let behind = el;
    while (behind && rgba(getComputedStyle(behind).backgroundColor)[3] < 255) behind = behind.parentElement;
    const lum = ([r, g, b]) => [r, g, b].map((v) => v / 255).map((v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)).reduce((sum, v, i) => sum + v * [0.2126, 0.7152, 0.0722][i], 0);
    const [a, b] = [lum(rgba(style.color)), lum(rgba(behind ? getComputedStyle(behind).backgroundColor : "white"))].sort((x, y) => y - x);
    return (a + 0.05) / (b + 0.05);
  }
}

/** `theme` names the screenshots too, so each language uses its own. */
async function openApp(browser, url, theme, empty) {
  const language = LANGUAGE[theme];
  const page = await browser.newPage();
  await page.setViewport(WIDE);
  await page.emulateMediaFeatures([{ name: "prefers-color-scheme", value: theme }, { name: "prefers-reduced-motion", value: "reduce" }]);
  page.setDefaultTimeout(6000);
  let at = "start";
  page.on("console", (m) => m.type() === "error" && problem(`${theme} ${at}`, `console error: ${m.text()}`));
  page.on("pageerror", (e) => problem(`${theme} ${at}`, `page error: ${e.message}`));
  page.on("request", (r) => !r.url().startsWith(url) && !r.url().startsWith("data:") && problem(`${theme} ${at}`, `requested ${r.url()}`));
  // The bundler wraps nothing here, so the function's own source is what runs.
  await page.evaluateOnNewDocument(installFakeIpc, fixtures, language, empty);
  await page.goto(url, { waitUntil: "load" });

  /** Waits for the fake IPC to answer and for colour transitions to end, which would fail the contrast check halfway. */
  const settle = () =>
    page.evaluate(async () => {
      await new Promise((r) => setTimeout(() => requestAnimationFrame(() => r()), 60));
      const ending = document.getAnimations().filter((a) => a.effect?.getComputedTiming().iterations !== Infinity);
      await Promise.allSettled(ending.map((a) => a.finished));
    });
  const visible = async (selector, text, exact) => {
    const handle = await page.waitForFunction(
      (sel, want, whole) =>
        [...document.querySelectorAll(sel)].find((el) => {
          const label = (el.getAttribute("aria-label") ?? el.textContent ?? "").trim();
          return el.checkVisibility() && (whole ? label === want : label.includes(want));
        }),
      {},
      selector,
      text,
      exact,
    ).catch(() => {
      throw new Error(`${theme} ${at}: nothing visible matches ${selector} "${text}"`);
    });
    return handle.asElement();
  };
  const app = {
    page,
    /** The text on screen for the English text in the code. */
    say: (text, params = {}) => (language === "thai" ? (thai[text] ?? problem(`${theme} ${at}`, `no Thai text for "${text}"`) ?? text) : text).replace(/\{(\w+)\}/g, (_, name) => params[name]),
    settle,
    see: (text) => visible("body *", text, false),
    async click(text, selector = "button, summary, label", exact = false) {
      await (await visible(selector, text, exact)).click();
      await settle();
    },
    go: (label) => app.click(label, "nav button"),
    async type(label, text) {
      const id = await (await visible("label", label, true)).evaluate((el) => el.htmlFor);
      const field = await page.$(`[id="${id}"]`);
      await field.click({ count: 3 });
      await field.type(text);
      await settle();
    },
    fake: (fn, arg) => page.evaluate(fn, arg),
    calls: (cmd) => page.evaluate((c) => window.__fake.calls.filter((x) => x.cmd === c), cmd),
    /** Saves the view, and further screens when the page is longer than one. */
    async shot(name, screens = 1) {
      at = name;
      await settle();
      for (const fault of await page.evaluate(audit, true)) problem(`${theme} ${name}`, fault);
      const main = await visible("main", "", false);
      const capture = async (dir) => {
        for (let i = 0; i < screens; i++) {
          await main.evaluate((el, n) => el.scrollTo(0, n * (el.clientHeight - 60)), i);
          await page.mouse.move(0, 0);
          await page.screenshot({ path: path.join(out, dir, `${name}${i ? `-${i + 1}` : ""}.png`) });
        }
        await main.evaluate((el) => el.scrollTo(0, 0));
      };
      await capture(theme);
      await page.setViewport(NARROW);
      await settle();
      for (const fault of await page.evaluate(audit, false)) problem(`${theme} 960px ${name}`, fault);
      await capture(`${theme}-960`);
      await page.setViewport(WIDE);
      await settle();
    },
  };
  return app;
}

function expect(condition, message) {
  if (!condition) throw new Error(message);
}

async function walkFirstRun(browser, url, theme) {
  const app = await openApp(browser, url, theme, true);
  await app.see(app.say("Start with what you have"));
  await app.shot("01-first-run");
  await app.go(app.say("Web scan"));
  await app.shot("02-scan-empty");
  await app.go(app.say("QA test"));
  await app.shot("08-qa-empty");
  await app.go("Logs");
  await app.shot("03-logs-empty");
  await app.go("Workspace");
  await app.shot("04-workspace-empty");
  await app.go(app.say("Diagnose"));
  await app.shot("05-diagnose-empty");
  await app.go(app.say("Reports"));
  await app.shot("06-reports-empty");

  await app.go(app.say("Web scan"));
  await app.fake(() => {
    window.__fake.fail.scan_web = { kind: "offlineBlocked", message: { text: "Offline mode is on", params: {} } };
  });
  await app.type("URL", "www.siamcart.example");
  await app.click(app.say("Scan"), "main button", true);
  await app.see(app.say("Offline mode blocked this connection"));
  await app.shot("07-scan-offline-error");
  const [scan] = await app.calls("scan_web");
  expect(scan.args.url === "https://www.siamcart.example", "a bare host is scanned over https");
  await app.click(app.say("Go to offline mode settings"));
  await app.see(app.say("Block every connection that leaves the internal network"));
  await app.page.close();
}

async function walkFull(browser, url, theme) {
  const app = await openApp(browser, url, theme, false);
  await app.see(app.say("Cookie without HttpOnly"));
  await app.shot("10-dashboard", 2);

  await app.go(app.say("Web scan"));
  await app.type("URL", "https://www.siamcart.example");
  await app.fake(() => (window.__fake.delay.scan_web = 1500));
  await app.click(app.say("Scan"), "main button", true);
  await app.shot("11-scan-running");
  await app.see(app.say("Let AI rank the risks"));
  await app.shot("12-scan-result", 3);
  await app.page.select("main select", "scan-2");
  await app.see(app.say("Headers, cookies, CORS and response time were not checked"));
  expect(!(await app.page.evaluate(() => document.querySelector("main").innerText.includes("HTTP 0"))), "a scan without a response shows no HTTP status");
  await app.shot("12-scan-untrusted");
  await app.page.select("main select", "scan-1");

  await app.go("Logs");
  await app.fake(() => (window.__fake.dialog = "/Users/somchai/checkout-api-2026-12-29.log"));
  await app.click(app.say("Import a file"));
  await app.see(app.say("Showing {shown} of {total}. Choose the ones to diagnose", { shown: 5, total: 5 }));
  await app.see("CPUUtilization checkout-api");
  await app.shot("13-logs");
  await app.click("TypeError: Cannot read", "main td button");
  await app.shot("14-logs-detail", 2);
  await app.click(app.say("Select {title}", { title: "TypeError" }), "main input");
  await app.click(app.say("Select {title}", { title: "FATAL" }), "main input");
  await app.shot("15-logs-selected", 2);

  await app.click(app.say("Diagnose {count} groups", { count: 2 }));
  await app.see(app.say("Only the {count} chosen groups are sent", { count: 2 }));
  expect(await app.page.evaluate(() => document.activeElement?.matches("main")), "keyboard focus follows to the next page");
  await app.type(app.say("Note to the AI"), "Broke after the 10 am deploy");
  await app.shot("16-diagnose-compose", 2);
  await app.click(app.say("Build payload"), "main button", true);
  await app.see(app.say("It goes to"));
  await app.click(app.say("Next"), "main button", true);
  await app.shot("17-diagnose-preview", 2);
  const [prepared] = await app.calls("prepare_diagnosis");
  expect(prepared.args.request.fingerprints.length === 2 && prepared.args.request.workspaceId === "ws-1", "the picked groups and workspace reach prepareDiagnosis");
  await app.click(app.say("System prompt ({count} characters)", { count: fixtures.preview.system.length }));
  await app.see("You are a production bug triager");
  expect((await app.calls("run_diagnosis")).length === 0, "nothing is sent before the send button");

  await app.click(app.say("Send to the cloud"));
  await app.see(app.say("Waiting for the answer"));
  await app.fake(() => new Promise((r) => setTimeout(r, 1100)));
  await app.shot("18-diagnose-running");
  await app.click(app.say("Cancel"), "main button", true);
  await app.see(app.say("Cancelled"));
  await app.shot("19-diagnose-cancelled");
  await app.click(app.say("Send to the cloud"));
  await app.go(app.say("Overview"));
  await app.fake(() => window.__fake.finishRun());
  await app.see(app.say("Done"));
  await app.go(app.say("Diagnose"));
  await app.shot("20-diagnose-done");
  const runs = await app.calls("run_diagnosis");
  expect(runs.length === 2 && runs.every((r) => JSON.stringify(r.args) === '{"payloadId":"payload-1"}'), "a run names the previewed payload and nothing else");
  await app.click(app.say("Open report"));
  await app.see("applyDiscount does not handle");
  await app.shot("21-report-bug", 3);
  await app.click(app.say("Show what AI suggested"));
  await app.fake(() => (window.__fake.dialog = "/Users/somchai/Desktop/report.md"));
  await app.click("Export Markdown");
  await app.see(app.say("Saved to {path}", { path: "/Users/somchai/Desktop/report.md" }));
  await app.shot("22-report-exported");
  if (theme === "dark") await app.page.pdf({ path: path.join(out, "print-report-bug.pdf"), format: "A4", printBackground: false });

  await app.click(app.say("\u2039 All reports"));
  await app.click(app.say("Delete"), "main td button", true);
  await app.shot("23-reports");
  await app.click(app.say("No"), "main button", true);
  await app.click("A single orders-db", "main td button");
  await app.see("orders-db has no standby");
  await app.page.waitForSelector(".react-flow__edge");
  await app.shot("24-report-architecture", 2);
  if (theme === "dark") await app.page.pdf({ path: path.join(out, "print-report-architecture.pdf"), format: "A4", printBackground: false });
  await app.click(app.say("\u2039 All reports"));
  await app.click("Fix CORS first", "main td button");
  await app.shot("25-report-security");

  await app.go("Workspace");
  await app.page.waitForSelector(".react-flow__edge");
  await app.shot("26-workspace-graph", 2);
  await app.page.focus('.react-flow__node[data-id="orders-db"]');
  await app.page.keyboard.press("Enter");
  await app.see("max_connections=100");
  await app.shot("27-workspace-node", 2);
  await app.click("Config findings");
  await app.shot("28-workspace-config");
  await app.click("Dependencies");
  expect((await app.calls("check_dependencies")).length === 0, "package names go to OSV.dev only after the button");
  await app.click(app.say("Check vulnerabilities with OSV.dev"));
  await app.see("CVE-2025-29927");
  await app.shot("29-workspace-dependencies", 2);
  await app.click(app.say("Commits and config files"));
  await app.click(app.say("Fetch from GitHub / GitLab"));
  await app.shot("30-workspace-files");

  await app.go(app.say("Settings"));
  await app.click(app.say("Load list"), "main button", true);
  await app.type(app.say("Largest payload (tokens)"), "32000");
  await app.shot("31-settings-ai");
  await app.fake(() => (window.__fake.fail.save_settings = { kind: "invalid", message: { text: 'Rule "Customer number": unclosed group', params: {} } }));
  await app.click(app.say("Save"), "main button", true);
  await app.see("unclosed group");
  await app.click(app.say("Privacy"));
  await app.page.waitForFunction(() => document.querySelector("[aria-live=polite] pre mark")?.checkVisibility());
  await app.shot("32-settings-privacy-save-error");
  await app.fake(() => (window.__fake.fail = {}));
  await app.click(app.say("Save"), "main button", true);
  expect((await app.calls("save_settings")).at(-1).args.settings.maxPayloadTokens === 32000, "the edited limit is saved");
  await app.click("Connectors", "main button", true);
  await app.shot("33-settings-connectors");
  await app.click(app.say("Keys and tokens"));
  await app.type("GitHub token", SECRET);
  await app.page.keyboard.press("Enter");
  await app.click(app.say("Check permissions with {host}", { host: "api.github.com" }));
  await app.see(app.say("This token can do more than read. {advice}", { advice: "" }).trim());
  await app.shot("34-settings-secrets", 2);
  const kept = await app.page.evaluate((s) => [...document.querySelectorAll("input")].some((i) => i.value.includes(s)) || document.documentElement.outerHTML.includes(s), SECRET);
  expect(!kept, "a saved secret is gone from the page");
  expect((await app.calls("set_secret"))[0].args.value === SECRET, "the secret reaches the keychain command");
  expect(await app.page.evaluate(() => localStorage.length + sessionStorage.length === 0), "nothing is written to web storage");

  // A page that was hidden keeps its state, and the graph still draws when it comes back.
  await app.go("Workspace");
  await app.click(app.say("System diagram"));
  await app.go(app.say("Overview"));
  await app.go("Workspace");
  await app.page.waitForSelector(".react-flow__edge");
  await app.shot("35-workspace-return");

  await app.go(app.say("QA test"));
  await app.type("URL", "https://staging.siamcart.example");
  await app.click(app.say("Run QA test"), "main button", true);
  await app.see(app.say("Defects"));
  await app.shot("38-qa-result", 2);

  // Without leave to keep data, a payload can be read but not sent.
  await app.go(app.say("Settings"));
  await app.click("AI", "main button", true);
  await app.click(app.say("Do not send"), "main label");
  await app.click(app.say("Save"), "main button", true);
  await app.see(app.say("Not allowed to keep data"));
  await app.shot("36-settings-retention");
  await app.go(app.say("Diagnose"));
  await app.click(app.say("Change the data and diagnose again"));
  await app.see(app.say("Your settings do not allow {provider} to keep data", { provider: "Anthropic" }));
  await app.click(app.say("Build payload"), "main button", true);
  await app.see(app.say("You have not allowed this provider to keep data. Choose what to allow in Settings, or use a model on this computer"));
  await app.shot("37-diagnose-blocked");
  expect(!(await app.page.evaluate((send) => [...document.querySelectorAll("button")].some((b) => b.checkVisibility() && b.textContent.includes(send)), app.say("Send to the cloud"))), "a blocked payload has no send button");

  // The switch changes what is on screen, saves the choice and keeps the page. Settings has an unsaved edit meanwhile.
  await app.go(app.say("Settings"));
  await app.click("AI", "main button", true);
  await app.type(app.say("Largest payload (tokens)"), "48000");
  const [now, other] = theme === "light" ? ["Settings", "ไทย"] : ["ตั้งค่า", "English"];
  await app.see(now);
  await app.click(other, "button", true);
  await app.see(thai["Settings"] === now ? "Settings" : thai["Settings"]);
  const saved = (await app.calls("save_settings")).at(-1).args.settings;
  expect(saved.language !== LANGUAGE[theme] && saved.maxPayloadTokens === 32000, "the switch saves the language and nothing else");
  expect(await app.page.evaluate(() => document.querySelector("main input[inputmode=numeric]")?.value === "48000" || [...document.querySelectorAll("input[inputmode=numeric]")].some((i) => i.value === "48000")), "an unsaved edit survives the switch");
  await app.page.close();
}

/** The shipped bundle under the CSP from tauri.conf.json. A blocked script or style is a console error. */
async function walkBundle(browser) {
  const outDir = await mkdtemp(path.join(tmpdir(), "webspector-bundle-"));
  const conf = JSON.parse(await readFile(path.join(root, "src-tauri/tauri.conf.json"), "utf8"));
  await build({ root, logLevel: "error", build: { outDir, emptyOutDir: true } });
  const server = await preview({ root, logLevel: "error", build: { outDir }, preview: { port: 4179, headers: { "Content-Security-Policy": conf.app.security.csp } } });
  try {
    const app = await openApp(browser, server.resolvedUrls.local[0], "light", false);
    await app.see(app.say("Cookie without HttpOnly"));
    for (const label of ["Web scan", "Logs", "Diagnose", "Reports", "Settings", "Workspace"]) await app.go(label);
    await app.page.waitForSelector(".react-flow__edge");
    await app.page.close();
  } finally {
    await server.close();
    await rm(outDir, { recursive: true, force: true });
  }
}

for (const dir of ["light", "light-960", "dark", "dark-960"]) {
  await rm(path.join(out, dir), { recursive: true, force: true });
  await mkdir(path.join(out, dir), { recursive: true });
}

const profile = await mkdtemp(path.join(tmpdir(), "webspector-chrome-"));
const server = await createServer({ root, logLevel: "error", server: { port: 4178, strictPort: false, hmr: false } });
await server.listen();
const url = server.resolvedUrls.local[0];
// Each run gets its own browser, so they can go at the same time without stealing focus.
const runs = [
  ["light first run", (b) => walkFirstRun(b, url, "light")],
  ["light full", (b) => walkFull(b, url, "light")],
  ["dark first run", (b) => walkFirstRun(b, url, "dark")],
  ["dark full", (b) => walkFull(b, url, "dark")],
  ["bundle", (b) => walkBundle(b)],
];
async function inOwnBrowser([name, walk], i) {
  const browser = await puppeteer.launch({ executablePath: CHROME, headless: true, userDataDir: path.join(profile, String(i)), args: ["--no-first-run", "--force-color-profile=srgb", ...(process.env.CI ? ["--no-sandbox"] : [])] });
  try {
    await walk(browser);
  } catch (e) {
    problem(name, e.message);
    await (await browser.pages()).at(-1).screenshot({ path: path.join(out, `failed ${name}.png`) });
  } finally {
    await browser.close();
  }
}
try {
  await Promise.all(runs.map(inOwnBrowser));
} finally {
  await rm(profile, { recursive: true, force: true });
}

if (problems.length > 0) {
  console.error(`${problems.length} problems\n${[...new Set(problems)].join("\n")}`);
  process.exit(1);
}
// Closing the dev server can wait a minute for connections the closed browsers left behind.
console.log(`Every page passed. Screenshots are in ${out}`);
process.exit(0);
