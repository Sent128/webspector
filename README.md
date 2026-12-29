# Webspector

[ภาษาไทย](README.th.md)

Webspector is a desktop app that helps engineers find out what is wrong with a web system in production. It collects evidence from the live site, logs and source code, removes secrets on your computer, and asks an AI model of your choice to explain root causes, architecture weak points and security risks.

It only reads. It never edits your files, never deploys, and never sends anything to AI until you have seen the full text and pressed send.

![The payload, with secrets replaced, before it is sent](docs/images/preview.webp)

## What it does

- **Scans a website passively**: security headers, TLS and certificate, cookies, CORS and response time, with a rate limit.
- **Tests for vulnerabilities, when you turn it on**: an opt-in active scan crawls the site and probes parameters for reflected XSS and database errors. It is off by default, asks you to confirm you own the host, and stays non-destructive. It only sends GET requests, never submits a form or a login, and never sends anything that changes data.
- **Signs in for a scan**: the web scan and active scan can reach pages behind a login, either with a test-account username and password (it signs in through a browser to get the session) or with a cookie or `Authorization` header you paste from a browser where you are already signed in. The pasted-session way works with any login, including SSO and two-factor.
- **Tests like a QA tester**: opens the site in a real browser and walks through it, reporting JavaScript errors, broken links and images, error pages, slow pages and accessibility problems. It can optionally sign in with a test account to check pages behind a login, but submits no other form. It needs a Chromium browser (Chrome, Edge, Brave) installed.
- **Reads logs** from files, Sentry, Datadog, CloudWatch, Jaeger and OpenTelemetry (OTLP) files, and merges repeated errors.
- **Reads a codebase** from a local folder, GitHub or GitLab: Dockerfile, Compose, Kubernetes, Terraform, nginx and lockfiles (npm, Cargo, yarn, pnpm, Poetry, uv). It draws the system and checks dependencies against [OSV.dev](https://osv.dev) when you ask.
- **Diagnoses with AI** through four agents: root causes, code review, architecture and security. Code review reads the source and finds likely bugs without needing logs. Reports export to Markdown, JSON, PDF and `.patch` files.
- **Works in English and Thai.** Switch at the bottom of the sidebar. Saved scans and app messages follow the switch. AI answers stay in the language they were written in.

| Root causes with evidence | The system, drawn from config files |
| --- | --- |
| ![A report](docs/images/report.webp) | ![A diagram](docs/images/workspace.webp) |

## Install

Download a build from [Releases](https://github.com/Sent128/webspector/releases). The builds are not signed with a paid certificate, so the system warns you the first time:

- **macOS** 13.3 or newer: open the app once, then go to System Settings > Privacy & Security and choose **Open Anyway**. After an update, macOS asks again whether the app may use the keychain.
- **Windows** 10 or newer: choose **More info**, then **Run anyway**.
- **Linux**, Ubuntu 22.04 or Debian 12 and newer: tokens need a Secret Service, such as GNOME Keyring or KWallet.

The app has been used on macOS. Windows and Linux builds pass the same automated tests, but nobody has tried their windows by hand yet. Reports are welcome.

### Build from source

You need Node.js 22 or newer, Rust 1.97 or newer, and the [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) for your system.

```sh
npm install
npm run tauri dev      # run the app for development
npm run tauri build    # write installers to src-tauri/target/release/bundle
```

## Choose a model

Open **Settings** and choose a provider. The default is [Ollama](https://ollama.com) on your own computer, which keeps all data there.

```sh
ollama pull gemma4
```

You can also use an OpenAI-compatible server (LM Studio, vLLM), Anthropic, OpenAI or Gemini. Cloud providers need an API key, which the app stores in the system keychain.

## Where your data goes

1. **Collectors** read from the sources you choose.
2. **The sanitizer** replaces secrets and personal data with tags such as `[REDACTED_EMAIL:3fa9]`. The model can still tell that two tags mean the same value.
3. **The preview** shows the whole text, where it goes and what the provider does with it. The send button sends exactly that text.
4. **The answer** comes back as structured data. The app checks it, builds diffs from your real files and saves the report on your computer.

The model client only accepts text of the type `Sanitized`, which only the sanitizer can create. Code that skips the sanitizer does not compile.

### What providers keep

No cloud provider lets an app switch off retention for a single request. So the app sends nothing to a provider until you choose, in Settings, what it may do with your data.

| Provider | What its public policy says (December 2026) |
| --- | --- |
| Ollama or another server on your network | Data stays on your network |
| Ollama models that run in its cloud | Not stored or logged |
| Anthropic | Deleted within 30 days. Content flagged as misuse is kept for up to 2 years |
| OpenAI | Kept for up to 30 days to detect abuse |
| Gemini | Kept for 55 days to detect abuse. On the free tier, people may read it and Google uses it to improve its products |

Anthropic, OpenAI and Google offer zero data retention to some organizations by agreement. If yours has one, say so in Settings. The app cannot check it. Some models, such as `claude-opus-5-6`, do not run under such an agreement, so the default is `claude-opus-5-5`.

Offline mode blocks every connection that leaves your network, including Ollama's cloud models.

## One standard for every model

Models differ, so the app applies the same checks to every answer:

- Each claim must quote its evidence. The app looks up every quote, code location, commit and component, and marks a claim when one does not exist.
- Diffs are computed from the file on disk. A patch counts as applicable only if it fits and the file still parses afterwards.
- If an Anthropic model declines a request, only a model of the same family may take over, with the same thinking and effort. The report names it.

These checks show that the evidence is real. They cannot show that the conclusion is right, so review a report before you act on it.

## Limits

- Redaction uses patterns, checksums and entropy, so it can miss a secret that looks like ordinary text. Read the preview, and add your own rules in Settings.
- Web scan results are stored on your computer as the server sent them and are only redacted when a preview is built. The database can therefore hold sensitive URLs or headers.
- The TLS check covers versions 1.2 and 1.3. It cannot test 1.0 and 1.1.
- Lockfiles from bun and Pipfile, and Helm templates, are not read.
- The active scan is a light, non-destructive check, not a full penetration test. It reports only reflected XSS, error-based SQL injection and a few exposed paths, and it does not submit forms or test logged-in flows.
- The QA tester runs a non-destructive smoke pass: it follows links and reads what the browser rendered. When you supply a test account it signs in once (the credentials are used for that run and never stored) to reach pages behind the login, but it never fills in or submits any other form. It needs a Chromium-based browser installed, since none is bundled.
- Embeddings for code search use the redacted source of the whole workspace, so they only run on an Ollama server in your network.
- The connectors to Sentry, Datadog, CloudWatch, Jaeger, GitHub and GitLab, and the cloud AI providers, are tested against simulated servers, not real accounts.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the code layout and tests, and [spec.md](spec.md) for the original specification. Report security problems as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
