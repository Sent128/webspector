# Contributing

Issues and pull requests are welcome. For a large change, open an issue first so we can agree on the direction.

Never paste real logs, tokens or customer data into an issue or a test. Use the redacted text from the preview, or make up values.

## Rules the code keeps

- **Read-only.** `ReadRequest` in `src-tauri/src/net.rs` has no variant that can change remote state. The app never writes to a workspace.
- **Sanitize before sending.** Only `Sanitized` text reaches a model.
- **Preview equals send.** `run_diagnosis` takes the id of a previewed payload and nothing else.
- **Secrets live in the system keychain**, never in a file or in the window.

## Code layout

| Path | What it holds |
| --- | --- |
| `src/` | The React window. It calls Rust only through `src/lib/ipc.ts` |
| `src/types/generated/` | Types written by `cargo test` from the Rust structs. Do not edit them by hand |
| `locales/` | Translations, shared by Rust and TypeScript |
| `src-tauri/src/app.rs` | Every use case, without Tauri types, so tests can call it directly |
| `src-tauri/src/net.rs` | The way out to production hosts: rate limit, circuit breaker, offline mode |
| `src-tauri/src/collectors/` | Web scan, log sources, workspace and config readers |
| `src-tauri/src/sanitizer/` | Redaction rules |
| `src-tauri/src/context/` | Merging repeated errors, matching stack frames to code, code search |
| `src-tauri/src/llm/` | Model providers, and what each one does with data (`destination.rs`) |
| `src-tauri/src/agents/` | Prompts, evidence checks, patches and report export |
| `src-tauri/src/storage/` | SQLite and the system keychain |

## Tests

```sh
npm run typecheck && npm test
npm run test:ui                      # walks every page in Chrome with made-up data and saves screenshots
cd src-tauri && cargo test && cargo clippy --all-targets
```

`npm run test:ui` needs Google Chrome. Set `CHROME_PATH` if it is not in the usual place on macOS.

These tests need something outside the repository, so run them yourself when you touch the related code. Run them in `src-tauri`, after `npm run build`:

```sh
# Opens the real window on macOS, scans a site and saves pictures
cargo run --example window_check --features window-check -- /tmp/window https://example.com

# Runs all three agents with a model in Ollama. Set AGENT=bug, arch or security for one of them
MODEL=gemma4 EMBED=bge-m3 cargo test --test live_ollama -- --ignored --nocapture
```

## Text and translations

Write English in the code. The English text is also the key of its translation:

- Rust: `tr!("Could not connect to {host}", host = name)`
- TypeScript: `t("Loading history")`, or `tn(count, "{count} file", "{count} files")` for plurals, and `msg("...")` for text that is stored first and shown later

Then add the same text to `locales/th.json`. `npm test` fails when a translation is missing, left over, or has different `{placeholders}`. If you do not know Thai, leave a note in the pull request and someone will help.

To add a language, add a file to `locales/`, the variant to `Language` in `src-tauri/src/types.rs`, and an entry to `LANGUAGES` in `src/lib/i18n.ts`. The compilers point to the rest.

## Adding a model provider

1. Add the variant to `ProviderKind` and a module in `src-tauri/src/llm/`.
2. State what the provider's public policy says about keeping data in `destination.rs`, and in the table in both README files.
3. Add it to `ALL` in `llm/tests.rs`. Those tests check for leaked secrets, cut-off answers, rejected keys and redirects.
