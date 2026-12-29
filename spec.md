# Technical Specification: AI Production Diagnostic Desktop App

This is the specification the project started from, translated from the [Thai original](spec.th.md). The [README](README.md) describes what the app does today.

## 1. Project Overview

### 1.1 Vision & Goal
Build a **desktop application** for software engineers, DevOps and security engineers that uses AI to diagnose the **architecture, root causes of bugs and security posture** of a web system in **production** quickly, accurately and safely.

### 1.2 Core Principles
* **Passive & Read-Only by Default:** The app only reads data and only checks passively, so it does not affect the availability or performance of the production system.
* **Privacy-First & Zero-Trust:** Sensitive data (PII, API keys, tokens, passwords) must always be redacted on the user's own computer before anything goes to a cloud LLM. The app must also support a local LLM that works 100% offline.
* **Human-in-the-Loop:** The AI only analyzes, explains root causes and proposes fixes (code patch / config diff). The app **must not** change or deploy anything to production automatically.

---

## 2. Target Users & Use Cases
* **Software Engineers / Tech Leads:** Compare error logs and stack traces from production with the source code, to find root causes and bottlenecks faster.
* **DevOps / SRE:** Check the system structure, service dependencies, slow queries and mistakes in infrastructure settings (IaC/config).
* **Security Engineers (AppSec):** Check the security posture passively (HTTP headers, TLS/SSL, CORS, IAM/cloud misconfiguration, dependency vulnerabilities).

---

## 3. System Architecture & Tech Stack

### 3.1 Recommended Tech Stack
* **Desktop Framework:** **Tauri v2** (Rust backend + web frontend)
  * *Reason:* It uses fewer resources, has smaller installers, and handles OS-level security (keychain, sandboxing) better than Electron.
* **Frontend:** React + TypeScript + Tailwind CSS + Vite
  * **Visualization:** React Flow or Mermaid.js (to draw the architecture and dependency map)
* **Backend Core (Local):** Rust (HTTP/API collectors, file system access, PII scrubbing engine, SQLite storage)
* **Local Storage:** SQLite (scan history, cache, metadata) + a local vector store (such as `sqlite-vec` or LanceDB, for RAG over source code)
* **Credential Management:** The OS native keychain (the `keyring` crate for macOS Keychain, Windows Credential Manager and Linux Secret Service)
* **AI / LLM Integration:**
  * Cloud LLM APIs (Gemini, OpenAI, Anthropic) through a unified LLM gateway
  * Local LLMs (Ollama, LM Studio, vLLM) for organizations that may not send data outside their network

### 3.2 High-Level Architecture Flow
```text
[Production Sources (Read-Only)]       [Local Workspace]
 (Web URL, Sentry, OTel, Cloud)        (Git Repo, IaC Configs)
               │                                 │
               └───────────────┬─────────────────┘
                               ▼
              [1. Data Collectors (Rust Core)]
                               │
                               ▼
         [2. Sanitization & PII Redaction Gateway]
          (Regex + Entropy + Custom Scrubbing Rules)
                               │
                               ▼
            [3. Context Builder & Local RAG]
          (Log Deduplication, Code Chunking, Diff)
                               │
                               ▼
               [4. AI Diagnostic Engine]
     ┌─────────────────────────┼─────────────────────────┐
     ▼                         ▼                         ▼
[Arch Mapper]            [Bug Triager]          [Security Auditor]
     └─────────────────────────┼─────────────────────────┘
                               │
                               ▼
          [5. Desktop UI (Dashboard, Graph, Patch Diff)]
```

---

## 4. Functional Requirements

### 4.1 Passive Web & Endpoint Diagnostics
* Take the URL of a production website and check it passively:
  * **HTTP Security Headers:** CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
  * **TLS/SSL & Certificate:** TLS version, cipher suites and the certificate's expiry date
  * **CORS & Cookie Security:** The `HttpOnly`, `Secure` and `SameSite` settings, and the CORS policy
  * **Basic Performance Metrics:** Measure TTFB and basic response time, with a rate limit so requests are not sent too often

### 4.2 Observability & Log Ingestion (Read-Only)
* Connect to read-only APIs to fetch error logs, stack traces and metrics from:
  * Sentry, Datadog, AWS CloudWatch, OpenTelemetry (OTLP/Jaeger)
  * Local log files can be imported too (`.log`, `.json`, slow query logs)
* **Local Pre-processing:** Deduplicate logs (merge repeated errors) and keep only `WARN`/`ERROR`/`5xx` before sending to AI, to save tokens and control the context

### 4.3 Source Code & Infrastructure Context
* Connect to a local Git repository, or to GitHub/GitLab (read-only token)
* Read infrastructure and config files to analyze the system's structure, such as `Dockerfile`, `docker-compose.yml`, Kubernetes manifests, Terraform (`.tf`), `nginx.conf`, `package.json` / `Cargo.toml` / `requirements.txt`

### 4.4 Privacy & Sanitization Gateway (Mandatory)
* Before any data goes to a cloud LLM, it must pass an automatic filter:
  * **Secret Scrubbing:** Detect API keys, AWS credentials, JWTs, private keys and connection strings, and replace them with a placeholder (such as `[REDACTED_API_KEY]`)
  * **PII Redaction:** Hide emails, phone numbers, internal IP addresses, and national ID and credit card numbers
  * **Preview Before Send:** A mode that lets the user check the filtered payload before sending it to AI

### 4.5 AI Diagnostic Engine (Specialist Agents)
Split the prompt pipeline into 3 main roles for accurate results:
1. **Architecture Mapper Agent:** Analyzes config, traces and the folder structure to draw an architecture diagram (Mermaid/graph), and points out bottlenecks and single points of failure
2. **Bug Triager Agent:** Matches error stack traces from production with the real code in the Git repo and the latest commits, to explain the root cause and suggest a code patch
3. **Defensive Security Auditor Agent:** Checks the risks from the passive scan, config misconfiguration and dependency versions, and ranks their severity (Critical / High / Medium / Low)

### 4.6 Reporting & Actionable Output
* Show results as an interactive dashboard with a graph of the system
* Show a code/config diff for each suggested fix, with a copy button and export to a patch file, Markdown report or JSON

---

## 5. Non-Functional Requirements

* **Least Privilege:** The app must check the scope of each token the user enters, and warn when it has write or admin rights
* **Secure Credential Storage:** Never save an API key or token in a plaintext file or LocalStorage. Use only the OS keychain
* **Rate Limiting & Circuit Breaker:** Limit the number of requests to production URLs and observability APIs, to avoid tripping a WAF or adding load
* **Offline / Local Mode:** Scanning local files, redacting PII and analyzing with Ollama must work without an internet connection

---

## 6. Proposed Directory Structure

```text
ai-prod-diagnostics/
├── src/                          # Frontend (React + TypeScript)
│   ├── components/               # UI Components (Dashboard, DiffViewer, ArchGraph)
│   ├── pages/                    # Views (Scan, Logs, Security, Settings)
│   ├── hooks/                    # Tauri IPC Hooks
│   └── types/                    # Shared TypeScript Interfaces
├── src-tauri/                    # Backend Core (Rust)
│   ├── src/
│   │   ├── collectors/           # Passive Web, Sentry, Git, Local File Readers
│   │   ├── sanitizer/            # PII Redaction & Secret Scrubbing Engine
│   │   ├── llm/                  # Unified LLM Client (Cloud + Ollama)
│   │   ├── agents/               # Prompt Templates & Diagnostic Pipelines
│   │   ├── storage/              # SQLite & OS Keychain Wrapper
│   │   └── main.rs               # Tauri Entry Point & IPC Commands
│   ├── Cargo.toml
│   └── tauri.conf.json
├── docs/
│   └── spec.md                   # This document
└── package.json
```

---

## 7. MVP Roadmap

* **Phase 1: Core Foundation & Passive Web Audit (Weeks 1–2)**
  * Set up the project with Tauri + React + Tailwind + the OS keychain
  * Build the passive web scanner (headers, TLS, cookies) and local log file import
  * Build the sanitization gateway (regex-based secret/PII scrubbing)
* **Phase 2: AI Engine & Local Code Context (Weeks 3–4)**
  * Connect the LLM gateway (cloud APIs and Ollama)
  * Read a local Git repository, so AI can match error logs with source code and write a summary report + patch diff
* **Phase 3: Production Integrations & Architecture Mapping (Weeks 5–6)**
  * Connect read-only APIs of Sentry / CloudWatch / OpenTelemetry
  * Read IaC files (`Dockerfile`, `nginx.conf`, Terraform) and draw the architecture diagram automatically
* **Phase 4: Hardening & Polish (Weeks 7–8)**
  * Add the payload preview before sending to AI, report export (Markdown/PDF/JSON), and polish the UI/UX
