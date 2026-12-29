# Technical Specification: AI Production Diagnostic Desktop App

## 1. ภาพรวมโปรเจกต์ (Project Overview)

### 1.1 วิสัยทัศน์และเป้าหมาย (Vision & Goal)
พัฒนา **Desktop Application** สำหรับวิศวกรซอฟต์แวร์, DevOps และ Security Engineer เพื่อใช้ AI ช่วยวินิจฉัย **โครงสร้างระบบ (Architecture), สาเหตุของบัค (Root-Cause Bug Analysis) และช่องโหว่ด้านความปลอดภัย (Security Posture)** ของระบบเว็บไซต์บน **Production** ได้อย่างรวดเร็ว แม่นยำ และปลอดภัย

### 1.2 หลักการออกแบบหลัก (Core Principles)
* **Passive & Read-Only by Default:** แอปจะทำงานแบบอ่านข้อมูลอย่างเดียว (Read-Only) และตรวจสอบเชิงรับ (Passive) เท่านั้น เพื่อไม่ให้กระทบต่อเสถียรภาพ (Availability) หรือประสิทธิภาพ (Performance) ของระบบ Production
* **Privacy-First & Zero-Trust:** ข้อมูลสำคัญ (PII, API Keys, Tokens, Passwords) ต้องถูกคัดกรอง (Redaction/Scrubbing) ที่เครื่องผู้ใช้ (Local) เสมอก่อนส่งไปยัง Cloud LLM และต้องรองรับการใช้งาน Local LLM แบบ 100% Offline
* **Human-in-the-Loop:** AI ทำหน้าที่วิเคราะห์ อธิบายต้นตอ และเสนอแนวทางแก้ไข (Code Patch / Config Diff) เท่านั้น **ห้าม** ให้แอปทำการแก้ไขหรือ Deploy ขึ้น Production โดยอัตโนมัติ

---

## 2. กลุ่มผู้ใช้งานและกรณีการใช้งาน (Target Users & Use Cases)
* **Software Engineers / Tech Leads:** ใช้เทียบ Error Logs/Stack Traces จาก Production กับ Source Code เพื่อหาต้นตอของบัคและคอขวดของระบบได้เร็วขึ้น
* **DevOps / SRE:** ใช้ตรวจสอบโครงสร้างระบบ, Service Dependency, Slow Queries และความผิดพลาดของการตั้งค่า Infrastructure (IaC/Config)
* **Security Engineers (AppSec):** ใช้ตรวจสอบ Security Posture แบบ Passive (HTTP Headers, TLS/SSL, CORS, IAM/Cloud Misconfiguration, Dependency Vulnerabilities)

---

## 3. สถาปัตยกรรมระบบและเทคโนโลยี (System Architecture & Tech Stack)

### 3.1 Recommended Tech Stack
* **Desktop Framework:** **Tauri v2** (Rust Backend + Web Frontend)
  * *เหตุผล:* กินทรัพยากรเครื่องน้อย ไฟล์ติดตั้งขนาดเล็ก และจัดการความปลอดภัยระดับ OS (Keychain, Sandboxing) ได้ดีกว่า Electron
* **Frontend:** React + TypeScript + Tailwind CSS + Vite
  * **Visualization:** React Flow หรือ Mermaid.js (สำหรับวาด Architecture & Dependency Map)
* **Backend Core (Local):** Rust (จัดการ HTTP/API Collectors, File System Access, PII Scrubbing Engine, SQLite Storage)
* **Local Storage:** SQLite (เก็บประวัติการสแกน, Cache, Metadata) + Local Vector Store (เช่น `sqlite-vec` หรือ LanceDB สำหรับทำ RAG กับ Source Code)
* **Credential Management:** OS Native Keychain (`keyring` crate สำหรับ macOS Keychain, Windows Credential Manager, Linux Secret Service)
* **AI / LLM Integration:**
  * Cloud LLM APIs (Gemini, OpenAI, Anthropic) ผ่าน Unified LLM Gateway
  * Local LLM (Ollama, LM Studio, vLLM) สำหรับองค์กรที่ห้ามส่งข้อมูลออกนอกเครือข่าย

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

## 4. ความสามารถหลักของระบบ (Functional Requirements)

### 4.1 Passive Web & Endpoint Diagnostics
* รับ URL ของเว็บไซต์ Production เพื่อตรวจสอบแบบ Passive:
  * **HTTP Security Headers:** ตรวจสอบ CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
  * **TLS/SSL & Certificate:** ตรวจสอบเวอร์ชัน TLS, Cipher Suites และวันหมดอายุของ Certificate
  * **CORS & Cookie Security:** ตรวจสอบการตั้งค่า `HttpOnly`, `Secure`, `SameSite` และนโยบาย CORS
  * **Basic Performance Metrics:** วัดค่า TTFB และ Response Time พื้นฐานโดยจำกัด Rate Limit ไม่ให้ยิง Request ถี่เกินไป

### 4.2 Observability & Log Ingestion (Read-Only)
* เชื่อมต่อ API แบบ Read-Only เพื่อดึง Error Logs, Stack Traces และ Metrics จาก:
  * Sentry, Datadog, AWS CloudWatch, OpenTelemetry (OTLP/Jaeger)
  * รองรับการนำเข้าไฟล์ Log ในเครื่อง (`.log`, `.json`, Slow Query Log)
* **Local Pre-processing:** ทำ Log Deduplication (รวม Error ที่ซ้ำกัน) และกรองเฉพาะ Error ระดับ `WARN`/`ERROR`/`5xx` ก่อนส่งให้ AI เพื่อประหยัด Token และควบคุมบริบท

### 4.3 Source Code & Infrastructure Context
* เชื่อมต่อกับ Local Git Repository หรือ GitHub/GitLab (Read-Only Token)
* อ่านไฟล์ Infrastructure & Config เพื่อวิเคราะห์โครงสร้างระบบ เช่น `Dockerfile`, `docker-compose.yml`, Kubernetes Manifests, Terraform (`.tf`), `nginx.conf`, `package.json` / `Cargo.toml` / `requirements.txt`

### 4.4 Privacy & Sanitization Gateway (Mandatory)
* ก่อนส่งข้อมูลใดๆ ออกไปยัง Cloud LLM ระบบต้องผ่านชั้นกรองข้อมูลอัตโนมัติ:
  * **Secret Scrubbing:** ตรวจจับและแทนที่ API Keys, AWS Credentials, JWT, Private Keys, Connection Strings ด้วย Placeholder (เช่น `[REDACTED_API_KEY]`)
  * **PII Redaction:** ซ่อนอีเมล, เบอร์โทรศัพท์, IP Address ภายใน, เลขบัตรประชาชน/บัตรเครดิต
  * **Preview Before Send:** มีโหมดให้ผู้ใช้ตรวจสอบ Payload ที่ผ่านการกรองแล้วก่อนกดส่งให้ AI

### 4.5 AI Diagnostic Engine (Specialist Agents)
แยก Prompt Pipeline ออกเป็น 3 บทบาทหลักเพื่อให้ได้ผลลัพธ์ที่แม่นยำ:
1. **Architecture Mapper Agent:** วิเคราะห์ Config, Traces และโครงสร้างโฟลเดอร์ เพื่อสร้างแผนผังสถาปัตยกรรม (Mermaid/Graph) พร้อมระบุจุดคอขวด (Bottlenecks) และ Single Point of Failure
2. **Bug Triager Agent:** จับคู่ Error Stack Trace จาก Production เข้ากับโค้ดจริงใน Git Repo และ Commit ล่าสุด เพื่ออธิบาย Root Cause และสร้าง Code Patch แนะนำ
3. **Defensive Security Auditor Agent:** ตรวจสอบความเสี่ยงจาก Passive Scan, Config Misconfiguration และ Dependency Versions พร้อมจัดลำดับความรุนแรง (Critical / High / Medium / Low)

### 4.6 Reporting & Actionable Output
* แสดงผลเป็น Interactive Dashboard พร้อมกราฟโครงสร้างระบบ
* แสดง Code/Config Diff สำหรับคำแนะนำการแก้ไข สามารถกด Copy หรือ Export เป็นไฟล์ Patch / Markdown Report / JSON ได้

---

## 5. ข้อกำหนดด้านความปลอดภัยและประสิทธิภาพ (Non-Functional Requirements)

* **Least Privilege:** แอปต้องแจ้งเตือนและตรวจสอบ Scope ของ Token ที่ผู้ใช้กรอก หากพบว่ามีสิทธิ์ Write/Admin ควรแสดงคำเตือน (Warning)
* **Secure Credential Storage:** ห้ามบันทึก API Key หรือ Token ลงไฟล์ Plaintext หรือ LocalStorage เด็ดขาด ต้องเก็บผ่าน OS Keychain เท่านั้น
* **Rate Limiting & Circuit Breaker:** จำกัดจำนวน Request ที่ยิงไปยัง Production URL และ Observability APIs เพื่อป้องกันการไปชน WAF หรือสร้างภาระให้ระบบ
* **Offline / Local Mode:** ฟีเจอร์การสแกนไฟล์ Local, การกรอง PII และการวิเคราะห์ผ่าน Ollama ต้องทำงานได้แม้ไม่มีอินเทอร์เน็ต

---

## 6. โครงสร้างโปรเจกต์ที่แนะนำ (Proposed Directory Structure)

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
│   └── spec.md                   # เอกสารฉบับนี้
└── package.json
```

---

## 7. แผนการพัฒนาแบบแบ่งระยะ (MVP Roadmap)

* **Phase 1: Core Foundation & Passive Web Audit (Weeks 1–2)**
  * ตั้งค่าโปรเจกต์ Tauri + React + Tailwind + OS Keychain
  * สร้างโมดูล Passive Web Scanner (Headers, TLS, Cookies) และระบบนำเข้าไฟล์ Log ในเครื่อง
  * สร้าง Sanitization Gateway (Regex-based Secret/PII Scrubbing)
* **Phase 2: AI Engine & Local Code Context (Weeks 3–4)**
  * เชื่อมต่อ LLM Gateway (รองรับทั้ง Cloud API และ Ollama)
  * เพิ่มการอ่าน Local Git Repository เพื่อให้ AI จับคู่ Error Log กับ Source Code และสร้างรายงานสรุป + Patch Diff
* **Phase 3: Production Integrations & Architecture Mapping (Weeks 5–6)**
  * เชื่อมต่อ Read-Only API กับ Sentry / CloudWatch / OpenTelemetry
  * เพิ่มตัวอ่านไฟล์ IaC (`Dockerfile`, `nginx.conf`, Terraform) และวาด Architecture Diagram อัตโนมัติ
* **Phase 4: Hardening & Polish (Weeks 7–8)**
  * เพิ่มโหมด Preview Payload ก่อนส่ง AI, ระบบ Export รายงาน (Markdown/PDF/JSON) และปรับแต่ง UI/UX