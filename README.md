# BABUSHKA

**An AI-augmented Security Operations Center in one self-hosted workspace.**  
Detect, triage, investigate, hunt, contain and document — with a model-agnostic AI analyst that stays inside a strict, sandboxed trust boundary.

> **Personal project** — designed, built and maintained by **Saifallah Braham** ([@Saif-89](https://github.com/Saif-89)). Full architecture, backend, frontend, integrations, detection and automation workflows, security engineering, private PKI/TLS and documentation are my own work, built on top of the open-source security tools acknowledged below.

---

## Why Babushka

SOC work is usually split across half a dozen consoles, disconnected alerts, copy-pasted evidence and manual runbooks. Babushka brings the whole lifecycle into one evidence-driven workspace:

- **One console for the full incident lifecycle** — alert triage, Decision Desk, cases, investigation, threat hunting, DFIR, vulnerabilities, compliance, threat intelligence, response and audit.
- **Real integrations, not decorative status cards** — Wazuh, Suricata, Fail2ban, Shuffle, Tracecat, TheHive, Cortex, Velociraptor, OTX, TAXII and Ollama are wired through real APIs, signed webhooks and live health checks. Unconfigured tools show `configuration_incomplete`; nothing is faked.
- **AI with model freedom and zero tool authority** — connect local Ollama or any OpenAI-compatible runtime and choose the model you want. The model interprets bounded, redacted evidence and returns strict JSON; it cannot run commands, browse, call APIs or approve actions.
- **Human-controlled response** — every containment path goes through four-eyes separation of duties (analyst investigates, approver approves, operator executes). Remediation execution is fail-closed and disabled by default.
- **Security engineered into the platform** — a private two-tier PKI, HTTPS-only edge, secure cookies, CSRF protection, AES-256-GCM secret storage, HMAC-signed ingest, RBAC and a tamper-evident audit chain.
- **Evidence over assertion** — Babushka never claims an external action succeeded until the provider or telemetry confirms it.

---

## Unified SOC workspace

| Module | What the operator gets |
| --- | --- |
| **Overview & alerts** | Live database counts, alert stream, severity/status breakdowns, source normalization and detail views |
| **Decision Desk** | Prevention decisions with risk/status history, advisory triage checks, investigation panel, approval gate, execution tracking and verification |
| **Cases & incidents** | TheHive-backed cases, observables, tasks and timeline visibility |
| **Investigation** | Threat-intel enrichment (OTX + local TAXII 2.1), TheHive case context, Cortex observable analysis, Velociraptor DFIR collection |
| **EDR / DFIR** | Velociraptor client inventory, read-only allow-listed artifact collection and flow results |
| **Threat hunting** | Natural-language hunt planning, confirmed read-only hunts against Wazuh data, saved hunts, findings and AI interpretation |
| **Vulnerabilities** | OSV.dev package scans, per-asset outcomes, CVE detail, severity, source guidance and resolution history |
| **Compliance** | Live Wazuh SCA scores, passed/failed/invalid checks, framework mappings and baseline findings; optional Lynis / OpenSCAP |
| **Threat intelligence** | OTX public lookup, TAXII 2.1 collection sync, local STIX indicators and observable matching |
| **Workflows & integrations** | Shuffle reactive prevention workflow, Tracecat proactive/alert workflows, per-integration configuration and live **Test all** |
| **AI assistant** | Finding analysis, hunt-result analysis and remediation drafting through the chosen model |
| **Governance** | RBAC (`admin`, `analyst`, `operator`, `viewer`; 34 permissions), hash-chained audit log, secret management and user administration |

---

## Architecture

```mermaid
flowchart LR
  OP["SOC operator<br/>browser / API client"]

  subgraph EDGE["TLS edge — private PKI"]
    GW["tls-gateway (Caddy)<br/>only host-published service<br/>TLS 1.3 · HSTS"]
  end

  subgraph CORE["Babushka core"]
    WEB["Babushka web + API"]
    DB[("MongoDB")]
  end

  subgraph TELEMETRY["Detection & telemetry"]
    WAZUH["Wazuh manager / indexer<br/>agents · SCA · active response"]
    SUR["Suricata IDS<br/>+ signed forwarder"]
    F2B["Fail2ban<br/>webhook ingest"]
  end

  subgraph SOC["Investigation & orchestration"]
    SHUF["Shuffle SOAR"]
    TC["Tracecat workflows"]
    HIVE["TheHive cases"]
    CTX["Cortex analyzers"]
    DFIR["Velociraptor + DFIR wrapper"]
    TI["OTX + TAXII 2.1 sidecar"]
  end

  subgraph AI["Sandboxed AI analyst"]
    DOL["Dolphin adapter<br/>no tools · strict JSON"]
    LLM["Ollama or OpenAI-compatible runtime<br/>model of your choice"]
  end

  OP -->|HTTPS 8610 / 8612| GW --> WEB
  WEB --> DB
  WAZUH -->|signed alerts| WEB
  SUR -->|HTTPS HMAC ingest| GW --> WEB
  F2B -->|HMAC ingest| WEB
  WEB -->|HTTPS internal listeners| GW
  GW --> SHUF
  GW --> TC
  GW --> HIVE
  GW --> CTX
  GW --> DFIR
  GW --> TI
  GW --> WAZUH
  GW --> DOL --> LLM
  SHUF -->|prevention check / callback| WEB
  TC -->|callback| WEB
  WEB -->|approved action only| WAZUH
```

- **Babushka web/API** is a Node.js/Express + React/MongoDB application with clear service boundaries for normalization, decisions, posture, intel, hunting, DFIR, remediation and audit.
- **TLS edge** is the only service publishing host ports. Backing services bind inside the private Docker network; the API and forwarder verify the edge certificate against the lab Root CA (`NODE_EXTRA_CA_CERTS`).
- **Detection engines stay best-of-breed**: Babushka connects to Wazuh and Suricata rather than replacing them, then correlates, enriches and orchestrates their output.
- Full component, port, persistence and trust-boundary detail is in [Architecture](docs/ARCHITECTURE.md).

---

## Sandboxed AI analyst — choose your model, keep control

Babushka is intentionally **model-agnostic**. The AI is an analyst aid, not an autonomous agent.

| Setting | What it controls |
| --- | --- |
| `DOLPHIN_PROVIDER` | `ollama` for local Ollama, or `openai` for any OpenAI-compatible runtime (LM Studio, llama.cpp, etc.) |
| `DOLPHIN_BASE_URL` | Runtime endpoint — by default the private TLS listener `https://tls-gateway:11434` |
| `DOLPHIN_MODEL` | Any model installed in that runtime; the default lab model is `dolphin3:latest` |
| `DOLPHIN_API_KEY` | Optional, for authenticated runtimes |
| Context / temperature | Tunable per deployment; low temperature is used for structured analysis |

All of these are also editable in **Integrations → Dolphin (local AI)**. Its **Test** action calls the runtime and only reports `connected` if the selected model is actually installed.

```mermaid
flowchart TB
  E["Alert / finding / hunt evidence"] --> R["Redact secrets<br/>truncate to bound"]
  R --> I["Prompt-injection scan<br/>+ untrusted-evidence delimiters"]
  I --> D["Dolphin adapter<br/>strict JSON schema"]
  D -->|HTTPS via tls-gateway:11434| M["Chosen model<br/>Ollama / OpenAI-compatible"]
  M --> V["Strict JSON parse<br/>+ Zod validation"]
  V --> A["Audited analysis record<br/>provider · model · prompt version · input hash · timing"]
  V --> H["Human analyst review"]
  H -. only after explicit approval .-> P["Remediation proposal<br/>independent validator"]
  P -. never automatic .-> X["Restricted execution adapter<br/>disabled by default"]
```

**AI capabilities**
- **Finding analysis** — summary, assessment, confidence, false-positive likelihood, risk factors, evidence gaps, recommended actions and cited evidence.
- **Hunt-result interpretation** — explains saved hunt evidence, observables and intel matches.
- **Remediation drafting** — produces a structured proposal only; it never executes and must pass validation and human approval.

**Guardrails**
- No shell, browser, tool-calling or remediation authority; the model cannot act on the host or API.
- Evidence is redacted, size/time bounded and treated as untrusted data.
- Prompt-injection signals are detected and surfaced; system prompts forbid credential requests, external contact and invented facts.
- Output must satisfy a strict JSON schema (Zod) with at most one validation retry; failures are stored as `failed` and never trigger actions.
- Every run is recorded with provider, model, prompt version, input hash, redacted input and output for audit.
- Local-first deployment: the default path runs entirely on hardware you control; TLS protects the API-to-runtime hop.

More detail: [Local Dolphin AI](docs/DOLPHIN_LOCAL_AI.md).

---

## Threat coverage and validated performance

Babushka is threat-informed from telemetry to action. The table below maps modern SOC pressure points to the concrete workflow in this repository; [Threat Coverage](docs/THREAT_COVERAGE.md) expands the MITRE ATT&CK mapping, test methodology, coverage gaps and evaluation plan.

| Threat class | Typical modern examples | How Babushka handles it |
| --- | --- | --- |
| **Credential attacks** | SSH brute force, password spraying, repeated login failures (T1110) | Wazuh SSH/PAM correlation rules and Suricata SSH burst signatures → HMAC ingest → advisory triage → human-approved Wazuh `firewall-drop` → telemetry verification |
| **Account & privilege abuse** | New local account followed by sudo/group escalation (T1136.001, T1098) | Wazuh correlation rule `100100` across user creation + sudo grant → high-severity alert → case and investigation workflow |
| **Recon & web exploitation** | Port/SSH scanning, path traversal and exploit probes (T1046, T1190, T1595) | Suricata Emerging Threats Open + local lab rules → forwarded alerts → OTX/TAXII enrichment → case, triage and containment decision |
| **Malware, C2 & exfiltration** | Suspicious network flows, beaconing, data transfer, ransomware staging (T1071, T1041, T1486) | Suricata network telemetry and signatures, Wazuh endpoint/file-integrity/rootcheck signals, DFIR collection, intel enrichment and case documentation; response is always human-approved |
| **Vulnerability exposure** | Known CVEs in installed packages and services | OSV.dev package inventory scans per asset, per-asset scan outcomes, CVE detail and prioritization in the Vulnerabilities page |
| **Configuration drift & compliance** | Hardening baselines, CIS/ISO/NIST checks, audit findings | Live Wazuh SCA scores and failed-check detail; optional Lynis and OpenSCAP through the restricted adapter; compliance mappings and findings |
| **Audit tampering & insider risk** | Unauthorized changes, missing approvals, evidence gaps | RBAC, separation of duties, write-only secrets, SHA-256 audit hash chain, fail-closed remediation validation and explicit missing-source states |
| **AI abuse & prompt injection** | Malicious text in evidence attempting to manipulate the model | Redaction, untrusted delimiters, injection scanning, strict output schemas, no tools and mandatory human review |

### Validated lab evidence

These are reproducible checks from the self-hosted lab, not invented vendor benchmarks. Commands and expected outputs are in [Testing](docs/TESTING.md).

| Validation | Evidence |
| --- | --- |
| **End-to-end prevention scenario** | Synthetic SSH scan/brute-force burst (`ws-042` → `srv-db01`) fired Suricata rule `sid:9000001` → signed forwarder → Shuffle prevention checks → Decision Desk; analyst self-approval was refused `403`, admin approved, operator executed Wazuh active response, verification ran and a versioned incident report was generated |
| **Automated tests** | Backend TypeScript clean; 6 test files / **42 tests passed** covering crypto, normalization, response policy, schemas, prompt-injection/redaction, STIX and API behavior; frontend TypeScript + Vite build clean |
| **TLS/PKI edge** | **10/10 host endpoints PASS** — TLS 1.3 (`TLS_AES_128_GCM_SHA256`), HSTS, plain HTTP rejected `400`, chain/SAN/expiry checks; 31 containers running with only `tls-gateway` publishing host ports |
| **Integration health** | **9/12 connected over HTTPS** with CA verification: Wazuh, TheHive, Cortex, Shuffle, Velociraptor DFIR/EDR, Tracecat, OTX, TAXII, Dolphin; executor, Lynis and OpenSCAP intentionally disabled until configured |
| **Ingest reliability** | Suricata forwarder delivered 5/5 lab alerts with 5 idempotent duplicate rejections and **0 failures**, under bounded memory; replaying ~49 MB of `eve.json` kept memory flat |
| **Session & API security** | Secure HttpOnly session cookie + CSRF token; write without CSRF `403`, with CSRF `200`; CSP and security headers on SPA shell and static assets; audit chain `valid: true` |
| **AI guardrails** | Dolphin integration `connected` through verified `https://tls-gateway:11434`; prompt-injection detection, redaction, strict schema validation and remediation-draft validation covered by tests |

> **Honest scope:** these results validate the architecture and workflows in a synthetic lab with real open-source engines. They are not a claim of universal detection superiority or guaranteed prevention. Coverage depends on the telemetry, rules, feeds and model you enable. [Threat Coverage](docs/THREAT_COVERAGE.md) explains how to measure it against your own environment.

---

## Security engineering

- **Private PKI and TLS edge** — two-tier Root CA → Issuing CA → 10 per-service leaf certificates; `tls-gateway` terminates TLS 1.3, enforces HSTS and rejects plain HTTP; private keys stay in gitignored `gateway/certs/`, never in source control.
- **Least-privilege transport** — backing services publish no host ports; internal API-to-gateway calls verify the private CA; CI/trust/rotation scripts are included in `scripts/tls/`.
- **Application security** — scrypt password hashing, secure session cookies, double-submit CSRF, rate limiting, Helmet/CSP, Zod input validation, RBAC with 34 permissions and login lockout.
- **Data protection** — AES-256-GCM encryption for stored integration secrets, write-only secret fields, redaction before AI processing and explicit data boundaries.
- **Integrity** — HMAC-signed alert ingestion with replay windows and idempotency; SHA-256 hash-chained audit log; versioned incident reports.
- **Safe remediation** — disabled by default (`EXECUTOR_ADAPTER=disabled`), independent script validation blocks destructive or unvalidated actions, host-key verification and target allowlists are required, and every containment path needs human approval.
- **Container hardening** — read-only gateway with tmpfs, dropped capabilities, `no-new-privileges`, memory caps and restart policies tuned for an 8 GiB lab host.

Full threat model, residual boundaries and PKI details: [Security](docs/SECURITY.md) and [Remediation Security](docs/REMEDIATION_SECURITY.md).

---

## Quick start

**Prerequisites:** Docker Desktop (or Docker Engine + Compose), ~8 GiB RAM recommended, Git, Node.js 20+ for local checks, and Ollama on the host for local AI. The lab defaults to a local-only deployment; never expose it to untrusted networks without changing every secret and reviewing firewall rules.

1. **Configure environment**
   ```bash
   cp .env.example .env
   ```
   Replace every placeholder secret and key using the generation commands in [Deployment](docs/DEPLOYMENT.md).

2. **Build the API image and generate the private PKI**
   ```powershell
   docker compose --env-file .env build babushka-api
   powershell -ExecutionPolicy Bypass -File scripts\tls\generate-pki.ps1
   powershell -ExecutionPolicy Bypass -File scripts\tls\trust-root-ca.ps1
   ```
   On Linux/macOS with `openssl`, use `scripts/tls/generate-pki.sh` and import `gateway/certs/root-ca.crt` into your trust store. Generated certificates, keys and `.env` are gitignored.

3. **Start the platform**
   ```bash
   docker compose --env-file .env up -d --build
   docker compose --env-file .env ps
   ```
   Optional: `docker compose --env-file .env --profile network up -d` for network telemetry, and `--profile container-ollama` to run Ollama in Docker instead of on the host.

4. **Open the workspace**
   - Babushka: `https://localhost:8610`
   - Babushka API: `https://localhost:8612`
   - Wazuh Dashboard: `https://localhost:8453`
   - Shuffle: `https://localhost:3001` · Tracecat: `https://localhost:8510`
   - TheHive: `https://localhost:9000` · Cortex: `https://localhost:9001`
   - Velociraptor: `https://localhost:8889` · TAXII: `https://localhost:8620`

5. **Sign in and configure**
   Use `BABUSHKA_BOOTSTRAP_ADMIN_EMAIL` from `.env`, change the bootstrap password, open **Integrations**, configure your endpoints/keys and press **Test all**. Choose your AI runtime/model in **Integrations → Dolphin (local AI)**.

6. **Verify the build**
   ```bash
   node scripts/tls/verify-tls.mjs
   cd backend && npm run typecheck && npm test
   cd ../frontend && npx tsc --noEmit && npm run build
   ```

For model setup details, see [Local Dolphin AI](docs/DOLPHIN_LOCAL_AI.md). For an unreachable Ollama host, set `OLLAMA_HOST=0.0.0.0:11434`, restart Ollama and restrict TCP 11434 with your host firewall. If GHCR image downloads time out, bring up the core services first and retry Tracecat separately; recovery steps are in [Troubleshooting](docs/TROUBLESHOOTING.md).

---

## Repository map

```text
backend/                Node.js/Express API, integrations, services, tests
frontend/               React/TypeScript SOC workspace (Vite build)
gateway/                Caddy TLS edge configuration; generated PKI lives in gateway/certs/ (gitignored)
scripts/tls/            PKI generation, Root CA trust, integration TLS migration, live TLS verification
compose.yaml            Babushka + Wazuh + Suricata + TheHive/Cortex/Shuffle + TAXII stack
tracecat/               Tracecat 1.3.1 stack and proxy configuration
wazuh/                  Wazuh certificates, rules and configuration
shuffle/                Shuffle nginx template for same-origin HTTPS UI/API
suricata/               Suricata IDS rules and signed alert forwarder
dfir/                   Velociraptor DFIR wrapper service
taxii/                  Local TAXII 2.1 / STIX sidecar
endpoint/               Lab endpoint images (Wazuh agent + Velociraptor client)
ollama/                 Optional containerized Ollama profile
snippets/               SOAR workflow and test-alert examples
docs/                   Architecture, security, workflows, integrations, operations and testing
```

---

## Documentation

| Document | Contents |
| --- | --- |
| [Architecture](docs/ARCHITECTURE.md) | Components, data flow, TLS gateway/PKI, ports, persistence, AI trust boundary |
| [Security](docs/SECURITY.md) | PKI hierarchy, gateway hardening, auth/session design, audit, residual boundaries |
| [Decision Desk](docs/DECISION_DESK.md) | Human approval, investigation, execution verification and incident reports |
| [Reactive Workflow](docs/REACTIVE_WORKFLOW.md) | Alert flow from Wazuh/Suricata through Shuffle/Tracecat into Decision Desk |
| [Proactive Workflow](docs/PROACTIVE_WORKFLOW.md) | Scheduled assessments, hunting, intel sync and integration health |
| [Threat Coverage](docs/THREAT_COVERAGE.md) | MITRE ATT&CK mapping, validation methodology, performance evidence and gaps |
| [Threat Intelligence](docs/THREAT_INTELLIGENCE.md) | OTX, TAXII/STIX, indicators and enrichment |
| [EDR / DFIR](docs/EDR_DFIR.md) | Velociraptor deployment, allow-listed artifacts and DFIR evidence |
| [Local Dolphin AI](docs/DOLPHIN_LOCAL_AI.md) | Model/provider configuration, guardrails and audit records |
| [Posture](docs/POSTURE.md) | Vulnerability and compliance data sources and scoring |
| [Integrations](docs/INTEGRATIONS.md) | Every integration endpoint, credentials, health checks and TLS migration |
| [API](docs/API.md) | REST API, authentication, CSRF and example calls over HTTPS |
| [Deployment](docs/DEPLOYMENT.md) | Bring-up, secrets, PKI generation/trust/rotation, resource profiles |
| [Testing](docs/TESTING.md) | Automated checks, live verification results and TLS edge checks |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | TLS/certificate, integration, workflow, DFIR and recovery runbooks |
| [Remediation Security](docs/REMEDIATION_SECURITY.md) | Validator rules, approval model and execution controls |

---

## Author

**Saifallah Braham** — [@Saif-89](https://github.com/Saif-89)

Babushka is a personal project. I designed and built the platform — architecture, backend, frontend, integrations, detection and automation workflows, security controls, private PKI/TLS, documentation and validation — to demonstrate end-to-end SOC engineering and defensive security depth.

It stands on excellent open-source building blocks, including Wazuh, Suricata, Shuffle, Tracecat, TheHive, Cortex, Velociraptor and Ollama; those projects remain under their own licenses and are gratefully acknowledged.

## Safety

Remediation is disabled by default. Do not enable it until targets, SSH host-key verification, execution identity and allowlists have been reviewed. See [Security](docs/SECURITY.md), [Remediation Security](docs/REMEDIATION_SECURITY.md) and [Deployment](docs/DEPLOYMENT.md).
