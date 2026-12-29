# Architecture

Babushka runs in the `tp6` Compose project on the private `soc` Docker network
(`172.30.46.0/24`). The existing Wazuh / Tracecat / endpoint stack from TP5–TP6
is kept in place; Babushka adds its own MongoDB, API and web container so no
workflow engine can write to the audit log. Detection (Wazuh, Suricata),
prevention triage (Shuffle), case management (TheHive), observable analysis
(Cortex), endpoint DFIR (Velociraptor behind the `dfir` wrapper) and human
approval (Decision Desk) all run alongside each other. Every host-exposed
surface is published only by the `tls-gateway` Caddy container, which
terminates TLS with certificates from the private lab PKI (`gateway/certs`,
see [Security](SECURITY.md#private-pki-and-tls-edge)).

```mermaid
flowchart LR
  subgraph Sensors["Sensors"]
    W[Wazuh manager<br/>rules + Integrator + AR]
    S[Suricata<br/>ET Open + local.rules]
    FWD[suricata-forwarder<br/>tails eve.json]
  end
  subgraph Proactive["Proactive sources"]
    T[Tracecat 1.3.1<br/>Caddy :8510]
    IDX[Wazuh indexer<br/>alerts / FIM / SCA]
  end
  subgraph Intel["Threat intelligence"]
    TX[TAXII 2.1 sidecar<br/>taxii:9000 / :8620]
    OTX[AlienVault OTX<br/>public lookup]
  end
  subgraph Core["Babushka API"]
    ING[Signed ingest<br/>/api/v1/ingest]
    NORM[Normalizer + response policy]
    WK[Alert worker<br/>Mongo-backed]
    DEC[decisionService<br/>Decision Desk]
    DFIRC[DfirClient]
    SVC[Services:<br/>assessment, hunting,<br/>intel, remediation, audit]
    VAL[Independent script validator<br/>bash -n + shellcheck]
  end
  subgraph SOAR["Prevention + response stack"]
    SH[Shuffle<br/>babushka-alert-prevention]
    HIVE[TheHive<br/>cases]
    CTX[Cortex<br/>analyzers]
    VELOX[Velociraptor server]
    DFIR[dfir wrapper :9010<br/>allow-listed artifacts]
  end
  subgraph AI["Local AI"]
    OL[Ollama on Windows host<br/>dolphin3:latest]
  end
  subgraph Data["State"]
    M[(MongoDB babushka)]
  end
  subgraph Human["Human decisions"]
    UI[React SPA<br/>https://localhost:8610]
    OP[Analyst / Operator / Admin]
    GW[tls-gateway<br/>Caddy TLS edge<br/>lab PKI leaf certs]
  end
  W -->|HMAC webhook custom-babushka| ING
  S --> FWD -->|HMAC webhook /ingest/suricata| ING
  ING --> WK --> NORM --> M
  WK -->|service-token prevention webhook| SH
  SH -->|POST /orchestration/prevention/check| DEC
  SH -->|PATCH /orchestration/workflows/:id| WK
  WK -->|alert webhook when configured| T
  WK --> SVC
  TX -->|STIX indicators| SVC
  SVC -->|public indicator lookup| OTX
  DEC -->|case + task| HIVE
  DEC -->|analyzer jobs| CTX
  DEC --> DFIRC -->|Bearer DFIR_TOKEN| DFIR
  VELOX --- DFIR
  WK -->|request / approve / execute gates| W
  T -->|X-Service-Token| SVC
  SVC -->|API + indexer queries| W
  SVC --> IDX
  SVC --> M
  DEC --> M
  SVC -->|structured JSON prompts| OL
  OL -->|untrusted evidence in,<br/>JSON-only out| SVC
  SVC --> VAL -->|validation report| M
  UI -->|session cookie + CSRF| SVC
  OP -->|HTTPS TLS 1.3 + HSTS| GW -->|HTTP on private soc bridge| UI
  UI -->|investigate / request / approve / execute / report| DEC
```

All API-to-integration calls shown above (Wazuh manager/indexer, Shuffle API,
TheHive, Cortex, Tracecat, TAXII, Velociraptor/DFIR, Ollama) leave
`babushka-api` over HTTPS to the gateway's internal-only TLS listeners
(`https://tls-gateway:5500|9200|9000|9001|5001|8510|8620|8889|9010|11434`),
verified against the lab Root CA mounted as `ca-bundle.pem`
(`NODE_EXTRA_CA_CERTS`). Sensor, Shuffle worker and Wazuh integrator callbacks
remain HTTP inside the private `soc` bridge; see
[Security](SECURITY.md#honest-boundaries).

## Reactive data flow

```mermaid
sequenceDiagram
  participant Sensor as Suricata / Wazuh
  participant API as Babushka API
  participant WK as Alert worker
  participant SH as Shuffle prevention
  participant DD as Decision Desk
  participant EXT as TheHive / Cortex / Velociraptor
  participant H as Humans (analyst, approver, operator)
  participant WZ as Wazuh manager AR
  Sensor->>API: signed ingest (HMAC + timestamp)
  API->>WK: queued alert
  WK->>WK: normalize, enrich, link incident
  WK->>SH: webhook {workflow, idempotency_key, execution_id, event}
  SH->>API: POST /orchestration/prevention/check (service token)
  API->>DD: upsert Decision per eventId + 8 triage checks
  SH->>API: PATCH /orchestration/workflows/:executionId
  API->>DD: sync workflowStatus
  H->>DD: investigate
  DD->>EXT: intel + TheHive case + Cortex analyzers + DFIR collections
  H->>DD: request block (analyst/admin)
  H->>DD: approve (different person)
  H->>DD: execute (operator/admin)
  DD->>WZ: PUT /active-response firewall-drop<timeout>
  DD->>API: verify via indexer telemetry
  H->>DD: generate report (v1..vN)
```

## Dual-workflow orchestration

| Path | Trigger | Called when | Lab state |
| --- | --- | --- | --- |
| Shuffle `babushka-alert-prevention` | alert worker `triggerShuffle` | Shuffle enabled and configured (every qualifying alert) | **working** — every qualifying alert opens/updates a Decision Desk item; execution `wf_*` synced by callback |
| Tracecat alert triage | alert worker `triggerTracecat` | Tracecat enabled with `alertWebhookUrl` | **working** - core Tracecat services are healthy (`tracecat:connected`); retried alerts show Tracecat `succeeded` alongside Shuffle `succeeded` (dual dispatch) |
| Tracecat proactive | Tracecat workflows via `/api/v1/orchestration/*` | scheduled/committed Tracecat workflows | core API/worker/executor/UI running; optional `background-worker` (`workers` profile) and agent services (`agents` profile) are enabled when RAM allows |
| Babushka scheduler | internal jobs (health, intel-sync, assessment, hunting, retention) | always | working |

`alert.workflow` holds the primary provider; `alert.workflow.shuffleStatus` /
`shuffleError` hold the prevention workflow outcome. Only non-prevention
executions sync the primary `workflow.status`.

## Responsibility boundaries

| Component | Owns | Does not own |
| --- | --- | --- |
| Babushka API + MongoDB | Normalized alerts, incidents, decisions, reports, assets, findings, hunting results, AI analyses, remediation proposals/executions, audit hash chain, RBAC | Endpoint telemetry collection, external case records, workflow scheduling |
| Wazuh | Agent telemetry, SCA, inventory, active response (`firewall-drop*`), alert index | Babushka approvals, decisions or remediation scripts |
| Suricata + forwarder | Network IDS/IPS signature alerts on the monitored host's interface (`network_mode: service:srv-db01`), tailed from `eve.json` and HMAC-posted to Babushka | Containment decisions |
| Shuffle prevention workflow | Receives qualifying alert events, calls the prevention check, returns triage checks + recommendations to the Decision Desk | Approving or executing anything |
| TheHive | Cases, observables, notes, tasks opened/updated by investigations | Babushka state or audit records |
| Cortex | Runs configured analyzers against observables; analyzer results are recorded with their real status | Babushka decisions |
| Velociraptor + `dfir` wrapper | Endpoint client inventory, allow-listed artifact collection, flow results behind a bearer-token wrapper | Arbitrary VQL, approvals |
| Tracecat | Proactive workflow scheduling/execution and reactive alert-triage webhook (core services run alongside Shuffle; optional workers/agents behind profiles) | Human approval or script execution inside Babushka |
| TAXII 2.1 sidecar (`./taxii`) | Read-only STIX 2.1 public indicators (Feodo Tracker IPs, OpenPhish URLs) behind a bearer token | Accepting STIX writes, inventing indicators, approvals |
| Ollama / Dolphin | Structured analysis and remediation drafts | Detection, tool execution, approvals, network access |
| Execution adapter (SSH/Ansible) | Transport for verified scans and approved scripts | Deciding whether a script is safe or approved |

## Backend layout (`backend/src`)

- `routes/`: Express routers for auth/users, dashboard, alerts/incidents,
  decisions, dfir, vulnerabilities/compliance, assets, findings/assessments,
  hunting, intel, AI, remediation, integrations, audit, workflows, settings,
  operations, ingest and orchestration. Every list response uses the
  `{ items, pagination }` envelope.
- `services/`: `alertService` (ingest, dedupe, incident pipeline, response
  actions, Wazuh active-response execution/verification, reactive SOAR
  dispatch), `decisionService` (Decision Desk: prevention check intake, triage
  checks, investigation, block request/approve/execute/verify, dismiss,
  versioned report, stats), `normalizer` (Wazuh/Suricata/Fail2ban/generic
  payloads), `responsePolicy`, `workerService` (Mongo-backed loop, 5 s tick),
  `schedulerService` (cron jobs persisted in MongoDB), `assessmentService`,
  `huntingService`, `intelService`, `assetService`, `aiService`,
  `validationService`, `remediationService`, `authService`, `auditService`,
  `healthService`.
- `integrations/`: HTTP client with timeouts/retries and typed error codes plus
  clients for Wazuh, Wazuh indexer, TheHive, Cortex, Shuffle, Tracecat, OTX,
  TAXII, Dolphin, Velociraptor DFIR wrapper (`dfir`), the executor adapter and
  the Lynis/OpenSCAP scanners. `definitions.ts` declares the 12 integrations
  with fields, env defaults, configuration checks and health tests.
- `models/`: Mongoose schemas for identity, alerts/incidents, decisions,
  assets, findings/assessments, hunting, intel, AI, remediation and platform
  state.
- `middleware/`: authentication, RBAC, CSRF, rate limits, security headers,
  Zod validation, webhook HMAC verification and error mapping.
- `core/`: config, database, crypto, permissions (34 permissions), errors,
  logger, IDs.

## Frontend (`frontend/src`)

React + Vite SPA served by nginx. Pages: Login, Dashboard, Alerts (+ detail),
Incidents (+ detail), Decision Desk (`/decisions`, `/decisions/:id`), EDR
(`/edr`), Vulnerabilities (`/vulnerabilities`), Compliance (`/compliance`),
Assets (+ detail), Findings (+ detail), Assessments, Hunting, Threat
Intelligence, Dolphin AI, Remediation, Integrations, Workflows, Audit,
Settings and Users. Navigation entries are permission-gated in `Layout.tsx`
and routes in `App.tsx`. nginx serves hashed assets from `/static/` (not
`/assets/`, which is a client-side route) and reverse-proxies `/api/` to
`babushka-api:8080`, so the session and CSRF cookies are same-origin. The
mounted `frontend/nginx.conf` preserves the gateway's `X-Forwarded-Proto`
through a `map` (so cookies/links stay HTTPS-aware) and repeats the CSP and
security headers on the SPA shell and `/static/` locations (nginx does not
inherit `add_header` into locations that declare their own).

Theme: ink-black surfaces (`--bg #0a0a0b`, panels `#131315`/`#1a1a1d`), warm
paper text `#f0ece2`, bone/brass accents (`--accent #e8dcc3`,
`--accent-2 #b9a77f`), Georgia serif titles/brand/stat values/login, bone
primary buttons, a `.brand-mark` medallion showing `/logo.png`, and a
concentric-ring engraved login emblem (`.login-emblem`). Severity colours are
kept.

## Ports and published surface

Only `tls-gateway` publishes host ports. Every host endpoint serves HTTPS with
a leaf certificate from the lab PKI and rejects plain HTTP (Caddy 400); backing
services are reached only on the private `soc` bridge.

### Host-exposed endpoints (tls-gateway)

| Host endpoint | Host binding | Leaf cert (CN) | Gateway upstream (private) |
| --- | --- | --- | --- |
| Babushka web + `/api/` | `0.0.0.0:8610` | `babushka.local` | `http://babushka-web:80` |
| Babushka API | `127.0.0.1:8612` | `babushka.local` | `http://babushka-api:8080` |
| Wazuh dashboard | `127.0.0.1:8453` | `wazuh.local` | `https://wazuh.dashboard:5601` (verified vs `wazuh-certs/root-ca.pem`, SNI `wazuh.dashboard`) |
| TheHive | `127.0.0.1:9000` | `thehive.local` | `http://thehive:9000` |
| Cortex | `127.0.0.1:9001` | `cortex.local` | `http://cortex:9001` |
| Shuffle UI | `127.0.0.1:3001` | `shuffle.local` | `http://shuffle-frontend:80` |
| Shuffle backend API | `127.0.0.1:5001` | `shuffle.local` | `http://shuffle-backend:5001` |
| Tracecat UI/API | `127.0.0.1:8510` | `tracecat.local` | `http://caddy:8510` (Tracecat Caddy forces `X-Forwarded-Proto https`) |
| TAXII 2.1 sidecar | `127.0.0.1:8620` | `taxii.local` | `http://taxii:9000` |
| Velociraptor GUI | `127.0.0.1:8889` | `velociraptor.local` | `https://velociraptor:8889` (self-signed upstream, skip-verify inside bridge) |

### Internal-only gateway listeners (soc network, not host-published)

| Listener | Leaf cert (CN) | Upstream (private) |
| --- | --- | --- |
| `https://tls-gateway:5500` | `wazuh.local` | `https://wazuh.manager:55000` (self-signed `CN=wazuh.com`, skip-verify inside bridge) |
| `https://tls-gateway:9200` | `wazuh.local` | `https://wazuh.indexer:9200` (verified vs `wazuh-certs/root-ca.pem`, SNI `wazuh.indexer`) |
| `https://tls-gateway:9010` | `dfir.local` | `http://dfir:9010` |
| `https://tls-gateway:11434` | `ollama.local` | `http://host.docker.internal:11434` (`Host` rewritten; host Ollama is loopback/firewall-scoped) |

Direct container-internal addresses still used by some non-gateway hops:
`http://babushka-api:8080`, `http://shuffle-backend:5001`,
`http://taxii:9000`, `http://dfir:9010`, `http://thehive:9000`,
`http://cortex:9001`, `http://shuffle-frontend:80`, `http://caddy:8510` and
`http://host.docker.internal:11434`.

The API and forwarder containers run read-only with tmpfs, `cap_drop: [ALL]` on
the API, `no-new-privileges`, an `init` process and healthchecks. The web
container is also read-only; `tls-gateway` is read-only with tmpfs, drops all
capabilities except `NET_BIND_SERVICE` and `DAC_READ_SEARCH`, disables the
Caddy admin API and auto-HTTPS, and is capped at 128 MB. MongoDB is reachable
only on the `soc` network. Private keys exist only in `gateway/certs/`; the API
and forwarder mount only the public `ca-bundle.pem` read-only.

## Persistence

- `babushka-mongo` volume: all Babushka state, independent of the Wazuh indexer
  and Tracecat's Postgres.
- Wazuh volumes (`wazuh-indexer`, `wazuh-etc`, `wazuh-logs`, ...), Tracecat
  volumes, Velociraptor data and endpoint logs are the existing TP5/TP6 named
  volumes and must not be removed during ordinary updates.
- DFIR wrapper collection requests persist in `/velociraptor/dfir-collections.json`
  on the Velociraptor volume; generated reports and versioned evidence live in
  MongoDB on the `Decision` documents; a copy of the verified report is in
  `docs/reports/`.
- `gateway/certs/` is a host bind mount (gitignored) containing the Root CA,
  Issuing CA, service leaves, `ca-bundle.pem` and `manifest.txt`. It is runtime
  state: rotate leaves with `scripts/tls/generate-pki.ps1 -LeavesOnly` and
  restart `tls-gateway`; back up the CA keys only if regeneration is
  undesirable after workstation loss.

## LLM trust boundary

The model receives one bounded evidence block wrapped as untrusted data. It has
no tools, no shell, no network and no database access. Its output is treated as
text until it parses as JSON and passes the Zod schema for the task; for
remediation drafts the resulting script must additionally pass the independent
validator before any human can approve it.

## Related documents

- [Reactive workflow](REACTIVE_WORKFLOW.md) — ingest, normalization, dual SOAR dispatch, Suricata
- [Decision Desk](DECISION_DESK.md) — Shuffle prevention → human approval → Wazuh AR → report
- [EDR and DFIR](EDR_DFIR.md) — Velociraptor, DFIR wrapper, allow-list, coverage
- [Posture](POSTURE.md) — vulnerabilities (OSV) and compliance (Wazuh SCA)
- [Integrations](INTEGRATIONS.md) — per-integration configuration and lab state
- [API](API.md) and [Troubleshooting](TROUBLESHOOTING.md)
- [Presentation report](PRESENTATION_REPORT.md)
