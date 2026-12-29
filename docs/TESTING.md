# Testing

## Automated checks

```bash
cd backend && npm run typecheck && npm test
cd ../frontend && npx tsc --noEmit && npm run build
cd .. && docker compose --env-file .env config --quiet
node scripts/tls/verify-tls.mjs      # live TLS edge check (stack running)
node scripts/tls/apply-tls-integrations.mjs   # re-apply HTTPS integration settings + Test all
```

Latest local results:

- Backend `tsc --noEmit`: clean.
- Backend `npm test`: **6 files, 42 tests passed** —
  - `api.test.ts`: health route, structured 404 for unknown route.
  - `crypto.test.ts`: AES-256-GCM round trip and AAD binding, tamper
    detection, fresh IVs, scrypt password hashing, HMAC/SHA-256 helpers,
    constant-time compare, secret masking.
  - `normalizer.test.ts`: Wazuh severity/type mapping, stable IDs and
    observables, empty-payload rejection, timestamps; Suricata, Fail2ban and
    generic payloads; unknown-source rejection.
  - `responsePolicy.test.ts`: every containment path needs human approval;
    auth-abuse, network and posture routing.
  - `security.test.ts`: prompt-injection detection and evidence wrapping, STIX
    pattern parsing, observable validation, redaction, remediation script
    validation (destructive blocking, language/size checks, unverifiable bash
    on hosts without validators, stable script hash).
  - `schemas.test.ts`: regression coverage for array-of-subdocument schemas
    whose elements have a field named `type` (alert `enrichment.matches` /
    `externalChecks` and hunting `intelMatches`) — Mongoose must keep them as
    typed subdocuments instead of casting to `[String]`.
- Frontend `tsc --noEmit` and `vite build`: clean (build assets emitted under
  `/static/`).
- TLS config: `caddy validate` on `gateway/Caddyfile` (inside
  `caddy:2.10.2-alpine`) clean; `nginx -t` for `frontend/nginx.conf` and the
  `shuffle/nginx.conf` template clean; `docker compose --env-file .env config
  -q` clean.

## Live lab verification

These checks were run against the Compose stack (`docker compose --env-file
.env up -d`) through the real TLS edge proxy `https://localhost:8610` and API
at `https://localhost:8612`, trusting `gateway/certs/root-ca.crt` (Windows
`curl.exe` additionally needs `--ssl-no-revoke`). Screenshots for the pages are
in `docs/screenshots/` and the narrative is in the
[presentation report](PRESENTATION_REPORT.md).

### TLS edge and private PKI

| Check | Result |
| --- | --- |
| PKI hierarchy | Root CA (RSA 4096, SHA-256, 3650 d) → Issuing CA (RSA 3072, 1825 d, `pathlen:0`) → 10 service leaves (RSA 2048, 397 d); OpenSSL `verify` chain `OK` for all 10 leaves |
| `node scripts/tls/verify-tls.mjs` | **10/10 PASS**: `TLSv1.3` + `TLS_AES_128_GCM_SHA256`, cert CN matches service, `Strict-Transport-Security` present, plain HTTP on every host port rejected (Caddy 400); leaf SANs/expiry/398-day check and Root/Issuing signature checks pass |
| Host-exposed ports | `tls-gateway` is the only container with published ports: `0.0.0.0:8610`, `127.0.0.1:{3001,5001,8453,8510,8612,8620,8889,9000,9001}`; backing containers publish none |
| Host endpoint HTTP status | 8610 `200`, 8612 `200`, 8453 `302`, 9000 `308`, 9001 `303`, 3001 `200`, 5001 `200` (`/api/v1/health`), 8510 `200` (`/api/health`), 8620 `401`, 8889 `307` |
| Babushka session over HTTPS | Login `200` sets `babushka_session` (HttpOnly, Secure, SameSite=Lax) and `babushka_csrf` (Secure, SameSite=Lax); `GET /api/v1/auth/me` 200; state-changing call without CSRF header 403, with CSRF header 200; HSTS present; SPA `/` and `/static/*.js` carry CSP, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `nosniff` |
| Browser UIs over trusted HTTPS | Babushka dashboard, Shuffle login, Tracecat login, Wazuh login, TheHive/Cortex login render over HTTPS after importing the Root CA (Velociraptor shows `401 Not authorized` until its own basic-auth credentials are entered) |
| Shuffle UI API base | Built JS bundle contains 0 `http://localhost:5001` and 8 `https://localhost:5001` references; Shuffle API CORS reflects `https://localhost:3001` with credentials |
| Tracecat UI/API | HTML and all 37 JS chunks contain no `http://localhost:8510`; `/api/health` → `{"status":"ok"}`; HSTS present |
| Internal integration TLS | Stored integration URLs migrated to `https://tls-gateway:*` with `verifyTls: true` by `scripts/tls/apply-tls-integrations.mjs`; `POST /api/v1/integrations/test-all` → **9/12 connected** (same three intentionally disabled: executor, Lynis, OpenSCAP); Suricata forwarder posts to `https://tls-gateway:8612/api/v1/ingest/suricata` over HTTPS with the CA bundle (health: 5 seen, 5 forwarded, 5 duplicates, 0 failed, `lastError:null`) |
| Regression after TLS | Decisions summary unchanged (`total 2, open 1, reports 1, blocked 1, pending 1`); audit verify `{chainEnabled:true, valid:true}` (412 entries at migration, 417 at final re-check) |
| Root CA trust | `scripts/tls/trust-root-ca.ps1` imports `gateway/certs/root-ca.crt` into `Cert:\CurrentUser\Root` (`CN=BABUSHKA SOC Lab Root CA`, thumbprint `50BFDFDFC0FB2560E724933A9215CF4BCDF8F0F6`); browsers and Schannel trust the leaf without warnings |

### Babushka platform and access control

| Check | Result |
| --- | --- |
| Stack health | Babushka (`babushka-mongo`, `babushka-api`, `babushka-web`), Wazuh, endpoints, Shuffle, TheHive, Cortex, Velociraptor, `dfir`, `taxii`, Suricata + forwarder, Temporal/MinIO/Postgres/Redis/Caddy up; `GET /api/v1/health` → `status=ok`, database ready |
| Login as bootstrap admin | 200; role `admin`; `mustChangePassword=true`; session + CSRF cookies set |
| `GET /api/v1/auth/me` | 200 with 34 permissions |
| Users API | `POST /api/v1/users` created `analyst@babushka.local` (analyst) and `operator@babushka.local` (operator), both 201 with `mustChangePassword=true`; `GET /api/v1/users` lists 3 accounts |
| Analyst first-login password change | weak password → 400 with policy issues; valid change → 200; old password → 401; new password → 200 with `mustChangePassword=false`; other sessions revoked |
| RBAC | analyst `GET /api/v1/users` → 403, `PUT /api/v1/integrations/otx` → 403, `GET /api/v1/alerts` → 200; operator `GET /api/v1/users` → 403 |
| SPA routes in the browser | `/`, `/alerts`, `/alerts/:id`, `/incidents`, `/decisions`, `/decisions/:id`, `/edr`, `/vulnerabilities`, `/compliance`, `/assets`, `/findings`, `/assessments`, `/hunting`, `/intel`, `/ai`, `/remediation`, `/integrations`, `/workflows`, `/audit`, `/settings`, `/users` render with no console errors and no horizontal page overflow at 1000×700 |
| Audit hash chain | `GET /api/v1/audit/verify` → `valid=true` |
| Upstream outage handling | Wazuh-down asset sync returns `503 upstream_unavailable` instead of a generic 500 |
| `POST /api/v1/ingest/test/:source` with `BABUSHKA_ALLOW_TEST_EVENTS=false` | 403 (fail closed) — covered by policy check in `routes/ingest.ts` |

### Integrations and intelligence

| Check | Result |
| --- | --- |
| `GET /api/v1/integrations` | 12 integrations: **9 connected** (`wazuh`, `thehive`, `cortex`, `shuffle`, `dfir`, `tracecat`, `otx`, `taxii`, `dolphin`), `executor`/`lynis`/`openscap` `configuration_incomplete` (deliberately disabled, shown as DISABLED) — no fabricated connections |
| TAXII 2.1 sidecar | `GET https://localhost:8620/healthz` (curl with `--cacert gateway/certs/root-ca.crt`) → `ok`, 305 STIX indicators (5 Feodo IPv4, 300 OpenPhish URLs), bearer token required on data routes (401 without, 200 with) |
| TAXII sync `POST /api/v1/intel/sync/taxii` | 200 `{fetched:305, normalized:305, skipped:0, pages:1, created:305, errors:[]}`; hourly scheduler runs recorded as `intel-sync:taxii` succeeded |
| OTX public lookup `POST /api/v1/intel/external-check` | 200; `ipv4:162.243.103.246` found (50 pulses), `domain:example.com` found (50 pulses), `ipv4:8.8.8.8` not_found; no errors |
| OTX subscribed sync without key | `POST /api/v1/intel/sync/otx` → 409 explaining an OTX API key is required; scheduler records the failure explicitly |
| Tracecat alert triage | `tracecat:connected` (core services running; optional workers/agents profile-gated). Retried alerts `6b2e6e8ac8de2efaceec828d` and `6b2e710a16ae491adeb02ad4` → Tracecat `wf_6388c4b5-…` (`succeeded`, 8.2 s) and `wf_aa2f8c87-…` (`succeeded`, 2.6 s), both alongside Shuffle `succeeded`; stale workflow errors cleared by the `retryAlert` `$unset` fix |
| Suricata forwarder | healthy with bounded reads under 96 MiB limit while replaying ~49 MB `eve.json`; now posts over HTTPS to `https://tls-gateway:8612/api/v1/ingest/suricata` (CA bundle mounted read-only); healthz: 5 alerts seen, 5 forwarded, 5 idempotent duplicates, 0 failed, `lastError:null`; alert total stayed 15 |
| Synthetic public-IP alert (`162.243.103.246`) | `enrichment.matches` contains TAXII indicator `INTEL-495d9cb69ac662c6`, `enrichment.externalChecks` contains OTX `found` (50 pulses) |

### Decision Desk, Shuffle prevention, Wazuh AR, report

Full evidence table with IDs and timestamps is in
[Decision Desk → Verified lab run](DECISION_DESK.md#verified-lab-run-2026-12-25--2026-12-26).

| Check | Result |
| --- | --- |
| Suricata detection | `BABUSHKA LAB SSH scan or brute-force burst against monitored host` alert on `srv-db01`, source `172.30.46.42`, forwarded HMAC-signed to `/api/v1/ingest/suricata` |
| Shuffle prevention | execution `wf_e44ebc4d-ffde-4895-829c-0f2de3fefe11` `succeeded`; prevention check opened decision `dec_2feaa02f-14c3-4f07-a722-119db42141c6`; `alert.workflow.shuffleStatus` + `decision.workflowStatus` synced by callback |
| Triage checks | 6/8 passed; failures are real (no local TAXII match; source is a private IP so no OTX lookup) |
| Separation of duties | analyst requested `act_618e18e4-2ae4-43de-9eda-d441f15ec2cd`; analyst self-approval refused HTTP 403 (`Requester cannot approve their own response action`); admin approved; operator executed |
| Containment | Wazuh active response `firewall-drop600` on agent `005`; execution at 2026-12-25T20:54:11Z; telemetry verification `verified`, `subsequentEvents: 0`; decision `blocked` |
| Auto-expiry | after 600 s the agent rule was gone (`RULE_ABSENT`) |
| Failed attempt kept | `act_6eac8a8e-6cf2-4f6c-89d7-da92273580f3` (Wazuh HTTP 400 before timed profiles existed) remains on the timeline as `block_failed` |
| Investigation | intel `ok`, TheHive `ok` (existing case 6 updated), Cortex `ok` (2/2 `Success`: DShield job `1IO-sqIBqZ64VfIKvFcz`, IP-API job `04O-sqIBqZ64VfIKvFcz`), Velociraptor DFIR `ok` (2/2 `FINISHED`: `Generic.Client.Info` `F.DCNST1HIGCC3M` 22 rows, `Linux.Sys.Pslist` `F.DCNST2F3LK4OO` 13 rows) — 4/4 steps succeeded 2026-12-26T14:26:13Z → 14:26:24Z |
| Report | v9 generated 2026-12-27T09:46:55.822Z (10,720 chars, 9 sections, 33 timeline entries, status snapshot `blocked`, containment executed+verified, all investigation sources `ok`); copy at `docs/reports/incident-dec_2feaa02f-report-v9.md` (v6–v8 kept as history) |
| Second decision | `dec_dab85070-67e7-43e4-94ce-c43a1dc52b61` created 2026-12-27T09:34:20Z by Shuffle prevention `wf_643f0a44-…` (`succeeded`); status `pending`, investigation `IDLE`, 6/8 triage checks pass, no containment requested |
| Decision stats | `total 2`, `open 1` (pending), `contained 1` (`blocked`), `reports 1`; `byStatus: blocked 1, pending 1` |

### EDR / DFIR

| Check | Result |
| --- | --- |
| DFIR wrapper test | `connected`; API calls `GET https://tls-gateway:9010/healthz` with certificate verification (internal upstream `http://dfir:9010/healthz` ok); Velociraptor reachable |
| Clients | 5 enrolled: 3 online — `srv-db01` (`C.5a12534e7d8ea69c`), `ws-042` (`C.d9cecd7505c32ccc`), `wazuh.manager` (`C.53423dcda07da5a0`); 2 historical offline clients (`C.5122b9bb5d3cb283`, `C.156860128bbbda0c`) |
| Coverage | 3/3 assets EDR-covered + online + Wazuh active (`wazuh.manager`, `ws-042`, `srv-db01`); 20 collections (16 `FINISHED`; 4 historical `RUNNING` against offline client `C.5122b9bb5d3cb283`, shown as awaiting a client) |
| Source-aware results | `Generic.Client.Info` returns 22 rows; `Linux.Sys.Pslist` collection `d42fd8a1646f8ff9` / `F.DCNST2F3LK4OO` returns 13 rows; latest investigation collections `15b03e06fb4c42bb` / `F.DCNST1HIGCC3M` (22) and `d42fd8a1646f8ff9` / `F.DCNST2F3LK4OO` (13) FINISHED |
| Persistence | Velociraptor client baked into endpoint and Wazuh-manager images; config/writeback and Wazuh keys on named volumes (`ws-042-velox`, `srv-db01-velox`, `wazuh-manager-velox`); coverage 3/3 after Docker Desktop restart |
| Allow-list | unknown artifact → `400 artifact is not in the DFIR allow-list`; invalid client ID → validation error |

### Vulnerabilities and compliance

| Check | Result |
| --- | --- |
| Vulnerabilities summary | 40 open (medium 38, low 2), 16 resolved, source `osv` only; 20 open each on `ws-042` and `srv-db01` |
| OSV scan | `POST /api/v1/vulnerabilities/scan` queues an OSV-only assessment; `summary.lastScan` records run, duration and per-asset outcomes |
| Detail modal | shows CVE, package versions, severity, status, timestamps |
| Compliance overview | live SCA: 3 assets, 3 policies, 741 checks, 242 passed, 234 failed, 265 invalid, weighted score 50.8; per-asset 50.5 (`srv-db01`), 51 (`wazuh.manager`), 51.1 (`ws-042`); 9 open baseline findings |
| Policy checks | agent `005` / `cis_ubuntu24-04`: total 279, passed 96, failed 94, invalid 89, score 50.5; 12 real frameworks (`cis`, `mitre_techniques`, ...); tabs `Failed checks · 94`, `Invalid checks · 89` |

### Additional full-stack checks

- Wazuh asset sync via `POST /api/v1/assets/sync`: 3 assets synced, 0 failed.
- Dolphin (`dolphin3:latest` via host Ollama): hunting plan → hunt run
  (8 scenarios over Wazuh indexer) → hunting-result analysis (strict JSON) →
  finding analysis (strict JSON). Remediation drafts are rejected by the
  independent validator when unsafe (forbidden filesystem/format operations),
  and apply/execute is refused with 409 while
  `BABUSHKA_REMEDIATION_ENABLED=false`/`EXECUTOR_ADAPTER=disabled`.
- Tracecat orchestration callbacks into `/api/v1/orchestration/*` require
  `X-Service-Token`; a request without it returns 401.
