# API

All routes are JSON under `/api/v1` (the browser reaches them through nginx at
`https://localhost:8610/api/v1`; the API is also published through the TLS
gateway at `https://localhost:8612`). Both endpoints use the lab PKI
(`gateway/certs/root-ca.crt`); backing containers publish no host ports.
Responses are disabled from caching (`etag` off).
Lists use `{ "items": [...], "pagination": { page, pageSize, total, pages } }`.

## Authentication and request conventions

- `POST /api/v1/auth/login` with `{ "email", "password" }` sets two cookies:
  `babushka_session` (HttpOnly session) and `babushka_csrf` (readable CSRF
  token); both are `Secure` and `SameSite=Lax` over the TLS gateway. Session TTL
  is 12 h by default. Clients calling `https://localhost:*` must trust the lab
  Root CA (`curl --cacert gateway/certs/root-ca.crt`; Windows Schannel also
  needs `--ssl-no-revoke`).
- Every state-changing request authenticated by the session cookie must echo
  `babushka_csrf` in the `X-Babushka-Csrf` header. Browser `fetch` example:

```js
const csrf = document.cookie.split('; ').find((c) => c.startsWith('babushka_csrf='))?.split('=')[1];
await fetch('/api/v1/assessments/run', {
  method: 'POST',
  credentials: 'same-origin',
  headers: { 'Content-Type': 'application/json', 'X-Babushka-Csrf': csrf },
  body: '{}',
});
```

- Errors: `{ "error": { "code", "message", "details"?, "requestId"? } }`.
  Status codes: 400 validation/bad request, 401 unauthenticated, 403
  forbidden/CSRF, 404 not found, 409 conflict, 413 payload too large, 429 rate
  limited, 502/503/504 upstream integration error, 500 internal.
- Machine-to-machine: `POST /api/v1/ingest/:source` uses HMAC headers (no
  session); `/api/v1/orchestration/*` requires `X-Service-Token:
  $BABUSHKA_SERVICE_TOKEN`.
- Health: `GET /health` (liveness), `GET /ready` (readiness, 503 when Mongo is
  not connected) on the API directly; through nginx: `/health`,
  `/healthz` (nginx itself) and `/api/v1/health` (platform health JSON,
  unauthenticated).

## Routes by area

Permissions in parentheses are required in addition to authentication.

### Auth and users

| Method | Path | Notes |
| --- | --- | --- |
| POST | `/auth/login` | auth rate limit 20 / 15 min |
| POST | `/auth/logout` | revokes session and clears cookies |
| GET | `/auth/me` | current user, role, 34 permissions, `mustChangePassword` |
| POST | `/auth/change-password` | `{ currentPassword, newPassword }`; enforces policy |
| GET | `/users` | (`users:manage`) |
| POST | `/users` | (`users:manage`) `{ email, name, role, password }`; policy-checked, `mustChangePassword=true` |
| PATCH | `/users/:id` | (`users:manage`) role, active flag, name |

### Dashboard, audit, workflows, settings, operations

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/dashboard` | reactive/proactive/AI/remediation counts, integrations, scheduler, worker |
| GET | `/audit` | (`audit:read`) filters `action`, `outcome`, `actor`, `from`, `to`, `page`, `pageSize`; includes `integrity` |
| GET | `/audit/verify` | (`audit:read`) recomputes the hash chain → `{ chainEnabled, valid, checked, ... }` |
| GET | `/workflows` | queued/running/finished orchestration executions |
| GET | `/settings` | (`settings:read`) effective config, scheduler/worker, editable keys, security flags |
| PUT | `/settings` | (`settings:write`) `{ key, value }`; keys: `ai.autoAnalyze`, `ui.banner`, `ui.maintenanceNotice`, `hunting.defaultHours`, `assessment.defaultSources` |
| GET | `/operations/status` | (`settings:write`) |
| POST | `/operations/jobs/:name/run` | (`settings:write`) `assessment`, `hunting`, `intel-sync`, `integration-health`, `retention` |

### Reactive: alerts, incidents, ingest

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/alerts` , `/alerts/:id` | (`alerts:read`) includes `enrichment.matches`, `enrichment.externalChecks` and `workflow` |
| POST | `/alerts/:id/retry` | (`alerts:retry`) retry failed processing |
| GET | `/incidents` , `/incidents/:id` | (`incidents:read`) |
| PATCH | `/incidents/:id` | (`incidents:write`) status, assignment, tags |
| POST | `/incidents/:id/response-actions` | (`incidents:respond`) request containment; policy-gated |
| POST | `/incidents/:id/response-actions/:actionId/decision` | (`incidents:respond`) approve/reject |
| POST | `/incidents/:id/response-actions/:actionId/execute` | (`remediation:execute`) |
| POST | `/incidents/:id/response-actions/:actionId/verify` | (`incidents:write`) |
| POST | `/ingest/:source` | `wazuh\|suricata\|fail2ban\|generic`; HMAC required; 202 / 409 duplicate |
| POST | `/ingest/test/:source` | session + `test:events` + `BABUSHKA_ALLOW_TEST_EVENTS=true` |

### Decision Desk

Shuffle prevention → human approval → Wazuh active response → report. See
[Decision Desk](DECISION_DESK.md) for statuses, checks, profiles and the
separation-of-duties rules.

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/decisions` | (`decisions:read`) filters `status`, `severity`, `search`, `test`, `page`, `pageSize`; items carry report metadata only |
| GET | `/decisions/summary` | (`decisions:read`) `{ total, open, reports, byStatus, bySeverity }`; `open` = pending, investigating, block_requested, block_approved, report_ready |
| GET | `/decisions/:decisionId` | (`decisions:read`) decision + `alert`, `incident`, resolved `responseAction`, workflow `execution` |
| POST | `/decisions/:decisionId/investigate` | (`decisions:write`) intel, TheHive, Cortex, Velociraptor DFIR; `409` if already running |
| POST | `/decisions/:decisionId/block/request` | (`incidents:respond`) `{ durationSeconds?: 60..86400 }` → `201 { actionId, status: "pending_approval", message }`; rounds up to a registered Wazuh profile |
| POST | `/decisions/:decisionId/block/decision` | (`incidents:respond`) `{ decision: "approve" \| "reject", comment? }`; requester cannot approve own request (403); reject returns the decision to `pending` |
| POST | `/decisions/:decisionId/block/execute` | (`remediation:execute`) Wazuh `PUT /active-response` + immediate telemetry verification; sets `blocked` (verified), `block_executed` or `block_failed` |
| POST | `/decisions/:decisionId/block/verify` | (`decisions:write`) re-verify an executed block; `409` otherwise |
| POST | `/decisions/:decisionId/report` | (`decisions:write`) generate the next report version → `201 { title, markdown, generatedAt, version }`; executed containment keeps status `blocked`/`block_executed` |
| GET | `/decisions/:decisionId/report` | (`decisions:read`) report JSON (`title`, `markdown`, `version`, `generatedAt`, `generatedBy`) |
| GET | `/decisions/:decisionId/report.md` | (`decisions:read`) Markdown download `<decisionId>-report.md` |
| POST | `/decisions/:decisionId/dismiss` | (`decisions:write`) `{ reason }` (3–1000 chars); refused while a block request is in flight |
| POST | `/decisions/:decisionId/recheck` | (`decisions:write`) records a manual triage re-check on the timeline and returns current status/checks |

### DFIR / EDR (Velociraptor)

Backed by the `dfir` wrapper; there are no `/edr/*` routes. See
[EDR and DFIR](EDR_DFIR.md).

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/dfir/overview` | (`dfir:read`) integration state, `clients`, `collections` (max 50), `artifacts`, per-asset `coverage` (`edrCovered`, `velociraptorOnline`, `velociraptorLastSeenAt`, `wazuhStatus`), `recentNetworkAlerts`, `recentDecisions` |
| GET | `/dfir/clients` | (`dfir:read`) `{ clients }` |
| GET | `/dfir/artifacts` | (`dfir:read`) `{ artifacts }` (allow-list) |
| GET | `/dfir/collections` | (`dfir:read`) `{ collections }`, reconciled against live flows |
| GET | `/dfir/clients/:clientId/flows` | (`dfir:read`) `{ flows }`; `clientId` matches `C.[A-Za-z0-9]{6,32}` |
| POST | `/dfir/clients/:clientId/collect` | (`dfir:collect`) `{ artifact, reason, waitMs? (1000..60000) }` → `201 { collection, results, rowCount }`; audited |
| GET | `/dfir/collections/:id/results` | (`dfir:read`) `{ collection, rows, rowCount }` (source-aware, limit 500) |

### Vulnerabilities and compliance

See [Posture](POSTURE.md) for scoring and source behaviour.

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/vulnerabilities` | (`findings:read`) filters `severity`, `status`, `source`, `assetId`, `cve`, `search`, `page`, `pageSize`; adds `summary` (open by severity/asset, top CVEs, `lastScan` OSV outcomes, `assets`) |
| POST | `/vulnerabilities/scan` | (`assessments:run`) `{ assetIds? }` → `202 { runId, assessmentId, message }`; queues an OSV-only assessment, audited as `vulnerabilities.scan_requested` |
| GET | `/compliance` | (`findings:read`) live Wazuh SCA: `integration`, `assets[]` with `policies[]` and per-asset totals, `summary { assets, assetsWithPolicies, assetsWithErrors, policies, totalChecks, passed, failed, invalid, weightedScore, openBaselineFindings }`, `lastBaseline` |
| GET | `/compliance/policy/:agentId/:policyId` | (`findings:read`) `policy`, `summary { total, passed, failed, invalid, score }`, `frameworks[] { name, passed, failed, total }`, `failed[]`, `invalid[]`, linked `findings[]` |

### Proactive: assets, findings, assessments, hunting, intel

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/assets`, `/assets/summary`, `/assets/:id` | (`assets:read`) |
| POST | `/assets/sync` | (`assets:write`) pull Wazuh agents/inventory |
| POST | `/assets/:id/refresh-inventory` | (`assets:write`) |
| PATCH | `/assets/:id` | (`assets:write`) criticality/environment tags |
| GET | `/findings`, `/findings/summary`, `/findings/:id` | (`findings:read`) |
| PATCH | `/findings/:id` | (`findings:write`) triage status/notes |
| POST | `/findings/:id/analyze` | (`ai:analyze`) Dolphin finding analysis |
| GET | `/assessments/sources` | (`assessments:read`) availability and lab vulnerability-detection note |
| GET | `/assessments`, `/assessments/:id` | (`assessments:read`) |
| POST | `/assessments/run` | (`assessments:run`) `{ sources?, assetIds? }` → 202 `{ runId, assessmentId }` |
| GET | `/hunting/scenarios`, `/hunting/stats`, `/hunting/campaigns`, `/hunting/campaigns/:id`, `/hunting/results`, `/hunting/results/:id` | (`hunting:read`) |
| POST | `/hunting/run` | (`hunting:run`) `{ scenarios?, hours? }` → 202 |
| POST | `/hunting/results/:id/triage` | (`hunting:triage`) classify/escalate/dismiss |
| POST | `/hunting/results/:id/analyze` | (`ai:analyze`) Dolphin analysis of a hunting result |
| GET | `/intel`, `/intel/stats`, `/intel/:indicatorId`, `/intel/sync/history` | (`intel:read`) |
| POST | `/intel/lookup` | (`intel:read`) `{ observables: [{ type, value, field? }] }` |
| POST | `/intel/external-check` | (`intel:read`) live OTX lookup (public mode works without a key; context only) |
| POST | `/intel/sync/:source` | (`intel:sync`) `otx\|taxii`, `{ maxPages? }`; `otx` requires `OTX_API_KEY` (409 without) |
| PATCH | `/intel/:indicatorId` | (`intel:sync`) review/revoke an indicator |

### AI and remediation

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/ai/status` | (`ai:read`) provider/model/prompt version and stats |
| GET | `/ai/analyses`, `/ai/analyses/:id` | (`ai:read`) |
| POST | `/ai/findings/:id/analyze` | (`ai:analyze`) |
| POST | `/ai/hunting-results/:id/analyze` | (`ai:analyze`) |
| POST | `/ai/remediation-draft/:findingId` | (`remediation:propose`) |
| GET | `/remediation/proposals`, `/remediation/proposals/:proposalId`, `/remediation/stats`, `/remediation/executions` | (`remediation:read`) |
| POST | `/remediation/proposals` | (`remediation:propose`) manual proposal |
| POST | `/remediation/proposals/ai` | (`remediation:propose`) Dolphin draft for `{ findingId, notes? }` |
| POST | `/remediation/proposals/:proposalId/revalidate` | (`remediation:propose`) |
| POST | `/remediation/proposals/:proposalId/decision` | (`remediation:approve`) `{ decision, comment? }` |
| POST | `/remediation/proposals/:proposalId/execute` | (`remediation:execute`) |
| POST | `/remediation/proposals/:proposalId/verify` | (`remediation:execute`) reassess observed state |

### Integrations

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/integrations` , `/integrations/:key` | (`integrations:read`) public config, `secretPresence` booleans, last test state |
| PUT | `/integrations/:key` | (`integrations:write`) `{ enabled?, settings?, secrets? }` |
| POST | `/integrations/:key/test` | (`integrations:test`) live check; keys: `wazuh`, `thehive`, `cortex`, `shuffle`, `dfir`, `tracecat`, `otx`, `taxii`, `dolphin`, `executor`, `lynis`, `openscap` |
| POST | `/integrations/test-all` | (`integrations:test`) |

### Orchestration (service token only)

`X-Service-Token: $BABUSHKA_SERVICE_TOKEN`; never exposes approval/execution:

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/orchestration/status` | health summary |
| POST | `/orchestration/assessments/run` | `{ sources?, assetIds?, workflowExecutionId? }` |
| POST | `/orchestration/hunts/run` | `{ scenarios?, hours?, workflowExecutionId? }` |
| POST | `/orchestration/intel/sync/:source` | `otx\|taxii`, `{ maxPages? }` |
| POST | `/orchestration/remediation/proposals` | `{ findingId, notes? }` → draft awaiting human approval |
| PATCH | `/orchestration/workflows/:executionId` | `{ status: running\|succeeded\|failed\|skipped\|pending_callback, output?, error? }`; alert-triage callbacks sync `alert.workflow.status`; `alert_prevention` callbacks sync `alert.workflow.shuffleStatus` and the decision's `workflowStatus`/`workflowExecutionId` (from `output.decision_id`) |
| POST | `/orchestration/prevention/check` | Shuffle prevention check: `{ execution_id?, event }` (event may be an object or an up-to-3× JSON-encoded string) → `201` new / `200` duplicate `{ decision_id, duplicate, status, severity, src_ip, target_hostname, target_agent_id, checks, recommended_actions, requires_human_approval: true, execution_id, decision }`; idempotent per `eventId`; never approves or executes |
| GET | `/orchestration/results` | `?type=assessment\|hunt&id=...` — assessment/hunt result for workflows |

## Roles quick reference

| Role | Summary |
| --- | --- |
| `viewer` | read-only across assets, alerts, incidents, decisions, DFIR, findings, assessments, hunting, intel, AI, remediation, integrations, settings |
| `analyst` | viewer + `alerts:retry`, `incidents:write/respond`, `decisions:write`, `dfir:collect`, `findings:write`, `assessments:run`, `hunting:run/triage`, `intel:sync`, `ai:analyze`, `remediation:propose`, `remediation:approve`, `test:events` |
| `operator` | viewer + `assets:write`, `assessments:run`, `remediation:execute`, `integrations:test`, `test:events` |
| `admin` | everything, including `incidents:respond`, `decisions:write`, `dfir:collect`, `remediation:execute`, `integrations:write`, `audit:read`, `users:manage`, `settings:write` |

Decision Desk separation of duties: the requester of a block cannot approve it
(`403`), approval and execution are separate permissions, and only an operator
or admin holds `remediation:execute`.

The authoritative permission list is `backend/src/core/permissions.ts` (34
permissions; `alerts:read`, `incidents:respond`, `decisions:read`,
`decisions:write`, `dfir:read`, `dfir:collect` are the reactive/DFIR subset).
