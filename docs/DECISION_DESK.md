# Decision Desk

The Decision Desk is Babushka's human-approval workspace for events that the
Shuffle prevention workflow classifies as worth a human decision. It never
blocks anything automatically: the workflow opens a decision item, enriches it
with triage checks and a recommendation, and the rest is a chain of
role-separated human steps that ends in an independently verified timed
firewall drop and a versioned incident report.

```mermaid
flowchart LR
  A[Suricata / Wazuh alert<br/>ingested + normalised] --> B[Alert worker<br/>triggerSoar]
  B -->|service-token webhook<br/>execution_id + event| S[Shuffle<br/>babushka-alert-prevention]
  S -->|POST /orchestration/prevention/check| D[Decision Desk item<br/>idempotent per eventId]
  S -->|PATCH /orchestration/workflows/:id| B
  D --> C{Triage checks +<br/>recommended actions}
  C --> I[Investigate:<br/>intel, TheHive, Cortex, Velociraptor]
  C --> R[Request firewall-drop<br/>act_* pending_approval]
  C --> X[Dismiss with reason]
  R -->|independent approver| AP[Approve / reject]
  AP -->|operator or admin| EX[Execute Wazuh<br/>active response]
  EX --> V[Immediate telemetry<br/>verification]
  V -->|verified| BL[blocked]
  V -->|inconclusive| BE[block_executed]
  BL --> RP[Versioned report<br/>v1..vN]
  I --> RP
```

## How an item is created

1. The alert worker processes a qualifying alert and dispatches the **Shuffle
   prevention workflow** (`babushka-alert-prevention`,
   `relatedType: alert_prevention`). The execution payload carries
   `workflow`, `idempotency_key`, `execution_id` and `event`.
2. The Shuffle workflow's HTTP node POSTs `{ execution_id, event }` to
   `POST /api/v1/orchestration/prevention/check` with
   `X-Service-Token: $BABUSHKA_SERVICE_TOKEN`.
   Shuffle embeds object variables in string parameters as escaped JSON, so the
   backend decodes `event` up to three times and treats malformed input as an
   empty event instead of failing the request.
3. `createDecisionFromEvent` upserts one `Decision` per `eventId` (a webhook
   retry cannot create a second item), records the eight **triage checks** from
   stored alert evidence, and returns `decision_id`, `recommended_actions` and
   `requires_human_approval: true`.
4. The workflow PATCHes
   `PATCH /api/v1/orchestration/workflows/:executionId` with
   `{ status, output }`. The callback syncs the alert's
   `workflow.shuffleStatus`, the decision's `workflowStatus` and
   `workflowExecutionId`, and the `WorkflowExecution` ledger row. Only
   non-prevention executions sync the alert's primary `workflow.status`.

Both Shuffle and Tracecat are dispatched for qualifying alerts (dual dispatch).
Neither provider can approve or execute containment: the prevention-check route
only creates/returns a decision.

## Triage checks

| Check | Key | Passes when |
| --- | --- | --- |
| Ingestion signature verified | `signature` | the stored alert recorded `ingestion.signatureVerified = true` |
| Severity at or above response threshold | `severity` | alert severity is `medium` or higher |
| Indicator matched in local threat intelligence | `indicator` | `enrichment.matches` is non-empty |
| External reputation lookup returned a hit | `external` | at least one OTX external check summary reads as a hit |
| Source IP identified | `source_ip` | the event contained a source IP observable |
| Target host has a Wazuh agent | `target_agent` | an agent was resolved for the target host |
| Containment requires human approval | `human_approval` | always `true` (policy statement) |
| Event is not a synthetic test fixture | `test_event` | `isTest !== true` |

A failing check is informational, not a gate on the analyst. `block_ip` is
recommended only when both a source IP and a target Wazuh agent exist;
`investigate` and `write_report` are always recommended.

## Statuses

| Status | Meaning |
| --- | --- |
| `pending` | opened by the prevention workflow, awaiting triage |
| `investigating` | an investigation run is in progress or was last chosen while in triage |
| `block_requested` | a firewall-drop response action exists in `pending_approval` |
| `block_approved` | an independent approver approved the action; awaiting an operator |
| `block_executing` | the operator execution call is in flight |
| `block_executed` | Wazuh accepted the active response; verification is not `verified` |
| `blocked` | executed and telemetry verification returned `verified` |
| `block_failed` | execution failed; the error is on the timeline and the action record |
| `report_ready` | an incident report exists and no containment was executed |
| `dismissed` | closed without containment, with a recorded reason |
| `closed` | terminal state for finished cases |

Examples: `block_requested` reject → `pending`; `block_failed` → a new request
is allowed. While a block request is in flight (`block_requested`,
`block_approved`, `block_executing`) the decision cannot be dismissed
(`409 A block request is in flight; reject it before dismissing the decision`).
Re-running the investigation never overwrites a containment, dismissed or
closed status: only decisions still in triage move to `investigating`.

### Summary counters

`GET /api/v1/decisions/summary` returns `total`, `open`, `reports`,
`byStatus` and `bySeverity`.

- `open` = `pending` + `investigating` + `block_requested` +
  `block_approved` + `report_ready`.
- The Decision Desk "Contained" tile = `blocked` + `block_executed`.
- `reports` = decisions whose `report.version >= 1`.

Report generation normalises status before writing the report: when the
linked response action was executed, a decision whose status would otherwise
be `pending`, `investigating` or `report_ready` is reported as `blocked`
(verified) or `block_executed` (verification pending). That keeps the report,
the status filter and the summary tiles consistent: a contained decision is
never counted as open.

## Separation of duties

| Step | Permission | viewer | analyst | operator | admin |
| --- | --- | --- | --- | --- | --- |
| Read decisions / reports | `decisions:read` | yes | yes | yes | yes |
| Run investigation, verify, generate report, dismiss, recheck | `decisions:write` | — | yes | — | yes |
| Request a block | `incidents:respond` | — | yes | — | yes |
| Approve / reject a block | `incidents:respond` | — | yes | — | yes |
| Execute a block | `remediation:execute` | — | — | yes | yes |
| Collect Velociraptor artifacts from the Decision Desk | `dfir:collect` | — | yes | — | yes |

- The requester cannot approve their own request. The response-action service
  returns `409 Requester cannot approve their own response action; an
  independent approver is required` and records the attempt in the audit chain.
- Approval and execution are separate permissions on purpose: an analyst can
  request and approve (if not the requester), an operator executes, an admin
  can do all three (but never approve their own request).
- Request preconditions: a valid, non-loopback source IP that differs from the
  target's IP, a known Wazuh agent for the target host (resolved by IP or
  hostname when the event did not carry `assetId`), and a linked incident that
  holds the response-action approval record.

## Investigation

`POST /api/v1/decisions/:decisionId/investigate` runs four steps in order and
stores each step with status `ok`, `partial`, `failed` or `skipped`:

1. **Threat intelligence enrichment** — local indicator lookup and OTX public
   indicator lookup (context only, never a verdict).
2. **TheHive case management** — creates a case or updates the existing case
   linked to the decision/incident (severity mapping, note, task for the
   observable), and records `caseId`, `caseNumber`, `url`.
3. **Cortex observable analysis** — runs the configured IP analyzers for the
   source IP (in this lab `DShield Lookup` and `IP-API Geolocation`) and stores
   each analyzer's status, job ID and summary. Analyzer failures are recorded
   per analyzer; in the verified run both jobs returned `Failure` with the
   analyzer worker traceback (`json.decoder.JSONDecodeError: Expecting value`
   while reading its job input), so the step is `failed` (0/2) with job IDs
   `v4NFsqIBqZ64VfIKtVco` and `wINFsqIBqZ64VfIKtVco`.
4. **Velociraptor DFIR collection** — picks the most recently seen Velociraptor
   client matching the target hostname/FQDN or target IP and collects
   `Generic.Client.Info` and `Linux.Sys.Pslist`. A collection counts as
   completed only when its flow state is `FINISHED`; the step is `ok` when all
   collections finished, `partial` when some did, `failed` when none did, and
   `skipped` when no client matches. See [EDR and DFIR](EDR_DFIR.md).

The investigation status is `completed` if at least one step returned `ok`
(or `partial` for DFIR) and `failed` otherwise. Re-running an investigation is
allowed once the previous run finished (`409 Investigation is already running`
while it is in flight). History is kept: previous `block_*` and report timeline
entries stay in the timeline.

## Response action lifecycle

1. **Request** — `POST /api/v1/decisions/:id/block/request` with optional
   `{ "durationSeconds": 60..86400 }` (default 600). The requested duration is
   rounded **up** to the next registered Wazuh profile:

   | Requested duration | Command sent to Wazuh | Timeout (s) |
   | --- | --- | --- |
   | 60 – 600 | `firewall-drop600` | 600 |
   | 601 – 1800 | `firewall-drop1800` | 1800 |
   | 1801 – 3600 | `firewall-drop3600` | 3600 |
   | 3601 – 21600 | `firewall-drop21600` | 21600 |
   | 21601 – 86400 | `firewall-drop86400` | 86400 |

   Wazuh 4.14 resolves API active responses against `etc/shared/ar.conf`,
   where a timed command name embeds its timeout (`firewall-drop600`). The five
   profiles are registered in `wazuh/manager/etc/ossec.conf` as
   `<active-response>` blocks with a dummy `rules_id` (never matched by alerts,
   so they never fire on their own) and in the manager's shared `ar.conf`.
   There is no `!` prefix on the API command name. The response action's
   `parameters` store `command`, `action`, `agentId`, `arguments: [srcIp]`,
   `durationSeconds`, `requestedDurationSeconds` and `decisionId`.
2. **Decide** — `POST /api/v1/decisions/:id/block/decision` with
   `{ "decision": "approve" | "reject", "comment"?: string }`. Approve moves the
   action to `approved` and the decision to `block_approved`; reject returns
   the decision to `pending`.
3. **Execute** — `POST /api/v1/decisions/:id/block/execute` (operator/admin).
   The service calls Wazuh `PUT /active-response` for the target agent. On
   success it immediately runs telemetry verification and sets `blocked`
   (verified) or `block_executed` (not yet verified). On failure the decision
   becomes `block_failed` and the error is recorded. Execution is fail-closed
   when Wazuh is not configured or the response-action gates refuse it.
4. **Verify** — `POST /api/v1/decisions/:id/block/verify` re-runs
   `verifyResponseAction`: it searches the Wazuh indexer for alerts from the
   contained source IP after execution time. `subsequentEvents: 0` yields
   `verified` with the explicit caveat *"No subsequent alerts from this source
   were observed in the search window. This is supporting evidence, not proof
   of containment."* Any later alert from the source yields `failed` /
   `inconclusive` and the decision returns to `block_executed`.
5. **Expiry** — the action is timed by design. Wazuh removes the agent firewall
   rule when the timeout expires; the report and UI describe the containment as
   a timed action and the recommendations ask the analyst to confirm expiry or
   remove the rule at closure. The Decision Desk never claims permanent
   containment.

Script remediation (`backend/src/services/remediationService.ts`) is a
different, fail-closed path: `BABUSHKA_REMEDIATION_ENABLED=false` and
`EXECUTOR_ADAPTER=disabled` in this lab keep it inert. The Decision Desk
firewall drop through the Wazuh manager API is the only containment that
executes here.

## Incident report

`POST /api/v1/decisions/:id/report` (`decisions:write`) generates and stores a
Markdown report, incrementing `report.version`; `GET
/api/v1/decisions/:id/report` returns it as JSON and
`GET /api/v1/decisions/:id/report.md` downloads
`<decisionId>-report.md`. The UI renders the Markdown and offers **Download
report**. The report has nine sections:

1. Case summary (decision, status snapshot, severity, event, source sensor,
   rule, source IP, target host/agent, test fixture flag, chosen action)
2. Executive summary (event, triage origin, containment wording that reflects
   executed/verified timed containment, telemetry caveat, investigation step
   results, failed/skipped steps called out)
3. Event evidence and observables
4. Prevention workflow triage checks (PASS/FAIL with details) and the Shuffle
   execution summary
5. Decision and response action (chosen action, action ID, parameters,
   approval, execution, verification details, TheHive case link)
6. Investigation findings (6.1 threat intel, 6.2 TheHive, 6.3 Cortex analyzers,
   6.4 Velociraptor collections with collection ID, flow ID, state and rows)
7. Timeline
8. Recommendations (containment-aware, TheHive follow-up, test-alert warning)
9. Evidence integrity (timeline count, check count, report version, audit
   hash chain statement)

Every statement is drawn from stored platform evidence; failed or skipped
sources are shown as such and never inferred. A generated report is never
deleted — regenerating creates a new version, and the latest copy in this
repository is
[`docs/reports/incident-dec_2feaa02f-report-v9.md`](reports/incident-dec_2feaa02f-report-v9.md);
v6–v8 remain in `docs/reports/` as version history.

## API reference

| Method | Path | Permission | Notes |
| --- | --- | --- | --- |
| GET | `/decisions` | `decisions:read` | filters `status`, `severity`, `search`, `test`, `page`, `pageSize`; list items carry report metadata only |
| GET | `/decisions/summary` | `decisions:read` | `total`, `open`, `reports`, `byStatus`, `bySeverity` |
| GET | `/decisions/:decisionId` | `decisions:read` | includes the alert, incident, resolved `responseAction` and workflow `execution` |
| POST | `/decisions/:decisionId/investigate` | `decisions:write` | `409` if an investigation is running |
| POST | `/decisions/:decisionId/block/request` | `incidents:respond` | `{ durationSeconds? }` → `201 { actionId, status: pending_approval, message }` |
| POST | `/decisions/:decisionId/block/decision` | `incidents:respond` | `{ decision: "approve" \| "reject", comment? }`; requester ≠ approver |
| POST | `/decisions/:decisionId/block/execute` | `remediation:execute` | Wazuh active response + immediate verification |
| POST | `/decisions/:decisionId/block/verify` | `decisions:write` | re-verify an executed block (`409` otherwise) |
| POST | `/decisions/:decisionId/report` | `decisions:write` | generate the next report version → `201` |
| GET | `/decisions/:decisionId/report` | `decisions:read` | Markdown + metadata JSON |
| GET | `/decisions/:decisionId/report.md` | `decisions:read` | download as `text/markdown` |
| POST | `/decisions/:decisionId/dismiss` | `decisions:write` | `{ reason }` (3–1000 chars) |
| POST | `/decisions/:decisionId/recheck` | `decisions:write` | re-evaluates and records a `recheck_requested` timeline entry |

Service-token routes used by the prevention workflow live under
`/api/v1/orchestration` (see [API](API.md)): `POST /orchestration/prevention/check`
and `PATCH /orchestration/workflows/:executionId`.

## Verified lab run (2026-12-25 → 2026-12-26)

The full chain was exercised against the running stack:

| Step | Evidence |
| --- | --- |
| Detection | Suricata rule "BABUSHKA LAB SSH scan or brute-force burst against monitored host" on `srv-db01` (172.30.46.10), source `172.30.46.42`, alert `suricata:76c7af7c8a12c2519e548e33:BABUSHKA LAB SSH scan or brute-force burst against monitored host`, severity medium |
| Shuffle prevention | execution `wf_e44ebc4d-ffde-4895-829c-0f2de3fefe11`, provider execution `5ea15794-3b57-49ce-b731-90e584046f96`, status `succeeded` |
| Decision | `dec_2feaa02f-14c3-4f07-a722-119db42141c6`; 6/8 triage checks passed (no local indicator match, no external lookup hit), recommendation `block_ip, investigate, write_report` |
| Failed first execution | response action `act_6eac8a8e-6cf2-4f6c-89d7-da92273580f3` → Wazuh `PUT /active-response` HTTP 400 (undocumented timed command name); kept in history, decision `block_failed`, new request allowed |
| Fix | five timed `firewall-drop*` profiles registered in `ar.conf` + `ossec.conf`; the backend maps durations upward to a registered profile |
| Request / separation of duties | `act_618e18e4-2ae4-43de-9eda-d441f15ec2cd` (`firewall-drop600`, agent `005`, `172.30.46.42`); analyst self-approval refused with HTTP 403 (`Requester cannot approve their own response action; an independent approver is required`); admin approved |
| Execution + verification | operator executed at 2026-12-25T20:54:11Z; telemetry verification `verified`, `subsequentEvents: 0`; decision `blocked` |
| Auto-expiry | 600 s later the agent rule was gone (`RULE_ABSENT`), confirming the timed delete; the decision remains a record of the timed action |
| Investigation | latest run 2026-12-26 14:26:13Z → 14:26:24Z: intel `ok` (0 local matches, 0 external lookups — the source is a private IP), TheHive `ok` (existing case 6, `~40964248`), Cortex `ok` (2/2 analyzers `Success`: DShield Lookup job `1IO-sqIBqZ64VfIKvFcz`, IP-API Geolocation job `04O-sqIBqZ64VfIKvFcz`), Velociraptor DFIR `ok` (2/2 `FINISHED`: `Generic.Client.Info` collection `15b03e06fb4c42bb` / flow `F.DCNST1HIGCC3M` 22 rows, `Linux.Sys.Pslist` collection `d42fd8a1646f8ff9` / flow `F.DCNST2F3LK4OO` 13 rows) |
| Report | v9 at 2026-12-27T09:46:55.822Z by admin, 10,720 chars, 9 sections, 33 timeline entries, decision status snapshot `blocked`; copy in `docs/reports/incident-dec_2feaa02f-report-v9.md` (v6–v8 kept as history) |
| Workflow retry | after `retryAlert` cleared the stale workflow outcome, alert `6b2e710a16ae491adeb02ad4` (attempts 3) shows Shuffle `wf_ea087659-4fe3-4565-b0ba-ba7e26cedc70` `succeeded` and Tracecat `wf_aa2f8c87-828b-48a8-9663-a88018cd64fc` `succeeded`; the decision workflow status synced to `SUCCEEDED` |
| Second live decision | `dec_dab85070-67e7-43e4-94ce-c43a1dc52b61` created 2026-12-27T09:34:20Z by Shuffle prevention (`wf_643f0a44-bfd3-4e6e-a935-61d2f3a232f0` `succeeded`); status `pending`, investigation `IDLE`, 8 triage checks recorded (6/8 pass), no containment requested — queued for human triage |
| Counters | `GET /api/v1/decisions/summary` → `{ total: 2, open: 1, reports: 1, byStatus: [{ blocked: 1 }, { pending: 1 }] }` |

## Resolved limitations and deliberate boundaries

- **Cortex (resolved):** the analyzer `JSONDecodeError` was caused by the
  container not seeing the Docker job directory. `compose.yaml` mounts
  `CORTEX_JOBS_HOST_PATH` at the same path inside the `cortex` container and
  sets `job_directory` to it. Both IP analyzers now
  finish `Success` (2/2) and the investigation step is `ok`.
- **Tracecat (resolved):** core Tracecat services run with tuned memory and
  restart policies; optional `background-worker` and agent services are behind
  Compose profiles (`workers`, `agents`). `tracecat:connected`; retried alerts
  show Tracecat `succeeded` alongside Shuffle.
- **DFIR rows (resolved):** `investigateDfir()` polls each reconciled
  collection for up to 30 s beyond the initial 15 s wait; only `FINISHED`
  counts as collected. Latest run: 2/2 `FINISHED` with 22 and 13 rows.
- **Velociraptor coverage (resolved):** clients are baked into endpoint and
  Wazuh-manager images, identities persisted on named volumes and supervised
  on start; 3/3 assets are live-covered.
- **OTX private IP / no key (deliberate):** external lookup is skipped for
  RFC 1918 addresses such as `172.30.46.42`, and no local TAXII indicator
  matches this source, so the `indicator` and `external` checks stay failed.
  That is a real result, not a missing feature. OTX public lookup itself is
  reachable (`connected`); subscribed pulse sync requires a user-supplied
  `OTX_API_KEY` and returns 409 until then. The local TAXII 2.1 sidecar
  supplies 305 owned indicators.
- **Timed firewall drop (deliberate):** Wazuh removes the rule when the
  profile expires. Re-request a longer profile if the investigation requires
  it; the decision remains the historical record of the timed action.
- **Report timeline snapshot:** the report timeline is taken before the
  report's own final summary entry; the Evidence integrity section states the
  updated timeline count and report version.
- **No source IP:** a decision without a source IP cannot request a block;
  investigation, report and dismissal remain available.
