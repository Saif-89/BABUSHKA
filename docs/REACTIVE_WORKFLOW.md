# Reactive workflow

Pipeline: **detect, normalize, enrich, investigate, decide, approve, respond,
verify**.

```mermaid
sequenceDiagram
  participant Sensor as Wazuh / Suricata / Fail2ban
  participant API as Babushka API
  participant M as MongoDB
  participant WK as Alert worker
  participant TI as TAXII intel + OTX lookup
  participant SH as Shuffle prevention workflow
  participant TC as Tracecat alert-triage webhook
  participant DD as Decision Desk
  participant H as Humans (analyst, approver, operator)
  participant WZ as Wazuh manager active response
  Sensor->>API: POST /api/v1/ingest/:source (HMAC + timestamp)
  API->>M: WebhookEvent ledger (duplicate -> 409)
  API-->>Sensor: 202 accepted
  WK->>M: claim queued alert
  WK->>WK: normalize, classify, response policy
  WK->>TI: enrich observables (local indicators + OTX public lookup)
  TI-->>WK: matches + external checks (context only)
  WK->>M: alert processed, incident + timeline, observables
  WK->>SH: prevention webhook (service token, execution_id, event)
  SH->>API: POST /orchestration/prevention/check
  API->>DD: upsert Decision + 8 triage checks
  SH->>API: PATCH /orchestration/workflows/:executionId
  API->>M: execution + alert.workflow.shuffleStatus + decision.workflowStatus
  WK->>TC: alert-triage webhook when Tracecat is reachable
  TC-->>API: PATCH callback (succeeded / failed)
  H->>DD: investigate -> request -> approve -> execute
  DD->>WZ: PUT /active-response firewall-drop<timeout>
  DD->>API: verify via Wazuh indexer telemetry
  DD->>M: timeline, action evidence, versioned report
```

## Ingestion

`POST /api/v1/ingest/:source` accepts `wazuh`, `suricata`, `fail2ban` or
`generic` (JSON body, max 2 MB). With `BABUSHKA_INGEST_REQUIRE_SIGNATURE=true`
(the default) the request must carry:

- `X-Babushka-Signature: sha256=<hex>` (aliases accepted: `x-wazuh-signature`,
  `x-shuffle-signature`, `x-hub-signature-256`).
- `X-Babushka-Timestamp` (or `X-Wazuh-Timestamp`): ISO-8601 timestamp, or Unix
  seconds/milliseconds.
- The signature is `HMAC-SHA256(secret, "<timestamp-header-value>.<raw-body>")`.

The timestamp must be within `BABUSHKA_INGEST_REPLAY_WINDOW_SECONDS` (default
300 s). The raw request bytes are hashed into a `WebhookEvent` ledger; a repeat
delivery of the same `(source, body)` returns `409` and is never processed
twice at the webhook layer. Alert-level deduplication runs again in the worker.

Secrets: generic/Suricata/Fail2ban use `BABUSHKA_INGEST_SECRET`; Wazuh uses the
integration's `ingestSecret` (env `WAZUH_INGEST_SECRET`) falling back to
`BABUSHKA_INGEST_SECRET`.

## Suricata IDS and forwarder

- The Compose `suricata` service (`babushka-suricata:8`, built from
  `./suricata` with the `jasonish/suricata:latest` base, Emerging Threats Open
  rules plus `suricata/local.rules`) runs as `-c /etc/suricata/suricata.yaml -i
  eth0` with `network_mode: "service:srv-db01"`, so it inspects the monitored
  host's interface traffic without its own published ports.
- `suricata/local.rules` adds two lab signatures: `sid:9000001` "BABUSHKA LAB
  SSH scan or brute-force burst against monitored host" (5 SYN packets in 15 s
  to port 22) and `sid:9000002` "BABUSHKA LAB Path traversal payload
  /etc/passwd in HTTP request".
- `suricata-forwarder` (`./suricata/forwarder`) tails `eve.json` from the shared
  `suricata-logs` volume and HMAC-signs each `alert` event to
  `POST /api/v1/ingest/suricata` using `BABUSHKA_INGEST_SECRET`. It only
  forwards, never decides.
- Alerts are normalised with `eventType: network`, the signature ID/name as
  rule, and `src_ip`/`dest_ip` observables. When the payload has no `assetId`,
  the API links the alert to the asset whose IP matches the target.
- Verified lab run: the SSH scan burst against `srv-db01` (172.30.46.10) from
  `ws-042` (172.30.46.42) produced alert `suricata:76c7af7c8a12c2519e548e33:…`
  at 2026-12-25T13:35:06Z, which the Shuffle prevention workflow routed to the
  Decision Desk. Containment of that source IP was executed and verified
  through Wazuh active response (see [Decision Desk](DECISION_DESK.md)).

Suricata itself only detects and forwards. Content that should result in a
block is handled by the human-approved Decision Desk firewall drop on the
Wazuh agent; a Suricata IPS drop mode is not enabled in this lab.

## Normalization

The normalizer produces a `NormalizedAlert` with `eventType`, `severity`,
`source`, `externalId`, `title`, `description`, host/agent identifiers,
observables (IPs, users, hashes, paths) and retained raw evidence. Event types
are `authentication_failure`, `authentication_success`, `brute_force`,
`privilege_escalation`, `user_management`, `file_integrity`, `malware`,
`network`, `web_attack`, `vulnerability`, `configuration`, `policy`,
`monitoring`, `system` and `unknown`; severities are `critical`, `high`,
`medium`, `low`, `informational`.

The response policy is fixed server-side (`responsePolicyFor`). Every
containment action requires human approval; allowed actions depend on the event
type (for example `wazuh_active_response:firewall-drop` or `host-deny` for
authentication attacks, `disable-account` for account/privilege events).

## Processing

1. The webhook returns `202` with the alert ID after persistence.
2. The Mongo-backed worker (`workerService`, 5 s tick, restart-safe) claims
   `queued` alerts atomically, sets `processing`, normalizes and deduplicates,
   enriches observables, links or opens an incident, appends timeline entries,
   dispatches the SOAR workflows and records errors.
3. Alert states: `received`, `queued`, `processing`, `processed`,
   `processed_with_errors`, `failed`, `duplicate`. Failed alerts can be retried
   with `POST /api/v1/alerts/:id/retry` (`alerts:retry`); processed test alerts
   can be reprocessed from the alert detail page. `retryAlert` clears the
   previous `alert.workflow` outcome after saving the queued state, so a
   terminal `failed` workflow from an earlier attempt cannot block the new
   dispatch status or leave a stale provider error on the alert.
4. An alert is `processed_with_errors` when any enrichment or SOAR dispatch
   failed (for example OTX unreachable, or a provider returning 5xx). The
   errors are stored and shown on the alert. Current state: the two latest
   retried alerts (`6b2e6e8ac8de2efaceec828d` attempts 2 and
   `6b2e710a16ae491adeb02ad4` attempts 3) are `processed` with both Tracecat
   and Shuffle `succeeded`; older rows from the 24 Dec Tracecat outage remain
   `processed_with_errors` as history.

## Enrichment and reactive SOAR

- **Threat intelligence enrichment:** before the incident is linked, the
  worker looks up the alert's observables against the local indicator store
  (`enrichment.matches`, from TAXII sync) and calls the OTX public indicator
  lookup when OTX is enabled (`enrichment.externalChecks`). Matches and checks
  are stored on the alert and shown on the alert detail page. They are context
  for the analyst and never a verdict; lookup failures are recorded in
  `enrichment.errors` and are reported, not hidden.
- **Dual dispatch:** for a qualifying alert (`policy.triggerSoar`) the worker
  calls the **Shuffle prevention workflow** (when Shuffle is enabled) **and**
  the Tracecat alert-triage webhook (when Tracecat is configured with
  `alertWebhookUrl`). They are independent; neither is a fallback for the
  other, and neither can approve or execute containment.
- **Shuffle prevention workflow (Decision Desk source):** the worker creates a
  `WorkflowExecution` row (`provider: shuffle`, `workflowKey:
  babushka-alert-prevention`, `relatedType: alert_prevention`) and posts
  `{ workflow, idempotency_key, execution_id, event }` to the committed
  workflow's webhook (`https://tls-gateway:5001/api/v1/hooks/webhook_<id>`,
  hook `<webhook-id>`, workflow
  `04bd3792-9386-432c-a13c-7afef317c24d`). Inside Shuffle, the workflow POSTs
  `{ execution_id, event }` to
  `http://babushka-api:8080/api/v1/orchestration/prevention/check` with the
  service token (private `soc` bridge HTTP hop), then PATCHes the execution with
  its output. The callback syncs
  `alert.workflow.shuffleStatus`/`shuffleError` and the decision's
  `workflowStatus`/`workflowExecutionId`. See [Decision Desk](DECISION_DESK.md)
  for the node graph and the Shuffle-on-Docker-Desktop notes (orborus runs
  with `SHUFFLE_SWARM_CONFIG=disabled`, `SHUFFLE_SKIP_PIPELINES=true`,
  `SHUFFLE_PIPELINE_ENABLED=false` and workers share the `tp6_soc` network
  namespace; the HTTP app node is v1.4.0 and returns
  `{ status, body, url, headers, cookies, success }`, accessed as
  `$prevention_check.body.<field>`).
- **Tracecat (alert triage):** when `alertWebhookUrl` is configured the worker
  posts the normalized alert and policy to the committed **Babushka Alert
  Triage** webhook. A `WorkflowExecution` row is created immediately
  (`pending_callback`); it becomes `succeeded` (with triage output) or `failed`
  only when the workflow calls back
  `PATCH /api/v1/orchestration/workflows/:executionId` with the service token.
  Tracecat core services are running (`tracecat:connected`; optional
  `background-worker` and AI agent services are profile-gated). Verified on
  retries: alerts `6b2e6e8ac8de2efaceec828d` and `6b2e710a16ae491adeb02ad4`
  produced Tracecat executions `wf_6388c4b5-0998-4d43-8b6e-50d3a2fcd02a`
  (`succeeded`, 8.2 s) and `wf_aa2f8c87-828b-48a8-9663-a88018cd64fc`
  (`succeeded`, 2.6 s) alongside Shuffle prevention executions
  `wf_643f0a44-bfd3-4e6e-a935-61d2f3a232f0` (26.0 s) and
  `wf_ea087659-4fe3-4565-b0ba-ba7e26cedc70` (4.1 s). Both providers remain
  independent; neither can approve or execute containment.
- **TheHive / Cortex:** both are configured and connected. They are invoked
  from the Decision Desk investigation, not from the alert worker: TheHive
  creates or updates the case for the decision/incident, Cortex runs the
  configured IP analyzers against the source IP. `CORTEX_JOBS_HOST_PATH` maps
  the Docker-host-visible job directory into Cortex so analyzer containers
  see their job input; the verified run completed
  **2/2**: `DShield Lookup` job `1IO-sqIBqZ64VfIKvFcz` `Success` (level safe)
  and `IP-API Geolocation` job `04O-sqIBqZ64VfIKvFcz` `Success` (level info).
  Report v9 records both summaries and job IDs.

Earlier evidence (2026-12-21): the Wazuh SSH test alert (`rule 5763`) produced
`tracecat` execution `wf_54d0f7e7-6e7e-4a89-b245-b42c5e552a59`, and a
synthetic public-IP alert (`162.243.103.246`) matched TAXII indicator
`INTEL-495d9cb69ac662c6` and returned 50 OTX pulses with Tracecat execution
`wf_0345c954-c1bd-498e-91eb-ab1949548e4b` succeeded. Neither approved or
executed containment.

### Suricata forwarder resilience

`suricata-forwarder` tails `eve.json` and HMAC-signs alert lines to
`/api/v1/ingest/suricata`. After a restart it re-reads from offset 0.
To avoid an OOM kill while replaying a multi-megabyte file under its 96 MiB
limit, it reads a bounded window per poll (`MAX_CHUNK_BYTES=512 KiB`) and caps
an unterminated partial line at `MAX_PARTIAL_BYTES=1 MiB`. Byte-identical
replays are rejected by Babushka's signature ledger with HTTP 409, which the
forwarder counts as delivered (idempotent). Verified: ~49 MB `eve.json`
replayed at flat ~22 MiB memory, healthz `ok`, 5 alerts seen, 5 forwarded,
5 duplicates, 0 failed; alert total stayed 15.

## Investigation and response

Incidents expose a timeline, observables and provider references. Analysts
create response actions either from an incident (`incidents:respond`) or
through the Decision Desk (`POST /api/v1/decisions/:id/block/request`, which
creates the same response-action record on the linked incident). Actions move
through `pending_approval` → `approved` → `executing` → `executed` / `failed`
(or `rejected` / `cancelled`). Requesting and approving require
`incidents:respond` and the approver must not be the requester; execution
requires `remediation:execute` (operator or admin). Script remediation via the
executor is separately refused while `BABUSHKA_REMEDIATION_ENABLED=false` or
`EXECUTOR_ADAPTER=disabled`; the Decision Desk firewall drop runs through the
Wazuh manager API and is the containment path verified in this lab.

## Alert rules, triggers and response policy

- **Wazuh local rules** (`wazuh/manager/etc/rules/local_rules.xml`):
  built-in SSH rules 5760 (failed password), 5763 (repeated failures) and the
  local override of 5551 (PAM multiple failures, lowered to level 8 to avoid
  duplicating 5763 at level 10); correlation rule `100100` (level 12, new
  local account plus sudo rights on the same host within 300 s). The
  `custom-babushka` Integrator forwards alerts with level ≥ 10 to
  `/api/v1/ingest/wazuh` with `WAZUH_INGEST_SECRET`.
- **Wazuh active response:** `wazuh/manager/etc/ossec.conf` registers five
  timed `firewall-drop600/1800/3600/21600/86400` commands as `<active-response>`
  blocks with dummy rule IDs, mirrored into `/var/ossec/etc/shared/ar.conf`.
  They never fire from rules on their own; the Decision Desk calls them
  through the manager API after approval.
- **Normalization rules** (`services/normalizer.ts`): event type and severity
  are mapped from Wazuh `rule.level` (`<5` informational, `5–7` low, `8–11`
  medium, `12–14` high, `15+` critical) and rule groups/IDs, then observables
  (IPv4/IPv6, URL, domain, hashes) are extracted for enrichment.
- **Trigger policy** (`services/responsePolicy.ts`): brute force and
  authentication failures trigger `auth-abuse-response` at medium or higher
  (`triggerSoar`), network/malware `network-threat-response`, web attacks
  `web-attack-response`, authentication success `auth-success-review` at high
  or higher, endpoint integrity/privilege changes `endpoint-integrity-response`
  at high or higher; vulnerability/configuration/monitoring events go to
  `posture-review` and do not trigger SOAR. Only listed containment actions are
  eligible and every one still requires human approval and a separate
  `remediation:execute` step.
- **Scheduler jobs** (`services/schedulerService.ts`): `integration-health`
  every 5 minutes, `intel-sync` every 30 minutes (records per-source outcomes,
  including OTX 409 when no API key), `assessment` daily 03:00,
  `hunting` every 6 hours and `retention` daily 04:30. These can be inspected
  at `GET /api/v1/operations/status` and run with
  `POST /api/v1/operations/jobs/:name/run`.

## Verification

A provider submission is recorded with its returned execution ID, but it is not
treated as confirmed containment. Verification state is explicit
(`pending`, `verified`, `failed`, `inconclusive`); a verification attempt is
recorded via `POST /api/v1/incidents/:id/response-actions/:actionId/verify` or
`POST /api/v1/decisions/:id/block/verify`, and any failure is reported as a
failure, never smoothed into success. Telemetry verification searches the
Wazuh indexer for alerts from the contained source IP after execution and
reports `subsequentEvents` with the caveat that no subsequent alert is
supporting evidence, not proof of containment.

## Test events

`POST /api/v1/ingest/test/:source` builds a synthetic fixture for the given
source and sends it through the same normalized pipeline (no signature needed,
session + CSRF required). It requires the `test:events` permission and
`BABUSHKA_ALLOW_TEST_EVENTS=true`; when the flag is false the route returns
`403`. The SPA button on **Alerts** uses this route when allowed.
